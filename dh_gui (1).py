#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Обмен ключами по Диффи-Хеллману (группа 14 из RFC 3526, 2048 бит)
+ вывод ключа через HKDF-SHA256 + шифрование сообщений AES-256-GCM.
Графический интерфейс на Tkinter.

Внешних библиотек не требуется. Всё криптографическое реализовано вручную:
  - AES-256 (блочный шифр, по FIPS 197),
  - режим GCM (CTR + GHASH в поле GF(2^128), по NIST SP 800-38D),
  - HMAC-SHA256 и HKDF (RFC 2104, RFC 5869).
Из стандартной библиотеки используются только hashlib (сама функция SHA-256),
os/secrets (случайные числа) и tkinter (интерфейс).
(tkinter входит в стандартную поставку Python; в Linux: sudo apt install python3-tk)

Запуск:
    python dh_gui.py
"""

import hashlib
import os
import secrets
import tkinter as tk
from tkinter import messagebox, scrolledtext, ttk

# ---------------------------------------------------------------------------
# Криптографическое ядро
# ---------------------------------------------------------------------------

# Простое число p: MODP-группа 14 (2048 бит) из RFC 3526. p — «безопасное» простое:
# q = (p - 1) / 2 тоже простое. Генератор g = 2 порождает подгруппу порядка q.
P_HEX = (
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF"
)
P = int(P_HEX, 16)
G = 2
Q = (P - 1) // 2
P_BYTES = (P.bit_length() + 7) // 8  # 256 байт

HKDF_INFO = b"DH-GUI-demo AES-256-GCM key"


def generate_private_key() -> int:
    """Секретная экспонента: 256 бит случайности (достаточно для группы 2048 бит)."""
    while True:
        x = secrets.randbits(256)
        if x > 1:
            return x


def public_key_from_private(x: int) -> int:
    """Открытый ключ: g^x mod p."""
    return pow(G, x, P)


def validate_public_key(y: int) -> None:
    """Проверка открытого ключа партнёра (защита от вырожденных значений
    и от атаки малой подгруппы). Бросает ValueError, если ключ некорректен."""
    if not (2 <= y <= P - 2):
        raise ValueError("Открытый ключ вне допустимого диапазона 2..p-2")
    if pow(y, Q, P) != 1:
        raise ValueError("Открытый ключ не принадлежит подгруппе порядка q")


def compute_shared_secret(own_private: int, peer_public: int) -> int:
    """Общий секрет: (чужой открытый ключ)^(свой секретный) mod p."""
    validate_public_key(peer_public)
    return pow(peer_public, own_private, P)


def int_to_bytes(n: int) -> bytes:
    return n.to_bytes(P_BYTES, "big")


def hmac_sha256(key: bytes, msg: bytes) -> bytes:
    """HMAC-SHA256 по RFC 2104 (собственная реализация поверх hashlib.sha256)."""
    block_size = 64
    if len(key) > block_size:
        key = hashlib.sha256(key).digest()
    key = key.ljust(block_size, b"\x00")
    ipad = bytes(b ^ 0x36 for b in key)
    opad = bytes(b ^ 0x5C for b in key)
    return hashlib.sha256(opad + hashlib.sha256(ipad + msg).digest()).digest()


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    """HKDF по RFC 5869 (extract + expand) на базе нашего HMAC-SHA256."""
    if not salt:
        salt = b"\x00" * 32
    prk = hmac_sha256(salt, ikm)  # extract
    okm, block, counter = b"", b"", 1
    while len(okm) < length:  # expand
        block = hmac_sha256(prk, block + info + bytes([counter]))
        okm += block
        counter += 1
    return okm[:length]


def derive_session_key(shared_secret: int, alice_pub: int, bob_pub: int) -> bytes:
    """Из общего секрета DH получаем 256-битный ключ AES.
    В соль включаем оба открытых ключа (в фиксированном порядке Алиса, Боб)."""
    salt = hashlib.sha256(int_to_bytes(alice_pub) + int_to_bytes(bob_pub)).digest()
    return hkdf_sha256(int_to_bytes(shared_secret), salt, HKDF_INFO, 32)


# ---------------------------------------------------------------------------
# AES-256 (реализация с нуля, FIPS 197)
# ---------------------------------------------------------------------------

def _xtime(a: int) -> int:
    """Умножение на x в поле GF(2^8) с неприводимым многочленом x^8+x^4+x^3+x+1."""
    a <<= 1
    if a & 0x100:
        a ^= 0x11B
    return a & 0xFF


def _gf256_mul(a: int, b: int) -> int:
    """Умножение двух байтов в поле GF(2^8)."""
    result = 0
    while b:
        if b & 1:
            result ^= a
        a = _xtime(a)
        b >>= 1
    return result


def _build_sbox() -> list:
    """S-блок AES: обратный элемент в GF(2^8) (x^254) + аффинное преобразование."""
    sbox = []
    for x in range(256):
        inv = 0
        if x:
            inv, power = 1, x  # x^254 = x^2 * x^4 * x^8 * ... * x^128
            for _ in range(7):
                power = _gf256_mul(power, power)
                inv = _gf256_mul(inv, power)
        s = inv
        for shift in range(1, 5):
            s ^= ((inv << shift) | (inv >> (8 - shift))) & 0xFF
        sbox.append(s ^ 0x63)
    return sbox


SBOX = _build_sbox()
MUL2 = [_gf256_mul(x, 2) for x in range(256)]
MUL3 = [_gf256_mul(x, 3) for x in range(256)]


def _expand_key(key: bytes) -> list:
    """Расширение 256-битного ключа в 15 раундовых ключей по 16 байт."""
    if len(key) != 32:
        raise ValueError("Нужен ключ AES-256 (32 байта)")
    nk, nr = 8, 14
    words = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    rcon = 1
    for i in range(nk, 4 * (nr + 1)):
        temp = words[i - 1][:]
        if i % nk == 0:
            temp = temp[1:] + temp[:1]          # RotWord
            temp = [SBOX[b] for b in temp]      # SubWord
            temp[0] ^= rcon
            rcon = _xtime(rcon)
        elif i % nk == 4:
            temp = [SBOX[b] for b in temp]
        words.append([words[i - nk][j] ^ temp[j] for j in range(4)])
    return [sum(words[4 * r:4 * r + 4], []) for r in range(nr + 1)]


def aes256_encrypt_block(round_keys: list, block: bytes) -> bytes:
    """Шифрование одного 16-байтного блока."""
    state = [b ^ k for b, k in zip(block, round_keys[0])]
    for rnd in range(1, 15):
        state = [SBOX[b] for b in state]                                   # SubBytes
        state = [state[r + 4 * ((c + r) % 4)] for c in range(4) for r in range(4)]  # ShiftRows
        if rnd != 14:                                                      # MixColumns
            mixed = []
            for c in range(4):
                a0, a1, a2, a3 = state[4 * c:4 * c + 4]
                mixed += [
                    MUL2[a0] ^ MUL3[a1] ^ a2 ^ a3,
                    a0 ^ MUL2[a1] ^ MUL3[a2] ^ a3,
                    a0 ^ a1 ^ MUL2[a2] ^ MUL3[a3],
                    MUL3[a0] ^ a1 ^ a2 ^ MUL2[a3],
                ]
            state = mixed
        state = [b ^ k for b, k in zip(state, round_keys[rnd])]            # AddRoundKey
    return bytes(state)


# ---------------------------------------------------------------------------
# Режим GCM (NIST SP 800-38D): шифрование CTR + аутентификация GHASH
# ---------------------------------------------------------------------------

class AuthenticationError(Exception):
    """Тег аутентификации не совпал: сообщение изменено или ключ неверный."""


def _gf128_mul(x: int, y: int) -> int:
    """Умножение в поле GF(2^128) (порядок битов GCM: старший бит — первый)."""
    r_poly = 0xE1 << 120
    z, v = 0, y
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= v
        v = (v >> 1) ^ r_poly if v & 1 else v >> 1
    return z


def _ghash(h: int, data: bytes) -> int:
    """GHASH над данными, длина которых кратна 16 байтам."""
    y = 0
    for i in range(0, len(data), 16):
        y = _gf128_mul(y ^ int.from_bytes(data[i:i + 16], "big"), h)
    return y


def _pad16(data: bytes) -> bytes:
    return data + b"\x00" * (-len(data) % 16)


def _constant_time_equal(a: bytes, b: bytes) -> bool:
    """Сравнение без раннего выхода (защита от атак по времени)."""
    if len(a) != len(b):
        return False
    diff = 0
    for x, y in zip(a, b):
        diff |= x ^ y
    return diff == 0


def _gcm_core(key: bytes, nonce: bytes, data: bytes, aad: bytes, decrypting: bool):
    """Общая часть: возвращает (результат CTR, тег). Nonce — ровно 12 байт."""
    if len(nonce) != 12:
        raise ValueError("Nonce должен быть 12 байт")
    rk = _expand_key(key)
    h = int.from_bytes(aes256_encrypt_block(rk, bytes(16)), "big")
    j0 = nonce + (1).to_bytes(4, "big")

    out = bytearray()
    for i in range(0, len(data), 16):                       # CTR, счётчик начинается с 2
        counter_block = nonce + ((i // 16 + 2) & 0xFFFFFFFF).to_bytes(4, "big")
        keystream = aes256_encrypt_block(rk, counter_block)
        out += bytes(d ^ k for d, k in zip(data[i:i + 16], keystream))

    ciphertext = data if decrypting else bytes(out)
    lengths = (len(aad) * 8).to_bytes(8, "big") + (len(ciphertext) * 8).to_bytes(8, "big")
    s = _ghash(h, _pad16(aad) + _pad16(ciphertext) + lengths)
    tag = (int.from_bytes(aes256_encrypt_block(rk, j0), "big") ^ s).to_bytes(16, "big")
    return bytes(out), tag


def gcm_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    """Возвращает шифротекст || тег (16 байт)."""
    ct, tag = _gcm_core(key, nonce, plaintext, aad, decrypting=False)
    return ct + tag


def gcm_decrypt(key: bytes, nonce: bytes, ct_and_tag: bytes, aad: bytes = b"") -> bytes:
    if len(ct_and_tag) < 16:
        raise AuthenticationError("Слишком короткое сообщение")
    ct, tag = ct_and_tag[:-16], ct_and_tag[-16:]
    plaintext, expected = _gcm_core(key, nonce, ct, aad, decrypting=True)
    if not _constant_time_equal(tag, expected):
        raise AuthenticationError("Тег аутентификации не совпал")
    return plaintext


def encrypt_message(key: bytes, text: str) -> bytes:
    """AES-256-GCM. Результат: nonce (12 байт) || шифротекст || тег (16 байт)."""
    nonce = os.urandom(12)
    return nonce + gcm_encrypt(key, nonce, text.encode("utf-8"))


def decrypt_message(key: bytes, blob: bytes) -> str:
    nonce, rest = blob[:12], blob[12:]
    return gcm_decrypt(key, nonce, rest).decode("utf-8")


class Party:
    """Участник обмена (Алиса или Боб)."""

    def __init__(self, name: str):
        self.name = name
        self.reset()

    def reset(self):
        self.private = None
        self.public = None
        self.peer_public = None
        self.shared = None
        self.key = None

    def generate_keys(self):
        self.private = generate_private_key()
        self.public = public_key_from_private(self.private)


def fingerprint(data: bytes) -> str:
    """Короткий отпечаток для сравнения ключей глазами."""
    h = hashlib.sha256(data).hexdigest()[:32]
    return " ".join(h[i:i + 4] for i in range(0, len(h), 4))


# ---------------------------------------------------------------------------
# Графический интерфейс
# ---------------------------------------------------------------------------

MONO = ("Courier New", 9)


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Обмен ключами Диффи-Хеллмана — RFC 3526 (2048 бит) + HKDF + AES-GCM")
        self.geometry("1100x860")
        self.minsize(900, 700)

        self.alice = Party("Алиса")
        self.bob = Party("Боб")
        self.fields = {}  # (имя участника, поле) -> Text

        self._build_params()
        self._build_parties()
        self._build_buttons()
        self._build_chat()
        self._update_state()

    # ---------- построение интерфейса ----------

    def _build_params(self):
        frame = ttk.LabelFrame(self, text="Публичные параметры (известны всем, включая атакующего)")
        frame.pack(fill="x", padx=10, pady=(10, 5))
        ttk.Label(
            frame,
            text="Группа: MODP 14 (RFC 3526), p — 2048-битное безопасное простое, генератор g = 2",
        ).pack(anchor="w", padx=6, pady=(4, 0))
        box = tk.Text(frame, height=4, wrap="char", font=MONO)
        box.insert("1.0", "p = " + P_HEX)
        box.configure(state="disabled")
        box.pack(fill="x", padx=6, pady=4)

    def _make_field(self, parent, owner: Party, key: str, label: str, height: int):
        ttk.Label(parent, text=label).pack(anchor="w", padx=6, pady=(4, 0))
        box = tk.Text(parent, height=height, wrap="char", font=MONO, state="disabled")
        box.pack(fill="x", padx=6, pady=(0, 2))
        self.fields[(owner.name, key)] = box

    def _build_parties(self):
        row = ttk.Frame(self)
        row.pack(fill="x", padx=10, pady=5)
        row.columnconfigure(0, weight=1, uniform="col")
        row.columnconfigure(1, weight=1, uniform="col")

        for col, party in enumerate((self.alice, self.bob)):
            frame = ttk.LabelFrame(row, text=party.name)
            frame.grid(row=0, column=col, sticky="nsew", padx=(0, 5) if col == 0 else (5, 0))
            self._make_field(frame, party, "private", "Секретный ключ (hex, 256 бит) — никому не передаётся:", 2)
            self._make_field(frame, party, "public", "Открытый ключ (hex, 2048 бит) = g^x mod p:", 5)
            self._make_field(frame, party, "shared", "Общий секрет (отпечаток SHA-256):", 1)
            self._make_field(frame, party, "key", "Ключ AES-256 после HKDF (отпечаток SHA-256):", 1)

    def _build_buttons(self):
        frame = ttk.Frame(self)
        frame.pack(fill="x", padx=10, pady=5)

        self.btn_gen = ttk.Button(frame, text="1. Сгенерировать ключи", command=self.on_generate)
        self.btn_gen.pack(side="left", padx=(0, 6))
        self.btn_exchange = ttk.Button(
            frame, text="2. Обменяться открытыми ключами и вычислить общий ключ", command=self.on_exchange
        )
        self.btn_exchange.pack(side="left", padx=6)
        self.btn_reset = ttk.Button(frame, text="Сбросить", command=self.on_reset)
        self.btn_reset.pack(side="left", padx=6)

        self.status = tk.StringVar(value="Нажмите «Сгенерировать ключи».")
        self.status_label = ttk.Label(frame, textvariable=self.status)
        self.status_label.pack(side="right")

    def _build_chat(self):
        frame = ttk.LabelFrame(self, text="Защищённый обмен сообщениями (AES-256-GCM)")
        frame.pack(fill="both", expand=True, padx=10, pady=(5, 10))

        self.entries = {}
        self.send_buttons = {}
        for party, other, cmd in (
            (self.alice, self.bob, lambda: self.on_send(self.alice, self.bob)),
            (self.bob, self.alice, lambda: self.on_send(self.bob, self.alice)),
        ):
            line = ttk.Frame(frame)
            line.pack(fill="x", padx=6, pady=3)
            ttk.Label(line, text=f"{party.name} пишет:", width=14).pack(side="left")
            entry = ttk.Entry(line)
            entry.pack(side="left", fill="x", expand=True, padx=6)
            entry.bind("<Return>", lambda _e, c=cmd: c())
            btn = ttk.Button(line, text=f"Отправить: {party.name} → {other.name}", command=cmd)
            btn.pack(side="left")
            self.entries[party.name] = entry
            self.send_buttons[party.name] = btn

        self.log = scrolledtext.ScrolledText(frame, height=12, wrap="word", font=MONO, state="disabled")
        self.log.pack(fill="both", expand=True, padx=6, pady=6)

    # ---------- вспомогательные методы ----------

    def _set_field(self, owner: Party, key: str, text: str):
        box = self.fields[(owner.name, key)]
        box.configure(state="normal")
        box.delete("1.0", "end")
        box.insert("1.0", text)
        box.configure(state="disabled")

    def _log(self, text: str):
        self.log.configure(state="normal")
        self.log.insert("end", text + "\n")
        self.log.see("end")
        self.log.configure(state="disabled")

    def _clear_log(self):
        self.log.configure(state="normal")
        self.log.delete("1.0", "end")
        self.log.configure(state="disabled")

    def _update_state(self):
        generated = self.alice.private is not None
        ready = self.alice.key is not None and self.bob.key is not None
        self.btn_gen.configure(state="disabled" if generated else "normal")
        self.btn_exchange.configure(state="normal" if generated and not ready else "disabled")
        for name in self.send_buttons:
            self.send_buttons[name].configure(state="normal" if ready else "disabled")
            self.entries[name].configure(state="normal" if ready else "disabled")

    # ---------- обработчики ----------

    def on_generate(self):
        for party in (self.alice, self.bob):
            party.generate_keys()
            self._set_field(party, "private", f"{party.private:x}")
            self._set_field(party, "public", f"{party.public:x}")
        self.status.set("Ключи сгенерированы. Теперь обменяйтесь открытыми ключами.")
        self._log("Алиса и Боб сгенерировали пары ключей. Секретные ключи остаются у владельцев.")
        self._update_state()

    def on_exchange(self):
        a, b = self.alice, self.bob
        try:
            a.peer_public, b.peer_public = b.public, a.public
            a.shared = compute_shared_secret(a.private, a.peer_public)
            b.shared = compute_shared_secret(b.private, b.peer_public)
        except ValueError as exc:
            messagebox.showerror("Ошибка", str(exc))
            return

        # Оба вычисляют ключ независимо; порядок (Алиса, Боб) в соли одинаков для обоих.
        a.key = derive_session_key(a.shared, a.public, b.public)
        b.key = derive_session_key(b.shared, a.public, b.public)

        for party in (a, b):
            self._set_field(party, "shared", fingerprint(int_to_bytes(party.shared)))
            self._set_field(party, "key", fingerprint(party.key))

        if a.shared == b.shared and a.key == b.key:
            self.status.set("✓ Общие секреты и ключи совпадают — можно обмениваться сообщениями.")
            self._log("Обмен открытыми ключами выполнен. Общий секрет и ключ AES у Алисы и Боба совпадают.")
        else:  # теоретически невозможно, но проверяем
            self.status.set("✗ Ключи не совпали!")
            self._log("ОШИБКА: ключи не совпали.")
        self._update_state()

    def on_send(self, sender: Party, receiver: Party):
        entry = self.entries[sender.name]
        text = entry.get().strip()
        if not text:
            return
        try:
            blob = encrypt_message(sender.key, text)  # шифрует отправитель
            self._log(f"{sender.name} → {receiver.name}")
            self._log(f"  Открытый текст: {text}")
            self._log(f"  По сети уходит (nonce||шифротекст||тег, hex): {blob.hex()}")
            plain = decrypt_message(receiver.key, blob)  # расшифровывает получатель
            self._log(f"  {receiver.name} расшифровал: {plain}\n")
            entry.delete(0, "end")
        except AuthenticationError:
            self._log("  Ошибка: проверка целостности AES-GCM не пройдена.\n")

    def on_reset(self):
        self.alice.reset()
        self.bob.reset()
        for party in (self.alice, self.bob):
            for key in ("private", "public", "shared", "key"):
                self._set_field(party, key, "")
        for entry in self.entries.values():
            entry.configure(state="normal")
            entry.delete(0, "end")
        self._clear_log()
        self.status.set("Нажмите «Сгенерировать ключи».")
        self._update_state()


def main():
    App().mainloop()


if __name__ == "__main__":
    main()
