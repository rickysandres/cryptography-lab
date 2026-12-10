#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Поточный шифр ChaCha20 (RFC 8439), реализованный вручную, с GUI на tkinter.

Параметры:
  * ключ        - 256 бит (32 байта), вводится строкой или генерируется случайно
  * IV (nonce)  - 96 бит (12 байт), генерируется случайно и добавляется
                  в начало шифртекста
  * счётчик     - 32 бита, начинается с 1 (как в RFC 8439, п. 2.4)
  * данные      - только текст (UTF-8, кириллица поддерживается)
  * вывод       - hex и битовая строка
  * целостность - не проверяется (по заданию)
"""

import hashlib
import secrets
import tkinter as tk
from tkinter import ttk, messagebox
from tkinter.scrolledtext import ScrolledText

MASK32 = 0xFFFFFFFF
CONSTANTS = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)  # "expand 32-byte k"


# --------------------------------------------------------------------------
#                       Ядро ChaCha20 (без библиотек)
# --------------------------------------------------------------------------
def rotl32(x, n):
    """Циклический сдвиг 32-битного слова влево."""
    return ((x << n) & MASK32) | (x >> (32 - n))


def quarter_round(s, a, b, c, d):
    """Четвертной раунд ChaCha: операции ARX (сложение, вращение, XOR)."""
    s[a] = (s[a] + s[b]) & MASK32
    s[d] ^= s[a]
    s[d] = rotl32(s[d], 16)

    s[c] = (s[c] + s[d]) & MASK32
    s[b] ^= s[c]
    s[b] = rotl32(s[b], 12)

    s[a] = (s[a] + s[b]) & MASK32
    s[d] ^= s[a]
    s[d] = rotl32(s[d], 8)

    s[c] = (s[c] + s[d]) & MASK32
    s[b] ^= s[c]
    s[b] = rotl32(s[b], 7)


def le_words(data):
    """Байты -> список 32-битных слов (little-endian)."""
    return [int.from_bytes(data[i:i + 4], "little") for i in range(0, len(data), 4)]


def init_state(key, nonce, counter):
    """Начальное состояние: 4 константы, 8 слов ключа, счётчик, 3 слова nonce."""
    return list(CONSTANTS) + le_words(key) + [counter & MASK32] + le_words(nonce)


def chacha20_block(key, nonce, counter, log=None):
    """
    Один блок ключевого потока (64 байта).
    log - функция для вывода промежуточных состояний (или None).
    """
    state = init_state(key, nonce, counter)
    working = state[:]
    if log:
        log("Начальное состояние (матрица 4x4, 32-битные слова):")
        log(format_matrix(state))

    for i in range(10):  # 10 двойных раундов = 20 раундов
        # раунд по столбцам
        quarter_round(working, 0, 4, 8, 12)
        quarter_round(working, 1, 5, 9, 13)
        quarter_round(working, 2, 6, 10, 14)
        quarter_round(working, 3, 7, 11, 15)
        if log:
            log(f"Раунд {2 * i + 1:>2} (столбцы):")
            log(format_matrix(working))
        # раунд по диагоналям
        quarter_round(working, 0, 5, 10, 15)
        quarter_round(working, 1, 6, 11, 12)
        quarter_round(working, 2, 7, 8, 13)
        quarter_round(working, 3, 4, 9, 14)
        if log:
            log(f"Раунд {2 * i + 2:>2} (диагонали):")
            log(format_matrix(working))

    out = [(working[i] + state[i]) & MASK32 for i in range(16)]
    if log:
        log("Состояние после сложения с начальным (mod 2^32):")
        log(format_matrix(out))
    block = b"".join(w.to_bytes(4, "little") for w in out)
    if log:
        log("Блок гаммы (hex): " + block.hex())
    return block


def chacha20_xor(key, nonce, data, counter=1, log_first_block=False, log=None):
    """Шифрование/расшифрование: data XOR keystream."""
    result = bytearray()
    for n, pos in enumerate(range(0, len(data), 64)):
        chunk = data[pos:pos + 64]
        show = log if (log and (log_first_block or n == 0)) else None
        if log and n > 0 and not log_first_block:
            log(f"\n--- Блок {n} (счётчик={counter + n}) ---")
        elif log and n == 0:
            log(f"\n--- Блок 0 (счётчик={counter}) ---")
        ks = chacha20_block(key, nonce, counter + n, show)
        if log and show is None:
            log("Блок гаммы (hex): " + ks.hex())
        part = bytes(a ^ b for a, b in zip(chunk, ks))
        if log:
            log("Открытый/входной фрагмент (hex): " + chunk.hex())
            log("Результат XOR (hex):            " + part.hex())
        result += part
    return bytes(result)


# --------------------------------------------------------------------------
#                           Вспомогательные функции
# --------------------------------------------------------------------------
def format_matrix(words):
    rows = []
    for r in range(4):
        rows.append("   " + "  ".join(f"{words[r * 4 + c]:08x}" for c in range(4)))
    return "\n".join(rows)


def to_bits(data):
    return "".join(f"{b:08b}" for b in data)


def from_bits(s):
    s = "".join(s.split())
    if not s or set(s) - {"0", "1"} or len(s) % 8:
        raise ValueError("Битовая строка должна состоять из 0 и 1, длина кратна 8.")
    return bytes(int(s[i:i + 8], 2) for i in range(0, len(s), 8))


def key_from_text(text):
    """
    Строка -> 256-битный ключ.
    Если введено ровно 64 hex-символа, они используются как есть.
    Иначе ключ получается как SHA-256 от UTF-8 строки.
    """
    t = text.strip()
    if len(t) == 64:
        try:
            return bytes.fromhex(t)
        except ValueError:
            pass
    if not t:
        raise ValueError("Ключ пустой.")
    return hashlib.sha256(t.encode("utf-8")).digest()


def self_test():
    """Проверка по тестовому вектору RFC 8439, п. 2.3.2."""
    key = bytes(range(32))
    nonce = bytes.fromhex("000000090000004a00000000")
    block = chacha20_block(key, nonce, 1)
    expected = bytes.fromhex(
        "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
        "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e"
    )
    return block == expected


# --------------------------------------------------------------------------
#                                    GUI
# --------------------------------------------------------------------------
class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Поточный шифр ChaCha20")
        self.geometry("980x820")
        self.minsize(820, 640)

        self.key_var = tk.StringVar()
        self.show_states = tk.BooleanVar(value=True)
        self.all_blocks = tk.BooleanVar(value=False)
        self.in_format = tk.StringVar(value="hex")

        self._build()

    # ---------- построение интерфейса ----------
    def _build(self):
        pad = {"padx": 8, "pady": 4}

        # ключ
        kf = ttk.LabelFrame(self, text="Ключ (256 бит)")
        kf.pack(fill="x", **pad)
        ttk.Entry(kf, textvariable=self.key_var, font=("Consolas", 10)).pack(
            side="left", fill="x", expand=True, padx=6, pady=6)
        ttk.Button(kf, text="Сгенерировать", command=self.gen_key).pack(side="left", padx=4)
        ttk.Label(
            kf, text="(64 hex-символа = ключ как есть; иная строка -> SHA-256)"
        ).pack(side="left", padx=6)

        # ввод
        inf = ttk.LabelFrame(self, text="Входные данные")
        inf.pack(fill="both", expand=False, **pad)
        self.input_box = ScrolledText(inf, height=5, font=("Consolas", 10), wrap="word")
        self.input_box.pack(fill="both", expand=True, padx=6, pady=4)
        fr = ttk.Frame(inf)
        fr.pack(fill="x", padx=6, pady=(0, 4))
        ttk.Label(fr, text="Формат шифртекста при расшифровании:").pack(side="left")
        ttk.Radiobutton(fr, text="hex", variable=self.in_format, value="hex").pack(side="left", padx=4)
        ttk.Radiobutton(fr, text="binary", variable=self.in_format, value="bin").pack(side="left")

        # кнопки
        bf = ttk.Frame(self)
        bf.pack(fill="x", **pad)
        ttk.Button(bf, text="Зашифровать", command=self.encrypt).pack(side="left", padx=4)
        ttk.Button(bf, text="Расшифровать", command=self.decrypt).pack(side="left", padx=4)
        ttk.Button(bf, text="Самотест (RFC 8439)", command=self.run_self_test).pack(side="left", padx=4)
        ttk.Button(bf, text="Очистить", command=self.clear).pack(side="left", padx=4)
        ttk.Checkbutton(bf, text="Показывать промежуточные состояния",
                        variable=self.show_states).pack(side="left", padx=12)
        ttk.Checkbutton(bf, text="для всех блоков (иначе только для первого)",
                        variable=self.all_blocks).pack(side="left")

        # результат
        rf = ttk.LabelFrame(self, text="Результат")
        rf.pack(fill="x", **pad)
        ttk.Label(rf, text="IV / nonce (96 бит, hex):").grid(row=0, column=0, sticky="w", padx=6)
        self.nonce_out = ttk.Entry(rf, font=("Consolas", 10))
        self.nonce_out.grid(row=0, column=1, sticky="ew", padx=6, pady=2)
        ttk.Label(rf, text="Шифртекст = IV || данные (hex):").grid(row=1, column=0, sticky="nw", padx=6)
        self.hex_out = ScrolledText(rf, height=4, font=("Consolas", 10), wrap="char")
        self.hex_out.grid(row=1, column=1, sticky="ew", padx=6, pady=2)
        ttk.Label(rf, text="Шифртекст (binary):").grid(row=2, column=0, sticky="nw", padx=6)
        self.bin_out = ScrolledText(rf, height=4, font=("Consolas", 10), wrap="char")
        self.bin_out.grid(row=2, column=1, sticky="ew", padx=6, pady=2)
        ttk.Label(rf, text="Расшифрованный текст:").grid(row=3, column=0, sticky="nw", padx=6)
        self.plain_out = ScrolledText(rf, height=3, font=("Consolas", 10), wrap="word")
        self.plain_out.grid(row=3, column=1, sticky="ew", padx=6, pady=2)
        rf.columnconfigure(1, weight=1)

        # журнал
        lf = ttk.LabelFrame(self, text="Промежуточные состояния")
        lf.pack(fill="both", expand=True, **pad)
        self.log_box = ScrolledText(lf, height=12, font=("Consolas", 9), wrap="none")
        self.log_box.pack(fill="both", expand=True, padx=6, pady=4)

    # ---------- вспомогательные ----------
    def _log(self, text):
        self.log_box.insert("end", text + "\n")

    def _set(self, widget, text):
        if isinstance(widget, ttk.Entry):
            widget.delete(0, "end")
            widget.insert(0, text)
        else:
            widget.delete("1.0", "end")
            widget.insert("1.0", text)

    def _get_key(self):
        try:
            return key_from_text(self.key_var.get())
        except ValueError as e:
            messagebox.showerror("Ошибка ключа", str(e))
            return None

    # ---------- действия ----------
    def gen_key(self):
        self.key_var.set(secrets.token_bytes(32).hex())

    def clear(self):
        self.input_box.delete("1.0", "end")
        for w in (self.nonce_out, self.hex_out, self.bin_out, self.plain_out):
            self._set(w, "")
        self.log_box.delete("1.0", "end")

    def run_self_test(self):
        ok = self_test()
        messagebox.showinfo(
            "Самотест",
            "Тестовый вектор RFC 8439 п. 2.3.2: " + ("ПРОЙДЕН" if ok else "НЕ ПРОЙДЕН"))

    def encrypt(self):
        text = self.input_box.get("1.0", "end-1c")
        if not text:
            messagebox.showwarning("Нет данных", "Введите текст для шифрования.")
            return
        key = self._get_key()
        if key is None:
            return
        nonce = secrets.token_bytes(12)
        data = text.encode("utf-8")

        self.log_box.delete("1.0", "end")
        log = self._log if self.show_states.get() else None
        if log:
            log("=== ШИФРОВАНИЕ ===")
            log(f"Ключ (hex):   {key.hex()}")
            log(f"IV/nonce:     {nonce.hex()}")
            log(f"Текст UTF-8 ({len(data)} байт): {data.hex()}")
        ct = chacha20_xor(key, nonce, data, 1, self.all_blocks.get(), log)
        packed = nonce + ct

        self._set(self.nonce_out, nonce.hex())
        self._set(self.hex_out, packed.hex())
        self._set(self.bin_out, to_bits(packed))
        self._set(self.plain_out, "")

    def decrypt(self):
        key = self._get_key()
        if key is None:
            return
        raw = self.input_box.get("1.0", "end-1c")
        try:
            if self.in_format.get() == "hex":
                packed = bytes.fromhex("".join(raw.split()))
            else:
                packed = from_bits(raw)
            if len(packed) < 12:
                raise ValueError("Слишком короткий шифртекст: нужно минимум 12 байт IV.")
        except ValueError as e:
            messagebox.showerror("Ошибка формата", str(e))
            return

        nonce, ct = packed[:12], packed[12:]
        self.log_box.delete("1.0", "end")
        log = self._log if self.show_states.get() else None
        if log:
            log("=== РАСШИФРОВАНИЕ ===")
            log(f"Ключ (hex):   {key.hex()}")
            log(f"IV/nonce:     {nonce.hex()}")
        pt = chacha20_xor(key, nonce, ct, 1, self.all_blocks.get(), log)

        self._set(self.nonce_out, nonce.hex())
        self._set(self.hex_out, packed.hex())
        self._set(self.bin_out, to_bits(packed))
        try:
            self._set(self.plain_out, pt.decode("utf-8"))
        except UnicodeDecodeError:
            self._set(self.plain_out, "")
            messagebox.showwarning(
                "Не удалось декодировать",
                "Результат не является корректным UTF-8: вероятно, неверный ключ "
                "или повреждённый шифртекст (целостность не проверяется).")


if __name__ == "__main__":
    App().mainloop()
