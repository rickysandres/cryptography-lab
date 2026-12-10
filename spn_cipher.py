#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Базовый SPN-шифр (Substitution-Permutation Network) из статьи
H. M. Heys, "A Tutorial on Linear and Differential Cryptanalysis", разд. 2.

Параметры шифра:
  * блок 16 бит (четыре 4-битных подблока)
  * 4 раунда: [XOR с подключом K_r] -> [S-box] -> [перестановка бит]
  * в 4-м раунде перестановки нет, после него применяется подключ K5
  * 5 независимых 16-битных подключей K1..K5 (80 бит)

Нумерация бит: бит 1 - самый левый (старший), бит 16 - самый правый.
Интерфейс: Tkinter (входит в стандартную поставку Python).
"""

import tkinter as tk
from tkinter import ttk, messagebox

# ---------------------------------------------------------------- Таблица 1
# S-box (первая строка первого S-box DES), вход 0..F -> выход
SBOX = [0xE, 0x4, 0xD, 0x1, 0x2, 0xF, 0xB, 0x8,
        0x3, 0xA, 0x6, 0xC, 0x5, 0x9, 0x0, 0x7]

# ---------------------------------------------------------------- Таблица 2
# Перестановка: бит на позиции i (1..16) переходит на позицию PERM[i-1]
PERM = [1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15, 4, 8, 12, 16]

ROUNDS = 4


# ------------------------------------------------------------ Ядро шифра
def substitute(block: int) -> int:
    """Слой подстановки: каждый 4-битный подблок проходит через S-box."""
    out = 0
    for nib in range(4):                     # nib 0 = самый левый подблок
        shift = 12 - 4 * nib
        out |= SBOX[(block >> shift) & 0xF] << shift
    return out


def permute(block: int) -> int:
    """Перестановка бит по таблице 2 (бит 1 = старший)."""
    bits = [(block >> (15 - i)) & 1 for i in range(16)]
    res = [0] * 16
    for i in range(16):
        res[PERM[i] - 1] = bits[i]
    out = 0
    for b in res:
        out = (out << 1) | b
    return out


def encrypt(plaintext: int, keys: list, trace: list = None) -> int:
    """
    Шифрование одного 16-битного блока.
    keys  - список из 5 подключей [K1, K2, K3, K4, K5]
    trace - если передан список, в него добавляются строки с промежуточными
            значениями (для показа в интерфейсе).
    """
    if len(keys) != 5:
        raise ValueError("Нужно ровно 5 подключей K1..K5")

    def log(s):
        if trace is not None:
            trace.append(s)

    state = plaintext & 0xFFFF
    log(f"Открытый текст P        = {state:04X}  ({state:016b})")

    for r in range(1, ROUNDS + 1):
        u = state ^ keys[r - 1]              # смешивание ключа K_r
        v = substitute(u)                    # подстановка
        log(f"Раунд {r}: U{r} = вход ^ K{r}  = {u:04X}  ({u:016b})")
        log(f"         V{r} = S(U{r})      = {v:04X}  ({v:016b})")
        if r < ROUNDS:
            state = permute(v)               # перестановка (кроме 4-го раунда)
            log(f"         после перестановки = {state:04X}  ({state:016b})")
        else:
            state = v                        # в последнем раунде перестановки нет

    c = state ^ keys[4]                      # финальный подключ K5
    log(f"Выход раунда 4 ^ K5      = {c:04X}  ({c:016b})")
    log(f"Шифртекст C             = {c:04X}")
    return c


# ----------------------------------------------------------- Интерфейс
def parse_hex16(text: str, name: str) -> int:
    """Разбор 16-битного значения из HEX-строки (допускается префикс 0x)."""
    t = text.strip().lower()
    if t.startswith("0x"):
        t = t[2:]
    if not t:
        raise ValueError(f"{name}: поле пустое")
    if len(t) > 4:
        raise ValueError(f"{name}: не больше 4 HEX-символов (16 бит)")
    try:
        return int(t, 16)
    except ValueError:
        raise ValueError(f"{name}: допустимы только символы 0-9, A-F")


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("SPN-шифр (Heys) - шифрование блока 16 бит")
        self.resizable(False, False)
        self._build()

    def _build(self):
        pad = {"padx": 8, "pady": 4}
        frm = ttk.Frame(self, padding=10)
        frm.grid(sticky="nsew")

        # --- Ввод данных
        box_in = ttk.LabelFrame(frm, text="Входные данные (HEX, до 4 символов)")
        box_in.grid(row=0, column=0, sticky="ew", **pad)

        self.entries = {}
        labels = ["Открытый текст P", "Подключ K1", "Подключ K2",
                  "Подключ K3", "Подключ K4", "Подключ K5"]
        defaults = ["26B7", "3A94", "D63F", "1BAD", "0C7E", "2F4B"]
        for i, (lab, dv) in enumerate(zip(labels, defaults)):
            ttk.Label(box_in, text=lab + ":").grid(row=i, column=0, sticky="w", **pad)
            var = tk.StringVar(value=dv)
            ent = ttk.Entry(box_in, textvariable=var, width=10,
                            font=("Courier New", 11))
            ent.grid(row=i, column=1, sticky="w", **pad)
            self.entries[lab] = var
        self.names = labels

        # --- Кнопки
        btns = ttk.Frame(frm)
        btns.grid(row=1, column=0, sticky="ew", **pad)
        ttk.Button(btns, text="Зашифровать", command=self.on_encrypt).pack(side="left", padx=4)
        ttk.Button(btns, text="Очистить вывод", command=self.on_clear).pack(side="left", padx=4)
        ttk.Button(btns, text="Копировать C", command=self.on_copy).pack(side="left", padx=4)

        # --- Результат
        box_out = ttk.LabelFrame(frm, text="Результат")
        box_out.grid(row=2, column=0, sticky="ew", **pad)
        ttk.Label(box_out, text="Шифртекст C (HEX):").grid(row=0, column=0, sticky="w", **pad)
        self.result = tk.StringVar(value="")
        ttk.Entry(box_out, textvariable=self.result, width=10, state="readonly",
                  font=("Courier New", 11, "bold")).grid(row=0, column=1, sticky="w", **pad)
        ttk.Label(box_out, text="Двоичный вид:").grid(row=1, column=0, sticky="w", **pad)
        self.result_bin = tk.StringVar(value="")
        ttk.Entry(box_out, textvariable=self.result_bin, width=22, state="readonly",
                  font=("Courier New", 11)).grid(row=1, column=1, sticky="w", **pad)

        # --- Ход шифрования
        box_tr = ttk.LabelFrame(frm, text="Ход шифрования по раундам")
        box_tr.grid(row=3, column=0, sticky="ew", **pad)
        self.text = tk.Text(box_tr, width=62, height=16, font=("Courier New", 10),
                            state="disabled", wrap="none")
        self.text.grid(row=0, column=0, **pad)

    # --- Обработчики
    def on_encrypt(self):
        try:
            vals = [parse_hex16(self.entries[n].get(), n) for n in self.names]
        except ValueError as e:
            messagebox.showerror("Ошибка ввода", str(e))
            return
        p, keys = vals[0], vals[1:]
        trace = []
        c = encrypt(p, keys, trace)
        self.result.set(f"{c:04X}")
        self.result_bin.set(f"{c:016b}")
        self.text.configure(state="normal")
        self.text.delete("1.0", "end")
        self.text.insert("1.0", "\n".join(trace))
        self.text.configure(state="disabled")

    def on_clear(self):
        self.result.set("")
        self.result_bin.set("")
        self.text.configure(state="normal")
        self.text.delete("1.0", "end")
        self.text.configure(state="disabled")

    def on_copy(self):
        if self.result.get():
            self.clipboard_clear()
            self.clipboard_append(self.result.get())


if __name__ == "__main__":
    App().mainloop()
