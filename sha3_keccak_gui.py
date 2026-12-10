# -*- coding: utf-8 -*-
"""
SHA-3 (Keccak) с нуля на чистом Python, с графическим интерфейсом (Tkinter).

Варианты: SHA3-224, SHA3-256, SHA3-384, SHA3-512.
Вход: строка (UTF-8). Вывод: HEX и BIN.
Есть пошаговый режим (состояние 5x5 после шагов θ, ρ, π, χ, ι) и самопроверка.
Используется только стандартная библиотека (tkinter нужен лишь для окна).
"""

MASK64 = 0xFFFFFFFFFFFFFFFF  # маска для 64-битного слова (лейна)

# Константы раундов для шага ι (24 раунда Keccak-f[1600])
ROUND_CONSTANTS = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]

# Смещения циклического сдвига для шага ρ: ROTATION[x][y]
ROTATION = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
]

# Размер выхода хеша в битах для каждого варианта
VARIANTS = {
    "SHA3-224": 224,
    "SHA3-256": 256,
    "SHA3-384": 384,
    "SHA3-512": 512,
}


def rol64(value, shift):
    """Циклический сдвиг 64-битного слова влево."""
    shift %= 64
    if shift == 0:
        return value
    return ((value << shift) | (value >> (64 - shift))) & MASK64


def format_state(A):
    """Вывод состояния 5x5 (строки - y, столбцы - x)."""
    lines = []
    for y in range(5):
        row = "  ".join("%016x" % A[x][y] for x in range(5))
        lines.append("    y=%d: %s" % (y, row))
    return "\n".join(lines)


def keccak_f(A, log=None):
    """
    Перестановка Keccak-f[1600]: 24 раунда по шагам θ, ρ, π, χ, ι.
    A - состояние: матрица 5x5 64-битных слов, A[x][y].
    log - функция для вывода шагов (если None, вывод отключён).
    """
    for rnd in range(24):
        # Подробно показываем только первый раунд, у остальных - результат раунда
        detailed = log is not None and rnd == 0
        if detailed:
            log("  --- Раунд 0 (подробно) ---")
            log("  Состояние до раунда:\n" + format_state(A))

        # Шаг θ (theta): смешивание столбцов
        C = [A[x][0] ^ A[x][1] ^ A[x][2] ^ A[x][3] ^ A[x][4] for x in range(5)]
        D = [C[(x - 1) % 5] ^ rol64(C[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                A[x][y] ^= D[x]
        if detailed:
            log("  После θ:\n" + format_state(A))

        # Шаг ρ (rho): циклические сдвиги каждого слова
        for x in range(5):
            for y in range(5):
                A[x][y] = rol64(A[x][y], ROTATION[x][y])
        if detailed:
            log("  После ρ:\n" + format_state(A))

        # Шаг π (pi): перестановка позиций слов
        B = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                B[y][(2 * x + 3 * y) % 5] = A[x][y]
        if detailed:
            log("  После π:\n" + format_state(B))

        # Шаг χ (chi): единственный нелинейный шаг
        for x in range(5):
            for y in range(5):
                A[x][y] = B[x][y] ^ ((~B[(x + 1) % 5][y]) & B[(x + 2) % 5][y] & MASK64)
        if detailed:
            log("  После χ:\n" + format_state(A))

        # Шаг ι (iota): добавление константы раунда
        A[0][0] ^= ROUND_CONSTANTS[rnd]
        if detailed:
            log("  После ι:\n" + format_state(A))
        elif log is not None:
            log("  Раунд %d, состояние после раунда:\n%s" % (rnd, format_state(A)))


def pad_sha3(message_length, rate):
    """
    Дополнение SHA-3: суффикс 01 + pad10*1.
    В байтах: 0x06 ... 0x80 (если место одно - объединяются в 0x86).
    """
    pad_len = rate - (message_length % rate)
    if pad_len == 1:
        return b"\x86"
    return b"\x06" + b"\x00" * (pad_len - 2) + b"\x80"


def sha3(data, variant="SHA3-256", log=None):
    """
    Вычисляет SHA-3 от байтов data. Возвращает bytes.
    Конструкция "губка": поглощение блоков, затем выжимание.
    """
    out_bytes = VARIANTS[variant] // 8
    rate = 200 - 2 * out_bytes  # rate в байтах; capacity = 2 * out_bytes

    if log:
        log("Вариант: %s, выход %d бит, rate = %d байт (%d бит), capacity = %d бит"
            % (variant, out_bytes * 8, rate, rate * 8, out_bytes * 16))
        log("Исходные данные (%d байт): %s" % (len(data), data.hex() or "(пусто)"))

    # Дополнение сообщения до кратности rate
    padded = data + pad_sha3(len(data), rate)
    if log:
        log("После дополнения (%d байт): %s" % (len(padded), padded.hex()))

    # Начальное состояние - 25 нулевых слов
    A = [[0] * 5 for _ in range(5)]

    # Фаза поглощения
    for block_index in range(len(padded) // rate):
        block = padded[block_index * rate:(block_index + 1) * rate]
        if log:
            log("\n=== Блок %d: поглощение ===" % block_index)
        # XOR блока в первые rate/8 слов (little-endian): слово i -> A[i % 5][i // 5]
        for i in range(rate // 8):
            lane = int.from_bytes(block[8 * i:8 * i + 8], "little")
            A[i % 5][i // 5] ^= lane
        if log:
            log("Состояние после XOR блока:\n" + format_state(A))
        keccak_f(A, log)

    # Фаза выжимания: длина хеша всегда меньше rate, хватает одного раза
    state_bytes = b""
    for i in range(25):
        state_bytes += A[i % 5][i // 5].to_bytes(8, "little")
    digest = state_bytes[:out_bytes]
    if log:
        log("\n=== Выжимание: первые %d байт состояния ===" % out_bytes)
        log("Результат: " + digest.hex())
    return digest


def to_hex(digest):
    return digest.hex()


def to_bin(digest, group=8):
    """Двоичная запись, разбитая на группы по 8 бит для читаемости."""
    bits = "".join(format(b, "08b") for b in digest)
    return " ".join(bits[i:i + group] for i in range(0, len(bits), group))


# Тестовые векторы NIST: (вариант, сообщение, ожидаемый HEX)
TEST_VECTORS = [
    ("SHA3-224", b"", "6b4e03423667dbb73b6e15454f0eb1abd4597f9a1b078e3f5b5a6bc7"),
    ("SHA3-256", b"", "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"),
    ("SHA3-384", b"",
     "0c63a75b845e4f7d01107d852e4c2485c51a50aaaa94fc61995e71bbee983a2a"
     "c3713831264adb47fb6bd1e058d5f004"),
    ("SHA3-512", b"",
     "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6"
     "15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"),
    ("SHA3-224", b"abc", "e642824c3f8cf24ad09234ee7d3c766fc9a3a5168d0c94ad73b46fdf"),
    ("SHA3-256", b"abc", "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"),
    ("SHA3-384", b"abc",
     "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b2"
     "98d88cea927ac7f539f1edf228376d25"),
    ("SHA3-512", b"abc",
     "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e"
     "10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"),
]


def self_test():
    """Прогон тестовых векторов. Возвращает (все_ок, список_строк_отчёта)."""
    report = []
    all_ok = True
    for variant, message, expected in TEST_VECTORS:
        result = to_hex(sha3(message, variant))
        ok = result == expected
        all_ok = all_ok and ok
        line = "[%s] %-8s вход=%r" % ("OK" if ok else "ОШИБКА", variant, message.decode())
        if not ok:
            line += "\n   получено:  %s\n   ожидалось: %s" % (result, expected)
        report.append(line)
    return all_ok, report


def run_gui():
    import tkinter as tk
    from tkinter import ttk, messagebox
    from tkinter.scrolledtext import ScrolledText

    root = tk.Tk()
    root.title("SHA-3 (Keccak) - реализация с нуля")
    root.geometry("980x760")

    main = ttk.Frame(root, padding=10)
    main.pack(fill="both", expand=True)

    # --- Ввод ---
    ttk.Label(main, text="Входная строка:").grid(row=0, column=0, sticky="w")
    input_box = tk.Text(main, height=4, width=80, wrap="word")
    input_box.grid(row=1, column=0, columnspan=4, sticky="ew", pady=(0, 8))

    ttk.Label(main, text="Вариант:").grid(row=2, column=0, sticky="w")
    variant_var = tk.StringVar(value="SHA3-256")
    ttk.Combobox(main, textvariable=variant_var, values=list(VARIANTS),
                 state="readonly", width=12).grid(row=2, column=1, sticky="w")

    verbose_var = tk.BooleanVar(value=False)
    ttk.Checkbutton(main, text="Показывать шаги (θ, ρ, π, χ, ι)",
                    variable=verbose_var).grid(row=2, column=2, sticky="w", padx=10)

    # --- Вывод ---
    ttk.Label(main, text="HEX:").grid(row=4, column=0, sticky="w", pady=(10, 0))
    hex_box = tk.Text(main, height=3, wrap="char")
    hex_box.grid(row=5, column=0, columnspan=4, sticky="ew")

    ttk.Label(main, text="BIN:").grid(row=6, column=0, sticky="w", pady=(10, 0))
    bin_box = tk.Text(main, height=7, wrap="word")
    bin_box.grid(row=7, column=0, columnspan=4, sticky="ew")

    ttk.Label(main, text="Журнал / шаги алгоритма:").grid(row=8, column=0, sticky="w", pady=(10, 0))
    log_box = ScrolledText(main, height=16, wrap="none", font=("Courier", 9))
    log_box.grid(row=9, column=0, columnspan=4, sticky="nsew")

    main.columnconfigure(3, weight=1)
    main.rowconfigure(9, weight=1)

    def set_text(widget, text):
        widget.delete("1.0", "end")
        widget.insert("1.0", text)

    def write_log(text):
        log_box.insert("end", text + "\n")

    def compute():
        data = input_box.get("1.0", "end-1c").encode("utf-8")
        log_box.delete("1.0", "end")
        digest = sha3(data, variant_var.get(), write_log if verbose_var.get() else None)
        set_text(hex_box, to_hex(digest))
        set_text(bin_box, to_bin(digest))

    def run_self_test():
        log_box.delete("1.0", "end")
        ok, report = self_test()
        write_log("Самопроверка по тестовым векторам NIST:")
        for line in report:
            write_log(line)
        write_log("\nИтог: " + ("все тесты пройдены" if ok else "ЕСТЬ ОШИБКИ"))
        if ok:
            messagebox.showinfo("Самопроверка", "Все тесты пройдены.")
        else:
            messagebox.showerror("Самопроверка", "Есть ошибки, см. журнал.")

    def clear():
        input_box.delete("1.0", "end")
        set_text(hex_box, "")
        set_text(bin_box, "")
        log_box.delete("1.0", "end")

    buttons = ttk.Frame(main)
    buttons.grid(row=3, column=0, columnspan=4, sticky="w", pady=8)
    ttk.Button(buttons, text="Вычислить", command=compute).pack(side="left", padx=(0, 6))
    ttk.Button(buttons, text="Самопроверка", command=run_self_test).pack(side="left", padx=6)
    ttk.Button(buttons, text="Очистить", command=clear).pack(side="left", padx=6)

    root.mainloop()


if __name__ == "__main__":
    run_gui()
