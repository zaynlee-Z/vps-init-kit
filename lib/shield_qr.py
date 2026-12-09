"""QR Model 2, Version 6-L byte-mode encoder for the Shield enrollment URI."""

from html import escape

SIZE = 41
DATA_WORDS = 136
ECC_WORDS = 18


def product(a, b):
    value = 0
    while b:
        if b & 1:
            value ^= a
        a = (a << 1) ^ (0x11d if a & 0x80 else 0)
        b >>= 1
    return value


def error_words(words):
    generator = [1]
    root = 1
    for _ in range(ECC_WORDS):
        generator = [a ^ product(b, root) for a, b in zip(generator + [0], [0] + generator)]
        root = product(root, 2)
    rest = [0] * ECC_WORDS
    for word in words:
        factor = word ^ rest[0]
        rest = [a ^ product(b, factor) for a, b in zip(rest[1:] + [0], generator[1:])]
    return rest


def codewords(data):
    if len(data) > DATA_WORDS - 2:
        raise ValueError("enrollment URI exceeds QR Version 6-L byte capacity")
    bits = f"0100{len(data):08b}" + "".join(f"{byte:08b}" for byte in data) + "0000"
    words = [int(bits[i:i + 8], 2) for i in range(0, len(bits), 8)]
    words += [0xec if i % 2 == 0 else 0x11 for i in range(DATA_WORDS - len(words))]
    a, b = words[:68], words[68:]
    return [word for pair in zip(a, b) for word in pair] + [
        word for pair in zip(error_words(a), error_words(b)) for word in pair
    ]


def qr_matrix(text):
    words = codewords(text.encode("utf-8"))
    matrix = [[None] * SIZE for _ in range(SIZE)]
    for y, x in ((3, 3), (3, SIZE - 4), (SIZE - 4, 3)):
        for dy in range(-4, 5):
            for dx in range(-4, 5):
                if 0 <= y + dy < SIZE and 0 <= x + dx < SIZE:
                    matrix[y + dy][x + dx] = max(abs(dx), abs(dy)) not in (2, 4)
    for idx in range(8, SIZE - 8):
        matrix[6][idx] = matrix[idx][6] = idx % 2 == 0
    for dy in range(-2, 3):
        for dx in range(-2, 3):
            matrix[34 + dy][34 + dx] = max(abs(dx), abs(dy)) != 1
    # Error correction level L and mask 0, including the BCH check bits.
    format_bits = 0x77c4
    first = [(i, 8) for i in range(6)] + [(7, 8), (8, 8), (8, 7)] + [(8, 14 - i) for i in range(9, 15)]
    second = [(8, SIZE - 1 - i) for i in range(8)] + [(SIZE - 15 + i, 8) for i in range(8, 15)]
    for positions in (first, second):
        for i, (y, x) in enumerate(positions):
            matrix[y][x] = bool(format_bits & (1 << i))
    matrix[SIZE - 8][8] = True
    bits = iter(bit == "1" for word in words for bit in f"{word:08b}")
    up = True
    for right in (40, 38, 36, 34, 32, 30, 28, 26, 24, 22, 20, 18, 16, 14, 12, 10, 8, 5, 3, 1):
        for y in (range(SIZE - 1, -1, -1) if up else range(SIZE)):
            for x in (right, right - 1):
                if matrix[y][x] is None:
                    matrix[y][x] = next(bits, False) ^ ((x + y) % 2 == 0)
        up = not up
    return matrix


def terminal_qr(text):
    matrix = qr_matrix(text)
    width = SIZE + 8
    rows = [[False] * width for _ in range(4)]
    rows += [[False] * 4 + row + [False] * 4 for row in matrix]
    rows += [[False] * width for _ in range(5)]
    # Use explicit black and white so the polarity is independent of terminal theme.
    return "\n".join(
        "\033[30;47m" + "".join(" ▄▀█"[2 * top + bottom] for top, bottom in zip(a, b)) + "\033[0m"
        for a, b in zip(rows[::2], rows[1::2])
    )


def svg_qr(text, *, title="VPSKit Shield TOTP"):
    matrix = qr_matrix(text)
    path = "".join(f"M{x + 4} {y + 4}h1v1h-1z" for y, row in enumerate(matrix) for x, bit in enumerate(row) if bit)
    size = SIZE + 8
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {size} {size}" role="img" shape-rendering="crispEdges">'
        f'<title>{escape(title)}</title><path fill="#fff" d="M0 0h{size}v{size}H0z"/>'
        f'<path fill="#000" d="{path}"/></svg>'
    )
