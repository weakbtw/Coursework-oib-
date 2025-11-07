import secrets

# ---- Перевірка простоти (Miller–Rabin) ----
def _try_composite(a, d, n, s):
    x = pow(a, d, n)
    if x == 1 or x == n - 1:
        return False
    for _ in range(s - 1):
        x = (x * x) % n
        if x == n - 1:
            return False
    return True

def is_probable_prime(n, k=12):
    """Ймовірнісна перевірка простоти числа n (k раундів)."""
    if n < 2:
        return False
    small_primes = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37]
    for p in small_primes:
        if n % p == 0:
            return n == p
    s = 0
    d = n - 1
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(k):
        a = secrets.randbelow(n - 3) + 2
        if _try_composite(a, d, n, s):
            return False
    return True

# ---- Арифметика по модулю ----
def egcd(a, b):
    """Розширений алгоритм Евкліда: повертає (g, x, y) для ax + by = g."""
    if b == 0:
        return (a, 1, 0)
    g, x1, y1 = egcd(b, a % b)
    return (g, y1, x1 - (a // b) * y1)

def modinv(a, m):
    """Модульне обернене a^{-1} mod m (кидає помилку, якщо не існує)."""
    a %= m
    g, x, _ = egcd(a, m)
    if g != 1:
        raise ValueError("No modular inverse")
    return x % m

# ---- Генерація простих/безпечних простих ----
def random_odd(bits):
    """Випадкове непарне число з фіксованою кількістю бітів (старший біт = 1)."""
    n = secrets.randbits(bits) | 1
    n |= (1 << (bits - 1))
    return n

def random_prime(bits):
    """Ймовірно просте число довжиною bits."""
    while True:
        n = random_odd(bits)
        if is_probable_prime(n):
            return n

def safe_prime(bits):
    """Безпечне просте p = 2q + 1, де q — просте (мінімум 5 біт)."""
    if bits < 5:
        raise ValueError("bits too small")
    while True:
        q = random_prime(bits - 1)
        p = 2 * q + 1
        if is_probable_prime(p):
            return p, q

def find_primitive_root(p, q=None):
    if q is None:
        n = p - 1
        factors = set()
        d = 2
        while d * d <= n and len(factors) < 10:
            if n % d == 0:
                factors.add(d)
                while n % d == 0:
                    n //= d
            d += 1
        if n > 1:
            factors.add(n)
        while True:
            g = secrets.randbelow(p - 3) + 2
            ok = True
            for f in factors:
                if pow(g, (p - 1) // f, p) == 1:
                    ok = False
                    break
            if ok:
                return g
    else:
        while True:
            g = secrets.randbelow(p - 3) + 2
            if pow(g, 2, p) != 1 and pow(g, q, p) != 1:
                return g

# ---- Перетворення блоків ----
def chunk_size_for_modulus(p):
    """Максимальний розмір блоку (в байтах), щоб int(block) < p."""
    k = 1
    while (256 ** k) <= (p - 1):
        k += 1
    return k - 1

def int_from_bytes(b: bytes) -> int:
    """Big-endian байти → ціле."""
    x = 0
    for v in b:
        x = (x << 8) | v
    return x

def int_to_bytes(x: int, k: int) -> bytes:
    """Ціле → рівно k байтів (big-endian)."""
    out = bytearray()
    for _ in range(k):
        out.append(x & 0xFF)
        x >>= 8
    return bytes(reversed(out))
