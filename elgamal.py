import json, secrets, hashlib, math
from pathlib import Path
from .utils import safe_prime, find_primitive_root, modinv, chunk_size_for_modulus, int_from_bytes, int_to_bytes

class ElGamalKeyPair:
    """Пара ключів ElGamal: p,g — параметри; x — секрет; y — публічний."""
    def __init__(self, p, g, x, y):
        self.p = int(p)
        self.g = int(g)
        self.x = int(x)  # секретний ключ
        self.y = int(y)  # публічний ключ

    @staticmethod
    def generate(decimal_digits=16):
        """Генерація безпечного простого p, первісного кореня g і пари (x,y)."""
        bits = max(32, int(decimal_digits * 3.322))
        p, q = safe_prime(bits)
        g = find_primitive_root(p, q)
        x = secrets.randbelow(p - 3) + 2
        y = pow(g, x, p)
        return ElGamalKeyPair(p, g, x, y)

    def save(self, folder):
        """Збереження ключів у JSON (public.json, secret.json)."""
        folder = Path(folder)
        folder.mkdir(parents=True, exist_ok=True)
        with open(folder / "public.json", "w", encoding="utf-8") as f:
            json.dump({"p": str(self.p), "g": str(self.g), "y": str(self.y)}, f, ensure_ascii=False, indent=2)
        with open(folder / "secret.json", "w", encoding="utf-8") as f:
            json.dump({"p": str(self.p), "g": str(self.g), "x": str(self.x)}, f, ensure_ascii=False, indent=2)

    @staticmethod
    def load(folder):
        """Відновлення пари ключів із JSON файлів."""
        folder = Path(folder)
        with open(folder / "public.json", "r", encoding="utf-8") as f:
            pub = json.load(f)
        with open(folder / "secret.json", "r", encoding="utf-8") as f:
            sec = json.load(f)
        return ElGamalKeyPair(int(pub["p"]), int(pub["g"]), int(sec["x"]), int(pub["y"]))

def encrypt_bytes(data: bytes, pub: dict):
    """Шифрування байтів блоками: повертає [(c1,c2,blen)], k."""
    p = int(pub["p"]); g = int(pub["g"]); y = int(pub["y"])
    k = chunk_size_for_modulus(p)
    out_blocks = []
    i = 0
    while i < len(data):
        block = data[i:i + k]
        m = int_from_bytes(block)
        if m >= p:
            raise ValueError("block >= modulus; reduce chunk size")
        r = secrets.randbelow(p - 2) + 1
        c1 = pow(g, r, p)
        s = pow(y, r, p)
        c2 = (m * s) % p
        out_blocks.append((c1, c2, len(block)))
        i += k
    return out_blocks, k

def decrypt_blocks(blocks, sec: dict):
    """Розшифрування списку блоків (c1,c2,blen) → вихідні байти."""
    p = int(sec["p"]); g = int(sec["g"]); x = int(sec["x"])
    out = bytearray()
    for c1, c2, blen in blocks:
        s = pow(c1, x, p)
        inv = modinv(s, p)
        m = (c2 * inv) % p
        out.extend(int_to_bytes(m, blen))
    return bytes(out)

def sign_bytes(data: bytes, sec: dict):
    """Цифровий підпис ElGamal: повертає (r, s)."""
    p = int(sec["p"]); g = int(sec["g"]); x = int(sec["x"])
    hm = int.from_bytes(hashlib.sha256(data).digest(), "big") % (p - 1)
    while True:
        k = secrets.randbelow(p - 2) + 1
        if math.gcd(k, p - 1) == 1:
            break
    r = pow(g, k, p)
    s = ((hm - x * r) * modinv(k, p - 1)) % (p - 1)
    return (r, s)

def verify_bytes(data: bytes, sig, pub: dict):
    """Перевірка підпису (r, s): True/False."""
    p = int(pub["p"]); g = int(pub["g"]); y = int(pub["y"])
    r, s = sig
    if not (1 < r < p):
        return False
    hm = int.from_bytes(hashlib.sha256(data).digest(), "big") % (p - 1)
    left = pow(g, hm, p)
    right = (pow(y, r, p) * pow(r, s, p)) % p
    return left == right
