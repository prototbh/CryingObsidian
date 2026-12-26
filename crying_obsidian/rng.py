from __future__ import annotations

import hashlib
import random
import secrets
from typing import Optional, Set

JS_RESERVED_WORDS: Set[str] = {
    "await", "break", "case", "catch", "class", "const", "continue",
    "debugger", "default", "delete", "do", "else", "enum", "export",
    "extends", "false", "finally", "for", "function", "if", "implements",
    "import", "in", "instanceof", "interface", "let", "new", "null",
    "package", "private", "protected", "public", "return", "static",
    "super", "switch", "this", "throw", "true", "try", "typeof", "var",
    "void", "while", "with", "yield", "async", "of", "from", "as", "get",
    "set", "target", "meta",
    "arguments", "eval", "undefined", "NaN", "Infinity", "globalThis",
    "constructor", "prototype", "__proto__",
}


def normalize_seed(seed_input: Optional[str]) -> str:
    if seed_input is None or str(seed_input).strip() == "":
        return "0x" + secrets.token_hex(16)
    return str(seed_input).strip()


def seed_to_int(seed_str: str, salt: str = "") -> int:
    digest = hashlib.sha256(f"CryingObsidian::v1::{seed_str}::{salt}".encode("utf-8")).digest()
    return int.from_bytes(digest, "big")


class BuildRNG:
    def __init__(self, seed_str: str, salt: str = "") -> None:
        self.seed_str = seed_str
        self.salt = salt
        self._rng = random.Random(seed_to_int(seed_str, salt))

    def fork(self, sub_salt: str) -> "BuildRNG":
        next_token = self._rng.getrandbits(128)
        return BuildRNG(self.seed_str, f"{self.salt}::{sub_salt}::{next_token:032x}")

    def randint(self, a: int, b: int) -> int:
        return self._rng.randint(a, b)

    def randbytes_list(self, n: int) -> list[int]:
        return [self._rng.randint(0, 255) for _ in range(n)]

    def choice(self, seq):
        return self._rng.choice(seq)

    def shuffle(self, seq: list) -> None:
        self._rng.shuffle(seq)

    def sample(self, seq, k: int) -> list:
        return self._rng.sample(seq, k)

    def random(self) -> float:
        return self._rng.random()

    def rand_u32(self) -> int:
        return self._rng.getrandbits(32)

    def rand_state_id(self, used: Set[int], bits: int = 20) -> int:
        lo = 1 << (bits - 4)
        hi = (1 << bits) - 1
        while True:
            val = self._rng.randint(lo, hi)
            if val not in used:
                used.add(val)
                return val


class NameGenerator:
    _ALPHA_START = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    _ALNUM = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    _HEX = "0123456789abcdef"
    _HOMOGLYPH_FAMILIES = (
        ("lI", "lI1"),
        ("OoQ", "O0oQ"),
        ("Il", "Il1_"),
    )

    def __init__(self, rng: BuildRNG, level: int = 1, forbidden: Optional[Set[str]] = None) -> None:
        self.rng = rng
        self.level = level
        self.used: Set[str] = set(JS_RESERVED_WORDS)
        if forbidden:
            self.used.update(forbidden)

    def reserve(self, name: str) -> None:
        self.used.add(name)

    def next_name(self, hint: str = "") -> str:
        for attempt in range(10000):
            if self.level >= 3:
                cand = self._gen_homoglyph(attempt)
            else:
                cand = self._gen_short(attempt)
            if cand not in self.used:
                self.used.add(cand)
                return cand
        raise RuntimeError("Exhausted identifier namespace")

    def _gen_short(self, attempt: int) -> str:
        mode = self.rng.randint(0, 2)
        extra = attempt // 64
        if mode == 0:
            length = self.rng.randint(3, 5) + min(extra, 4)
            first = self.rng.choice("123456789abcdef")
            rest = "".join(self.rng.choice(self._HEX) for _ in range(length - 1))
            return f"_0x{first}{rest}"
        elif mode == 1:
            length = self.rng.randint(3, 4) + min(extra, 4)
            first = self.rng.choice("abcdefghijklmnopqrstuvwxyz")
            rest = "".join(self.rng.choice("0123456789abcdefxyzvwk") for _ in range(length - 1))
            return f"_{first}{rest}"
        else:
            prefix = self.rng.choice(["_", "$"])
            length = self.rng.randint(3, 4) + min(extra, 4)
            body = "".join(self.rng.choice(self._ALNUM) for _ in range(length))
            return f"{prefix}{body}"

    def _gen_homoglyph(self, attempt: int) -> str:
        extra = attempt // 64
        style = self.rng.randint(0, 3)
        if style < 3:
            heads, body_chars = self._HOMOGLYPH_FAMILIES[style]
            length = self.rng.randint(5, 8) + min(extra, 5)
            prefix = self.rng.choice(["_", "_$", "$"])
            head = self.rng.choice(heads)
            rest = "".join(self.rng.choice(body_chars) for _ in range(length - 1))
            return f"{prefix}{head}{rest}"
        else:
            length = self.rng.randint(5, 7) + min(extra, 5)
            body = "".join(self.rng.choice("0O1lIabef") for _ in range(length))
            return f"_0x{body}"
