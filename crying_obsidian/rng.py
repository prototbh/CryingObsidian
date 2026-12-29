from __future__ import annotations

import hashlib
import hmac
import secrets
import struct
from typing import List, Optional, Sequence, Set, TypeVar

T = TypeVar("T")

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


IDENT_TAG_MOD = 251
CONST_TAG_MOD = 199
RP_TAG_MOD = 197


def hkdf_extract_sha256(salt: bytes, ikm: bytes) -> bytes:
    effective_salt = salt if salt else (b"\x00" * 32)
    return hmac.digest(effective_salt, ikm, "sha256")


def hkdf_expand_sha256(prk: bytes, info: bytes, length: int = 32) -> bytes:
    if length <= 0 or length > 255 * 32:
        raise ValueError(f"Invalid HKDF output length: {length}")
    out = bytearray()
    prev = b""
    counter = 1
    while len(out) < length:
        prev = hmac.digest(prk, prev + info + bytes([counter]), "sha256")
        out.extend(prev)
        counter += 1
    return bytes(out[:length])


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    return hkdf_expand_sha256(hkdf_extract_sha256(salt, ikm), info, length)


def is_co_tagged_identifier(name: str) -> bool:
    if len(name) < 2 or name in JS_RESERVED_WORDS:
        return False
    digest = hashlib.sha256(f"CO3_ID::{name}".encode("utf-8")).digest()
    return ((digest[0] << 8) | digest[1]) % IDENT_TAG_MOD == 0


def is_co_tagged_u32(val: int) -> bool:
    u = val & 0xFFFFFFFF
    if u < 0x10000:
        return False
    digest = hashlib.sha256(f"CO3_U32::{u:08x}".encode("utf-8")).digest()
    return ((digest[0] << 8) | digest[1]) % CONST_TAG_MOD == 0


def is_co_tagged_rp_symbol(sym: str) -> bool:
    s = sym.strip().lower()
    if len(s) < 5:
        return False
    digest = hashlib.sha256(f"CO3_RP::{s}".encode("utf-8")).digest()
    return ((digest[0] << 8) | digest[1]) % RP_TAG_MOD == 0


def normalize_seed(seed_input: Optional[str]) -> str:
    if seed_input is None or str(seed_input).strip() == "":
        return "0x" + secrets.token_hex(16)
    return str(seed_input).strip()


def seed_to_int(seed_str: str, salt: str = "") -> int:
    derived = hkdf_sha256(
        ikm=seed_str.encode("utf-8"),
        salt=b"CryingObsidian::DRBG::v4",
        info=f"SEED_INT::{salt}".encode("utf-8"),
        length=32,
    )
    return int.from_bytes(derived, "big")


class BuildRNG:
    def __init__(
        self,
        seed_str: str,
        salt: str = "",
        _prk: Optional[bytes] = None,
        _stream_key: Optional[bytes] = None,
        _nonce_registry: Optional[Set[bytes]] = None,
    ) -> None:
        self.seed_str = seed_str
        self.salt = salt
        if _prk is None:
            self._prk = hkdf_extract_sha256(
                b"CryingObsidian::BuildRNG::v4",
                seed_str.encode("utf-8"),
            )
        else:
            self._prk = _prk

        if _stream_key is None:
            self._stream_key = hkdf_expand_sha256(
                self._prk,
                f"STREAM::{salt}".encode("utf-8"),
                32,
            )
        else:
            self._stream_key = _stream_key

        self._counter: int = 0
        self._buf: bytes = b""
        self._buf_pos: int = 0
        self._nonce_registry: Set[bytes] = _nonce_registry if _nonce_registry is not None else set()

    def _refill(self) -> None:
        b0 = hmac.digest(self._stream_key, struct.pack("<Q", self._counter), "sha256")
        b1 = hmac.digest(self._stream_key, struct.pack("<Q", self._counter + 1), "sha256")
        self._counter += 2
        self._buf = b0 + b1
        self._buf_pos = 0

    def rand_bytes(self, n: int) -> bytes:
        if n <= 0:
            return b""
        avail = len(self._buf) - self._buf_pos
        if avail >= n:
            start = self._buf_pos
            self._buf_pos += n
            return self._buf[start:self._buf_pos]

        out = bytearray()
        if avail > 0:
            out.extend(self._buf[self._buf_pos:])
            self._buf_pos = len(self._buf)
        while len(out) < n:
            self._refill()
            take = min(n - len(out), len(self._buf))
            out.extend(self._buf[:take])
            self._buf_pos = take
        return bytes(out)

    def _getrandbits(self, k: int) -> int:
        if k <= 0:
            return 0
        nbytes = (k + 7) >> 3
        raw = int.from_bytes(self.rand_bytes(nbytes), "little")
        excess = (nbytes << 3) - k
        if excess:
            raw >>= excess
        return raw

    def fork(self, sub_salt: str) -> "BuildRNG":
        fork_entropy = self.rand_bytes(16)
        child_salt = f"{self.salt}::{sub_salt}"
        child_key = hkdf_expand_sha256(
            self._prk,
            b"FORK::" + child_salt.encode("utf-8") + b"::" + fork_entropy,
            32,
        )
        return BuildRNG(
            self.seed_str,
            salt=child_salt,
            _prk=self._prk,
            _stream_key=child_key,
            _nonce_registry=self._nonce_registry,
        )

    def derive_domain_key(self, domain_label: str, length: int = 32) -> bytes:
        draw = self.rand_bytes(32)
        return hkdf_expand_sha256(
            hkdf_extract_sha256(self._stream_key, draw),
            f"CO4::KEY::{self.salt}::{domain_label}".encode("utf-8"),
            length,
        )

    def unique_nonce12(self, domain_label: str = "") -> bytes:
        raw_draw = self.rand_bytes(16)
        nonce = hkdf_expand_sha256(
            self._stream_key,
            b"CO4::NONCE96::" + domain_label.encode("utf-8") + b"::" + raw_draw,
            12,
        )
        if nonce in self._nonce_registry:
            raise RuntimeError("Cryptographic nonce collision detected; refusing nonce reuse")
        self._nonce_registry.add(nonce)
        return nonce

    def randint(self, a: int, b: int) -> int:
        if a > b:
            raise ValueError(f"Empty randint range [{a}, {b}]")
        span = b - a + 1
        if span == 1:
            return a
        bits = (span - 1).bit_length()
        while True:
            cand = self._getrandbits(bits)
            if cand < span:
                return a + cand

    def randbytes_list(self, n: int) -> List[int]:
        return list(self.rand_bytes(n))

    def choice(self, seq: Sequence[T]) -> T:
        if not seq:
            raise IndexError("Cannot choose from an empty sequence")
        return seq[self.randint(0, len(seq) - 1)]

    def shuffle(self, seq: list) -> None:
        for i in range(len(seq) - 1, 0, -1):
            j = self.randint(0, i)
            seq[i], seq[j] = seq[j], seq[i]

    def sample(self, seq: Sequence[T], k: int) -> List[T]:
        n = len(seq)
        if not (0 <= k <= n):
            raise ValueError(f"Sample size {k} out of bounds for len {n}")
        pool = list(seq)
        for i in range(k):
            j = self.randint(i, n - 1)
            pool[i], pool[j] = pool[j], pool[i]
        return pool[:k]

    def random(self) -> float:
        return self._getrandbits(53) / float(1 << 53)

    def rand_u32(self) -> int:
        return int.from_bytes(self.rand_bytes(4), "little")

    def rand_tagged_u32(self) -> int:
        while True:
            cand = self.randint(0x01000000, 0x7FFFFFFF)
            if is_co_tagged_u32(cand):
                return cand

    def rand_state_id(self, used: Set[int], bits: int = 20) -> int:
        lo = 1 << (bits - 4)
        hi = (1 << bits) - 1
        while True:
            val = self.randint(lo, hi)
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
        for attempt in range(60000):
            if self.level >= 3:
                cand = self._gen_homoglyph(attempt)
            else:
                cand = self._gen_short(attempt)
            if cand not in self.used and is_co_tagged_identifier(cand):
                self.used.add(cand)
                return cand
        raise RuntimeError("Exhausted identifier namespace")

    def _gen_short(self, attempt: int) -> str:
        mode = self.rng.randint(0, 2)
        extra = attempt // 1024
        if mode == 0:
            length = self.rng.randint(4, 5) + min(extra, 4)
            first = self.rng.choice("123456789abcdef")
            rest = "".join(self.rng.choice(self._HEX) for _ in range(length - 1))
            return f"_0x{first}{rest}"
        elif mode == 1:
            length = self.rng.randint(4, 5) + min(extra, 4)
            first = self.rng.choice("abcdefghijklmnopqrstuvwxyz")
            rest = "".join(self.rng.choice("0123456789abcdefxyzvwk") for _ in range(length - 1))
            return f"_{first}{rest}"
        else:
            prefix = self.rng.choice(["_", "$"])
            length = self.rng.randint(4, 5) + min(extra, 4)
            body = "".join(self.rng.choice(self._ALNUM) for _ in range(length))
            return f"{prefix}{body}"

    def _gen_homoglyph(self, attempt: int) -> str:
        extra = attempt // 1024
        style = self.rng.randint(0, 3)
        if style < 3:
            heads, body_chars = self._HOMOGLYPH_FAMILIES[style]
            length = self.rng.randint(6, 9) + min(extra, 5)
            prefix = self.rng.choice(["_", "_$", "$"])
            head = self.rng.choice(heads)
            rest = "".join(self.rng.choice(body_chars) for _ in range(length - 1))
            return f"{prefix}{head}{rest}"
        else:
            length = self.rng.randint(6, 8) + min(extra, 5)
            body = "".join(self.rng.choice("0O1lIabef") for _ in range(length))
            return f"_0x{body}"
