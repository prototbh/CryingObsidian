from __future__ import annotations

import hashlib
import hmac
import secrets
import struct
from pathlib import Path
from typing import Optional, Tuple
import zlib

VAULT_MAGIC = b"COVAULT3"
PBKDF2_ITERATIONS = 200_000
EMBEDDED_VAULT_ENTRY = ".crying_obsidian.covault"


class VaultDecryptionError(Exception):
    pass


def _rotl32(v: int, c: int) -> int:
    v &= 0xFFFFFFFF
    return (((v << c) & 0xFFFFFFFF) | (v >> (32 - c))) & 0xFFFFFFFF


def _quarter_round(st: list[int], a: int, b: int, c: int, d: int) -> None:
    st[a] = (st[a] + st[b]) & 0xFFFFFFFF
    st[d] = _rotl32(st[d] ^ st[a], 16)
    st[c] = (st[c] + st[d]) & 0xFFFFFFFF
    st[b] = _rotl32(st[b] ^ st[c], 12)
    st[a] = (st[a] + st[b]) & 0xFFFFFFFF
    st[d] = _rotl32(st[d] ^ st[a], 8)
    st[c] = (st[c] + st[d]) & 0xFFFFFFFF
    st[b] = _rotl32(st[b] ^ st[c], 7)


def _chacha20_block(key32: bytes, counter: int, nonce12: bytes) -> bytes:
    constants = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)
    key_words = struct.unpack("<8I", key32)
    nonce_words = struct.unpack("<3I", nonce12)
    init = list(constants) + list(key_words) + [counter & 0xFFFFFFFF] + list(nonce_words)
    working = list(init)
    for _ in range(10):
        _quarter_round(working, 0, 4, 8, 12)
        _quarter_round(working, 1, 5, 9, 13)
        _quarter_round(working, 2, 6, 10, 14)
        _quarter_round(working, 3, 7, 11, 15)
        _quarter_round(working, 0, 5, 10, 15)
        _quarter_round(working, 1, 6, 11, 12)
        _quarter_round(working, 2, 7, 8, 13)
        _quarter_round(working, 3, 4, 9, 14)
    out = [(working[i] + init[i]) & 0xFFFFFFFF for i in range(16)]
    return struct.pack("<16I", *out)


def chacha20_xor(key32: bytes, nonce12: bytes, data: bytes, initial_counter: int = 1) -> bytes:
    out = bytearray(len(data))
    counter = initial_counter
    offset = 0
    total = len(data)
    while offset < total:
        ks = _chacha20_block(key32, counter, nonce12)
        chunk = data[offset:offset + 64]
        for i, b in enumerate(chunk):
            out[offset + i] = b ^ ks[i]
        offset += 64
        counter += 1
    return bytes(out)


def _derive_keys(secret_key: str, salt16: bytes) -> Tuple[bytes, bytes]:
    dk = hashlib.pbkdf2_hmac("sha256", secret_key.strip().encode("utf-8"), salt16, PBKDF2_ITERATIONS, dklen=64)
    return dk[:32], dk[32:]


def seal_vault_blob(original_bytes: bytes, original_ext: str, secret_key: str) -> bytes:
    if not secret_key or not secret_key.strip():
        raise ValueError("Vault key cannot be empty")
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    enc_key, mac_key = _derive_keys(secret_key, salt)

    ext_bytes = original_ext.encode("utf-8")
    inner = struct.pack("<H", len(ext_bytes)) + ext_bytes + original_bytes
    compressed = zlib.compress(inner, level=9)
    ciphertext = chacha20_xor(enc_key, nonce, compressed)

    header = VAULT_MAGIC + salt + nonce
    tag = hmac.new(mac_key, header + ciphertext, hashlib.sha256).digest()
    return header + tag + ciphertext


def unseal_vault_blob(vault_blob: bytes, secret_key: str) -> Tuple[bytes, str]:
    min_len = len(VAULT_MAGIC) + 16 + 12 + 32 + 2
    if len(vault_blob) < min_len or not vault_blob.startswith(VAULT_MAGIC):
        raise VaultDecryptionError("Invalid or corrupted CryingObsidian vault file.")

    pos = len(VAULT_MAGIC)
    salt = vault_blob[pos:pos + 16]
    pos += 16
    nonce = vault_blob[pos:pos + 12]
    pos += 12
    expected_tag = vault_blob[pos:pos + 32]
    pos += 32
    ciphertext = vault_blob[pos:]

    enc_key, mac_key = _derive_keys(secret_key, salt)
    header = VAULT_MAGIC + salt + nonce
    actual_tag = hmac.new(mac_key, header + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(actual_tag, expected_tag):
        raise VaultDecryptionError("Decryption failed: wrong recovery key or tampered vault.")

    try:
        decompressed = zlib.decompress(chacha20_xor(enc_key, nonce, ciphertext))
        ext_len = struct.unpack("<H", decompressed[:2])[0]
        ext = decompressed[2:2 + ext_len].decode("utf-8")
        payload = decompressed[2 + ext_len:]
    except Exception as exc:
        raise VaultDecryptionError("Vault payload decompression failed.") from exc

    return payload, ext


def default_vault_store_dir() -> Path:
    root = Path(__file__).resolve().parent.parent
    return root / ".co_vaults"


def artifact_fingerprint(artifact_bytes: bytes) -> str:
    return hashlib.sha256(artifact_bytes).hexdigest()[:24]


def save_local_vault(artifact_bytes: bytes, original_bytes: bytes, original_ext: str, secret_key: str) -> Path:
    store = default_vault_store_dir()
    store.mkdir(parents=True, exist_ok=True)
    fp = artifact_fingerprint(artifact_bytes)
    vault_path = store / f"{fp}.covault"
    vault_path.write_bytes(seal_vault_blob(original_bytes, original_ext, secret_key))
    return vault_path


def find_local_vault(artifact_bytes: bytes) -> Optional[Path]:
    cand = default_vault_store_dir() / f"{artifact_fingerprint(artifact_bytes)}.covault"
    return cand if cand.is_file() else None
