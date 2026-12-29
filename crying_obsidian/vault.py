from __future__ import annotations

import hashlib
import hmac
import secrets
import struct
from pathlib import Path
from typing import Optional, Tuple
import zlib

from .rng import hkdf_expand_sha256

VAULT_MAGIC_V3 = b"COVAULT3"
VAULT_MAGIC_V4 = b"COVAULT4"
VAULT_MAGIC = VAULT_MAGIC_V4
ALL_VAULT_MAGICS = (VAULT_MAGIC_V4, VAULT_MAGIC_V3)

PBKDF2_ITERATIONS_V3 = 200_000
PBKDF2_ITERATIONS_V4 = 250_000
PBKDF2_ITERATIONS = PBKDF2_ITERATIONS_V4
MIN_ACCEPTED_ITERATIONS = 50_000
MAX_ACCEPTED_ITERATIONS = 5_000_000
MAX_DECOMPRESSED_VAULT_BYTES = 512 * 1024 * 1024

EMBEDDED_VAULT_ENTRY = ".crying_obsidian.covault"


class VaultDecryptionError(Exception):
    pass


def is_vault_blob(raw_bytes: bytes) -> bool:
    return any(raw_bytes.startswith(m) for m in ALL_VAULT_MAGICS)


def detect_vault_version(raw_bytes: bytes) -> Optional[str]:
    if raw_bytes.startswith(VAULT_MAGIC_V4):
        return "COVAULT4"
    if raw_bytes.startswith(VAULT_MAGIC_V3):
        return "COVAULT3"
    return None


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


def chacha20_block(key32: bytes, counter: int, nonce12: bytes) -> bytes:
    if len(key32) != 32:
        raise ValueError("ChaCha20 key must be exactly 32 bytes")
    if len(nonce12) != 12:
        raise ValueError("ChaCha20 IETF nonce must be exactly 12 bytes")
    if not (0 <= counter <= 0xFFFFFFFF):
        raise ValueError("ChaCha20 32-bit block counter overflow")

    constants = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)
    key_words = struct.unpack("<8I", key32)
    nonce_words = struct.unpack("<3I", nonce12)
    init = list(constants) + list(key_words) + [counter] + list(nonce_words)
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
    if len(key32) != 32:
        raise ValueError("ChaCha20 key must be exactly 32 bytes")
    if len(nonce12) != 12:
        raise ValueError("ChaCha20 IETF nonce must be exactly 12 bytes")
    total = len(data)
    if total == 0:
        return b""
    blocks_needed = (total + 63) // 64
    if initial_counter < 0 or initial_counter + blocks_needed - 1 > 0xFFFFFFFF:
        raise ValueError("ChaCha20 counter range exceeded")

    out = bytearray(total)
    counter = initial_counter
    offset = 0
    while offset < total:
        ks = chacha20_block(key32, counter, nonce12)
        chunk = data[offset:offset + 64]
        clen = len(chunk)
        if clen == 64:
            x_int = int.from_bytes(chunk, "little") ^ int.from_bytes(ks, "little")
            out[offset:offset + 64] = x_int.to_bytes(64, "little")
        else:
            x_int = int.from_bytes(chunk, "little") ^ int.from_bytes(ks[:clen], "little")
            out[offset:offset + clen] = x_int.to_bytes(clen, "little")
        offset += 64
        counter += 1
    return bytes(out)


def _derive_keys_v3(secret_key: str, salt16: bytes) -> Tuple[bytes, bytes]:
    dk = hashlib.pbkdf2_hmac(
        "sha256",
        secret_key.strip().encode("utf-8"),
        salt16,
        PBKDF2_ITERATIONS_V3,
        dklen=64,
    )
    return dk[:32], dk[32:]


def _derive_keys_v4(secret_key: str, salt16: bytes, iterations: int) -> Tuple[bytes, bytes]:
    master_prk = hashlib.pbkdf2_hmac(
        "sha256",
        secret_key.strip().encode("utf-8"),
        b"COVAULT4::SALT::" + salt16,
        iterations,
        dklen=32,
    )
    enc_key = hkdf_expand_sha256(master_prk, b"COVAULT4::CHACHA20_IETF_ENC", 32)
    mac_key = hkdf_expand_sha256(master_prk, b"COVAULT4::HMAC_SHA256_TAG", 32)
    return enc_key, mac_key


def seal_vault_blob(
    original_bytes: bytes,
    original_ext: str,
    secret_key: str,
    iterations: int = PBKDF2_ITERATIONS_V4,
) -> bytes:
    if not secret_key or not secret_key.strip():
        raise ValueError("Vault key cannot be empty")
    if not (MIN_ACCEPTED_ITERATIONS <= iterations <= MAX_ACCEPTED_ITERATIONS):
        raise ValueError(f"PBKDF2 iterations out of bounds: {iterations}")

    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    enc_key, mac_key = _derive_keys_v4(secret_key, salt, iterations)

    ext_bytes = original_ext.encode("utf-8")
    if len(ext_bytes) > 255:
        raise ValueError("Original extension exceeds 255 bytes")

    plain_digest = hashlib.sha256(original_bytes).digest()
    inner = (
        struct.pack("<HQ", len(ext_bytes), len(original_bytes))
        + ext_bytes
        + plain_digest
        + original_bytes
    )
    compressed = zlib.compress(inner, level=9)
    ciphertext = chacha20_xor(enc_key, nonce, compressed, initial_counter=1)

    header = VAULT_MAGIC_V4 + struct.pack("<BBI", 4, 0, iterations) + salt + nonce
    tag = hmac.new(mac_key, header + ciphertext, hashlib.sha256).digest()
    return header + tag + ciphertext


def _unseal_vault_v3(vault_blob: bytes, secret_key: str) -> Tuple[bytes, str]:
    min_len = len(VAULT_MAGIC_V3) + 16 + 12 + 32 + 2
    if len(vault_blob) < min_len:
        raise VaultDecryptionError("Invalid or truncated COVAULT3 file.")

    pos = len(VAULT_MAGIC_V3)
    salt = vault_blob[pos:pos + 16]
    pos += 16
    nonce = vault_blob[pos:pos + 12]
    pos += 12
    expected_tag = vault_blob[pos:pos + 32]
    pos += 32
    ciphertext = vault_blob[pos:]

    enc_key, mac_key = _derive_keys_v3(secret_key, salt)
    header = VAULT_MAGIC_V3 + salt + nonce
    actual_tag = hmac.new(mac_key, header + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(actual_tag, expected_tag):
        raise VaultDecryptionError("Decryption failed: wrong recovery key or tampered vault.")

    try:
        dobj = zlib.decompressobj()
        decompressed = dobj.decompress(chacha20_xor(enc_key, nonce, ciphertext, initial_counter=1), MAX_DECOMPRESSED_VAULT_BYTES + 1)
        decompressed += dobj.flush()
        if len(decompressed) > MAX_DECOMPRESSED_VAULT_BYTES or len(decompressed) < 2:
            raise VaultDecryptionError("Vault payload size invalid.")
        ext_len = struct.unpack("<H", decompressed[:2])[0]
        if 2 + ext_len > len(decompressed):
            raise VaultDecryptionError("Vault extension metadata corrupted.")
        ext = decompressed[2:2 + ext_len].decode("utf-8")
        payload = decompressed[2 + ext_len:]
    except VaultDecryptionError:
        raise
    except Exception as exc:
        raise VaultDecryptionError("Vault payload decompression failed.") from exc

    return payload, ext


def _unseal_vault_v4(vault_blob: bytes, secret_key: str) -> Tuple[bytes, str]:
    header_len = len(VAULT_MAGIC_V4) + 6 + 16 + 12
    min_len = header_len + 32 + 2
    if len(vault_blob) < min_len:
        raise VaultDecryptionError("Invalid or truncated COVAULT4 file.")

    pos = len(VAULT_MAGIC_V4)
    ver, flags, iterations = struct.unpack("<BBI", vault_blob[pos:pos + 6])
    pos += 6
    if ver != 4 or flags != 0:
        raise VaultDecryptionError(f"Unsupported COVAULT4 header version/flags ({ver}, {flags}).")
    if not (MIN_ACCEPTED_ITERATIONS <= iterations <= MAX_ACCEPTED_ITERATIONS):
        raise VaultDecryptionError("Invalid KDF iteration count in vault header.")

    salt = vault_blob[pos:pos + 16]
    pos += 16
    nonce = vault_blob[pos:pos + 12]
    pos += 12
    expected_tag = vault_blob[pos:pos + 32]
    pos += 32
    ciphertext = vault_blob[pos:]

    enc_key, mac_key = _derive_keys_v4(secret_key, salt, iterations)
    header = vault_blob[:header_len]
    actual_tag = hmac.new(mac_key, header + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(actual_tag, expected_tag):
        raise VaultDecryptionError("Decryption failed: wrong recovery key or tampered vault.")

    try:
        plaintext_compressed = chacha20_xor(enc_key, nonce, ciphertext, initial_counter=1)
        dobj = zlib.decompressobj()
        decompressed = dobj.decompress(plaintext_compressed, MAX_DECOMPRESSED_VAULT_BYTES + 1)
        decompressed += dobj.flush()
        if len(decompressed) > MAX_DECOMPRESSED_VAULT_BYTES or len(decompressed) < 10 + 32:
            raise VaultDecryptionError("Vault inner envelope truncated or exceeded bounds.")
        ext_len, orig_len = struct.unpack("<HQ", decompressed[:10])
        meta_end = 10 + ext_len + 32
        if meta_end > len(decompressed):
            raise VaultDecryptionError("Vault inner header corrupted.")
        ext = decompressed[10:10 + ext_len].decode("utf-8")
        expected_sha256 = decompressed[10 + ext_len:meta_end]
        payload = decompressed[meta_end:]
    except VaultDecryptionError:
        raise
    except Exception as exc:
        raise VaultDecryptionError("Vault payload decompression failed.") from exc

    if len(payload) != orig_len or not hmac.compare_digest(hashlib.sha256(payload).digest(), expected_sha256):
        raise VaultDecryptionError("Vault inner SHA-256 plaintext integrity verification failed.")

    return payload, ext


def unseal_vault_blob(vault_blob: bytes, secret_key: str) -> Tuple[bytes, str]:
    if not secret_key or not secret_key.strip():
        raise VaultDecryptionError("A valid recovery key is required to decrypt.")
    if vault_blob.startswith(VAULT_MAGIC_V4):
        return _unseal_vault_v4(vault_blob, secret_key)
    if vault_blob.startswith(VAULT_MAGIC_V3):
        return _unseal_vault_v3(vault_blob, secret_key)
    raise VaultDecryptionError("Invalid or corrupted CryingObsidian vault file.")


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
