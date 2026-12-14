"""filecrypt.py: locks a file with a password (AES-256-GCM, with a key made by PBKDF2) and unlocks it again.

A locked file starts with a 38-byte header, then the locked data, then a 16-byte tag:

    bytes   what                   why
    4       b'FLCK'                says "this is a File Lock file"
    1       format version (1)     lets a later version change the format
    1       key method (1)         1 is PBKDF2-HMAC-SHA256
    4       rounds                 how many PBKDF2 rounds made the key (big-endian)
    16      salt                   random, new for every file
    12      nonce                  random, new for every file
    ...     locked data            as long as the original file
    16      tag                    proves the password is right and nothing was changed

Done for you: the constants, Header, DecryptError, sha256_hex(), human_size(), read_limited(), lock_file() and
unlock_file(). Yours: TODO 1 to TODO 6. Run "python check.py" after each one.
"""
from __future__ import annotations

import hashlib
import os
import secrets
import struct
import unicodedata
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


MAGIC = b'FLCK'
VERSION = 1
KDF_PBKDF2_SHA256 = 1
ITERATIONS = 600_000            # PBKDF2-HMAC-SHA256 rounds for new files (OWASP's advice from 2023)
MIN_ITERATIONS = 100_000        # fewer makes guessing too cheap
MAX_ITERATIONS = 10_000_000     # a header asking for more was changed: 4 billion rounds would take minutes
SALT_SIZE = 16
NONCE_SIZE = 12
TAG_SIZE = 16
KEY_SIZE = 32                   # 32 bytes = 256 bits: AES-256
HEADER_SIZE = 4 + 1 + 1 + 4 + SALT_SIZE + NONCE_SIZE    # 38
MAX_SIZE = 200 * 1024 * 1024    # the whole file is held in memory, so keep it to 200 MB


@dataclass
class Header:
    version: int
    kdf: int
    iterations: int
    salt: bytes
    nonce: bytes


class DecryptError(Exception):
    """The tag did not match: the password is wrong, or the file was changed after it was locked."""


# ------------------------------------------------------------------------------ small helpers (done)
def sha256_hex(data: bytes) -> str:
    """The SHA-256 fingerprint of data, as 64 hex characters: the same data always gives the same one."""
    return hashlib.sha256(data).hexdigest()


def human_size(size: int) -> str:
    if size < 1024:
        return f'{size:,} bytes'
    for unit in ('KB', 'MB', 'GB'):
        size /= 1024
        if size < 1024 or unit == 'GB':
            return f'{size:.1f} {unit}'


def read_limited(path, limit: int = MAX_SIZE) -> bytes:
    """The bytes of a file, refusing one bigger than limit (it is held in memory all at once)."""
    path = Path(path)
    size = path.stat().st_size
    if size > limit:
        raise ValueError(f'{path.name} is {human_size(size)}: File Lock handles files up to {human_size(limit)}')
    return path.read_bytes()


# ------------------------------------------------------------------------------ TODO 1: the key
def derive_key(password: str, salt: bytes, iterations: int = ITERATIONS) -> bytes:
    """A KEY_SIZE-byte key from the password using PBKDF2-HMAC-SHA256."""
    if not isinstance(password, str) or not password:
        raise ValueError("Password cannot be empty")

    if not isinstance(salt, bytes) or len(salt) < SALT_SIZE:
        raise ValueError("Salt is too short")

    if not isinstance(iterations, int) or not MIN_ITERATIONS <= iterations <= MAX_ITERATIONS:
        raise ValueError("Invalid iteration count")

    normalised_password = unicodedata.normalize("NFC", password)
    password_bytes = normalised_password.encode("utf-8")

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=iterations,
    )

    return kdf.derive(password_bytes)


# ------------------------------------------------------------------------------ TODO 2: write the header
def make_header(salt: bytes, nonce: bytes, iterations: int = ITERATIONS) -> bytes:
    """Create the 38-byte file header."""
    if not isinstance(salt, bytes) or len(salt) != SALT_SIZE:
        raise ValueError("Invalid salt size")

    if not isinstance(nonce, bytes) or len(nonce) != NONCE_SIZE:
        raise ValueError("Invalid nonce size")

    if not isinstance(iterations, int) or not MIN_ITERATIONS <= iterations <= MAX_ITERATIONS:
        raise ValueError("Invalid iteration count")

    return struct.pack(
        '>4sBBI16s12s',
        MAGIC,
        VERSION,
        KDF_PBKDF2_SHA256,
        iterations,
        salt,
        nonce
    )


# ------------------------------------------------------------------------------ TODO 3: read the header
def read_header(data: bytes) -> Header:
    """Read and validate the header of a locked file."""

    if not isinstance(data, bytes) or not data.startswith(MAGIC):
        raise ValueError("This is not a File Lock file")

    if len(data) < HEADER_SIZE + TAG_SIZE:
        raise ValueError("File is cut short")

    magic, version, kdf, iterations, salt, nonce = struct.unpack_from(
        '>4sBBI16s12s', data, 0
    )

    if version != VERSION:
        raise ValueError("Unsupported file version")

    if kdf != KDF_PBKDF2_SHA256:
        raise ValueError("Unsupported key derivation method")

    if not MIN_ITERATIONS <= iterations <= MAX_ITERATIONS:
        raise ValueError("Invalid iteration count")

    return Header(
        version=version,
        kdf=kdf,
        iterations=iterations,
        salt=salt,
        nonce=nonce
    )


# ------------------------------------------------------------------------------ TODO 4: lock
def encrypt_bytes(plain: bytes, password: str, iterations: int = ITERATIONS) -> bytes:
    """Encrypt bytes using AES-256-GCM."""
    if not isinstance(plain, bytes):
        raise ValueError("Plain data must be bytes")

    salt = secrets.token_bytes(SALT_SIZE)
    nonce = secrets.token_bytes(NONCE_SIZE)

    header = make_header(salt, nonce, iterations)
    key = derive_key(password, salt, iterations)

    encrypted = AESGCM(key).encrypt(nonce, plain, header)

    return header + encrypted
# ------------------------------------------------------------------------------ TODO 5: unlock
def decrypt_bytes(data: bytes, password: str) -> bytes:
    """Decrypt and authenticate a File Lock encrypted file."""

    header_info = read_header(data)

    header = data[:HEADER_SIZE]
    encrypted_data = data[HEADER_SIZE:]

    key = derive_key(
        password,
        header_info.salt,
        header_info.iterations
    )

    try:
        return AESGCM(key).decrypt(
            header_info.nonce,
            encrypted_data,
            header
        )
    except InvalidTag as exc:
        raise DecryptError(
            "Wrong password or the encrypted file was changed"
        ) from exc


# ------------------------------------------------------------------------------ TODO 6: save safely
def write_atomic(path, data: bytes, overwrite: bool = False) -> None:
    """Safely save data using a temporary .part file."""

    path = Path(path)
    part_path = Path(str(path) + ".part")

    if path.exists() and not overwrite:
        raise FileExistsError(f"File already exists: {path}")

    try:
        with open(part_path, "wb") as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())

        if path.exists() and not overwrite:
            raise FileExistsError(f"File already exists: {path}")

        os.replace(part_path, path)

    except Exception:
        try:
            if part_path.exists():
                part_path.unlink()
        except OSError:
            pass
        raise

# ------------------------------------------------------------------------------ whole files (done)
def lock_file(src, dest, password: str, iterations: int = ITERATIONS, overwrite: bool = False) -> dict:
    """Lock the file src into dest. The original stays where it is."""
    plain = read_limited(src)
    write_atomic(dest, encrypt_bytes(plain, password, iterations), overwrite)
    return {'size': len(plain), 'locked_size': Path(dest).stat().st_size, 'sha256': sha256_hex(plain)}


def unlock_file(src, dest, password: str, overwrite: bool = False) -> dict:
    """Unlock src into dest. Nothing is written unless the tag matched."""
    plain = decrypt_bytes(read_limited(src, MAX_SIZE + HEADER_SIZE + TAG_SIZE), password)
    write_atomic(dest, plain, overwrite)
    return {'size': len(plain), 'sha256': sha256_hex(plain)}
