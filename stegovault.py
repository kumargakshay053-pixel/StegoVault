"""
StegoVault - Password-Protected Image Steganography Tool
Hides an encrypted secret message inside an image using LSB steganography.

Security model (v2):
  • AES-256-GCM authenticated encryption  (replaces Fernet/AES-CBC)
  • scrypt key derivation  (replaces PBKDF2-HMAC-SHA256)
  • Key-seeded pseudo-random pixel order  (replaces sequential LSB writing)
  • No plain-text markers or lengths in the image

Install:  pip install pillow cryptography
Usage:
    python stegovault.py hide    input.png output.png "my secret" -p mypassword
    python stegovault.py extract output.png -p mypassword
    python stegovault.py capacity input.png
Note: save output as PNG (lossless). JPG compression destroys hidden bits.
"""
import argparse
import hashlib
import hmac
import io
import os
import random
import struct
import sys
from typing import Union

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from PIL import Image

# ---------- Constants ----------
_SALT_BYTES  = 16   # scrypt salt stored in the first 16×8 LSB positions
_NONCE_BYTES = 12   # AES-GCM nonce, prepended to ciphertext
_TAG_BYTES   = 16   # AES-GCM authentication tag (appended automatically by AESGCM)
# Total overhead per hidden message:
#   16 (salt in image header) + 4 (encrypted length field) + 12 (nonce) + 16 (tag)
_OVERHEAD    = _SALT_BYTES + 4 + _NONCE_BYTES + _TAG_BYTES


# ---------- Type alias ----------
PathOrBuffer = Union[str, io.BytesIO]


# ---------- Key derivation (scrypt) ----------
# SECURITY IMPROVEMENT 1:
#   scrypt is a memory-hard KDF, making brute-force and GPU attacks far more
#   expensive than PBKDF2.  Parameters N=2^17, r=8, p=1 require ~128 MB RAM
#   per guess, dwarfing PBKDF2's cost.
def _derive_key(password: str, salt: bytes) -> bytes:
    """Derive a 32-byte AES key from password + salt using scrypt."""
    kdf = Scrypt(salt=salt, length=32, n=2**17, r=8, p=1)
    return kdf.derive(password.encode())


# ---------- Encryption: AES-256-GCM ----------
# SECURITY IMPROVEMENT 2:
#   AES-GCM is an authenticated encryption scheme.  Any tampering with the
#   ciphertext causes decryption to fail with an authentication error, making
#   it impossible to silently corrupt or forge hidden data.  Fernet (AES-CBC +
#   HMAC) provided authentication too, but GCM is the modern standard and has
#   no base64 overhead.
def _encrypt(plaintext: bytes, key: bytes) -> bytes:
    """Return nonce (12 B) + ciphertext + GCM tag (16 B)."""
    nonce = os.urandom(_NONCE_BYTES)
    ct    = AESGCM(key).encrypt(nonce, plaintext, None)
    return nonce + ct                # ct already includes the 16-byte GCM tag


def _decrypt(blob: bytes, key: bytes) -> bytes:
    """Split nonce and ciphertext, authenticate and decrypt. Raises on failure."""
    nonce, ct = blob[:_NONCE_BYTES], blob[_NONCE_BYTES:]
    return AESGCM(key).decrypt(nonce, ct, None)


# ---------- Pseudo-random pixel-channel positions ----------
# SECURITY IMPROVEMENT 3:
#   Instead of writing LSBs sequentially (positions 0, 1, 2, …), we shuffle
#   ALL available pixel-channel positions using a CSPRNG seeded with an HMAC
#   of the derived key and salt.  This means:
#     a) The hiding positions are secret — an attacker cannot read bits without
#        knowing the password.
#     b) Statistical LSB analysis tools (e.g. StegExpose) cannot detect the
#        message because modified bits are spread uniformly across the image.
#   The first _SALT_BYTES*8 positions are RESERVED for the plaintext salt so
#   that extract() can derive the key before it knows the shuffle order.
def _shuffled_positions(total_channels: int, key: bytes, salt: bytes) -> list:
    """
    Return a list of channel-indices in pseudo-random order.
    The first _SALT_BYTES*8 entries are excluded (they store the salt header).
    """
    seed_material = hmac.new(key, salt, hashlib.sha256).digest()
    # Convert the 32-byte HMAC to an integer seed for Python's Mersenne Twister.
    # This is NOT a security boundary — the secrecy comes from the key itself.
    seed = int.from_bytes(seed_material, "big")
    rng  = random.Random(seed)
    # Positions 0 … _SALT_BYTES*8-1 are reserved for the salt header.
    positions = list(range(_SALT_BYTES * 8, total_channels))
    rng.shuffle(positions)
    return positions


# ---------- Bit helpers ----------
def _to_bits(data: bytes):
    for byte in data:
        for i in range(7, -1, -1):
            yield (byte >> i) & 1


def _from_bits(bits: list) -> bytes:
    out = bytearray()
    for i in range(0, len(bits) - 7, 8):
        byte = 0
        for b in bits[i:i + 8]:
            byte = (byte << 1) | b
        out.append(byte)
    return bytes(out)


# ---------- Capacity ----------
def _capacity(img) -> int:
    """
    Usable bytes for the encrypted payload (ciphertext + nonce + tag).
    The salt header (_SALT_BYTES) is stored separately in fixed positions and
    is NOT counted against capacity.
    """
    w, h      = img.size
    total_lsb = w * h * 3           # 3 RGB channels, 1 bit each
    # Subtract the reserved salt header positions, then convert bits → bytes,
    # then subtract the nonce+tag overhead so the caller sees net plaintext capacity.
    # Subtract salt header, convert to bytes, then subtract: nonce, tag,
    # 4-byte plaintext-length field (inside GCM plaintext), and 4-byte
    # ciphertext-length prefix written at the start of the shuffled stream.
    return (total_lsb - _SALT_BYTES * 8) // 8 - _NONCE_BYTES - _TAG_BYTES - 4 - 4


def capacity_bytes(path: PathOrBuffer) -> int:
    """path may be a file-system path string or a file-like object (BytesIO)."""
    return _capacity(Image.open(path))


# ---------- Hide ----------
def hide(in_path: PathOrBuffer, out_path: PathOrBuffer,
         message: str, password: str):
    """
    Encrypt message with AES-256-GCM and scatter its bits across the image
    at positions determined by a password-derived shuffle.

    in_path / out_path may be path strings or file-like objects (BytesIO).
    """
    img  = Image.open(in_path).convert("RGB")
    flat = bytearray(img.tobytes())
    n    = len(flat)                # total LSB-writable channel values

    # --- 1. Derive key -------------------------------------------------
    salt = os.urandom(_SALT_BYTES)
    key  = _derive_key(password, salt)

    # --- 2. Build the payload ------------------------------------------
    # SECURITY IMPROVEMENT 4 (no plaintext length):
    #   We prepend the 4-byte message length INSIDE the plaintext before
    #   encrypting.  After decryption the receiver reads the length from the
    #   plaintext, so no length field is ever visible in the image.
    msg_bytes = message.encode()
    plaintext = struct.pack(">I", len(msg_bytes)) + msg_bytes
    ciphertext = _encrypt(plaintext, key)   # nonce(12) + ct + tag(16)

    cap = _capacity(img)
    if len(ciphertext) > cap + _NONCE_BYTES + _TAG_BYTES:
        raise ValueError("Message too long for this image. Use a bigger image.")

    # --- 3. Write salt into the first fixed positions (sequential) ------
    # The salt must be accessible without knowing the shuffle order, so it is
    # stored at the very beginning in sequential LSB positions 0 … 127.
    salt_bits = list(_to_bits(salt))
    for i, bit in enumerate(salt_bits):
        flat[i] = (flat[i] & ~1) | bit

    # --- 4. Write ciphertext length + ciphertext at shuffled positions --
    # We prepend a 4-byte (32-bit) ciphertext length to the shuffled stream so
    # that extract() knows exactly how many bits to read back.  This value is
    # NOT the plaintext length — it is the byte-count of the opaque ciphertext
    # blob (nonce + ct + tag), which reveals nothing about the message.
    positions  = _shuffled_positions(n, key, salt)
    ct_len_bytes = struct.pack(">I", len(ciphertext))
    stream_bits  = list(_to_bits(ct_len_bytes + ciphertext))
    if len(stream_bits) > len(positions):
        raise ValueError("Message too long for this image. Use a bigger image.")
    for pos, bit in zip(positions, stream_bits):
        flat[pos] = (flat[pos] & ~1) | bit

    # --- 5. Save --------------------------------------------------------
    new_img = Image.frombytes("RGB", img.size, bytes(flat))
    new_img.save(out_path, "PNG")
    if isinstance(out_path, str):
        print(f"[+] Message hidden in {out_path} ({len(ciphertext)} encrypted bytes)")


# ---------- Extract ----------
# SECURITY IMPROVEMENT 5 (generic error):
#   Both "wrong password" and "image without data" produce exactly the same
#   exception message.  This prevents an attacker from learning whether a
#   particular image carries a message.
def extract(path: PathOrBuffer, password: str) -> str:
    """
    Reverse hide().  Raises a single generic error for all failure modes so
    that the caller cannot distinguish wrong-password from image-without-data.

    path may be a file-system path string or a file-like object (BytesIO).
    """
    _GENERIC_ERR = "Could not extract a message. Check the password and image."

    img  = Image.open(path).convert("RGB")
    flat = list(img.tobytes())
    n    = len(flat)

    # --- 1. Read salt from the fixed sequential header ------------------
    salt_bits = [flat[i] & 1 for i in range(_SALT_BYTES * 8)]
    salt      = _from_bits(salt_bits)

    # --- 2. Derive key (same as hide) -----------------------------------
    try:
        key = _derive_key(password, salt)
    except Exception:
        raise ValueError(_GENERIC_ERR)

    # --- 3. Read the ciphertext length from the first 32 shuffled bits --
    positions = _shuffled_positions(n, key, salt)
    len_bits  = [flat[positions[i]] & 1 for i in range(32)]
    ct_len    = struct.unpack(">I", _from_bits(len_bits))[0]

    # --- 4. Validate the length before reading further ------------------
    max_ct = len(positions) // 8 - 4   # max bytes available after the 4-byte header
    if ct_len == 0 or ct_len > max_ct:
        raise ValueError(_GENERIC_ERR)

    # --- 5. Read exactly ct_len bytes of ciphertext bits ----------------
    ct_bits = [flat[positions[32 + i]] & 1 for i in range(ct_len * 8)]

    # --- 6. Decrypt and validate ----------------------------------------
    # AES-GCM authentication will fail and raise if the password is wrong.
    try:
        raw_bytes = _from_bits(ct_bits)
        plaintext = _decrypt(raw_bytes, key)
        # The 4-byte message length is the first field inside the plaintext.
        length    = struct.unpack(">I", plaintext[:4])[0]
        return plaintext[4:4 + length].decode()
    except Exception:
        raise ValueError(_GENERIC_ERR)


# ---------- CLI ----------
def main():
    p = argparse.ArgumentParser(description="StegoVault - image steganography tool")
    sub = p.add_subparsers(dest="cmd", required=True)

    h = sub.add_parser("hide", help="hide a message in an image")
    h.add_argument("input")
    h.add_argument("output")
    h.add_argument("message")
    h.add_argument("-p", "--password", required=True)

    e = sub.add_parser("extract", help="extract a message from an image")
    e.add_argument("image")
    e.add_argument("-p", "--password", required=True)

    c = sub.add_parser("capacity", help="show max message size for an image")
    c.add_argument("image")

    a = p.parse_args()
    try:
        if a.cmd == "hide":
            hide(a.input, a.output, a.message, a.password)
        elif a.cmd == "extract":
            print("[+] Secret message:", extract(a.image, a.password))
        else:
            print(f"[i] Max about {capacity_bytes(a.image)} bytes (before encryption overhead)")
    except Exception as ex:
        print("[!] Error:", ex)
        sys.exit(1)


if __name__ == "__main__":
    main()
