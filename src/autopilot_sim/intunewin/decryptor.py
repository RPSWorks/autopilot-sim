"""Open, verify and decrypt .intunewin packages.

Outer .intunewin (what IntuneWinAppUtil writes) is a plain ZIP:
    IntuneWinPackage/Metadata/Detection.xml   <- EncryptionInfo (keys, IV, MAC, digest)
    IntuneWinPackage/Contents/<name>.intunewin <- the encrypted inner file

Inner encrypted file layout (what Intune stores and IME downloads):
    [0:32]   HMAC-SHA256(MacKey, IV || ciphertext)
    [32:48]  IV (16 bytes)
    [48:]    AES-256-CBC(EncryptionKey, IV, PKCS7(plaintext))
The plaintext is itself a ZIP of the original source folder; FileDigest is
SHA-256 of that plaintext.

Everything here is local file work. Nothing is uploaded anywhere.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import time
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

CHUNK = 4 * 1024 * 1024
HMAC_LEN = 32
IV_LEN = 16


class IntuneWinError(RuntimeError):
    pass


@dataclass(frozen=True)
class EncryptionInfo:
    encryption_key: bytes
    mac_key: bytes | None  # None only for cdn_cache.json entries that lack it -> HMAC check skipped
    iv: bytes | None
    mac: bytes | None
    file_digest: bytes | None
    file_digest_algorithm: str | None
    profile_identifier: str | None


@dataclass(frozen=True)
class PackageMetadata:
    name: str | None
    setup_file: str | None
    file_name: str                   # inner encrypted file name in Contents/
    unencrypted_size: int | None
    msi_product_code: str | None
    encryption: EncryptionInfo


@dataclass(frozen=True)
class DecryptResult:
    plaintext_path: Path
    bytes_in: int
    bytes_out: int
    hmac_ms: float
    decrypt_ms: float
    digest_verified: bool
    hmac_verified: bool


def _text(node: ET.Element | None, tag: str) -> str | None:
    if node is None:
        return None
    for child in node.iter():
        if child.tag.split("}")[-1] == tag:
            return (child.text or "").strip() or None
    return None


def parse_detection_xml(xml_bytes: bytes) -> PackageMetadata:
    root = ET.fromstring(xml_bytes)
    enc = next((n for n in root.iter() if n.tag.split("}")[-1] == "EncryptionInfo"), None)
    if enc is None:
        raise IntuneWinError("Detection.xml has no EncryptionInfo")

    def b64(tag: str, required: bool = True) -> bytes | None:
        v = _text(enc, tag)
        if v is None:
            if required:
                raise IntuneWinError(f"EncryptionInfo missing {tag}")
            return None
        return base64.b64decode(v)

    info = EncryptionInfo(
        encryption_key=b64("EncryptionKey"),  # type: ignore[arg-type]
        mac_key=b64("MacKey"),  # type: ignore[arg-type]
        iv=b64("InitializationVector"),  # type: ignore[arg-type]
        mac=b64("Mac"),  # type: ignore[arg-type]
        file_digest=b64("FileDigest", required=False),
        file_digest_algorithm=_text(enc, "FileDigestAlgorithm"),
        profile_identifier=_text(enc, "ProfileIdentifier"),
    )
    if len(info.encryption_key) != 32 or len(info.mac_key or b"") != 32 or len(info.iv or b"") != IV_LEN:
        raise IntuneWinError("unexpected key/IV length in EncryptionInfo")
    size = _text(root, "UnencryptedContentSize")
    msi = next((n for n in root.iter() if n.tag.split("}")[-1] == "MsiInfo"), None)
    file_name = _text(root, "FileName")
    if not file_name:
        raise IntuneWinError("Detection.xml has no FileName")
    return PackageMetadata(
        name=_text(root, "Name"),
        setup_file=_text(root, "SetupFile"),
        file_name=file_name,
        unencrypted_size=int(size) if size else None,
        msi_product_code=_text(msi, "MsiProductCode"),
        encryption=info,
    )


def open_package(intunewin: Path, extract_dir: Path) -> tuple[PackageMetadata, Path]:
    """Read Detection.xml and extract the inner encrypted file. Returns (metadata, encrypted_path)."""
    with zipfile.ZipFile(intunewin) as z:
        names = z.namelist()
        det = next((n for n in names if n.lower().endswith("metadata/detection.xml")), None)
        if not det:
            raise IntuneWinError(f"{intunewin.name}: no IntuneWinPackage/Metadata/Detection.xml")
        meta = parse_detection_xml(z.read(det))
        inner = next((n for n in names if n.lower().endswith(f"contents/{meta.file_name.lower()}")), None)
        if not inner:
            raise IntuneWinError(f"{intunewin.name}: Contents/{meta.file_name} not found")
        extract_dir.mkdir(parents=True, exist_ok=True)
        out = extract_dir / meta.file_name
        if Path(out).resolve().parent != extract_dir.resolve():
            raise IntuneWinError("unsafe inner file name")
        with z.open(inner) as src, open(out, "wb") as dst:
            while chunk := src.read(CHUNK):
                dst.write(chunk)
    return meta, out


def decrypt_file(encrypted: Path, out_path: Path, info: EncryptionInfo) -> DecryptResult:
    """Verify HMAC (constant time) before decrypting a single byte, then AES-256-CBC decrypt in chunks.

    If info.mac_key is None (a cdn_cache.json entry without it) the HMAC step is skipped and
    hmac_verified is False; FileDigest, when present, still checks the plaintext.
    """
    size = encrypted.stat().st_size
    if size < HMAC_LEN + IV_LEN + 16:
        raise IntuneWinError("encrypted file too small")

    t0 = time.perf_counter()
    hmac_verified = False
    if info.mac_key:
        with open(encrypted, "rb") as f:
            stored_mac = f.read(HMAC_LEN)
            mac = hmac.new(info.mac_key, digestmod=hashlib.sha256)
            while chunk := f.read(CHUNK):
                mac.update(chunk)
        computed = mac.digest()
        if not hmac.compare_digest(computed, stored_mac):
            raise IntuneWinError("HMAC mismatch: file is corrupt, truncated, or the keys do not belong to it")
        if info.mac and not hmac.compare_digest(computed, info.mac):
            raise IntuneWinError("HMAC does not match the expected Mac")
        hmac_verified = True
    hmac_ms = (time.perf_counter() - t0) * 1000

    t1 = time.perf_counter()
    digest = hashlib.sha256()
    written = 0
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(encrypted, "rb") as f, open(out_path, "wb") as out:
        f.seek(HMAC_LEN)
        iv = f.read(IV_LEN)
        if info.iv and iv != info.iv:
            raise IntuneWinError("IV in file does not match Detection.xml")
        dec = Cipher(algorithms.AES(info.encryption_key), modes.CBC(iv)).decryptor()
        unpad = padding.PKCS7(128).unpadder()
        while chunk := f.read(CHUNK):
            data = unpad.update(dec.update(chunk))
            digest.update(data)
            out.write(data)
            written += len(data)
        data = unpad.update(dec.finalize()) + unpad.finalize()
        digest.update(data)
        out.write(data)
        written += len(data)
    decrypt_ms = (time.perf_counter() - t1) * 1000

    verified = False
    if info.file_digest:
        if not hmac.compare_digest(digest.digest(), info.file_digest):
            out_path.unlink(missing_ok=True)
            raise IntuneWinError("FileDigest (SHA-256 of plaintext) mismatch")
        verified = True
    return DecryptResult(out_path, size, written, hmac_ms, decrypt_ms, verified, hmac_verified)


def extract_contents(plaintext_zip: Path, dest: Path) -> int:
    """Unzip the decrypted source folder with a zip-slip check. Returns file count."""
    dest.mkdir(parents=True, exist_ok=True)
    root = dest.resolve()
    n = 0
    with zipfile.ZipFile(plaintext_zip) as z:
        for member in z.infolist():
            target = (dest / member.filename).resolve()
            if root != target and root not in target.parents:
                raise IntuneWinError(f"zip-slip entry refused: {member.filename}")
            z.extract(member, dest)
            n += 0 if member.is_dir() else 1
    return n


def encrypt_for_test(plaintext: bytes, key: bytes, mac_key: bytes, iv: bytes) -> bytes:
    """Produce the Intune inner-file layout. Used only by tests to round-trip the decryptor."""
    padder = padding.PKCS7(128).padder()
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    ct = enc.update(padder.update(plaintext) + padder.finalize()) + enc.finalize()
    tag = hmac.new(mac_key, iv + ct, hashlib.sha256).digest()
    return tag + iv + ct
