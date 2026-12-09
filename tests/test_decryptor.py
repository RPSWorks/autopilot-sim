import base64
import hashlib
import io
import json
import os
import zipfile
from pathlib import Path

import pytest

from autopilot_sim.intunewin import decryptor as d
from autopilot_sim.intunewin import downloader as dl


def _source_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("setup.cmd", "@echo installing\r\nexit /b 0\r\n")
        z.writestr("sub/readme.txt", "hello")
    return buf.getvalue()


def _make_intunewin(tmp: Path, plaintext: bytes, *, tamper: bool = False) -> tuple[Path, dict]:
    key, mac_key, iv = os.urandom(32), os.urandom(32), os.urandom(16)
    blob = d.encrypt_for_test(plaintext, key, mac_key, iv)
    if tamper:
        blob = blob[:-1] + bytes([blob[-1] ^ 1])
    b64 = lambda b: base64.b64encode(b).decode()
    xml = f"""<?xml version="1.0" encoding="utf-8"?>
<ApplicationInfo xmlns:xsd="http://www.w3.org/2001/XMLSchema" ToolVersion="1.8.6">
  <Name>TestApp</Name><UnencryptedContentSize>{len(plaintext)}</UnencryptedContentSize>
  <FileName>IntunePackage.intunewin</FileName><SetupFile>setup.cmd</SetupFile>
  <EncryptionInfo>
    <EncryptionKey>{b64(key)}</EncryptionKey><MacKey>{b64(mac_key)}</MacKey>
    <InitializationVector>{b64(iv)}</InitializationVector><Mac>{b64(blob[:32])}</Mac>
    <ProfileIdentifier>ProfileVersion1</ProfileIdentifier>
    <FileDigest>{b64(hashlib.sha256(plaintext).digest())}</FileDigest><FileDigestAlgorithm>SHA256</FileDigestAlgorithm>
  </EncryptionInfo>
</ApplicationInfo>"""
    path = tmp / "TestApp.intunewin"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("IntuneWinPackage/Metadata/Detection.xml", xml)
        z.writestr("IntuneWinPackage/Contents/IntunePackage.intunewin", blob)
    keys = {"encryption_key": b64(key), "mac_key": b64(mac_key), "iv": b64(iv),
            "file_digest": b64(hashlib.sha256(plaintext).digest())}
    return path, keys


def test_roundtrip_outer_package(tmp_path):
    plain = _source_zip()
    pkg, _ = _make_intunewin(tmp_path, plain)
    meta, enc = d.open_package(pkg, tmp_path / "inner")
    assert meta.setup_file == "setup.cmd" and meta.unencrypted_size == len(plain)
    res = d.decrypt_file(enc, tmp_path / "plain.zip", meta.encryption)
    assert res.hmac_verified and res.digest_verified
    assert (tmp_path / "plain.zip").read_bytes() == plain
    assert d.extract_contents(res.plaintext_path, tmp_path / "out") == 2
    assert (tmp_path / "out" / "sub" / "readme.txt").read_text() == "hello"


def test_large_multi_chunk(tmp_path):
    plain = os.urandom(d.CHUNK * 2 + 12345)
    pkg, _ = _make_intunewin(tmp_path, plain)
    meta, enc = d.open_package(pkg, tmp_path / "inner")
    d.decrypt_file(enc, tmp_path / "plain.bin", meta.encryption)
    assert (tmp_path / "plain.bin").read_bytes() == plain


def test_tampered_file_fails_hmac_before_decrypt(tmp_path):
    pkg, _ = _make_intunewin(tmp_path, _source_zip(), tamper=True)
    meta, enc = d.open_package(pkg, tmp_path / "inner")
    with pytest.raises(d.IntuneWinError, match="HMAC"):
        d.decrypt_file(enc, tmp_path / "plain.zip", meta.encryption)
    assert not (tmp_path / "plain.zip").exists()


def test_zip_slip_refused(tmp_path):
    evil = tmp_path / "evil.zip"
    with zipfile.ZipFile(evil, "w") as z:
        z.writestr("../escape.txt", "x")
    with pytest.raises(d.IntuneWinError, match="zip-slip"):
        d.extract_contents(evil, tmp_path / "out")


def test_cdn_cache_keys_decrypt_raw_inner_file(tmp_path):
    """cdn_cache.json path: the CDN serves the raw inner file; keys come from the cache."""
    plain = _source_zip()
    pkg, keys = _make_intunewin(tmp_path, plain)
    _, enc = d.open_package(pkg, tmp_path / "inner")
    info = dl._cache_keys(keys)
    res = d.decrypt_file(enc, tmp_path / "p.zip", info)
    assert res.hmac_verified and (tmp_path / "p.zip").read_bytes() == plain


def test_cdn_cache_without_mac_key_still_decrypts(tmp_path):
    plain = _source_zip()
    pkg, keys = _make_intunewin(tmp_path, plain)
    _, enc = d.open_package(pkg, tmp_path / "inner")
    keys["mac_key"] = None
    res = d.decrypt_file(enc, tmp_path / "p.zip", dl._cache_keys(keys))
    assert not res.hmac_verified and res.digest_verified


def test_source_order_and_fallbacks(tmp_path):
    app = {"id": "a1", "committedContentVersion": "2", "content_files": [{"azureStorageUri": None}]}
    k = base64.b64encode(os.urandom(32)).decode()
    cache = {"a1": {"content_version": "2", "url": "https://cdn.example/x", "encryption_key": k}}
    srcs = dl.candidate_sources(app, cache, {"a1": str(tmp_path / "pkg.intunewin")})
    assert [s.kind for s in srcs] == ["cdn_cache", "package"]  # null azureStorageUri is ignored, not a crash

    stale = {"a1": {**cache["a1"], "content_version": "1"}}
    assert [s.kind for s in dl.candidate_sources(app, stale, {})] == []
    expired = {"a1": {**cache["a1"], "expires_utc": "2000-01-01T00:00:00Z"}}
    assert [s.kind for s in dl.candidate_sources(app, expired, {"a1": "x"})] == ["package"]


async def test_fetch_first_falls_through_to_local_package(tmp_path):
    pkg, _ = _make_intunewin(tmp_path, _source_zip())
    srcs = [dl.ContentSource("package", str(tmp_path / "missing.intunewin"), False, None),
            dl.ContentSource("package", str(pkg), False, None)]
    src, res, errors = await dl.fetch_first(srcs, tmp_path / "dl")
    assert src.location == str(pkg) and res.bytes == pkg.stat().st_size and len(errors) == 1


async def test_fetch_first_with_nothing_raises_content_unavailable(tmp_path):
    with pytest.raises(dl.ContentUnavailable):
        await dl.fetch_first([], tmp_path)


@pytest.mark.parametrize(
    "bad",
    [
        {"url": "https://cdn.example/x", "encryption_key": "not-base64!!"},
        {"url": "https://cdn.example/x", "encryption_key": base64.b64encode(b"short").decode()},
        {"url": "https://cdn.example/x", "encryption_key": base64.b64encode(os.urandom(32)).decode(), "expires_utc": "tomorrow"},
        {"url": "http://cdn.example/x", "encryption_key": base64.b64encode(os.urandom(32)).decode()},
        "not an object",
    ],
)
def test_malformed_cdn_cache_entry_falls_back_to_package(bad):
    notes: list[str] = []
    srcs = dl.candidate_sources({"id": "a1"}, {"a1": bad}, {"a1": "pkg.intunewin"}, notes)
    assert [s.kind for s in srcs] == ["package"]
    assert notes and notes[0].startswith("cdn_cache:")


async def test_plain_http_source_falls_through_instead_of_raising(tmp_path):
    pkg, _ = _make_intunewin(tmp_path, _source_zip())
    srcs = [dl.ContentSource("package", "http://insecure.example/app.intunewin", False, None),
            dl.ContentSource("package", str(pkg), False, None)]
    src, _, errors = await dl.fetch_first(srcs, tmp_path / "dl")
    assert src.location == str(pkg) and errors == ["package: ValueError"]


def test_load_cdn_cache(tmp_path):
    p = tmp_path / "cdn_cache.json"
    assert dl.load_cdn_cache(p) == {}
    p.write_text(json.dumps({"apps": {"a": {"url": "https://x"}}}))
    assert dl.load_cdn_cache(p)["a"]["url"] == "https://x"
