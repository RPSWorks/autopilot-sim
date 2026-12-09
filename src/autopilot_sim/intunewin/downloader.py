"""Find, fetch and time Win32 app content.

Why this is not just "download azureStorageUri":
Graph GET returns Win32 app metadata, but Microsoft does not expose
fileEncryptionInfo (AES key/IV/MAC) or a usable azureStorageUri for committed
content to a normal Graph reader. The Intune Management Extension gets both
from the Intune service as an *enrolled device*, which this tool must never
become. So each app's content is resolved in this order, and a missing source
is a recorded "skipped" step, never a crash:

 1. data/cdn_cache.json   (source_kind 'cdn_cache')
    A real Intune CDN URL plus its keys, captured earlier from an already
    enrolled test machine and imported by the operator. The *inner encrypted* file is
    streamed from the CDN (real Azure CDN throughput), then decrypted with the
    cached keys. SAS URLs expire; an expired/403 entry falls through to 2.
    ASSUMPTION: IME logs carry the key material encrypted to that device's
    Intune certificate, so capture means decoding it on that enrolled box.
    This repo only consumes the result; it ships no harvesting tool.

 2. [intunewin_sources] in config/sim.toml  (source_kind 'https' or 'file')
    The *outer* .intunewin that IntuneWinAppUtil produced (ZIP with
    Detection.xml holding the keys), from a local/SMB package folder or an
    https URL. Measures your share/blob, not the Intune CDN.

 3. azureStorageUri from Graph, only if Graph returned a non-null one AND
    cdn_cache.json has keys for that app. Otherwise skipped.

data/cdn_cache.json format (git-ignored, contains secrets, never copied into SQLite):
{
  "apps": {
    "<mobileApp id>": {
      "content_version": "1",
      "url": "https://<cdn host>/<path>?<sas>",
      "encryption_key": "<base64>", "iv": "<base64>",
      "mac_key": "<base64 or null>", "mac": "<base64 or null>",
      "file_digest": "<base64 or null>",
      "expires_utc": "2026-12-31T00:00:00Z"
    }
  }
}
"""

from __future__ import annotations

import base64
import hashlib
import json
import shutil
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from .decryptor import EncryptionInfo

CHUNK = 1024 * 1024


class ContentUnavailable(RuntimeError):
    """No usable source for an app's content. Recorded as a skipped step."""


@dataclass(frozen=True)
class ContentSource:
    kind: str                      # 'cdn_cache' | 'package' | 'graph_uri'
    location: str                  # URL or path; never logged with its query string
    encrypted_inner: bool          # True: raw Intune encrypted file; False: outer .intunewin zip
    keys: EncryptionInfo | None    # required when encrypted_inner is True


@dataclass(frozen=True)
class DownloadResult:
    path: Path
    source_kind: str  # 'https' | 'file'
    source_host: str | None
    bytes: int
    ttfb_ms: float | None
    duration_ms: float
    mbps: float | None
    sha256: str
    cache_hit: bool


def _b64(v: str | None) -> bytes | None:
    return base64.b64decode(v) if v else None


def load_cdn_cache(path: Path) -> dict[str, dict]:
    if not path.exists():
        return {}
    try:
        return dict(json.loads(path.read_text(encoding="utf-8-sig")).get("apps", {}))
    except (json.JSONDecodeError, AttributeError) as exc:
        raise ValueError(f"{path} is not valid cdn_cache.json: {exc}") from exc


def _cache_keys(entry: dict) -> EncryptionInfo:
    key = _b64(entry.get("encryption_key"))
    if not key or len(key) != 32:
        raise ValueError("cdn_cache entry needs a 32-byte base64 encryption_key")
    return EncryptionInfo(
        encryption_key=key,
        mac_key=_b64(entry.get("mac_key")),
        iv=_b64(entry.get("iv")),
        mac=_b64(entry.get("mac")),
        file_digest=_b64(entry.get("file_digest")),
        file_digest_algorithm="SHA256" if entry.get("file_digest") else None,
        profile_identifier=None,
    )


def _expired(entry: dict) -> bool:
    exp = entry.get("expires_utc")
    if not exp:
        return False
    return datetime.fromisoformat(exp.replace("Z", "+00:00")) <= datetime.now(timezone.utc)


def candidate_sources(
    app: dict, cdn_cache: dict[str, dict], intunewin_sources: dict[str, str], notes: list[str] | None = None
) -> list[ContentSource]:
    """Ordered list of sources to try for one app (see module docstring).

    A malformed cdn_cache entry (bad base64 key, bad expires_utc, non-https url) is skipped, never
    raised: the reason is appended to `notes` and the next source is tried.
    """
    notes = notes if notes is not None else []
    out: list[ContentSource] = []
    entry = cdn_cache.get(app["id"])
    keys = None
    if entry is not None:
        try:
            if not isinstance(entry, dict):
                raise ValueError("entry is not an object")
            keys = _cache_keys(entry)
            url = entry.get("url")
            ver_ok = not entry.get("content_version") or str(entry["content_version"]) == str(app.get("committedContentVersion"))
            if not url:
                notes.append("cdn_cache: no url")
            elif not str(url).lower().startswith("https://"):
                notes.append("cdn_cache: url is not https, ignored")
            elif not ver_ok:
                notes.append("cdn_cache: content_version does not match Graph")
            elif _expired(entry):
                notes.append("cdn_cache: expired")
            else:
                out.append(ContentSource("cdn_cache", url, True, keys))
        except (ValueError, TypeError) as exc:  # binascii.Error is a ValueError
            keys = None
            notes.append(f"cdn_cache: malformed entry ({type(exc).__name__}: {exc})")
    if src := intunewin_sources.get(app["id"]):
        out.append(ContentSource("package", src, False, None))
    for f in app.get("content_files", []):
        uri = f.get("azureStorageUri")
        if uri and keys:
            out.append(ContentSource("graph_uri", uri, True, keys))
    return out


def _mbps(n: int, ms: float) -> float | None:
    return round(n * 8 / (ms / 1000) / 1_000_000, 2) if ms > 0 else None


async def fetch(location: str, dest_dir: Path, *, use_cache: bool = False, file_name: str | None = None) -> DownloadResult:
    dest_dir.mkdir(parents=True, exist_ok=True)
    low = location.lower()
    if low.startswith("https://"):
        return await _fetch_https(location, dest_dir, use_cache, file_name)
    if low.startswith("http://"):
        raise ValueError("refusing plain http:// content source")
    return _fetch_file(Path(location), dest_dir, use_cache)


async def fetch_first(sources: list[ContentSource], dest_dir: Path) -> tuple[ContentSource, DownloadResult, list[str]]:
    """Try sources in order. 403/404/expired/missing falls through; raises ContentUnavailable if none work."""
    errors: list[str] = []
    for src in sources:
        try:
            name = "content.bin" if src.encrypted_inner else None
            return src, await fetch(src.location, dest_dir / src.kind, file_name=name), errors
        except (httpx.HTTPStatusError, httpx.TransportError, FileNotFoundError, OSError, ValueError) as exc:
            status = getattr(getattr(exc, "response", None), "status_code", None)
            errors.append(f"{src.kind}: {status or type(exc).__name__}")
    raise ContentUnavailable("no usable content source" + (f" ({'; '.join(errors)})" if errors else
                             ": add the app to data/cdn_cache.json or [intunewin_sources]"))


async def _fetch_https(url: str, dest_dir: Path, use_cache: bool, file_name: str | None) -> DownloadResult:
    parts = urlsplit(url)
    dest = dest_dir / (file_name or Path(parts.path).name or "content.intunewin")
    if use_cache and dest.exists():
        return _cached(dest, "https", parts.hostname)
    h = hashlib.sha256()
    n = 0
    t0 = time.perf_counter()
    ttfb = None
    # Anonymous GET to the content host. No Graph token is ever sent here.
    async with httpx.AsyncClient(timeout=httpx.Timeout(120.0, connect=15.0), follow_redirects=True) as client:
        async with client.stream("GET", url) as resp:
            resp.raise_for_status()
            with open(dest, "wb") as f:
                async for chunk in resp.aiter_bytes(CHUNK):
                    if ttfb is None:
                        ttfb = (time.perf_counter() - t0) * 1000
                    f.write(chunk)
                    h.update(chunk)
                    n += len(chunk)
    ms = (time.perf_counter() - t0) * 1000
    return DownloadResult(dest, "https", parts.hostname, n, ttfb, ms, _mbps(n, ms), h.hexdigest(), False)


def _fetch_file(src: Path, dest_dir: Path, use_cache: bool) -> DownloadResult:
    if not src.exists():
        raise FileNotFoundError(f"intunewin source not found: {src}")
    dest = dest_dir / src.name
    if use_cache and dest.exists():
        return _cached(dest, "file", None)
    t0 = time.perf_counter()
    shutil.copyfile(src, dest)
    ms = (time.perf_counter() - t0) * 1000
    n = dest.stat().st_size
    return DownloadResult(dest, "file", None, n, None, ms, _mbps(n, ms), _sha256(dest), False)


def _cached(dest: Path, kind: str, host: str | None) -> DownloadResult:
    n = dest.stat().st_size
    return DownloadResult(dest, kind, host, n, None, 0.0, None, _sha256(dest), True)


def _sha256(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        while chunk := f.read(CHUNK):
            h.update(chunk)
    return h.hexdigest()
