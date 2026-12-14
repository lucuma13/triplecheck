"""
Google Cloud Storage listing through the `gcloud` CLI.

Every bucket path is read with a single `gcloud storage ls -r --json`
subprocess, so authentication, proxies and Context-Aware Access stay on `gcloud`
and no media byte is ever moved.
"""

import base64
import json
import os
import shutil
import subprocess
from dataclasses import dataclass

SCHEME = "gs://"
GCLOUD_INSTALL_URL = "https://cloud.google.com/sdk/docs/install"
_CRC32C_LENGTH = 4


class GcsError(Exception):
    """A GCS URL is malformed, `gcloud` is unavailable, or the listing failed."""


@dataclass(frozen=True)
class GcsObject:
    """One cloud object returned by `gcloud storage ls -r --json`."""

    rel: str  # POSIX path relative to the listed prefix ("" for a single-object URL)
    size: int
    crc32c: str | None  # 8 lowercase hex digits decoded from base64, or None


@dataclass(frozen=True)
class GcsTarget:
    """A validated `gs://` URL together with its fetched listing."""

    url: str  # canonical form without trailing slash: gs://bucket or gs://bucket/prefix
    bucket: str
    prefix: str  # POSIX prefix without leading or trailing slashes ("" for bucket root)
    is_file: bool  # True when the URL names a single object rather than a prefix
    objects: tuple[GcsObject, ...]

    @property
    def name(self) -> str:
        """Last path component (prefix basename, or bucket name at the root)."""
        return self.prefix.rsplit("/", 1)[-1] if self.prefix else self.bucket

    @property
    def parts(self) -> tuple[str, ...]:
        """Path components for column-header derivation."""
        return ("gs:", self.bucket, *(self.prefix.split("/") if self.prefix else ()))


def is_gcs_url(text: str) -> bool:
    """True when `text` starts with `gs://`."""
    return text.startswith(SCHEME)


def parse_gcs_url(url: str) -> tuple[str, str]:
    """Split a `gs://bucket[/prefix]` URL into (bucket, stripped_prefix)."""
    rest = url.removeprefix(SCHEME)
    bucket, _, raw_prefix = rest.partition("/")
    if not bucket:
        msg = f"'{url}' is not a valid GCS URL: expected gs://bucket or gs://bucket/prefix"
        raise GcsError(msg)
    return bucket, raw_prefix.strip("/")


def crc32c_hex(b64_value: str) -> str:
    """Decode a GCS base64 `crc32c` string into 8 lowercase hex digits."""
    try:
        raw = base64.b64decode(b64_value, validate=True)
    except ValueError as exc:
        msg = f"invalid base64 crc32c {b64_value!r}"
        raise GcsError(msg) from exc
    if len(raw) != _CRC32C_LENGTH:
        msg = f"unexpected crc32c length ({len(raw)} bytes)"
        raise GcsError(msg)
    return raw.hex()


def _error_reason(proc: subprocess.CompletedProcess[str]) -> str:
    """Last non-empty line of stderr (or stdout), stripped of gcloud's `ERROR: ` lead-in."""
    text = (proc.stderr or proc.stdout or "").strip()
    if not text:
        return f"gcloud exited with status {proc.returncode}"
    last = text.splitlines()[-1].strip()
    return last.removeprefix("ERROR:").strip() or last


def parse_listing(stdout: str, url: str, bucket: str, prefix: str) -> GcsTarget:
    """Parse `gcloud storage ls -r --json` output into a GcsTarget."""
    try:
        items = json.loads(stdout)
    except json.JSONDecodeError as exc:
        msg = f"'{url}' listing could not be read: not JSON ({exc})"
        raise GcsError(msg) from exc
    if not isinstance(items, list):
        msg = f"'{url}' listing could not be read: expected a JSON array"
        raise GcsError(msg)

    objects: list[GcsObject] = []
    exact_object: GcsObject | None = None
    lead = f"{prefix}/" if prefix else ""

    for item in items:
        if not isinstance(item, dict) or item.get("type") != "cloud_object":
            continue
        metadata = item.get("metadata")
        if not isinstance(metadata, dict) or "name" not in metadata:
            msg = f"'{url}' listing entry is missing object metadata"
            raise GcsError(msg)
        obj_name = str(metadata["name"])
        if obj_name.endswith("/"):
            continue  # directory placeholder object
        size = int(str(metadata.get("size", 0)))
        raw_crc = metadata.get("crc32c")
        crc = crc32c_hex(str(raw_crc)) if raw_crc else None
        if prefix and obj_name == prefix:
            exact_object = GcsObject(rel="", size=size, crc32c=crc)
        elif not lead or obj_name.startswith(lead):
            objects.append(GcsObject(rel=obj_name[len(lead) :], size=size, crc32c=crc))

    if exact_object is not None and not objects:
        return GcsTarget(url=url, bucket=bucket, prefix=prefix, is_file=True, objects=(exact_object,))
    return GcsTarget(url=url, bucket=bucket, prefix=prefix, is_file=False, objects=tuple(objects))


def list_gcs(raw_url: str) -> GcsTarget:
    """Fetch a `gs://` URL's listing via `gcloud storage ls -r --json`."""
    bucket, prefix = parse_gcs_url(raw_url)
    canonical = f"{SCHEME}{bucket}/{prefix}" if prefix else f"{SCHEME}{bucket}"
    binary = shutil.which("gcloud")
    if binary is None:
        msg = f"'{canonical}' needs the gcloud CLI on PATH (install: {GCLOUD_INSTALL_URL})"
        raise GcsError(msg)
    env = {**os.environ, "CLOUDSDK_CORE_DISABLE_PROMPTS": "1"}
    proc = subprocess.run(  # noqa: S603 - binary resolved via shutil.which("gcloud")
        [binary, "storage", "ls", "-r", "--json", canonical],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        check=False,
    )
    if proc.returncode != 0:
        msg = f"'{canonical}' could not be listed: {_error_reason(proc)}"
        raise GcsError(msg)
    return parse_listing(proc.stdout, canonical, bucket, prefix)
