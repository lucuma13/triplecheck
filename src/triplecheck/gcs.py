"""
Google Cloud Storage listing through the `gcloud` CLI.

A bucket path is read with `gcloud storage` calls made at the same time - one
flat listing of its objects (name, size and crc32c, nothing else), one of its
folders, one for the object the path may be the name of - so authentication,
proxies and Context-Aware Access stay on `gcloud` and no media byte is ever
moved.
"""

import base64
import json
import os
import shutil
import subprocess
import threading
from collections.abc import Iterator, Sequence
from dataclasses import dataclass

SCHEME = "gs://"
GCLOUD_INSTALL_URL = "https://cloud.google.com/sdk/docs/install"
_CRC32C_LENGTH = 4
_WILDCARDS = "*?[]"
_OBJECT_FIELDS = "--format=json(name,size,crc32c_hash)"
_FOLDER_FIELDS = "--format=json(name)"


class GcsError(Exception):
    """A GCS URL is malformed, `gcloud` is unavailable, or the listing failed."""


@dataclass(frozen=True)
class GcsObject:
    """One cloud object, as `gcloud storage objects list` gives it."""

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
    # POSIX paths, relative to the prefix, of the folders gcloud lists under it
    # and of those a placeholder object (a name ending in '/') stands for: the
    # empty ones are among them, which no object's name would tell of.
    folders: tuple[str, ...] = ()
    # gcloud's reason when the folders could not be listed. The objects were:
    # only what an empty folder would add to a comparison is missing.
    folders_unread: str | None = None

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
    """
    Split a `gs://bucket[/prefix]` URL into (bucket, stripped_prefix).

    A URL with a wildcard in it is refused. gcloud would expand it and list
    whatever matches, none of it under the prefix the URL spells, so the
    listing would read as an empty folder - and two empty folders match.
    """
    rest = url.removeprefix(SCHEME)
    bucket, _, raw_prefix = rest.partition("/")
    if not bucket:
        msg = f"'{url}' is not a valid GCS URL: expected gs://bucket or gs://bucket/prefix"
        raise GcsError(msg)
    wildcards = " ".join(char for char in _WILDCARDS if char in rest)
    if wildcards:
        msg = f"'{url}' has a wildcard in it ({wildcards}), which gcloud would expand: name one folder or object"
        raise GcsError(msg)
    return bucket, raw_prefix.strip("/")


def canonical_url(url: str) -> str:
    """
    A `gs://` URL as triplecheck names it or GcsError when it is not one it can
    list. Nothing is listed to tell.
    """
    bucket, prefix = parse_gcs_url(url)
    return f"{SCHEME}{bucket}/{prefix}" if prefix else f"{SCHEME}{bucket}"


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


# -----------------------------------------------------------------------------
# Calling gcloud
# -----------------------------------------------------------------------------
def _run_together(commands: Sequence[Sequence[str]]) -> list[subprocess.CompletedProcess[str]]:
    """
    Run the gcloud calls at the same time and return each one's result, in the
    order given. Whatever ends the wait - Ctrl+C, SIGTERM - ends the calls too.

    Each call's output is read on a thread of its own, so none of them waits
    with a full pipe for another to finish.
    """
    env = {**os.environ, "CLOUDSDK_CORE_DISABLE_PROMPTS": "1"}
    procs: list[subprocess.Popen[str]] = []
    readers: list[threading.Thread] = []
    outputs: dict[int, tuple[str, str]] = {}

    # Quoted: before Python 3.14 this is read on every call, also when a test stands in for Popen.
    def read(index: int, proc: "subprocess.Popen[str]") -> None:
        outputs[index] = proc.communicate()

    try:
        for index, command in enumerate(commands):
            proc = subprocess.Popen(  # noqa: S603 - the binary shutil.which("gcloud") resolved
                command,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                encoding="utf-8",
                errors="replace",
                env=env,
            )
            procs.append(proc)
            reader = threading.Thread(target=read, args=(index, proc), name="gcloud-output", daemon=True)
            reader.start()
            readers.append(reader)
        for reader in readers:
            reader.join()
    except BaseException:
        for proc in procs:
            proc.kill()
        raise
    return [
        subprocess.CompletedProcess(proc.args, proc.returncode, *outputs[index]) for index, proc in enumerate(procs)
    ]


def _error_reason(proc: subprocess.CompletedProcess[str]) -> str:
    """
    gcloud's reason for a failed call: its first `ERROR:` line without the
    `(gcloud.storage.…)` tag, else the last line it wrote, else the exit status.

    The first, not the last: what follows it is advice, and its last line is the
    end of advice for another case.
    """
    lines = [line.strip() for line in (proc.stderr or "").splitlines() if line.strip()]
    reason = next((line.removeprefix("ERROR:").strip() for line in lines if line.startswith("ERROR:")), "")
    if reason.startswith("(") and ") " in reason:
        reason = reason.split(") ", 1)[1]
    return reason or (lines[-1] if lines else f"gcloud exited with status {proc.returncode}")


def _failure(proc: subprocess.CompletedProcess[str], url: str) -> GcsError:
    """The error for a gcloud call that failed, by what gcloud said."""
    reason = _error_reason(proc)
    # "You do not currently have an active account selected."
    if "active account" in reason.lower():
        return GcsError("gcloud is not logged in: run gcloud auth login")
    return GcsError(f"'{url}' could not be listed: {reason}")


# -----------------------------------------------------------------------------
# Reading what it lists
# -----------------------------------------------------------------------------
def _listed(stdout: str, url: str, lead: str) -> Iterator[tuple[dict[str, object], str]]:
    """
    The entries of a gcloud `--format=json(name,…)` listing, each with its name
    relative to `lead` (the prefix and its '/', or '' at the bucket root).
    """
    try:
        items = json.loads(stdout)
    except json.JSONDecodeError as exc:
        msg = f"'{url}' listing could not be read: not JSON ({exc})"
        raise GcsError(msg) from exc
    if not isinstance(items, list):
        msg = f"'{url}' listing could not be read: expected a JSON array"
        raise GcsError(msg)
    for item in items:
        name = item.get("name") if isinstance(item, dict) else None
        if not isinstance(name, str):
            msg = f"'{url}' listing could not be read: an entry has no name"
            raise GcsError(msg)
        if not name.startswith(lead):
            # gcloud answered for something other than this prefix
            msg = f"'{url}' listing could not be read: it lists '{name}', which is not under it"
            raise GcsError(msg)
        yield item, name[len(lead) :]


def _object(entry: dict[str, object], rel: str) -> GcsObject:
    raw_crc = entry.get("crc32c_hash")
    return GcsObject(rel=rel, size=int(str(entry.get("size", 0))), crc32c=crc32c_hex(str(raw_crc)) if raw_crc else None)


def _folder_contents(
    listing: subprocess.CompletedProcess[str],
    folder_listing: subprocess.CompletedProcess[str],
    url: str,
    lead: str,
) -> tuple[list[GcsObject], set[str], str | None, bool]:
    """
    What the two listings of a prefix hold: its objects, its folders (POSIX
    paths relative to it), gcloud's reason if the folders could not be listed,
    and whether they hold anything at all - be it only the prefix's own folder,
    or the object that stands for it.
    """
    objects: list[GcsObject] = []
    folders: set[str] = set()
    anything = False
    for entry, rel in _listed(listing.stdout, url, lead):
        anything = True
        if not rel or rel.endswith("/"):
            # A placeholder: the object that stands for a folder, the only way
            # an empty one exists in a bucket that keeps no folders of its own.
            folders.add(rel.rstrip("/"))
        else:
            objects.append(_object(entry, rel))

    folders_unread = None
    if folder_listing.returncode == 0:
        for _entry, rel in _listed(folder_listing.stdout, url, lead):
            anything = True
            folders.add(rel.rstrip("/"))
    else:
        reason = _error_reason(folder_listing)
        # A bucket without a hierarchical namespace keeps no folders
        if "hierarchical namespace" not in reason.lower():
            folders_unread = reason
    folders.discard("")  # the prefix itself
    return objects, folders, folders_unread, anything


def list_gcs(raw_url: str) -> GcsTarget:
    """
    Fetch what a `gs://` URL names: the objects and the folders under it, or the
    single object it is the name of.

    The calls are made together: `gcloud storage objects list <url>/**`, which
    is one request howevedr many folders the objects are in, `gcloud storage
    folders list <url>`, and - a URL with nothing under it being an object's
    name, or nothing - `gcloud storage objects list <url>`. The third is asked
    alongside rather than once the first two have come back empty: it costs a
    listing nothing, and saves a single object the wait for a second round.
    """
    canonical = canonical_url(raw_url)
    bucket, prefix = parse_gcs_url(canonical)
    binary = shutil.which("gcloud")
    if binary is None:
        msg = f"'{canonical}' needs the gcloud CLI on PATH (install: {GCLOUD_INSTALL_URL})"
        raise GcsError(msg)

    calls = [
        [binary, "storage", "objects", "list", f"{canonical}/**", _OBJECT_FIELDS],
        [binary, "storage", "folders", "list", canonical, _FOLDER_FIELDS],
    ]
    if prefix:  # a bucket's root is no object's name
        calls.append([binary, "storage", "objects", "list", canonical, _OBJECT_FIELDS])
    listing, folder_listing, *by_name = _run_together(calls)
    if listing.returncode != 0:
        raise _failure(listing, canonical)

    lead = f"{prefix}/" if prefix else ""
    objects, folders, folders_unread, anything = _folder_contents(listing, folder_listing, canonical, lead)
    # A bucket that could be listed is there, with or without anything in it.
    if anything or not prefix:
        return GcsTarget(
            url=canonical,
            bucket=bucket,
            prefix=prefix,
            is_file=False,
            objects=tuple(objects),
            folders=tuple(sorted(folders)),
            folders_unread=folders_unread,
        )

    # Nothing is under the prefix: it names a single object, or nothing at all.
    (exact,) = by_name
    if exact.returncode != 0:
        raise _failure(exact, canonical)
    named = [entry for entry, rel in _listed(exact.stdout, canonical, prefix) if not rel]
    if not named:
        msg = f"'{canonical}' not found"
        if folders_unread:
            # It may be a folder with no object anywhere in it: there was no telling.
            msg += f" (and its folders could not be listed: {folders_unread})"
        raise GcsError(msg)
    return GcsTarget(url=canonical, bucket=bucket, prefix=prefix, is_file=True, objects=(_object(named[0], ""),))
