#!/usr/bin/env python3
"""
`triplecheck` is a file and directory comparison tool:
* For files it compares their hashes.
* For directories, it either compares the hashes of every file (full comparison mode),
 or compares file names and sizes (default). And it contains an optional `-i` flag to
 ignore folder structure and focus exclusively on files (useful if directories have
 been nested, moved around or renamed in one of your copies).

Examples:

Compare two files:

```bash
triplecheck "path/to/file1" "path/to/file2"
```

Compare two or more directories:

```bash
triplecheck "path/to/dir1" "path/to/dir2" "path/to/dir3"         # metadata-only comparison
triplecheck -f "path/to/dir1" "path/to/dir2"                     # full  comparison: hash every file
triplecheck -i "path/to/dir1" "path/to/dir2"                     # ignore folder structure
triplecheck -e "*.mhl" -e "*.txt" "path/to/dir1" "path/to/dir2"  # exclude .mhl and .txt files
```

Compare two or more directories on different machines:

```bash
triplecheck --molist "path/to/local/dir1"                           # creates "molist_dir1.tsv"
triplecheck --molist "path/to/remote/dir2"                          # creates "molist_dir2.tsv"
triplecheck --molist -f "path/to/dir3"                              # hash listing instead of sizes
triplecheck --mocompare "molist_dir1.tsv" "molist_dir2.tsv"
```

Check that the destination contains all of the files from the source
```bash
triplecheck --diff "path/to/src" "path/to/dst" | grep "<"
```
"""
# Copyright (c) 2026 Luis Gómez Gutiérrez. License: MIT.

import argparse
import importlib.metadata
import itertools
import os
import re
import sys
import unicodedata
from collections import Counter
from collections.abc import Callable, Generator, Iterator, Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal, NamedTuple, TypeVar, cast, overload

import blake3
import fastcrc
import xxhash
from mhl_suite import Hasher, hash_files
from mhl_suite.classic_seal import exclude_spec
from mhl_suite.cli.toolkit import (
    ORANGE,
    RED,
    RESET,
    add_exclude_arguments,
    fail,
    install_signal_handlers,
    interrupted,
    log_warning,
    quiet_broken_pipe,
    start_up,
)
from mhl_suite.osutils import not_found_message, supports_color, unreadable_message
from mhl_suite.sorting import sort_key

from triplecheck.gcs import GcsError, GcsObject, GcsTarget, canonical_url, is_gcs_url, list_gcs
from triplecheck.update_checker import run_with_update_check

if TYPE_CHECKING:
    from pathspec import PathSpec

# -----------------------------------------------------------------------------
# Version
# -----------------------------------------------------------------------------

try:
    __version__ = importlib.metadata.version("triplecheck")
except importlib.metadata.PackageNotFoundError:  # pragma: no cover
    __version__ = "unknown"

# ---------------------------------------------------------------------------
# Type aliases
# ---------------------------------------------------------------------------
# A listing entry is (value, path) - value is either an int file size
# (metadata mode) or a hex digest string (full mode).
Entry = tuple[int, str] | tuple[str, str]
# A listing is a sorted sequence of Entry tuples.
Listing = list[tuple[int, str]] | list[tuple[str, str]]
# A diff group is one Entry (or None if absent) per compared tree.
Group = Sequence[Entry | None]
# A listing value: int file size (metadata mode) or str hex digest (full mode).
V = TypeVar("V", bound=int | str)
Target = Path | GcsTarget


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
EXCLUDED_NAMES = frozenset(
    {
        ".DS_Store",
        "Thumbs.db",
        "desktop.ini",
    }
)

EXCLUDED_DIR_PARTS = frozenset(
    {
        ".Trashes",
        ".Spotlight-V100",
        ".fseventsd",
        ".DocumentRevisions-V100",
        ".TemporaryItems",
        "lost+found",
        ".Trash-1000",
        "$RECYCLE.BIN",
        "System Volume Information",
    }
)

ALGORITHM_ALIASES = {
    "xxh64": "xxh64",
    "xxhash64": "xxh64",
    "xxhash64be": "xxh64",
    "xxh128": "xxh128",
    "xxhash128": "xxh128",
    "blake3": "blake3",
    "crc32c": "crc32c",
}

# Numeric limits used in CLI validation and TSV parsing.
_TWO_WAY = 2  # --diff is only defined for two-way comparisons
_MIN_PATHS = 2  # minimum number of paths for a comparison
_TSV_COLS = 2  # every molist TSV row has exactly 2 tab-separated columns
_MAX_HEADER_LEN = 10  # max width of a derived column header before falling back to 1, 2, 3
_BLOCK_SPLIT = re.compile(r"([_ ])")
_SUBSCRIPTS = str.maketrans("0123456789", "₀₁₂₃₄₅₆₇₈₉")


def _label(index: int) -> str:
    """Human label for the path at argument position `index`."""
    return "source" if index == 0 else f"dest{index}"


# ---------------------------------------------------------------------------
# Argument validation
# ---------------------------------------------------------------------------
def normalise_algorithm(algo: str) -> str:
    result = ALGORITHM_ALIASES.get(algo.lower())
    if result is None:
        sys.exit(fail(f"'{algo}' is not a known algorithm: choose xxh64, xxh128, blake3 or crc32c"))
    return result


# ---------------------------------------------------------------------------
# Unicode normalisation
# ---------------------------------------------------------------------------
def _nfc(s: str) -> str:
    """Return the NFC form of *s*.

    HFS+ (Mac OS Extended) stores filenames in a Modified NFD, while APFS exFAT
    (and most other filesystems) are normalisation-preserving (they can store
    files in NFC or NFD).  Without normalisation, the visually identical string
    "café.txt" can appear as two different byte sequences - U+0065 U+0301 on a
    Mac source and U+00E9 a exFAT backup - causing spurious diff results.
    Normalising every relative path to NFC before comparison or sorting
    eliminates the false positives.
    """
    return unicodedata.normalize("NFC", s)


# ---------------------------------------------------------------------------
# File hashing
# ---------------------------------------------------------------------------
class Crc32c:
    """fastcrc's CRC32C (Castagnoli) behind the Hasher protocol."""

    def __init__(self) -> None:
        self._value = 0  # the CRC of no bytes; each update chains from the last

    def update(self, data: bytes | bytearray | memoryview, /) -> None:
        self._value = fastcrc.crc32.iscsi(data, self._value)

    def hexdigest(self) -> str:
        return f"{self._value:08x}"


# Hasher factories satisfy mhl-suite's structural Hasher protocol
# (update/hexdigest); the cast bridges the vendors' own type stubs, exactly
# like mhl-suite's ALGO_MAP does.
_HASHERS: dict[str, Callable[[], Hasher]] = cast(
    "dict[str, Callable[[], Hasher]]",
    {
        "xxh64": xxhash.xxh64,
        "xxh128": xxhash.xxh128,
        "blake3": blake3.blake3,
        "crc32c": Crc32c,
    },
)


def _hash_all(paths: Sequence[str], sizes: Sequence[int], algo: str) -> list[str]:
    """
    Hash files and return their hex digests in input order.

    Delegates to mhl-suite's adaptive-parallel engine, which reads each file
    once and hashes concurrently when (and only when) the storage rewards it.
    Exits cleanly if a file cannot be read (permission denied, vanished
    mid-scan): skipping it silently could turn a real difference into a false
    match.
    """
    try:
        return [digests[0] for digests in hash_files(list(paths), list(sizes), [_HASHERS[algo]])]
    except OSError as e:
        sys.exit(fail(unreadable_message(e.filename, e)))


# ---------------------------------------------------------------------------
# Walking a directory tree
# ---------------------------------------------------------------------------
def _scandir(current: str) -> list[os.DirEntry[str]]:
    """
    The directory's entries. One that cannot be read ends the run, as a file
    that cannot be hashed does.
    """
    try:
        it = os.scandir(current)
        with it:
            return list(it)
    except OSError as e:
        sys.exit(fail(unreadable_message(current, e)))


def _is_included_dir(entry: os.DirEntry[str]) -> bool:
    """True if entry is a real (non-symlink) dir outside EXCLUDED_DIR_PARTS."""
    try:
        return entry.is_dir(follow_symlinks=False) and entry.name not in EXCLUDED_DIR_PARTS
    except OSError as e:
        sys.exit(fail(unreadable_message(entry.path, e)))


def _classify_entry(
    entry: os.DirEntry[str],
    rel: str,
    appledouble: bool,
    exclude: "PathSpec | None",
) -> int | Literal["dir"] | None:
    """
    Classify a scandir entry: "dir" for a subdirectory to descend into, the file
    size for a regular file to list, None for anything to skip (excluded names,
    `-e` matches, symlinks and whatever else is neither a file nor a folder).
    `rel` is the entry's root-relative posix path; `exclude` the `-e` patterns
    as a gitignore matcher, a directory match pruning its subtree.

    An entry the OS will not answer for ends the run: the files of a folder that
    can be listed but not entered are such entries, and left out they would make
    it an empty one. What is skipped is never asked about.
    """
    if _is_included_dir(entry):
        return None if exclude is not None and exclude.match_file(rel + "/") else "dir"
    name = entry.name
    try:
        if not entry.is_file(follow_symlinks=False):
            return None
        if (
            name in EXCLUDED_NAMES
            or (not appledouble and name.startswith("._"))
            or (exclude is not None and exclude.match_file(rel))
        ):
            return None
        return entry.stat(follow_symlinks=False).st_size
    except OSError as e:
        sys.exit(fail(unreadable_message(entry.path, e)))


class Scan(NamedTuple):
    """
    What the walk of a tree found: the answers the checks ahead of a comparison
    ask for, and what the tree's listing is then built from.

    Paths are relative to the root and spelled as the directories spell them, so
    `prefix` in front of one is the path on disk.
    """

    prefix: str
    files: list[str]
    sizes: list[int]
    empty_dirs: list[str]
    dirs: set[str]
    equivalent_names: list[list[str]]


def scan_tree(root: str, appledouble: bool, exclude: "PathSpec | None" = None) -> Scan:
    """
    Walk `root` once, ahead of any listing or hashing: each directory is read
    and each file asked its size a single time, for the checks and the listing
    alike. Entries `exclude` matches (gitignore syntax, see exclude_spec) are
    passed over, as is whatever _classify_entry skips.

    dirs: the relative path (with trailing '/') of every non-excluded
    subdirectory, used to suppress empty-dir markers that exist in at least one
    other tree.

    equivalent_names: every group of listed siblings whose names are one name
    once normalised - "rosé.txt" stored composed and decomposed side by side, as
    a normalisation-sensitive filesystem (exFAT, ext4, NTFS) allows, or one name
    a damaged directory lists twice. Each is given as its relative path exactly
    as the directory spells it. Both members become the same listing path, so
    which is compared with which would fall to the order the directory happens
    to be read in; callers refuse to go on.

    It is also where a folder that cannot be read ends the run, before anything
    is listed, hashed or saved.
    """
    # The root as os.scandir joins names to it: with one trailing separator,
    # which a resolved root lacks and the filesystem root ('/', 'C:\\') has.
    prefix = os.path.join(root, "")
    root_len = len(prefix)
    files: list[str] = []
    sizes: list[int] = []
    empty_dirs: list[str] = []
    dirs: set[str] = set()
    equivalent_names: list[list[str]] = []
    stack = [root]
    while stack:
        current = stack.pop()
        files_before = len(files)
        subdirs: list[str] = []
        by_identity: dict[str, list[str]] = {}
        for entry in _scandir(current):
            rel = entry.path[root_len:]
            # A gitignore pattern matches the posix form.
            kind = _classify_entry(entry, rel if os.sep == "/" else rel.replace(os.sep, "/"), appledouble, exclude)
            if kind is None:
                continue
            by_identity.setdefault(_nfc(entry.name), []).append(rel)
            if kind == "dir":
                dirs.add(_nfc(rel) + "/")
                subdirs.append(entry.path)
            else:
                files.append(rel)
                sizes.append(kind)
        if current != root and len(files) == files_before and not subdirs:
            empty_dirs.append(current[root_len:])
        equivalent_names.extend(same for same in by_identity.values() if len(same) > 1)
        stack.extend(subdirs)
    return Scan(prefix, files, sizes, empty_dirs, dirs, equivalent_names)


def _survey_gcs(
    target: GcsTarget,
    appledouble: bool,
    exclude: "PathSpec | None" = None,
) -> tuple[Scan, list[GcsObject]]:
    """
    What scan_tree finds in a local tree, for a GCS prefix: its Scan - paths
    spelled as a local one's, `prefix` empty since nothing is read by path - and
    the objects behind `files`, in that order.

    A folder is one gcloud lists, one a placeholder object stands for, or one an
    object's name runs through. As in a local walk, a folder that is passed over
    (EXCLUDED_DIR_PARTS, `-e`) takes everything beneath it along, and one left
    with no listed file and no folder in it is empty, whatever it holds that is
    skipped.
    """
    entered: dict[tuple[str, ...], bool] = {}  # each folder met: would a walk enter it?
    occupied: set[tuple[str, ...]] = set()  # the folders holding a listed file or another folder

    def enters(folder: tuple[str, ...]) -> bool:
        """Whether a walk would get into `folder`, noting it and the folders above it on the way down."""
        for depth in range(1, len(folder) + 1):
            here = folder[:depth]
            if here not in entered:
                entered[here] = here[-1] not in EXCLUDED_DIR_PARTS and not (
                    exclude is not None and exclude.match_file("/".join(here) + "/")
                )
                if entered[here]:
                    occupied.add(here[:-1])
            if not entered[here]:
                return False
        return True

    kept: list[GcsObject] = []
    for obj in target.objects:
        *folder, name = obj.rel.split("/")
        if not enters(tuple(folder)):
            continue
        if (
            name in EXCLUDED_NAMES
            or (not appledouble and name.startswith("._"))
            or (exclude is not None and exclude.match_file(obj.rel))
        ):
            continue
        kept.append(obj)
        occupied.add(tuple(folder))
    for path in target.folders:
        enters(tuple(path.split("/")))

    by_identity: dict[str, list[str]] = {}
    for obj in kept:
        by_identity.setdefault(_nfc(obj.rel), []).append(obj.rel)
    folders = [folder for folder, is_entered in entered.items() if is_entered]
    scan = Scan(
        prefix="",
        files=[obj.rel.replace("/", os.sep) for obj in kept],
        sizes=[obj.size for obj in kept],
        empty_dirs=[os.sep.join(folder) for folder in folders if folder not in occupied],
        dirs={_nfc(os.sep.join(folder)) + "/" for folder in folders},
        equivalent_names=[group for group in by_identity.values() if len(group) > 1],
    )
    return scan, kept


def _gcs_object_crc32c(target: GcsTarget, obj: GcsObject) -> str:
    """Return `obj`'s GCS crc32c digest, or exit cleanly if absent."""
    if obj.crc32c is not None:
        return obj.crc32c
    subject = f"'{target.url}' object '{obj.rel}'" if obj.rel else f"'{target.url}'"
    sys.exit(fail(f"{subject} has no crc32c metadata"))


def _require_gcs_crc32c(targets: Sequence[Target | str], algo: str) -> None:
    """
    Exit cleanly when hash comparison involves GCS with a non-crc32c algorithm.
    A target that is not a local path is a bucket's: listed, or still its URL.
    """
    if any(not isinstance(t, Path) for t in targets) and algo != "crc32c":
        sys.exit(fail("GCS only supports crc32c hashes: pass -a crc32c"))


# ---------------------------------------------------------------------------
# Building sorted listings of a directory
# ---------------------------------------------------------------------------
def _detect_duplicates(seen: Mapping[str, list[V]]) -> tuple[list[str], list[str]]:
    identical_dupes: list[str] = []
    conflicting_dupes: list[str] = []
    for name, values in seen.items():
        if len(values) > 1:
            if len(set(values)) == 1:
                identical_dupes.append(name)
            else:
                conflicting_dupes.append(name)
    return sorted(identical_dupes), sorted(conflicting_dupes)


@overload
def _flat_listing(
    rels: Sequence[str],
    values: list[int],
) -> tuple[list[tuple[int, str]], list[str], list[str]]: ...
@overload
def _flat_listing(
    rels: Sequence[str],
    values: list[str],
) -> tuple[list[tuple[str, str]], list[str], list[str]]: ...
def _flat_listing(
    rels: Sequence[str],
    values: list[V],
) -> tuple[list[tuple[V, str]], list[str], list[str]]:
    """
    Flat (-i) listing: one (value, file_name) entry per unique file name,
    where `values[i]` (a size or a digest) belongs to relative path `rels[i]`.
    Names duplicated with conflicting values are dropped and reported.
    """
    seen: dict[str, list[V]] = {}
    for rel, value in zip(rels, values, strict=True):
        seen.setdefault(Path(rel).name, []).append(value)
    identical_dupes, conflicting_dupes = _detect_duplicates(seen)
    conflict_set = set(conflicting_dupes)
    result = [(values_[-1], name) for name, values_ in seen.items() if name not in conflict_set]
    return sorted(result, key=lambda e: e[1]), identical_dupes, conflicting_dupes


def _empty_dir_markers(scan: Scan, other_dirs: set[str] | None) -> list[str]:
    """
    The listing paths (NFC, trailing '/') of the scan's empty folders, less
    those in `other_dirs`: a folder another tree has too is no difference for
    being empty here.
    """
    suppress = other_dirs or set()
    markers = (_nfc(rel) + "/" for rel in scan.empty_dirs)
    return [marker for marker in markers if marker not in suppress]


def list_metadata(scan: Scan, ignore: bool, other_dirs: set[str] | None = None) -> tuple[Listing, list[str], list[str]]:
    """
    Returns (listing, identical_dupes, conflicting_dupes). listing: sorted list
    of (size, path_or_name) tuples. If `other_dirs` is given, empty-dir markers
    are suppressed for any directory whose relative path appears in that set.
    """
    rels = [_nfc(rel) for rel in scan.files]
    if ignore:
        return _flat_listing(rels, scan.sizes)
    out = list(zip(scan.sizes, rels, strict=True))
    out += [(-1, marker) for marker in _empty_dir_markers(scan, other_dirs)]
    out.sort(key=lambda e: e[1])
    return out, [], []


def list_full(
    scan: Scan,
    algo: str,
    ignore: bool,
    other_dirs: set[str] | None = None,
) -> tuple[Listing, list[str], list[str]]:
    """
    Returns (listing, identical_dupes, conflicting_dupes). listing: sorted list
    of (hex_digest, name_or_path) tuples. If `other_dirs` is given, empty-dir
    markers are suppressed for any directory whose relative path appears in that
    set.
    """
    digests = _hash_all([scan.prefix + rel for rel in scan.files], scan.sizes, algo)
    return _digest_listing(scan, digests, ignore, other_dirs)


def _digest_listing(
    scan: Scan,
    digests: list[str],
    ignore: bool,
    other_dirs: set[str] | None,
) -> tuple[Listing, list[str], list[str]]:
    """
    list_full's listing, from digests already in hand: `digests[i]` is that of
    `scan.files[i]`, hashed here or read from a bucket's metadata.
    """
    rels = [_nfc(rel) for rel in scan.files]
    if ignore:
        return _flat_listing(rels, digests)
    results = [("", marker) for marker in _empty_dir_markers(scan, other_dirs)]
    results += zip(digests, rels, strict=True)
    results.sort(key=lambda e: e[1])
    return results, [], []


# ---------------------------------------------------------------------------
# Three-way diff
# ---------------------------------------------------------------------------
def diff_three(listings: Sequence[Listing]) -> Generator[Group, None, None]:
    """
    N-way sorted merge diff (N >= 2).

    Each listing is a sorted list of (value, path) tuples. Yields one group per
    unique path that differs across listings: a list of N entries, each either
    (value, path) or None if that path is absent from that listing.
    """
    n = len(listings)
    indices = [0] * n
    lengths = [len(lst) for lst in listings]

    while True:
        current_paths = [listings[i][indices[i]][1] if indices[i] < lengths[i] else None for i in range(n)]
        active = [p for p in current_paths if p is not None]
        if not active:
            break

        min_path = min(active)

        group: list[Entry | None] = []
        for i in range(n):
            if current_paths[i] == min_path:
                group.append(listings[i][indices[i]])
                indices[i] += 1
            else:
                group.append(None)  # missing from this listing

        # Only yield groups where something actually differs.
        present = [e for e in group if e is not None]
        if len(present) < n or len({e[0] for e in present}) > 1:
            yield group


# ---------------------------------------------------------------------------
# Two-way diff (--diff mode, ported from lookback)
# ---------------------------------------------------------------------------
def diff_sorted(a: Listing, b: Listing) -> Iterator[tuple[str, Entry]]:
    """
    Linear merge of two sorted listings.  Yields (sign, tuple) pairs where
    sign is '<' (only in a) or '>' (only in b), or both when present but
    differing.
    """
    ia = ib = 0
    la, lb = len(a), len(b)
    while ia < la and ib < lb:
        ka, kb = a[ia][1], b[ib][1]
        if ka == kb:
            if a[ia] != b[ib]:
                yield "<", a[ia]
                yield ">", b[ib]
            ia += 1
            ib += 1
        elif ka < kb:
            yield "<", a[ia]
            ia += 1
        else:
            yield ">", b[ib]
            ib += 1
    while ia < la:
        yield "<", a[ia]
        ia += 1
    while ib < lb:
        yield ">", b[ib]
        ib += 1


def render_diff(a: Listing, b: Listing) -> int:
    """
    Print lookback-style diff output and return 0 (match) or 1 (differs).
    Only valid for 2-way comparisons.
    """
    diffs = list(diff_sorted(a, b))
    if not diffs:
        return 0
    diffs.sort(key=lambda diff: _display_order(diff[1][1]))  # stable: a path's '<' stays ahead of its '>'
    write = sys.stdout.write
    for sign, tup in diffs:
        write(f"{sign} {tup[1]}\n")
    return 1


# ---------------------------------------------------------------------------
# Order of what is shown and saved
# ---------------------------------------------------------------------------
def _display_order(path: str) -> tuple[Any, ...]:
    """
    Where a differing path goes in the output: sorted order (at every level
    directories first, each followed by its whole subtree; digit runs
    numerically, so take2 comes before take10; names by Unicode collation).

    Only what is printed or saved is ordered this way, once, on its way out.
    In memory the listings stay in code-point order, which the merges walk:
    that order is free to build, and this key costs tens of microseconds a
    path - nothing for the differences of a comparison, seconds for a saved
    listing of a large tree.
    """
    posix = path if os.sep == "/" else path.replace(os.sep, "/")
    return sort_key(posix, is_dir=posix.endswith("/"))  # a trailing '/' marks an empty directory


# ---------------------------------------------------------------------------
# Rendering a diff group as a table row
# ---------------------------------------------------------------------------
def _colourise(line: str, symbol: str) -> str:
    """Wrap line in an ANSI colour based on its symbol, when stdout takes colour (TTY, NO_COLOR, FORCE_COLOR)."""
    if supports_color(sys.stdout):
        if symbol == "∄":
            return f"{RED}{line}{RESET}"
        if symbol == "≠" or (symbol.startswith("=") and symbol not in ("=", "=₁")):
            return f"{ORANGE}{line}{RESET}"
    return line


def _symbols(group: Group) -> list[str]:
    """
    Return the comparison symbol for each entry within `group`.

      =        present and matches at least one other entry (single matching group)
      =₁, =₂   present in one of 2+ distinct matching groups (N >= 4)
      ≠        present but doesn't match any other present entry
      ∃        present (single instance)
      ∄        missing
    """
    counts = Counter(e[0] for e in group if e is not None)
    if len(counts) == 1 and next(iter(counts.values())) == 1:
        return ["∄" if e is None else "∃" for e in group]
    multi = [v for v, n in counts.items() if n > 1]
    if len(multi) <= 1:
        return ["∄" if e is None else ("=" if counts[e[0]] > 1 else "≠") for e in group]
    rank = {v: f"={str(i).translate(_SUBSCRIPTS)}" for i, v in enumerate(multi, start=1)}
    return ["∄" if e is None else rank.get(e[0], "≠") for e in group]


def _strip_common_edges(seqs: list[list[str]], *, min_keep: int = 0) -> list[list[str]]:
    """Strip the longest common prefix and suffix shared by every sequence in `seqs`."""
    while min(len(s) for s in seqs) > min_keep and len({s[0] for s in seqs}) == 1:
        seqs = [s[1:] for s in seqs]
    while min(len(s) for s in seqs) > min_keep and len({s[-1] for s in seqs}) == 1:
        seqs = [s[:-1] for s in seqs]
    return seqs


def _strip_common_blocks(names: list[str]) -> list[str]:
    """Strip common leading/trailing blocks separated by `_` or spaces, preserving remaining separators."""
    tokens = [_BLOCK_SPLIT.split(name) for name in names]
    while min(len(t) for t in tokens) > 1 and len({t[0] for t in tokens}) == 1:
        tokens = [t[2:] for t in tokens]
    while min(len(t) for t in tokens) > 1 and len({t[-1] for t in tokens}) == 1:
        tokens = [t[:-2] for t in tokens]
    return ["".join(t) for t in tokens]


def _target_display(target: Target) -> str:
    """Human-facing full path or URL for legends."""
    return target.url if isinstance(target, GcsTarget) else str(target)


def _target_parts(target: Target, *, strip_suffix: bool = False) -> tuple[str, ...]:
    """Path components used by _column_headers."""
    if isinstance(target, GcsTarget):
        return target.parts
    return (target.with_suffix("") if strip_suffix else target).parts


def _column_headers(paths: Sequence[Target], *, strip_suffix: bool = False) -> tuple[list[str], bool]:
    """
    Derive short column headers from `paths`, returning (headers, is_fallback).

    Strips the common path prefix and suffix across the compared paths, then
    strips common `_`- or space-separated blocks when each result is a single
    segment. If every derived header is non-empty, unique, and at most
    `_MAX_HEADER_LEN` characters, returns them directly; otherwise falls back
    to `1`, `2`, `3`, ... so the caller can print a path legend above the table.
    """
    part_lists = [[_nfc(part) for part in _target_parts(p, strip_suffix=strip_suffix)] for p in paths]
    core = _strip_common_edges(part_lists, min_keep=1)
    names = ["/".join(parts) for parts in core]
    if all("/" not in name for name in names):
        names = _strip_common_blocks(names)
    if all(1 <= len(h) <= _MAX_HEADER_LEN for h in names) and len(set(names)) == len(names):
        return names, False
    return [str(i) for i in range(1, len(paths) + 1)], True


def render_row(group: Group, widths: Sequence[int], symbols: Sequence[str] | None = None) -> str:
    """
    Render one diff group as a single aligned row, e.g.:

          =      =      ≠    photos/img_001.jpg

    Each symbol is centred in its column width. Symbols with ∄ are coloured
    red; symbols with ≠ (or secondary matching groups =₂, =₃, ...) are coloured
    orange. Colour follows supports_color: off when stdout is not a TTY or
    NO_COLOR is set.
    """
    display_path = next(e[1] for e in group if e is not None)
    row_symbols = _symbols(group) if symbols is None else symbols
    cells = [_colourise(symbol.center(width), symbol) for symbol, width in zip(row_symbols, widths, strict=True)]
    return f"{'  '.join(cells)}  {display_path}"


# ---------------------------------------------------------------------------
# Save listings to TSV
# ---------------------------------------------------------------------------
def _write_listing(name: str, listing: Listing, values: str, ignore: bool) -> None:
    """
    Save `listing` as molist_<name>.tsv. `values` heads its first column: 'size',
    or the name of the algorithm its digests were made with, by which
    --mocompare tells two listings that cannot be compared from two that differ.
    """
    out = Path.cwd() / f"molist_{name}.tsv"
    path_header = "filename" if ignore else "filepath"
    try:
        with out.open("w", encoding="utf-8") as f:
            f.write(f"{values}\t{path_header}\n")
            ordered = sorted(listing, key=lambda tup: _display_order(tup[1]))
            f.writelines(f"{tup[0]}\t{_nfc(str(tup[1])).replace(os.sep, '/')}\n" for tup in ordered)
        print(f"Listing saved to {out}")
    except OSError as e:
        sys.exit(fail(f"'{out}' cannot be written: {e.strerror or e}"))


def _names_not_utf8(listing: Listing) -> list[str]:
    """
    The paths of `listing` that are not text. A POSIX file name is bytes, and
    Python carries each byte that is not UTF-8 as a lone surrogate: such a name
    compares, sorts and prints (escaped) like any other, but a listing file is
    UTF-8 text and cannot hold it.
    """
    found: list[str] = []
    for _value, path in listing:
        try:
            path.encode("utf-8")
        except UnicodeEncodeError:
            found.append(path)
    return found


def _names_with_line_breaks(listing: Listing) -> list[str]:
    """
    The paths of `listing` that a listing file cannot hold on one row: a line
    feed, or a carriage return before the path's last character, ends the row
    where the file is read back. (A carriage return that ends a name - macOS's
    'Icon\\r' - is read as part of the row's ending, as it always was.)
    """
    return [path for _value, path in listing if "\n" in path or "\r" in path[:-1]]


def _refuse_names(found: Sequence[tuple[str, list[str]]], problem: Callable[[str], str], why: str) -> bool:
    """
    Report the names a listing cannot hold (see _names_not_utf8 and
    _names_with_line_breaks), each as `problem` words it, under the label of the
    tree it is in. Returns True when there were any: the caller saves nothing,
    and `why` says what a listing is that keeps them out.
    """
    for label, names in found:
        for name in names:
            log_warning(f"  ⚠️  a name in {label} {problem(name)}")
    if not any(names for _label, names in found):
        return False
    print(
        f"\n🛑 No listings saved: a listing {why} and cannot hold these names. Rename them, or exclude them with -e.\n"
    )
    return True


def cmd_save(
    paths: Sequence[Target],
    listings: list[Listing],
    all_ident: list[list[str]],
    all_conflict: list[list[str]],
    args: argparse.Namespace,
) -> int:
    for path, ident, conflict in zip(paths, all_ident, all_conflict, strict=True):
        _print_dupe_warnings(path.name, ident, conflict, args.full)
    if any(all_conflict):
        print("\n🛑 No listings saved: conflicting duplicates would be missing from them (see warnings above).\n")
        return 2
    trees = list(zip(paths, listings, strict=True))
    not_utf8 = [(path.name, _names_not_utf8(listing)) for path, listing in trees]
    if _refuse_names(not_utf8, lambda name: f"is not valid UTF-8: {os.fsencode(name)!r}", "is UTF-8 text"):
        return 2
    line_breaks = [(path.name, _names_with_line_breaks(listing)) for path, listing in trees]
    if _refuse_names(line_breaks, lambda name: f"has a line break in it: {name!r}", "holds one name per line"):
        return 2
    used: set[str] = set()
    for path, listing in zip(paths, listings, strict=True):
        base = _nfc(path.name)
        name, n = base, 1
        while name in used:
            n += 1
            name = f"{base}_{n}"
        used.add(name)
        _write_listing(name, listing, args.algorithm if args.full else "size", args.ignore)
    return 0


# ---------------------------------------------------------------------------
# Duplicate warnings
# ---------------------------------------------------------------------------
def _print_dupe_warnings(
    label: str,
    identical: list[str],
    conflicting: list[str],
    full: bool,
) -> None:
    if conflicting:
        unit = "hashes" if full else "sizes"
        for name in conflicting:
            log_warning(f"  ⚠️  {name} found multiple times in {label} with different {unit} - skipped")
    if identical:
        names = ", ".join(identical)
        log_warning(f"  👯 Duplicate files in {label} (identical): {names}")


def _refuse_equivalent_names(found: Sequence[tuple[str, list[list[str]]]], verdict: str) -> bool:
    """
    Report the names scan_tree found to be one name once normalised, each with
    its bytes (the forms look identical on screen), under the label of the
    tree they are in. Returns True when there were any: the caller stops.
    """
    for label, groups in found:
        for group in groups:
            log_warning(f"  ⚠️  {len(group)} names in {label} are the same name once normalised:")
            for rel in group:
                log_warning(f"        {rel}  ({os.fsencode(rel)!r})")
    if not any(groups for _label, groups in found):
        return False
    print(f"\n🛑 {verdict}: names that differ only in their Unicode form cannot be told apart. Rename one of each.\n")
    return True


# ---------------------------------------------------------------------------
# Shared result rendering
# ---------------------------------------------------------------------------
def _print_match(names: Sequence[str], full: bool) -> None:
    quoted = " and ".join(f'"{n}"' for n in names)
    if full:
        print(f"\n🎉 It's a match! File hashes from {quoted} are identical.\n")
    else:
        print(f"\n🎉 It's a match! File names and sizes from {quoted} are matching.\n")


def _print_ident_dupes_note(all_ident: list[list[str]]) -> None:
    """Lead-in printed before a match message when identical dupes exist."""
    if any(all_ident):
        names = ", ".join(sorted({n for d in all_ident for n in d}))
        print(f"  👯 Duplicate files were found ({names}) but...")


def _print_groups(groups: Sequence[Group], paths: Sequence[Target], *, strip_suffix: bool = False) -> None:
    headers, is_fallback = _column_headers(paths, strip_suffix=strip_suffix)
    ordered = sorted(groups, key=lambda group: _display_order(next(e[1] for e in group if e is not None)))
    rows_symbols = [_symbols(group) for group in ordered]
    widths = [max(len(h), *(len(syms[i]) for syms in rows_symbols)) for i, h in enumerate(headers)]
    write = sys.stdout.write
    if is_fallback:
        for num, path in zip(headers, paths, strict=True):
            write(f"{num}  {_target_display(path)}\n")
        write("\n")
    write("  ".join(h.center(w) for h, w in zip(headers, widths, strict=True)).rstrip() + "\n")
    for group, syms in zip(ordered, rows_symbols, strict=True):
        write(render_row(group, widths, syms) + "\n")


# ---------------------------------------------------------------------------
# Top-level commands
# ---------------------------------------------------------------------------
def cmd_compare_files(paths: Sequence[Target], algo: str) -> int:
    """Multi-way file hash comparison."""
    _require_gcs_crc32c(paths, algo)
    local_indices = [i for i, p in enumerate(paths) if isinstance(p, Path)]
    local_paths = [paths[i] for i in local_indices]
    try:
        local_sizes = [cast("Path", p).stat().st_size for p in local_paths]
    except OSError as e:
        sys.exit(fail(unreadable_message(e.filename, e)))
    local_hashes = _hash_all([str(p) for p in local_paths], local_sizes, algo) if local_paths else []
    hashes_by_idx = dict(zip(local_indices, local_hashes, strict=True))

    hashes: list[str] = []
    for i, p in enumerate(paths):
        if isinstance(p, GcsTarget):
            hashes.append(_gcs_object_crc32c(p, p.objects[0]))
        else:
            hashes.append(hashes_by_idx[i])

    names = [p.name for p in paths]

    if len(set(hashes)) == 1:
        _print_match(names, full=True)
        return 0

    # All names the same (e.g. two files called "photo.jpg" in different dirs):
    # show just the name.  Different names: show them slash-separated as the key
    # so the user knows which file is which.
    key = names[0] if len(set(names)) == 1 else " / ".join(names)
    group = [(h, key) for h in hashes]
    print()
    _print_groups([group], paths)
    print()
    return 1


def _render_diff_mode(
    listings: list[Listing],
    paths: Sequence[Target],
    all_ident: list[list[str]],
    all_conflict: list[list[str]],
    args: argparse.Namespace,
) -> int:
    """Render --diff output for a two-way comparison (_validate_path_count sees to the two)."""
    for i, _p in enumerate(paths):
        _print_dupe_warnings(_label(i), all_ident[i], all_conflict[i], args.full)
    if any(all_conflict):
        print("\n🛑 Comparison incomplete due to conflicting duplicates (see warnings above).\n")
        return 2
    rc = render_diff(listings[0], listings[1])
    if rc == 0:
        _print_ident_dupes_note(all_ident)
        _print_match([p.name for p in paths], args.full)
    return rc


def _render_table_mode(
    listings: list[Listing],
    paths: Sequence[Target],
    all_ident: list[list[str]],
    all_conflict: list[list[str]],
    args: argparse.Namespace,
) -> int:
    """Render table (non-diff) output for a multi-way comparison."""
    for i, _p in enumerate(paths):
        _print_dupe_warnings(_label(i), all_ident[i], all_conflict[i], args.full)

    if any(all_conflict):
        print("\n🛑 Comparison incomplete due to conflicting duplicates (see warnings above).\n")
        return 2

    groups = list(diff_three(listings))
    if not groups:
        _print_ident_dupes_note(all_ident)
        _print_match([p.name for p in paths], args.full)
        return 0

    _print_groups(groups, paths)
    return 1


def _read_target(
    target: Target,
    args: argparse.Namespace,
    exclude: "PathSpec | None",
) -> tuple[set[str], list[list[str]], Callable[[set[str] | None], tuple[Listing, list[str], list[str]]]]:
    """
    Read one directory target, once. Returns (dirs, equivalent_names, listing):
    the first two as scan_tree gives them, and `listing(other_dirs)`, which
    builds (listing, identical_dupes, conflicting_dupes) from what was read -
    hashing, with -f. Callers read every target before they build a listing, so
    a target that cannot be compared ends the run before anything is hashed.
    """
    if isinstance(target, GcsTarget):
        bucket = target
        scan, kept = _survey_gcs(bucket, args.appledouble, exclude)
        if args.full:
            # A bucket's digests are read from its listing: nothing is hashed, or downloaded.
            return (
                scan.dirs,
                scan.equivalent_names,
                lambda other_dirs: _digest_listing(
                    scan, [_gcs_object_crc32c(bucket, obj) for obj in kept], args.ignore, other_dirs
                ),
            )
    else:
        scan = scan_tree(str(target), args.appledouble, exclude)
        if args.full:
            return (
                scan.dirs,
                scan.equivalent_names,
                lambda other_dirs: list_full(scan, args.algorithm, args.ignore, other_dirs),
            )
    return scan.dirs, scan.equivalent_names, lambda other_dirs: list_metadata(scan, args.ignore, other_dirs)


def cmd_compare_dirs(paths: Sequence[Target], args: argparse.Namespace) -> int:
    """Multi-way directory comparison."""
    if args.full:
        _require_gcs_crc32c(paths, args.algorithm)
    exclude = _exclude_matcher(args)

    # Every tree is read before any listing is built: each listing suppresses
    # empty-dir markers for directories that exist in any other tree.
    reads = [_read_target(p, args, exclude) for p in paths]
    dir_sets = [dirs for dirs, _equivalent, _listing in reads]

    labels = [p.name for p in paths] if args.molist else [_label(i) for i in range(len(paths))]
    verdict = "No listings saved" if args.molist else "Comparison not run"
    equivalents = [equivalent for _dirs, equivalent, _listing in reads]
    if _refuse_equivalent_names(list(zip(labels, equivalents, strict=True)), verdict):
        return 2

    listings: list[Listing] = []
    all_ident: list[list[str]] = []
    all_conflict: list[list[str]] = []

    for i, (_dirs, _equivalent, listing) in enumerate(reads):
        other_dirs = None if args.molist else set().union(*(dir_sets[j] for j in range(len(paths)) if j != i))
        lst, ident, conflict = listing(other_dirs)
        listings.append(lst)
        all_ident.append(ident)
        all_conflict.append(conflict)

    if args.molist:
        return cmd_save(paths, listings, all_ident, all_conflict, args)

    if args.diff:
        return _render_diff_mode(listings, paths, all_ident, all_conflict, args)

    return _render_table_mode(listings, paths, all_ident, all_conflict, args)


# ---------------------------------------------------------------------------
# Compare saved molist TSV files
# ---------------------------------------------------------------------------
# Hash TSV values are the lowercase hex digests _write_listing saves; the
# empty string is the empty-dir marker (mirroring live full listings).
_HEX_DIGITS = frozenset("0123456789abcdef")
# How many of them a digest of each algorithm has.
_DIGEST_LENGTH = {"crc32c": 8, "xxh64": 16, "xxh128": 32, "blake3": 64}


def _check_molist_value(raw_val: str, kind: str, lineno: int, path: Path) -> None:
    """Exit cleanly when a TSV value column doesn't fit what its header says it holds (see _load_molist)."""
    if kind != "size":
        wrong_length = kind in _DIGEST_LENGTH and len(raw_val) != _DIGEST_LENGTH[kind]
        if raw_val and (wrong_length or not set(raw_val) <= _HEX_DIGITS):
            sys.exit(fail(f"'{path}' has a malformed hash on line {lineno}: {raw_val!r}"))
    # isdecimal admits exactly the plain decimal digits int() needs -
    # rejecting fractions, superscripts, whitespace and underscores.
    # "-1" is the empty-dir marker.
    elif not raw_val.removeprefix("-").isdecimal():
        sys.exit(fail(f"'{path}' has a malformed size on line {lineno}: {raw_val!r}"))


def _load_molist(path: Path) -> tuple[Listing, str, bool]:
    """
    Load a molist TSV produced by --molist. Returns (listing, kind, flat): a
    sorted list of (value, filepath) tuples - int sizes or str hex digests,
    matching live listings - plus what its first column's header says the values
    are, and whether its second says they are file names (--molist -i) and not
    paths. Paths are NFC-normalised on load so that TSVs produced before the NFC
    fix (or on a different OS) compare correctly against NFC-normalised live
    listings.

    kind is 'size', or the algorithm of a hash (--molist -f) listing: 'xxh64',
    'xxh128', 'blake3' or 'crc32c'. A listing saved before the header named the
    algorithm says 'hash': its digests' length tells which it was, and where
    they do not (it has none, or of several lengths) kind stays 'hash'.
    """
    rows: list[tuple[str, str]] = []
    try:
        with path.open(encoding="utf-8") as f:
            header = f.readline().strip().split("\t")
            kind = header[0] if header[0] in ("size", "hash") else ALGORITHM_ALIASES.get(header[0])
            if len(header) < _TSV_COLS or kind is None:
                sys.exit(
                    fail(f"'{path}' is not a molist TSV: the first column must be 'size' or a hash algorithm's name")
                )
            flat = header[1] == "filename"
            for lineno, raw_line in enumerate(f, start=2):
                line = raw_line.rstrip("\n")
                if not line:
                    continue
                parts = line.split("\t", 1)
                if len(parts) != _TSV_COLS:
                    sys.exit(fail(f"'{path}' has a malformed line {lineno}: {line!r}"))
                raw_val, filepath = parts
                _check_molist_value(raw_val, kind, lineno, path)
                rows.append((raw_val, _nfc(filepath)))
    except OSError as e:
        sys.exit(fail(unreadable_message(path, e)))
    except UnicodeDecodeError:
        sys.exit(fail(f"'{path}' is not a molist TSV: it is not UTF-8 text"))
    rows.sort(key=lambda e: e[1])
    for (_value, earlier), (_value2, later) in itertools.pairwise(rows):
        if earlier == later:
            # A listing saved from names equivalent once normalised (see
            # scan_tree), before those were refused: its rows cannot be paired.
            sys.exit(fail(f"'{path}' lists '{later}' more than once"))
    if kind == "size":
        return [(int(v), p) for v, p in rows], kind, flat
    lengths = {len(value) for value, _path in rows if value}
    if kind == "hash" and len(lengths) == 1:
        (length,) = lengths
        kind = next((algo for algo, digits in _DIGEST_LENGTH.items() if digits == length), kind)
    return rows, kind, flat


def _tsv_dir_set(listing: Listing) -> set[str]:
    """
    Every directory represented in a TSV listing: empty-dir markers plus all
    ancestor directories of every entry (TSV paths always use '/').
    """
    dirs: set[str] = set()
    for _val, path in listing:
        segments = path.rstrip("/").split("/")
        dir_segments = segments if path.endswith("/") else segments[:-1]
        prefix = ""
        for segment in dir_segments:
            prefix += segment + "/"
            dirs.add(prefix)
    return dirs


def _suppress_shared_empty_dirs(listings: list[Listing]) -> list[Listing]:
    """
    Mirror the live-compare rule for TSV listings: drop an empty-dir marker
    when the directory exists in any other listing's tree, so that only
    directories entirely absent from the other side(s) are reported.
    """
    dir_sets = [_tsv_dir_set(lst) for lst in listings]
    result: list[Listing] = []
    for i, lst in enumerate(listings):
        others: set[str] = set().union(*(dir_sets[j] for j in range(len(listings)) if j != i))
        kept = [e for e in lst if not e[1].endswith("/") or e[1] not in others]
        result.append(cast("Listing", kept))
    return result


def cmd_mocompare(paths: list[Path], args: argparse.Namespace) -> int:
    """
    Compare two or more molist TSV files using the same diff machinery. With
    --diff there are two of them (_validate_path_count sees to it).
    """
    loaded = [_load_molist(p) for p in paths]
    kinds = [kind for _lst, kind, _flat in loaded]
    is_hash = kinds[0] != "size"
    if any((kind != "size") != is_hash for kind in kinds):
        sys.exit(fail("cannot compare a hash TSV with a size TSV: recreate the listings with the same --molist mode"))
    # A listing made with -i holds file names where another holds paths: every
    # file in a folder would show as missing from both, whatever the trees hold.
    flats = [flat for _lst, _kind, flat in loaded]
    if len(set(flats)) > 1:
        each = ", ".join(f"'{p}' has file {'names' if flat else 'paths'}" for p, flat in zip(paths, flats, strict=True))
        sys.exit(fail(f"cannot compare a TSV made with -i with one made without: {each} - recreate them the same way"))
    # Digests of two algorithms never agree: every file would show as different,
    # with nothing to say that the files are not why. A listing that does not
    # tell its algorithm ('hash') is compared with any, as it always was.
    algorithms = {kind for kind in kinds if kind not in ("size", "hash")}
    if len(algorithms) > 1:
        each = ", ".join(f"'{p}' is {kind}" for p, kind in zip(paths, kinds, strict=True) if kind != "hash")
        same = "the same -a" + (" (crc32c if one is a bucket's)" if "crc32c" in algorithms else "")
        sys.exit(fail(f"cannot compare TSVs hashed with different algorithms: {each} - recreate them with {same}"))
    listings = _suppress_shared_empty_dirs([lst for lst, _kind, _flat in loaded])
    names = [p.stem for p in paths]

    if args.diff:
        rc = render_diff(listings[0], listings[1])
        if rc == 0:
            _print_match(names, full=is_hash)
        return rc

    groups = list(diff_three(listings))
    if not groups:
        _print_match(names, full=is_hash)
        return 0

    _print_groups(groups, paths, strip_suffix=True)
    return 1


# ---------------------------------------------------------------------------
# Command-line interface
# ---------------------------------------------------------------------------
def _validate_flag_combos(args: argparse.Namespace) -> None:
    """Reject flag combinations that would silently change meaning."""
    if args.molist and (args.diff or args.mocompare):
        sys.exit(fail("--molist cannot be combined with --diff or --mocompare"))


def _exclude_matcher(args: argparse.Namespace) -> "PathSpec | None":
    """The `-e` patterns as one gitignore matcher, or None when there are none."""
    return exclude_spec(args.exclude)


def _existing(raw: str) -> Path:
    """The resolved path of a local CLI target; one that is not there ends the run."""
    path = Path(raw).resolve()
    if not path.exists():
        sys.exit(fail(not_found_message(raw)))
    return path


def _check_targets(raw_paths: Sequence[str], args: argparse.Namespace) -> list[Path | str]:
    """
    Each target as its resolved local path or its canonical gs:// URL, once all
    that can be told without reading one has been checked. Listing a bucket or
    walking a tree can take minutes, so a mistake the arguments give away ends
    the run before either.

    What only a listing tells - whether a URL names a folder or a single object
    - is left to the caller.
    """
    targets: list[Path | str] = []
    for raw in raw_paths:
        if not is_gcs_url(raw):
            targets.append(_existing(raw))
            continue
        try:
            targets.append(canonical_url(raw))
        except GcsError as exc:
            sys.exit(fail(str(exc)))
    if len(set(targets)) != len(targets):
        sys.exit(fail("all paths must be different"))

    kinds = {"file" if t.is_file() else "dir" if t.is_dir() else "other" for t in targets if isinstance(t, Path)}
    if args.molist and kinds - {"dir"}:
        sys.exit(fail("--molist requires directory paths"))
    if len(kinds) > 1 or "other" in kinds:
        sys.exit(fail("all paths must be of the same type: all files or all directories"))
    # Files are compared by hash, folders with -f.
    if args.full or kinds == {"file"}:
        _require_gcs_crc32c(targets, args.algorithm)
    return targets


def _list_urls(targets: Sequence[Path | str]) -> list[Target]:
    """
    The targets with each gs:// URL listed: the first step that can take long,
    so the last before comparing.
    """
    listed: list[Target] = []
    for target in targets:
        if isinstance(target, Path):
            listed.append(target)
            continue
        try:
            bucket = list_gcs(target)
        except GcsError as exc:
            sys.exit(fail(str(exc)))
        if bucket.folders_unread:
            # Its objects were listed, so every file is compared: the run goes on.
            log_warning(
                f"  ⚠️  the folders of '{bucket.url}' could not be listed, so its empty folders "
                f"are not compared: {bucket.folders_unread}"
            )
        listed.append(bucket)
    return listed


def _molist_single(target: Target, args: argparse.Namespace) -> int:
    """Save a listing for the single-path --molist form."""
    is_dir = (not target.is_file) if isinstance(target, GcsTarget) else target.is_dir()
    if not is_dir:
        sys.exit(fail("--molist requires directory paths"))
    if args.full:
        _require_gcs_crc32c([target], args.algorithm)
    _dirs, equivalent, listing = _read_target(target, args, _exclude_matcher(args))
    if _refuse_equivalent_names([(target.name, equivalent)], "No listings saved"):
        return 2
    lst, ident, conflict = listing(None)
    return cmd_save([target], [lst], [ident], [conflict], args)


def _dispatch_mocompare(raw_paths: Sequence[str], args: argparse.Namespace) -> int:
    """Validate TSV paths and delegate to cmd_mocompare."""
    if any(is_gcs_url(raw) for raw in raw_paths):
        sys.exit(fail("--mocompare expects local molist TSV files"))
    local_paths = [_existing(raw) for raw in raw_paths]
    for path in local_paths:
        if not path.is_file():
            sys.exit(fail(f"'{path}' is not a file: --mocompare expects molist TSV paths"))
    return cmd_mocompare(local_paths, args)


def _validate_path_count(raw_paths: Sequence[str], *, molist: bool, diff: bool) -> None:
    """Exit cleanly when the number of CLI paths doesn't fit the invocation mode."""
    if len(raw_paths) == 1:
        if not molist:
            sys.exit(fail("at least two paths are required for a comparison: --molist saves a listing from one"))
    elif len(raw_paths) < _MIN_PATHS:
        sys.exit(fail("provide at least two paths to compare, or one with --molist"))
    elif diff and len(raw_paths) != _TWO_WAY:
        sys.exit(fail("--diff only supports a 2-way comparison"))


def _run(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        description="Multi-way comparison tool for files and directories",
    )

    p.add_argument("paths", nargs="*", metavar="path", help="two or more files or directories to compare")
    p.add_argument(
        "-i",
        "--ignore",
        action="store_true",
        help="ignore folder structure (compare flat list of file names and sizes)",
    )
    add_exclude_arguments(p)
    p.add_argument("-f", "--full", action="store_true", help="full directory comparison: hash every file (slower)")
    p.add_argument(
        "-a",
        "--algorithm",
        default=None,
        metavar="[xxh64|xxh128|blake3|crc32c]",
        help="hash algorithm (default: xxh64, or crc32c for GCS)",
    )
    p.add_argument("-X", "--appledouble", action="store_true", help="include AppleDouble (._*) files")
    p.add_argument("--diff", action="store_true", help="classic diff-style output (2-way comparison only)")
    p.add_argument(
        "--molist",
        action="store_true",
        help="save listing TSV(s) to the current directory (sizes, or hashes with -f)",
    )
    p.add_argument("--mocompare", action="store_true", help="compare two or more molist TSV files saved by --molist")
    p.add_argument("--version", action="version", version=__version__)

    raw_argv = list(argv if argv is not None else sys.argv[1:])

    if not raw_argv:
        p.print_help()
        return 1

    args = p.parse_args(raw_argv)
    if args.algorithm is not None:
        args.algorithm = normalise_algorithm(args.algorithm)

    _validate_flag_combos(args)

    # `triplecheck --molist` with no paths → default to cwd.
    if args.molist and not args.paths:
        args.paths = [str(Path.cwd())]

    raw_paths = args.paths
    _validate_path_count(raw_paths, molist=args.molist, diff=args.diff)

    if args.mocompare:
        return _dispatch_mocompare(raw_paths, args)

    if args.algorithm is None:
        args.algorithm = "crc32c" if any(is_gcs_url(raw) for raw in raw_paths) else "xxh64"

    # In order of cost: what the arguments and the local paths tell, then the
    # bucket listings, then (in the commands) the trees and the hashing.
    resolved = _list_urls(_check_targets(raw_paths, args))

    if len(resolved) == 1:
        return _molist_single(resolved[0], args)

    # What only its listing tells of a URL: a folder, or a single object.
    are_files = [t.is_file if isinstance(t, GcsTarget) else t.is_file() for t in resolved]
    are_dirs = [(not t.is_file) if isinstance(t, GcsTarget) else t.is_dir() for t in resolved]

    if args.molist and not all(are_dirs):
        sys.exit(fail("--molist requires directory paths"))

    if all(are_files):
        return cmd_compare_files(resolved, args.algorithm)

    if all(are_dirs):
        return cmd_compare_dirs(resolved, args)

    sys.exit(fail("all paths must be of the same type: all files or all directories"))


def main(argv: list[str] | None = None) -> int:
    """
    Run the CLI, printing a PyPI upgrade hint on the way out. Ctrl+C and SIGTERM
    end it with one word; a reader that stops early (`triplecheck a b | head`)
    ends it without one.

    start_up() comes first, as in every CLI of the suite: on Linux a file name
    is bytes, so it has names decode as UTF-8 whatever the locale says, and a
    name that is not text at all print escaped rather than end the run.
    """
    start_up()
    install_signal_handlers()
    with quiet_broken_pipe():
        try:
            return run_with_update_check("triplecheck", __version__, lambda: _run(argv))
        except KeyboardInterrupt as exc:
            return interrupted(exc)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
