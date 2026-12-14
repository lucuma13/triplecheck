"""Test suite for triplecheck."""

import argparse
import contextlib
import errno
import os
import random
import re
import shutil
import string
import subprocess
import sys
import unicodedata
from collections import Counter
from pathlib import Path
from types import SimpleNamespace
from typing import ClassVar
from unittest import mock

import blake3
import fastcrc
import pytest
from mhl_suite.cli.toolkit import SignalExit, Signalled

from triplecheck import triplecheck

# ---------------------------------------------------------------------------
# Low-level helper (also importable from tests via conftest)
# ---------------------------------------------------------------------------


def make_file(path: Path, content: bytes = b"hello world") -> Path:
    path.write_bytes(content)
    return path


def hash_one(path: Path, algo: str) -> str:
    """Digest of a single file via the mhl-suite-backed hashing engine."""
    return triplecheck._hash_all([str(path)], [path.stat().st_size], algo)[0]


# ---------------------------------------------------------------------------
# Simple file fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def file_a(tmp_path):
    return make_file(tmp_path / "file_a.txt", b"identical content")


@pytest.fixture
def file_b_identical(tmp_path):
    return make_file(tmp_path / "file_b.txt", b"identical content")


@pytest.fixture
def file_b_different(tmp_path):
    return make_file(tmp_path / "file_b.txt", b"different content")


# ---------------------------------------------------------------------------
# Two-way directory fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def identical_dirs(tmp_path):
    """Two directories with exactly the same files and sizes."""
    src = tmp_path / "src"
    dest = tmp_path / "dest"
    for d in (src, dest):
        d.mkdir()
        make_file(d / "alpha.txt", b"aaa")
        make_file(d / "beta.txt", b"bbb")
        (d / "sub").mkdir()
        make_file(d / "sub" / "gamma.txt", b"ccc")
    return src, dest


@pytest.fixture
def different_dirs(tmp_path):
    """Two directories where one file has different content (and size)."""
    src = tmp_path / "src"
    dest = tmp_path / "dest"
    for d in (src, dest):
        d.mkdir()
        make_file(d / "alpha.txt", b"aaa")
    make_file(dest / "alpha.txt", b"AAAA")
    return src, dest


@pytest.fixture
def dirs_extra_empty_dir(tmp_path):
    """Identical files, but dest has an extra empty subdirectory."""
    src = tmp_path / "src"
    dest = tmp_path / "dest"
    for d in (src, dest):
        d.mkdir()
        make_file(d / "alpha.txt", b"aaa")
    (dest / "empty_subdir").mkdir()
    return src, dest


@pytest.fixture
def dirs_same_files_different_structure(tmp_path):
    """Same filenames and content, but organised into different subdirectories."""
    src = tmp_path / "src"
    dest = tmp_path / "dest"
    src.mkdir()
    dest.mkdir()
    (src / "2024").mkdir()
    make_file(src / "2024" / "photo.jpg", b"img")
    make_file(src / "2024" / "doc.pdf", b"pdf")
    (dest / "archive").mkdir()
    make_file(dest / "archive" / "photo.jpg", b"img")
    make_file(dest / "archive" / "doc.pdf", b"pdf")
    return src, dest


@pytest.fixture
def dirs_with_identical_dupes(tmp_path):
    """
    Same files in different subdirs, plus the same filename duplicated within
    one tree with identical content - should still report a match under -i.
    """
    src = tmp_path / "src"
    dest = tmp_path / "dest"
    src.mkdir()
    dest.mkdir()
    (src / "a").mkdir()
    (src / "b").mkdir()
    make_file(src / "a" / "photo.jpg", b"img")
    make_file(src / "b" / "photo.jpg", b"img")
    make_file(dest / "photo.jpg", b"img")
    return src, dest


@pytest.fixture
def dirs_with_conflicting_dupes(tmp_path):
    """
    Same filenames in different subdirs within src, but different sizes -
    conflicting duplicates, should exit 2 under -i.
    """
    src = tmp_path / "src"
    dest = tmp_path / "dest"
    src.mkdir()
    dest.mkdir()
    (src / "a").mkdir()
    (src / "b").mkdir()
    make_file(src / "a" / "photo.jpg", b"img_v1")
    make_file(src / "b" / "photo.jpg", b"img_version2")
    make_file(dest / "photo.jpg", b"img_v1")
    return src, dest


@pytest.fixture
def dirs_with_appledouble(tmp_path):
    """Identical dirs, but dest has extra AppleDouble (._*) files."""
    src = tmp_path / "src"
    dest = tmp_path / "dest"
    for d in (src, dest):
        d.mkdir()
        make_file(d / "alpha.txt", b"aaa")
    make_file(dest / "._alpha.txt", b"mac metadata")
    return src, dest


# ---------------------------------------------------------------------------
# Three-way directory fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def identical_dirs_three(tmp_path):
    """Three directories that are fully identical."""
    src = tmp_path / "src"
    dest1 = tmp_path / "dest1"
    dest2 = tmp_path / "dest2"
    for d in (src, dest1, dest2):
        d.mkdir()
        make_file(d / "alpha.txt", b"aaa")
        make_file(d / "beta.txt", b"bbb")
        (d / "sub").mkdir()
        make_file(d / "sub" / "gamma.txt", b"ccc")
    return src, dest1, dest2


@pytest.fixture
def dirs_one_differs(tmp_path):
    """Three directories: dest2 has a file with different content."""
    src = tmp_path / "src"
    dest1 = tmp_path / "dest1"
    dest2 = tmp_path / "dest2"
    for d in (src, dest1, dest2):
        d.mkdir()
        make_file(d / "alpha.txt", b"aaa")
        make_file(d / "beta.txt", b"bbb")
    make_file(dest2 / "alpha.txt", b"AAAA")
    return src, dest1, dest2


@pytest.fixture
def dirs_all_differ(tmp_path):
    """Three directories each with a uniquely-sized version of alpha.txt."""
    src = tmp_path / "src"
    dest1 = tmp_path / "dest1"
    dest2 = tmp_path / "dest2"
    src.mkdir()
    dest1.mkdir()
    dest2.mkdir()
    make_file(src / "alpha.txt", b"aaa")
    make_file(dest1 / "alpha.txt", b"bbbb")
    make_file(dest2 / "alpha.txt", b"ccccc")
    return src, dest1, dest2


@pytest.fixture
def dirs_missing_file_in_one(tmp_path):
    """Three directories: dest2 is missing a file present in src and dest1."""
    src = tmp_path / "src"
    dest1 = tmp_path / "dest1"
    dest2 = tmp_path / "dest2"
    for d in (src, dest1, dest2):
        d.mkdir()
        make_file(d / "common.txt", b"shared")
    make_file(src / "extra.txt", b"only in src and dest1")
    make_file(dest1 / "extra.txt", b"only in src and dest1")
    return src, dest1, dest2


@pytest.fixture
def dirs_three_extra_empty_dir(tmp_path):
    """Three identical-file dirs, but dest2 has an extra empty subdirectory."""
    src = tmp_path / "src"
    dest1 = tmp_path / "dest1"
    dest2 = tmp_path / "dest2"
    for d in (src, dest1, dest2):
        d.mkdir()
        make_file(d / "alpha.txt", b"aaa")
    (dest2 / "empty_subdir").mkdir()
    return src, dest1, dest2


@pytest.fixture
def dirs_three_appledouble(tmp_path):
    """Three identical dirs, but dest2 has extra AppleDouble files."""
    src = tmp_path / "src"
    dest1 = tmp_path / "dest1"
    dest2 = tmp_path / "dest2"
    for d in (src, dest1, dest2):
        d.mkdir()
        make_file(d / "alpha.txt", b"aaa")
    make_file(dest2 / "._alpha.txt", b"mac metadata")
    return src, dest1, dest2


@pytest.fixture
def dirs_three_conflicting_dupes(tmp_path):
    """
    Three-way -i comparison where src has conflicting duplicates.
    Should exit 2.
    """
    src = tmp_path / "src"
    dest1 = tmp_path / "dest1"
    dest2 = tmp_path / "dest2"
    src.mkdir()
    dest1.mkdir()
    dest2.mkdir()
    (src / "a").mkdir()
    (src / "b").mkdir()
    make_file(src / "a" / "photo.jpg", b"img_v1")
    make_file(src / "b" / "photo.jpg", b"img_version2")
    make_file(dest1 / "photo.jpg", b"img_v1")
    make_file(dest2 / "photo.jpg", b"img_v1")
    return src, dest1, dest2


# ---------------------------------------------------------------------------
# Utility fixture: temporary working-directory change
# ---------------------------------------------------------------------------


@pytest.fixture
def chdir(tmp_path):
    """
    Change into a fresh temp subdirectory for the test, then restore the
    original cwd.  Ensures --molist tests don't interfere with each other even
    when a test fails mid-way.
    """
    original = Path.cwd()
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    os.chdir(cwd)
    yield cwd
    os.chdir(original)


# ---------------------------------------------------------------------------
# Helper
# ---------------------------------------------------------------------------


def run(*args) -> int:
    """Call triplecheck.main() with the given arguments and return its exit code."""
    return triplecheck.main(list(args))


# ---------------------------------------------------------------------------
# Unit tests for internal helpers
# ---------------------------------------------------------------------------


class TestDiffThree:
    """Direct tests of the diff_three() merge-diff kernel."""

    def test_empty_listings_yield_nothing(self):
        assert list(triplecheck.diff_three([[], []])) == []
        assert list(triplecheck.diff_three([[], [], []])) == []

    def test_identical_two_way_yields_nothing(self):
        listing = [(100, "a.txt"), (200, "b.txt")]
        assert list(triplecheck.diff_three([listing, listing])) == []

    def test_identical_three_way_yields_nothing(self):
        listing = [(100, "a.txt"), (200, "b.txt")]
        assert list(triplecheck.diff_three([listing, listing, listing])) == []

    def test_file_missing_from_second(self):
        a = [(1, "only_in_a.txt"), (2, "shared.txt")]
        b = [(2, "shared.txt")]
        groups = list(triplecheck.diff_three([a, b]))
        assert len(groups) == 1
        group = groups[0]
        assert group[0] == (1, "only_in_a.txt")
        assert group[1] is None

    def test_file_missing_from_third(self):
        shared = [(1, "file.txt")]
        empty = []
        groups = list(triplecheck.diff_three([shared, shared, empty]))
        assert len(groups) == 1
        group = groups[0]
        assert group[0] is not None
        assert group[1] is not None
        assert group[2] is None

    def test_value_mismatch_reported(self):
        a = [("hash_a", "file.txt")]
        b = [("hash_b", "file.txt")]
        groups = list(triplecheck.diff_three([a, b]))
        assert len(groups) == 1

    def test_value_mismatch_not_reported_when_equal(self):
        a = [("hash_x", "file.txt")]
        assert list(triplecheck.diff_three([a, a])) == []

    def test_three_way_one_differs(self):
        good = [("hash_ok", "file.txt")]
        bad = [("hash_no", "file.txt")]
        groups = list(triplecheck.diff_three([good, good, bad]))
        assert len(groups) == 1

    def test_multiple_differing_files(self):
        a = [(1, "a.txt"), (2, "b.txt"), (3, "c.txt")]
        b = [(1, "a.txt"), (9, "b.txt"), (3, "c.txt")]
        groups = list(triplecheck.diff_three([a, b]))
        assert len(groups) == 1
        entry = groups[0][0]
        assert entry is not None
        assert entry[1] == "b.txt"


# ---------------------------------------------------------------------------
# Unit tests for diff_sorted() - the two-way merge kernel used by --diff
# ---------------------------------------------------------------------------


class TestDiffSorted:
    """Direct tests of the diff_sorted() two-pointer merge kernel."""

    def test_identical_listings_yield_nothing(self):
        listing = [(100, "a.txt"), (200, "b.txt")]
        assert list(triplecheck.diff_sorted(listing, listing)) == []

    def test_empty_listings_yield_nothing(self):
        assert list(triplecheck.diff_sorted([], [])) == []

    def test_file_only_in_a_yields_left_sigil(self):
        a = [(1, "only.txt")]
        result = list(triplecheck.diff_sorted(a, []))
        assert result == [("<", (1, "only.txt"))]

    def test_file_only_in_b_yields_right_sigil(self):
        b = [(1, "only.txt")]
        result = list(triplecheck.diff_sorted([], b))
        assert result == [(">", (1, "only.txt"))]

    def test_value_mismatch_yields_both_sigils(self):
        a = [(10, "file.txt")]
        b = [(99, "file.txt")]
        result = list(triplecheck.diff_sorted(a, b))
        assert ("<", (10, "file.txt")) in result
        assert (">", (99, "file.txt")) in result

    def test_value_match_yields_nothing(self):
        a = [(42, "file.txt")]
        assert list(triplecheck.diff_sorted(a, a)) == []

    def test_ordering_preserved(self):
        """Items yielded in sorted path order regardless of value differences."""
        a = [(1, "a.txt"), (2, "b.txt"), (3, "c.txt")]
        b = [(1, "a.txt"), (9, "b.txt"), (3, "c.txt")]
        result = list(triplecheck.diff_sorted(a, b))
        paths = [tup[1] for _, tup in result]
        assert paths == sorted(paths)
        assert all(p == "b.txt" for p in paths)

    def test_extra_files_at_end_of_a(self):
        a = [(1, "a.txt"), (2, "z.txt")]
        b = [(1, "a.txt")]
        result = list(triplecheck.diff_sorted(a, b))
        assert result == [("<", (2, "z.txt"))]

    def test_extra_files_at_end_of_b(self):
        a = [(1, "a.txt")]
        b = [(1, "a.txt"), (2, "z.txt")]
        result = list(triplecheck.diff_sorted(a, b))
        assert result == [(">", (2, "z.txt"))]

    def test_completely_disjoint_listings(self):
        a = [(1, "aaa.txt"), (2, "bbb.txt")]
        b = [(3, "ccc.txt"), (4, "ddd.txt")]
        result = list(triplecheck.diff_sorted(a, b))
        sigils = [s for s, _ in result]
        assert sigils.count("<") == 2
        assert sigils.count(">") == 2


class TestRenderRow:
    """Unit tests for render_row() and _column_headers()."""

    def test_two_way_row_is_single_line(self, monkeypatch):
        monkeypatch.setattr(triplecheck, "supports_color", lambda stream: False)
        group = [("x", "file.txt"), None]
        output = triplecheck.render_row(group, [3, 4])
        assert "\n" not in output
        assert output == " ∃    ∄    file.txt"

    def test_three_way_row_is_single_line(self, monkeypatch):
        monkeypatch.setattr(triplecheck, "supports_color", lambda stream: False)
        group = [("x", "file.txt"), ("x", "file.txt"), None]
        output = triplecheck.render_row(group, [5, 5, 5])
        assert "\n" not in output
        assert output == "  =      =      ∄    file.txt"

    def test_path_in_output(self):
        group = [("x", "photos/img.jpg"), None]
        output = triplecheck.render_row(group, [1, 1])
        assert "photos/img.jpg" in output

    def test_missing_symbol_in_output(self):
        group = [("x", "file.txt"), None]
        output = triplecheck.render_row(group, [1, 1])
        assert "∄" in output

    def test_match_symbol_in_output(self):
        entry = ("hash", "file.txt")
        group = [entry, entry]
        output = triplecheck.render_row(group, [1, 1])
        assert "=" in output

    def test_headers_strip_common_path_prefix_and_suffix(self):
        paths = [
            Path("/Volumes/PRJ_MST01/20260101/A001"),
            Path("/Volumes/PRJ_BAK01/20260101/A001"),
            Path("/Volumes/PRJ_BAK02/20260101/A001"),
        ]
        assert triplecheck._column_headers(paths) == (["MST01", "BAK01", "BAK02"], False)

    def test_headers_strip_common_underscore_suffix_too(self):
        paths = [
            Path("/Volumes/PRJ_2026_MST01_LGG"),
            Path("/Volumes/PRJ_2026_BAK01_LGG"),
            Path("/Volumes/PRJ_2026_BAK02_LGG"),
        ]
        assert triplecheck._column_headers(paths) == (["MST01", "BAK01", "BAK02"], False)

    def test_headers_different_folders_same_parent(self):
        paths = [Path("/Volumes/SCRATCH/copyA"), Path("/Volumes/SCRATCH/copyB")]
        assert triplecheck._column_headers(paths) == (["copyA", "copyB"], False)

    def test_headers_same_folder_different_parent_same_volume(self):
        paths = [Path("/Volumes/SCRATCH/offload_1/A001"), Path("/Volumes/SCRATCH/offload_2/A001")]
        assert triplecheck._column_headers(paths) == (["1", "2"], False)

    def test_headers_mocompare_strips_tsv_and_molist_prefix(self):
        paths = [Path("/work/molist_PRJ_MST01.tsv"), Path("/work/molist_PRJ_BAK01.tsv")]
        assert triplecheck._column_headers(paths, strip_suffix=True) == (["MST01", "BAK01"], False)

    def test_headers_exact_ten_chars_allowed(self):
        paths = [Path("/work/1234567890"), Path("/work/abcdefghij")]
        assert triplecheck._column_headers(paths) == (["1234567890", "abcdefghij"], False)

    def test_headers_strip_common_space_blocks(self):
        paths = [
            Path("/Volumes/Project 2026 MST01 Backup"),
            Path("/Volumes/Project 2026 BAK01 Backup"),
            Path("/Volumes/Project 2026 BAK02 Backup"),
        ]
        assert triplecheck._column_headers(paths) == (["MST01", "BAK01", "BAK02"], False)

    def test_headers_preserve_remaining_spaces_and_underscores(self):
        paths = [Path("/Volumes/Project 01 Card A"), Path("/Volumes/Project 02 Card B")]
        assert triplecheck._column_headers(paths) == (["01 Card A", "02 Card B"], False)

    def test_headers_over_ten_chars_fall_back_to_numbers(self):
        paths = [Path("/Volumes/AlphaDriveOne"), Path("/Volumes/BetaDriveTwo"), Path("/Volumes/GammaDriveThree")]
        assert triplecheck._column_headers(paths) == (["1", "2", "3"], True)

    def test_headers_nested_short_paths_preserved(self):
        paths = [Path("/a/b"), Path("/a/b/c")]
        assert triplecheck._column_headers(paths) == (["b", "b/c"], False)

    def test_headers_normalise_nfc_before_stripping_suffix(self):
        paths = [Path("/Volumes/MST01/ros\u00e9"), Path("/Volumes/BAK01/rose\u0301")]
        assert triplecheck._column_headers(paths) == (["MST01", "BAK01"], False)


class TestNormaliseAlgorithm:
    def test_xxh64_aliases(self):
        for alias in ("xxh64", "xxhash64", "xxhash64be", "XXH64"):
            assert triplecheck.normalise_algorithm(alias) == "xxh64"

    def test_xxh128_aliases(self):
        for alias in ("xxh128", "xxhash128", "XXH128"):
            assert triplecheck.normalise_algorithm(alias) == "xxh128"

    def test_unknown_algorithm_exits(self):
        with pytest.raises(SystemExit):
            triplecheck.normalise_algorithm("md5")


# ---------------------------------------------------------------------------
# File comparison tests (two-way and three-way)
# ---------------------------------------------------------------------------


class TestFileComparison:
    def test_identical_files_match(self, file_a, file_b_identical):
        assert run(str(file_a), str(file_b_identical)) == 0

    def test_identical_files_match_xxh128(self, file_a, file_b_identical):
        assert run("-a", "xxh128", str(file_a), str(file_b_identical)) == 0

    def test_identical_files_match_full_flag_accepted(self, file_a, file_b_identical):
        # -f has no effect on file-vs-file comparison
        assert run("-f", str(file_a), str(file_b_identical)) == 0

    def test_different_files_mismatch(self, file_a, file_b_different):
        assert run(str(file_a), str(file_b_different)) == 1

    def test_different_files_mismatch_xxh128(self, file_a, file_b_different):
        assert run("-a", "xxh128", str(file_a), str(file_b_different)) == 1

    def test_different_files_mismatch_full_flag_accepted(self, file_a, file_b_different):
        assert run("-f", str(file_a), str(file_b_different)) == 1

    def test_different_files_mismatch_full_flag_accepted_xxh128(self, file_a, file_b_different):
        assert run("-f", "-a", "xxh128", str(file_a), str(file_b_different)) == 1

    def test_identical_files_match_full_flag_accepted_xxh128(self, file_a, file_b_identical):
        assert run("-f", "-a", "xxh128", str(file_a), str(file_b_identical)) == 0

    # --- three-way file comparison ---

    def test_three_way_all_identical_match(self, tmp_path):
        f1 = make_file(tmp_path / "f1.txt", b"same")
        f2 = make_file(tmp_path / "f2.txt", b"same")
        f3 = make_file(tmp_path / "f3.txt", b"same")
        assert run(str(f1), str(f2), str(f3)) == 0

    def test_three_way_all_differ_mismatch(self, tmp_path):
        f1 = make_file(tmp_path / "f1.txt", b"aaa")
        f2 = make_file(tmp_path / "f2.txt", b"bbb")
        f3 = make_file(tmp_path / "f3.txt", b"ccc")
        assert run(str(f1), str(f2), str(f3)) == 1

    def test_three_way_one_differs_mismatch(self, tmp_path):
        f1 = make_file(tmp_path / "f1.txt", b"same")
        f2 = make_file(tmp_path / "f2.txt", b"same")
        f3 = make_file(tmp_path / "f3.txt", b"different content")
        assert run(str(f1), str(f2), str(f3)) == 1

    def test_three_way_match_prints_success(self, tmp_path, capsys):
        f1 = make_file(tmp_path / "f1.txt", b"same")
        f2 = make_file(tmp_path / "f2.txt", b"same")
        f3 = make_file(tmp_path / "f3.txt", b"same")
        run(str(f1), str(f2), str(f3))
        assert "match" in capsys.readouterr().out.lower()

    def test_three_way_mismatch_uses_column_output(self, tmp_path, capsys):
        """On mismatch, column headers and ≠ symbols are printed, consistent with dir output."""
        f1 = make_file(tmp_path / "f1.txt", b"aaa")
        f2 = make_file(tmp_path / "f2.txt", b"bbb")
        f3 = make_file(tmp_path / "f3.txt", b"ccc")
        run(str(f1), str(f2), str(f3))
        out = capsys.readouterr().out
        assert "f1.txt" in out
        assert "f2.txt" in out
        assert "f3.txt" in out
        assert out.count("≠") == 3

    def test_three_way_two_match_one_differs_triad(self, tmp_path, capsys):
        """When two files match and one differs, = and ≠ symbols appear."""
        f1 = make_file(tmp_path / "f1.txt", b"same")
        f2 = make_file(tmp_path / "f2.txt", b"same")
        f3 = make_file(tmp_path / "f3.txt", b"different content")
        run(str(f1), str(f2), str(f3))
        out = capsys.readouterr().out
        assert "=" in out
        assert "≠" in out

    def test_three_way_xxh128(self, tmp_path):
        f1 = make_file(tmp_path / "f1.txt", b"same")
        f2 = make_file(tmp_path / "f2.txt", b"same")
        f3 = make_file(tmp_path / "f3.txt", b"same")
        assert run("-a", "xxh128", str(f1), str(f2), str(f3)) == 0


# ---------------------------------------------------------------------------
# Directory comparison - metadata mode (default), two-way
# ---------------------------------------------------------------------------


class TestDirMetadataTwoWay:
    def test_identical_dirs_match(self, identical_dirs):
        src, dest = identical_dirs
        assert run(str(src), str(dest)) == 0

    def test_different_dirs_mismatch(self, different_dirs):
        src, dest = different_dirs
        assert run(str(src), str(dest)) == 1

    def test_extra_empty_dir_mismatch(self, dirs_extra_empty_dir):
        src, dest = dirs_extra_empty_dir
        assert run(str(src), str(dest)) == 1

    def test_extra_empty_dir_ignored_with_i(self, dirs_extra_empty_dir):
        src, dest = dirs_extra_empty_dir
        assert run("-i", str(src), str(dest)) == 0

    def test_different_structure_match_with_i(self, dirs_same_files_different_structure):
        src, dest = dirs_same_files_different_structure
        assert run("-i", str(src), str(dest)) == 0

    def test_identical_dupes_match_with_i(self, dirs_with_identical_dupes):
        src, dest = dirs_with_identical_dupes
        assert run("-i", str(src), str(dest)) == 0

    def test_conflicting_dupes_exit_2_with_i(self, dirs_with_conflicting_dupes):
        src, dest = dirs_with_conflicting_dupes
        assert run("-i", str(src), str(dest)) == 2

    def test_appledouble_ignored_by_default(self, dirs_with_appledouble):
        src, dest = dirs_with_appledouble
        assert run(str(src), str(dest)) == 0

    def test_appledouble_detected_with_X(self, dirs_with_appledouble):
        src, dest = dirs_with_appledouble
        assert run("-X", str(src), str(dest)) == 1


# ---------------------------------------------------------------------------
# Directory comparison - full mode (-f), two-way
# ---------------------------------------------------------------------------


class TestDirFullTwoWay:
    def test_identical_dirs_match(self, identical_dirs):
        src, dest = identical_dirs
        assert run("-f", str(src), str(dest)) == 0

    def test_different_dirs_mismatch(self, different_dirs):
        src, dest = different_dirs
        assert run("-f", str(src), str(dest)) == 1

    def test_extra_empty_dir_mismatch(self, dirs_extra_empty_dir):
        src, dest = dirs_extra_empty_dir
        assert run("-f", str(src), str(dest)) == 1

    def test_extra_empty_dir_ignored_with_i(self, dirs_extra_empty_dir):
        src, dest = dirs_extra_empty_dir
        assert run("-f", "-i", str(src), str(dest)) == 0

    def test_different_structure_match_with_i(self, dirs_same_files_different_structure):
        src, dest = dirs_same_files_different_structure
        assert run("-f", "-i", str(src), str(dest)) == 0

    def test_identical_dupes_match_with_i(self, dirs_with_identical_dupes):
        src, dest = dirs_with_identical_dupes
        assert run("-f", "-i", str(src), str(dest)) == 0

    def test_conflicting_dupes_exit_2_with_i(self, dirs_with_conflicting_dupes):
        src, dest = dirs_with_conflicting_dupes
        assert run("-f", "-i", str(src), str(dest)) == 2

    def test_appledouble_ignored_by_default(self, dirs_with_appledouble):
        src, dest = dirs_with_appledouble
        assert run("-f", str(src), str(dest)) == 0

    def test_appledouble_detected_with_X(self, dirs_with_appledouble):
        src, dest = dirs_with_appledouble
        assert run("-f", "-X", str(src), str(dest)) == 1

    def test_same_size_different_content_detected(self, tmp_path):
        """Metadata mode misses same-size differing files; -f must catch them."""
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        make_file(src / "file.txt", b"aaaa")
        make_file(dest / "file.txt", b"bbbb")  # same size, different content
        assert run(str(src), str(dest)) == 0  # metadata mode correctly misses it
        assert run("-f", str(src), str(dest)) == 1  # full mode correctly catches it


# ---------------------------------------------------------------------------
# Directory comparison - metadata mode, three-way
# ---------------------------------------------------------------------------


class TestDirMetadataThreeWay:
    def test_identical_dirs_match(self, identical_dirs_three):
        src, dest1, dest2 = identical_dirs_three
        assert run(str(src), str(dest1), str(dest2)) == 0

    def test_one_dir_differs(self, dirs_one_differs):
        src, dest1, dest2 = dirs_one_differs
        assert run(str(src), str(dest1), str(dest2)) == 1

    def test_all_dirs_differ(self, dirs_all_differ):
        src, dest1, dest2 = dirs_all_differ
        assert run(str(src), str(dest1), str(dest2)) == 1

    def test_missing_file_in_one_dir(self, dirs_missing_file_in_one):
        src, dest1, dest2 = dirs_missing_file_in_one
        assert run(str(src), str(dest1), str(dest2)) == 1

    def test_extra_empty_dir_in_third_mismatch(self, dirs_three_extra_empty_dir):
        src, dest1, dest2 = dirs_three_extra_empty_dir
        assert run(str(src), str(dest1), str(dest2)) == 1

    def test_extra_empty_dir_in_third_ignored_with_i(self, dirs_three_extra_empty_dir):
        src, dest1, dest2 = dirs_three_extra_empty_dir
        assert run("-i", str(src), str(dest1), str(dest2)) == 0

    def test_conflicting_dupes_exit_2_with_i(self, dirs_three_conflicting_dupes):
        src, dest1, dest2 = dirs_three_conflicting_dupes
        assert run("-i", str(src), str(dest1), str(dest2)) == 2

    def test_appledouble_ignored_by_default(self, dirs_three_appledouble):
        src, dest1, dest2 = dirs_three_appledouble
        assert run(str(src), str(dest1), str(dest2)) == 0

    def test_appledouble_detected_with_X(self, dirs_three_appledouble):
        src, dest1, dest2 = dirs_three_appledouble
        assert run("-X", str(src), str(dest1), str(dest2)) == 1

    def test_same_file_missing_from_all_three_is_match(self, tmp_path):
        """Empty directories should match each other."""
        src = tmp_path / "src"
        src.mkdir()
        dest1 = tmp_path / "dest1"
        dest1.mkdir()
        dest2 = tmp_path / "dest2"
        dest2.mkdir()
        assert run(str(src), str(dest1), str(dest2)) == 0


# ---------------------------------------------------------------------------
# Directory comparison - full mode (-f), three-way
# ---------------------------------------------------------------------------


class TestDirFullThreeWay:
    def test_identical_dirs_match(self, identical_dirs_three):
        src, dest1, dest2 = identical_dirs_three
        assert run("-f", str(src), str(dest1), str(dest2)) == 0

    def test_one_dir_differs(self, dirs_one_differs):
        src, dest1, dest2 = dirs_one_differs
        assert run("-f", str(src), str(dest1), str(dest2)) == 1

    def test_missing_file_in_one_dir(self, dirs_missing_file_in_one):
        src, dest1, dest2 = dirs_missing_file_in_one
        assert run("-f", str(src), str(dest1), str(dest2)) == 1

    def test_same_size_different_content_detected(self, tmp_path):
        """Three-way: -f must detect content changes that same-size metadata misses."""
        src = tmp_path / "src"
        src.mkdir()
        dest1 = tmp_path / "dest1"
        dest1.mkdir()
        dest2 = tmp_path / "dest2"
        dest2.mkdir()
        make_file(src / "file.txt", b"aaaa")
        make_file(dest1 / "file.txt", b"aaaa")
        make_file(dest2 / "file.txt", b"bbbb")  # same size, different content
        assert run(str(src), str(dest1), str(dest2)) == 0  # metadata misses it
        assert run("-f", str(src), str(dest1), str(dest2)) == 1  # full catches it

    def test_conflicting_dupes_exit_2_with_i(self, dirs_three_conflicting_dupes):
        src, dest1, dest2 = dirs_three_conflicting_dupes
        assert run("-f", "-i", str(src), str(dest1), str(dest2)) == 2

    def test_appledouble_ignored_by_default(self, dirs_three_appledouble):
        src, dest1, dest2 = dirs_three_appledouble
        assert run("-f", str(src), str(dest1), str(dest2)) == 0

    def test_appledouble_detected_with_X(self, dirs_three_appledouble):
        src, dest1, dest2 = dirs_three_appledouble
        assert run("-f", "-X", str(src), str(dest1), str(dest2)) == 1


# ---------------------------------------------------------------------------
# Log (--molist) tests
# ---------------------------------------------------------------------------


class TestLog:
    def test_log_single_dir_creates_file(self, identical_dirs, chdir):
        src, _ = identical_dirs
        run("--molist", str(src))
        assert (chdir / f"molist_{src.name}.tsv").exists()

    def test_log_two_dirs_creates_two_files(self, identical_dirs, chdir):
        src, dest = identical_dirs
        run("--molist", str(src), str(dest))
        assert (chdir / f"molist_{src.name}.tsv").exists()
        assert (chdir / f"molist_{dest.name}.tsv").exists()

    def test_log_three_dirs_creates_three_files(self, identical_dirs_three, chdir):
        src, dest1, dest2 = identical_dirs_three
        run("--molist", str(src), str(dest1), str(dest2))
        assert (chdir / f"molist_{src.name}.tsv").exists()
        assert (chdir / f"molist_{dest1.name}.tsv").exists()
        assert (chdir / f"molist_{dest2.name}.tsv").exists()

    def test_log_tsv_has_header(self, identical_dirs, chdir):
        src, _ = identical_dirs
        run("--molist", str(src))
        content = (chdir / f"molist_{src.name}.tsv").read_text()
        assert "\t" in content.splitlines()[0]

    def test_log_metadata_mode_size_header(self, identical_dirs, chdir):
        src, _ = identical_dirs
        run("--molist", str(src))
        content = (chdir / f"molist_{src.name}.tsv").read_text()
        assert content.startswith("size\t")

    def test_log_full_mode_writes_hash_tsv(self, identical_dirs, chdir):
        """--molist -f saves a hash TSV whose digests match the files."""
        src, _ = identical_dirs
        rc = run("-f", "--molist", str(src))
        assert rc == 0
        content = (chdir / f"molist_{src.name}.tsv").read_text(encoding="utf-8")
        assert content.startswith("xxh64\tfilepath")
        assert f"{hash_one(src / 'alpha.txt', 'xxh64')}\talpha.txt" in content

    def test_log_ignore_mode_filename_header(self, identical_dirs, chdir):
        src, _ = identical_dirs
        run("-i", "--molist", str(src))
        content = (chdir / f"molist_{src.name}.tsv").read_text()
        assert content.startswith("size\tfilename")

    def test_log_same_basename_dirs_get_numeric_suffix(self, tmp_path, chdir):
        """Two roots with the same basename must not clobber each other's TSV."""
        a = tmp_path / "driveA" / "photos"
        b = tmp_path / "driveB" / "photos"
        a.mkdir(parents=True)
        b.mkdir(parents=True)
        make_file(a / "a.txt", b"aaa")
        make_file(b / "b.txt", b"bbbb")
        assert run("--molist", str(a), str(b)) == 0
        first = (chdir / "molist_photos.tsv").read_text(encoding="utf-8")
        second = (chdir / "molist_photos_2.tsv").read_text(encoding="utf-8")
        assert "a.txt" in first
        assert "b.txt" in second

    def test_log_three_same_basename_dirs(self, tmp_path, chdir):
        """Three same-named roots produce three distinct TSVs."""
        roots = []
        for drive in ("d1", "d2", "d3"):
            root = tmp_path / drive / "photos"
            root.mkdir(parents=True)
            make_file(root / f"{drive}.txt", b"x")
            roots.append(root)
        assert run("--molist", *map(str, roots)) == 0
        for name in ("molist_photos.tsv", "molist_photos_2.tsv", "molist_photos_3.tsv"):
            assert (chdir / name).exists()

    def test_log_conflicting_dupes_exit_2_and_nothing_saved(self, dirs_with_conflicting_dupes, chdir, capsys):
        """--molist -i with conflicting duplicates warns and refuses to save
        a listing that would silently omit files."""
        src, _ = dirs_with_conflicting_dupes
        assert run("-i", "--molist", str(src)) == 2
        assert not list(chdir.glob("*.tsv"))
        assert "⚠️" in capsys.readouterr().err

    def test_log_two_dirs_conflicting_dupes_exit_2_and_nothing_saved(self, dirs_with_conflicting_dupes, chdir):
        """Same refusal when saving listings for several paths at once."""
        src, dest = dirs_with_conflicting_dupes
        assert run("-i", "--molist", str(src), str(dest)) == 2
        assert not list(chdir.glob("*.tsv"))

    def test_log_identical_dupes_saved_with_warning(self, dirs_with_identical_dupes, chdir, capsys):
        """Identical duplicates are safe to flatten: warn but still save."""
        src, _ = dirs_with_identical_dupes
        assert run("-i", "--molist", str(src)) == 0
        assert (chdir / f"molist_{src.name}.tsv").exists()
        assert "👯" in capsys.readouterr().err

    def test_log_rejected_with_diff(self, identical_dirs):
        """--molist combined with --diff is a hard error."""
        src, dest = identical_dirs
        with pytest.raises(SystemExit) as exc:
            run("--molist", "--diff", str(src), str(dest))
        assert exc.value.code != 0

    def test_log_rejected_with_mocompare(self, identical_dirs):
        """--molist combined with --mocompare is a hard error."""
        src, dest = identical_dirs
        with pytest.raises(SystemExit) as exc:
            run("--molist", "--mocompare", str(src), str(dest))
        assert exc.value.code != 0

    def test_log_rejects_single_file_path(self, file_a, capsys):
        """--molist with a file path is a hard error, not a silent no-op."""
        with pytest.raises(SystemExit) as exc:
            run("--molist", str(file_a))
        assert exc.value.code == 2
        assert "Error: --molist requires directory paths" in capsys.readouterr().err

    def test_log_rejects_two_file_paths(self, file_a, file_b_identical, chdir, capsys):
        """--molist with file paths must not silently fall back to comparing."""
        with pytest.raises(SystemExit) as exc:
            run("--molist", str(file_a), str(file_b_identical))
        assert exc.value.code == 2
        assert "Error: --molist requires directory paths" in capsys.readouterr().err
        assert not list(chdir.glob("*.tsv"))

    def test_log_rejects_mixed_file_and_dir(self, tmp_path, file_a, chdir, capsys):
        """--molist with a mix of file and directory paths is rejected."""
        d = tmp_path / "dir"
        d.mkdir()
        with pytest.raises(SystemExit) as exc:
            run("--molist", str(file_a), str(d))
        assert exc.value.code == 2
        assert "Error: --molist requires directory paths" in capsys.readouterr().err
        assert not list(chdir.glob("*.tsv"))


# ---------------------------------------------------------------------------
# Diff (--diff) output mode tests
# ---------------------------------------------------------------------------


class TestDiffMode:
    """
    Tests for --diff: lookback-style < / > output for 2-way comparisons.
    """

    def test_diff_match_exits_zero(self, identical_dirs):
        src, dest = identical_dirs
        assert run("--diff", str(src), str(dest)) == 0

    def test_diff_mismatch_exits_one(self, different_dirs):
        src, dest = different_dirs
        assert run("--diff", str(src), str(dest)) == 1

    def test_diff_output_uses_arrows(self, different_dirs, capsys):
        src, dest = different_dirs
        run("--diff", str(src), str(dest))
        out = capsys.readouterr().out
        lines = [line for line in out.splitlines() if line.strip()]
        assert all(line.startswith(("<", ">")) for line in lines)

    def test_diff_missing_from_dest_shows_left_arrow(self, tmp_path, capsys):
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        make_file(src / "only_src.txt", b"data")
        make_file(src / "common.txt", b"same")
        make_file(dest / "common.txt", b"same")
        run("--diff", str(src), str(dest))
        out = capsys.readouterr().out
        assert any(line.startswith("<") and "only_src.txt" in line for line in out.splitlines())

    def test_diff_missing_from_src_shows_right_arrow(self, tmp_path, capsys):
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        make_file(dest / "only_dest.txt", b"data")
        make_file(src / "common.txt", b"same")
        make_file(dest / "common.txt", b"same")
        run("--diff", str(src), str(dest))
        out = capsys.readouterr().out
        assert any(line.startswith(">") and "only_dest.txt" in line for line in out.splitlines())

    def test_diff_size_mismatch_shows_both_arrows(self, different_dirs, capsys):
        src, dest = different_dirs
        run("--diff", str(src), str(dest))
        out = capsys.readouterr().out
        lines = out.splitlines()
        assert any(line.startswith("<") for line in lines)
        assert any(line.startswith(">") for line in lines)

    def test_diff_full_mode(self, tmp_path, capsys):
        """--diff -f catches same-size different-content files."""
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        make_file(src / "file.bin", b"xxxx")
        make_file(dest / "file.bin", b"yyyy")
        assert run("--diff", "-f", str(src), str(dest)) == 1
        out = capsys.readouterr().out
        assert "file.bin" in out

    def test_diff_ignore_mode(self, dirs_same_files_different_structure, capsys):
        """--diff -i flattens structure before comparing."""
        src, dest = dirs_same_files_different_structure
        assert run("--diff", "-i", str(src), str(dest)) == 0

    def test_diff_with_exclude(self, tmp_path):
        """--diff -e excludes files before comparing."""
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        make_file(src / "keep.txt", b"same")
        make_file(dest / "keep.txt", b"same")
        make_file(src / "skip.tmp", b"aaa")
        make_file(dest / "skip.tmp", b"bbbb")
        assert run("--diff", "-e", "*.tmp", str(src), str(dest)) == 0

    def test_diff_rejected_for_three_dirs(self, identical_dirs_three):
        """--diff with three paths must exit with an error."""
        src, dest1, dest2 = identical_dirs_three
        with pytest.raises(SystemExit) as exc:
            run("--diff", str(src), str(dest1), str(dest2))
        assert exc.value.code != 0

    def test_diff_rejected_for_three_before_a_tree_is_read(self, identical_dirs_three, monkeypatch, capsys):
        """
        The arguments give the count away: no tree is walked, and with -f no
        file hashed, to say so.
        """
        src, dest1, dest2 = identical_dirs_three

        def read(*_args, **_kwargs):
            raise AssertionError("a tree was read")

        monkeypatch.setattr(triplecheck, "scan_tree", read)
        with pytest.raises(SystemExit) as exc:
            run("--diff", "-f", str(src), str(dest1), str(dest2))
        assert exc.value.code == 2
        assert capsys.readouterr().err == "Error: --diff only supports a 2-way comparison\n"

    def test_diff_rejected_for_three_files(self, tmp_path, capsys):
        """
        Three files as three folders: the count is checked before a path is
        looked at.
        """
        files = [make_file(tmp_path / f"take{n}.mov") for n in (1, 2, 3)]
        with pytest.raises(SystemExit) as exc:
            run("--diff", *[str(f) for f in files])
        assert exc.value.code == 2
        assert capsys.readouterr().err == "Error: --diff only supports a 2-way comparison\n"

    def test_diff_match_prints_success_message(self, identical_dirs, capsys):
        """On match, --diff prints the 🎉 message just like the default mode."""
        src, dest = identical_dirs
        run("--diff", str(src), str(dest))
        out = capsys.readouterr().out
        assert "match" in out.lower()


# ---------------------------------------------------------------------------
# CLI validation tests
# ---------------------------------------------------------------------------


class TestCLI:
    def test_no_args_exits_nonzero(self):
        assert run() == 1

    def test_usage_errors_share_the_suite_wording_and_exit_2(self, identical_dirs, capsys):
        """Usage errors are one `Error: <what is wrong>` line on stderr, exit 2 - as in `mhl` and cloudshuttle."""
        src, _ = identical_dirs
        with pytest.raises(SystemExit) as exc:
            run(str(src), str(src))
        assert exc.value.code == 2
        assert capsys.readouterr().err == "Error: all paths must be different\n"

    @pytest.mark.parametrize(
        ("exc", "verdict"),
        [(KeyboardInterrupt(), (130, "interrupted")), (Signalled(SignalExit.SIGTERM), (143, "terminated"))],
    )
    def test_signals_end_the_run_with_one_word(self, identical_dirs, capsys, monkeypatch, exc, verdict):
        """Ctrl+C exits 130 and SIGTERM 143, each with its one word on stderr instead of a traceback."""
        src, dest = identical_dirs
        code, word = verdict

        def _raise(*_args, **_kwargs):
            raise exc

        monkeypatch.setattr(triplecheck, "_run", _raise)
        # The word is plain here whatever NO_COLOR / FORCE_COLOR the host has set.
        monkeypatch.setattr("mhl_suite.cli.toolkit.supports_color", lambda stream: False)
        assert triplecheck.main([str(src), str(dest)]) == code
        assert capsys.readouterr().err == f"{word}\n"

    def test_single_arg_without_log_exits_nonzero(self, identical_dirs):
        src, _ = identical_dirs
        with pytest.raises(SystemExit) as exc:
            run(str(src))
        assert exc.value.code != 0

    def test_single_arg_with_log_exits_zero(self, identical_dirs, chdir):
        src, _ = identical_dirs
        assert run("--molist", str(src)) == 0

    def test_flags_without_paths_rejected(self):
        with pytest.raises(SystemExit) as exc:
            run("-f")
        assert exc.value.code == 2

    def test_same_path_twice_exits_nonzero(self, identical_dirs):
        src, _ = identical_dirs
        with pytest.raises(SystemExit) as exc:
            run(str(src), str(src))
        assert exc.value.code != 0

    def test_same_path_three_times_exits_nonzero(self, identical_dirs):
        src, _ = identical_dirs
        with pytest.raises(SystemExit) as exc:
            run(str(src), str(src), str(src))
        assert exc.value.code != 0

    def test_two_identical_paths_in_three_exits_nonzero(self, identical_dirs_three):
        src, dest1, _ = identical_dirs_three
        with pytest.raises(SystemExit) as exc:
            run(str(src), str(dest1), str(src))  # src repeated
        assert exc.value.code != 0

    def test_unknown_algorithm_exits_nonzero(self, file_a, file_b_identical):
        with pytest.raises(SystemExit) as exc:
            run("-a", "md5", str(file_a), str(file_b_identical))
        assert exc.value.code != 0

    def test_mixed_file_and_dir_exits_nonzero(self, tmp_path, file_a):
        d = tmp_path / "dir"
        d.mkdir()
        with pytest.raises(SystemExit) as exc:
            run(str(file_a), str(d))
        assert exc.value.code != 0

    def test_nonexistent_path_exits_nonzero(self, tmp_path, capsys):
        real = tmp_path / "real"
        real.mkdir()
        ghost = tmp_path / "ghost"  # does not exist
        with pytest.raises(SystemExit) as exc:
            run(str(real), str(ghost))
        assert exc.value.code == 2
        assert "not found" in capsys.readouterr().err

    def test_two_nonexistent_paths_report_not_found(self, tmp_path, capsys):
        ghost1 = tmp_path / "ghost1"
        ghost2 = tmp_path / "ghost2"
        with pytest.raises(SystemExit) as exc:
            run(str(ghost1), str(ghost2))
        assert exc.value.code == 2
        err = capsys.readouterr().err
        assert "not found" in err
        assert "same type" not in err

    def test_molist_single_nonexistent_path_reports_not_found(self, tmp_path, capsys):
        ghost = tmp_path / "ghost"
        with pytest.raises(SystemExit) as exc:
            run("--molist", str(ghost))
        assert exc.value.code == 2
        assert "not found" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# Edge cases
# ---------------------------------------------------------------------------


class TestEdgeCases:
    def test_empty_files_match(self, tmp_path):
        """Zero-byte files should hash and compare without error."""
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        make_file(src / "empty.txt", b"")
        make_file(dest / "empty.txt", b"")
        assert run(str(src), str(dest)) == 0
        assert run("-f", str(src), str(dest)) == 0

    def test_empty_file_vs_nonempty_mismatch(self, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        make_file(src / "file.txt", b"")
        make_file(dest / "file.txt", b"data")
        assert run(str(src), str(dest)) == 1
        assert run("-f", str(src), str(dest)) == 1

    def test_hidden_files_compared(self, tmp_path):
        """Hidden files (dot-prefixed, excluding .DS_Store) should be included."""
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        make_file(src / ".hidden", b"secret")
        make_file(dest / ".hidden", b"secret")
        assert run(str(src), str(dest)) == 0
        assert run("-f", str(src), str(dest)) == 0

    def test_hidden_file_mismatch(self, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        make_file(src / ".hidden", b"aaa")
        make_file(dest / ".hidden", b"bbbb")
        assert run(str(src), str(dest)) == 1
        assert run("-f", str(src), str(dest)) == 1

    @pytest.mark.parametrize("name", [".DS_Store", "Thumbs.db", "desktop.ini"])
    def test_os_junk_files_excluded(self, tmp_path, name):
        """Files in EXCLUDED_NAMES should be silently ignored on both sides."""
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        make_file(src / "file.txt", b"data")
        make_file(dest / "file.txt", b"data")
        make_file(src / name, b"junk src")
        make_file(dest / name, b"junk dest - different content")
        assert run(str(src), str(dest)) == 0
        assert run("-f", str(src), str(dest)) == 0

    def test_unicode_filenames_match(self, tmp_path):
        """Files with unicode names (accented, CJK, emoji) should compare correctly."""
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        names = [
            "rose\u0301.txt",
            "\u65e5\u672c\u8a9e.txt",
            "\ud55c\uad6d\uc5b4.txt",
            "emoji_\U0001f389.txt",
            "na\xefve r\xe9sum\xe9.txt",
        ]
        for name in names:
            make_file(src / name, b"content")
            make_file(dest / name, b"content")
        assert run(str(src), str(dest)) == 0
        assert run("-f", str(src), str(dest)) == 0

    def test_unicode_filename_mismatch(self, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        make_file(src / "ros\xe9.txt", b"aaa")
        make_file(dest / "ros\xe9.txt", b"bbbb")
        assert run(str(src), str(dest)) == 1
        assert run("-f", str(src), str(dest)) == 1

    def test_special_character_filenames(self, tmp_path):
        """Filenames with spaces, brackets, dots, and dashes should work."""
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        names = [
            "file with spaces.txt",
            "file.multiple.dots.txt",
            "file-with-dashes.txt",
            "file_with_underscores.txt",
            "(parentheses).txt",
            "[brackets].txt",
        ]
        for name in names:
            make_file(src / name, b"data")
            make_file(dest / name, b"data")
        assert run(str(src), str(dest)) == 0
        assert run("-f", str(src), str(dest)) == 0

    def test_no_extension_filenames(self, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        make_file(src / "README", b"read me")
        make_file(dest / "README", b"read me")
        assert run(str(src), str(dest)) == 0
        assert run("-f", str(src), str(dest)) == 0

    def test_deeply_nested_dirs_match(self, tmp_path):
        """Files buried many levels deep should be found and compared."""
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        deep_src = src / "a" / "b" / "c" / "d" / "e"
        deep_dest = dest / "a" / "b" / "c" / "d" / "e"
        deep_src.mkdir(parents=True)
        deep_dest.mkdir(parents=True)
        make_file(deep_src / "deep.txt", b"deep content")
        make_file(deep_dest / "deep.txt", b"deep content")
        assert run(str(src), str(dest)) == 0
        assert run("-f", str(src), str(dest)) == 0

    def test_symlinks_not_followed(self, tmp_path):
        """Symlinks should not be followed or compared as regular files."""
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        real = tmp_path / "real.txt"
        make_file(real, b"real content")
        make_file(src / "file.txt", b"data")
        make_file(dest / "file.txt", b"data")
        (src / "link.txt").symlink_to(real)  # symlink only in src
        assert run(str(src), str(dest)) == 0
        assert run("-f", str(src), str(dest)) == 0

    def test_only_excluded_files_compares_equal(self, tmp_path):
        """A dir containing only .DS_Store should compare equal to an empty dir."""
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        make_file(src / ".DS_Store", b"junk")
        assert run(str(src), str(dest)) == 0

    def test_ignore_flattens_across_deep_nesting(self, tmp_path):
        """
        With -i, a file nested at any depth matches a flat copy as long as
        name and size agree.
        """
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        (src / "x" / "y" / "z").mkdir(parents=True)
        make_file(src / "x" / "y" / "z" / "file.txt", b"abc")
        make_file(dest / "file.txt", b"abc")
        assert run("-i", str(src), str(dest)) == 0
        assert run("-f", "-i", str(src), str(dest)) == 0

    def test_three_way_unicode_match(self, tmp_path):
        """Unicode filenames should work in three-way mode too."""
        src = tmp_path / "src"
        src.mkdir()
        dest1 = tmp_path / "dest1"
        dest1.mkdir()
        dest2 = tmp_path / "dest2"
        dest2.mkdir()
        name = "\u65e5\u672c\u8a9e.txt"
        for d in (src, dest1, dest2):
            make_file(d / name, b"content")
        assert run(str(src), str(dest1), str(dest2)) == 0
        assert run("-f", str(src), str(dest1), str(dest2)) == 0


# ---------------------------------------------------------------------------
# Output formatting validation
# ---------------------------------------------------------------------------


class TestOutputFormatting:
    def test_diff_output_identifies_correct_files(self, different_dirs, capsys):
        """The table header names both dirs and the row names the differing file."""
        src, dest = different_dirs
        # different_dirs has 'alpha.txt' with different sizes
        assert run(str(src), str(dest)) == 1
        lines = capsys.readouterr().out.splitlines()
        assert lines[0] == "src  dest"
        assert "alpha.txt" in lines[1]

    def test_diff_output_symbols_two_way(self, different_dirs, capsys):
        """Both columns should carry the ≠ symbol when neither copy matches."""
        src, dest = different_dirs
        run(str(src), str(dest))
        captured = capsys.readouterr()
        assert captured.out.count("≠") >= 2

    def test_diff_output_three_way_one_differs(self, dirs_one_differs, capsys):
        """
        Three-way diff where dest2 diverges: src and dest1 should show =,
        dest2 should show ≠, and all three column headers must appear.
        """
        src, dest1, dest2 = dirs_one_differs
        assert run(str(src), str(dest1), str(dest2)) == 1
        out = capsys.readouterr().out
        lines = out.splitlines()
        assert lines[0] == "src  dest1  dest2"
        assert "=" in lines[1]
        assert "≠" in lines[1]

    def test_diff_output_long_names_fall_back_to_numbers_with_legend(self, tmp_path, capsys, monkeypatch):
        """When derived headers exceed 10 chars, fall back to 1 2 3 with a path legend above."""
        monkeypatch.setattr(triplecheck, "supports_color", lambda stream: False)
        d1 = tmp_path / "AlphaVolumeOne"
        d2 = tmp_path / "BetaVolumeTwo"
        d3 = tmp_path / "GammaVolumeThree"
        for d in (d1, d2, d3):
            d.mkdir()
        make_file(d1 / "clip.mov", b"aaa")
        make_file(d2 / "clip.mov", b"aaa")
        make_file(d3 / "clip.mov", b"different")
        assert run(str(d1), str(d2), str(d3)) == 1
        lines = capsys.readouterr().out.splitlines()
        assert lines[0] == f"1  {d1.resolve()}"
        assert lines[1] == f"2  {d2.resolve()}"
        assert lines[2] == f"3  {d3.resolve()}"
        assert lines[3] == ""
        assert lines[4] == "1  2  3"
        assert lines[5] == "=  =  ≠  clip.mov"

    def test_diff_output_missing_symbol(self, dirs_missing_file_in_one, capsys):
        """∄ must appear on the dest2 line when a file is absent there."""
        src, dest1, dest2 = dirs_missing_file_in_one
        assert run(str(src), str(dest1), str(dest2)) == 1
        captured = capsys.readouterr()
        assert "∄" in captured.out

    def test_match_output_contains_no_diff_lines(self, identical_dirs, capsys):
        """On a clean match, stdout must not contain any sigil lines."""
        src, dest = identical_dirs
        assert run(str(src), str(dest)) == 0
        captured = capsys.readouterr()
        # No triad lines - only the success message
        for line in captured.out.splitlines():
            assert not line.startswith("<")
            assert not line.startswith(">")

    def test_diff_mode_format_is_sigil_space_path(self, different_dirs, capsys):
        """--diff: each line is exactly '<' or '>' followed by a space and the path."""
        src, dest = different_dirs
        run("--diff", str(src), str(dest))
        captured = capsys.readouterr()
        diff_lines = [line for line in captured.out.splitlines() if line.startswith(("<", ">"))]
        assert len(diff_lines) >= 2
        for line in diff_lines:
            assert line[1] == " ", f"expected space after sigil, got: {line!r}"

    def test_diff_mode_match_no_diff_lines(self, identical_dirs, capsys):
        """--diff on identical dirs: no < or > lines, only the success message."""
        src, dest = identical_dirs
        assert run("--diff", str(src), str(dest)) == 0
        captured = capsys.readouterr()
        for line in captured.out.splitlines():
            assert not line.startswith("<")
            assert not line.startswith(">")

    def test_diff_mode_identifies_correct_files(self, different_dirs, capsys):
        """--diff: the differing filename must appear on both the < and > lines."""
        src, dest = different_dirs
        run("--diff", str(src), str(dest))
        captured = capsys.readouterr()
        assert any(line.startswith("<") and "alpha.txt" in line for line in captured.out.splitlines())
        assert any(line.startswith(">") and "alpha.txt" in line for line in captured.out.splitlines())


# ---------------------------------------------------------------------------
# Empty directory behaviour
# ---------------------------------------------------------------------------


class TestEmptyDirectories:
    """
    Stress tests for empty-directory reporting (two-way and three-way).

    The rule: an empty-dir marker appears ONLY when a directory is entirely
    absent from the other side.  If both/all sides have the directory but one
    is empty (because its files differ or are missing), only the files
    themselves should appear - the empty-dir marker is suppressed.
    """

    # --- core rule: dir exists on both sides, one empty (two-way) ---

    def test_shared_empty_dir_not_reported_two_way(self, tmp_path, capsys):
        """
        src has subdir/file.txt; dest has subdir/ (empty).
        Only the missing file should appear, not a subdir/ marker.
        """
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        (src / "subdir").mkdir()
        (dest / "subdir").mkdir()
        make_file(src / "subdir" / "info.txt", b"info")
        assert run(str(src), str(dest)) == 1
        out = capsys.readouterr().out
        assert f"subdir{os.sep}info.txt" in out
        diff_lines = [line.strip() for line in out.splitlines()]
        assert not any(line.endswith("subdir/") for line in diff_lines)

    def test_shared_empty_dir_not_reported_full_mode(self, tmp_path, capsys):
        """Same suppression in -f mode, two-way."""
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        (src / "SUB").mkdir()
        (dest / "SUB").mkdir()
        make_file(src / "SUB" / "data.bin", b"content")
        assert run("-f", str(src), str(dest)) == 1
        out = capsys.readouterr().out
        assert f"SUB{os.sep}data.bin" in out
        diff_lines = [line.strip() for line in out.splitlines()]
        assert not any(line.endswith("SUB/") for line in diff_lines)

    def test_shared_dir_multiple_files_missing(self, tmp_path, capsys):
        """All missing files are reported; the shared dir itself is not (two-way)."""
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        (src / "batch").mkdir()
        (dest / "batch").mkdir()
        make_file(src / "batch" / "a.txt", b"aaa")
        make_file(src / "batch" / "b.txt", b"bbb")
        assert run(str(src), str(dest)) == 1
        out = capsys.readouterr().out
        assert f"batch{os.sep}a.txt" in out
        assert f"batch{os.sep}b.txt" in out
        diff_lines = [line.strip() for line in out.splitlines()]
        assert not any(line.endswith("batch/") for line in diff_lines)

    def test_both_dirs_empty_reports_match_two_way(self, tmp_path):
        """Shared empty dir on both sides: match."""
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        (src / "empty").mkdir()
        (dest / "empty").mkdir()
        assert run(str(src), str(dest)) == 0

    # --- dir absent from one side entirely: marker MUST appear (two-way) ---

    def test_dir_absent_from_dest_reported(self, tmp_path, capsys):
        """Empty dir present only in src must appear in the diff."""
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        (src / "only_in_src").mkdir()
        assert run(str(src), str(dest)) == 1
        out = capsys.readouterr().out
        assert "only_in_src/" in out

    def test_dir_absent_from_src_reported(self, tmp_path, capsys):
        """Empty dir present only in dest must appear in the diff."""
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        (dest / "only_in_dest").mkdir()
        assert run(str(src), str(dest)) == 1
        out = capsys.readouterr().out
        assert "only_in_dest/" in out

    # --- nested shared dirs (two-way) ---

    def test_nested_shared_dir_suppressed(self, tmp_path, capsys):
        """Nested dir on both sides; file missing from one - no dir marker."""
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        (src / "a" / "b").mkdir(parents=True)
        (dest / "a" / "b").mkdir(parents=True)
        make_file(src / "a" / "b" / "deep.txt", b"deep")
        assert run(str(src), str(dest)) == 1
        out = capsys.readouterr().out
        assert f"a{os.sep}b{os.sep}deep.txt" in out
        diff_lines = [line.strip() for line in out.splitlines()]
        assert not any(line.endswith("a/") for line in diff_lines)
        assert not any(line.endswith("a/b/") for line in diff_lines)

    def test_mixed_shared_and_absent_dirs(self, tmp_path, capsys):
        """
        shared/ on both sides (file missing from dest) + orphan/ only in src.
        shared/ dir marker must be suppressed; orphan/ must appear.
        """
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        (src / "shared").mkdir()
        (dest / "shared").mkdir()
        (src / "orphan").mkdir()
        make_file(src / "shared" / "file.txt", b"data")
        assert run(str(src), str(dest)) == 1
        out = capsys.readouterr().out
        assert f"shared{os.sep}file.txt" in out
        assert "orphan/" in out
        diff_lines = [line.strip() for line in out.splitlines()]
        assert not any(line.endswith("shared/") for line in diff_lines)

    # --- three-way variants ---

    def test_shared_empty_dir_not_reported_three_way(self, tmp_path, capsys):
        """
        Three-way: dir exists in all three trees, file missing from dest2.
        Only the file diff should appear, not the dir marker for any side.
        """
        src = tmp_path / "src"
        src.mkdir()
        dest1 = tmp_path / "dest1"
        dest1.mkdir()
        dest2 = tmp_path / "dest2"
        dest2.mkdir()
        for d in (src, dest1, dest2):
            (d / "subdir").mkdir()
        make_file(src / "subdir" / "info.txt", b"info")
        make_file(dest1 / "subdir" / "info.txt", b"info")
        # dest2/subdir is empty
        assert run(str(src), str(dest1), str(dest2)) == 1
        out = capsys.readouterr().out
        assert f"subdir{os.sep}info.txt" in out
        diff_lines = [line.strip() for line in out.splitlines()]
        assert not any(line.endswith("subdir/") for line in diff_lines)

    def test_shared_empty_dir_three_way_full_mode(self, tmp_path, capsys):
        """Same three-way suppression in -f mode."""
        src = tmp_path / "src"
        src.mkdir()
        dest1 = tmp_path / "dest1"
        dest1.mkdir()
        dest2 = tmp_path / "dest2"
        dest2.mkdir()
        for d in (src, dest1, dest2):
            (d / "SUB").mkdir()
        make_file(src / "SUB" / "file.bin", b"data")
        make_file(dest1 / "SUB" / "file.bin", b"data")
        assert run("-f", str(src), str(dest1), str(dest2)) == 1
        out = capsys.readouterr().out
        assert f"SUB{os.sep}file.bin" in out
        diff_lines = [line.strip() for line in out.splitlines()]
        assert not any(line.endswith("SUB/") for line in diff_lines)

    def test_dir_absent_from_one_of_three_reported(self, tmp_path, capsys):
        """
        Dir with a file exists in src and dest1 but the whole dir is absent
        from dest2.  The missing file should be reported for dest2, and the
        dir marker must not appear as a standalone empty-dir entry for src/dest1
        (since they have the dir).
        """
        src = tmp_path / "src"
        src.mkdir()
        dest1 = tmp_path / "dest1"
        dest1.mkdir()
        dest2 = tmp_path / "dest2"
        dest2.mkdir()
        (src / "shared").mkdir()
        (dest1 / "shared").mkdir()
        make_file(src / "shared" / "file.txt", b"data")
        make_file(dest1 / "shared" / "file.txt", b"data")
        # dest2 has no "shared" at all - file.txt is missing
        assert run(str(src), str(dest1), str(dest2)) == 1
        out = capsys.readouterr().out
        assert f"shared{os.sep}file.txt" in out
        # src and dest1 share the dir, so no standalone dir marker for them
        diff_lines = [line.strip() for line in out.splitlines()]
        assert not any(line.endswith("shared/") for line in diff_lines)

    def test_all_three_dirs_empty_reports_match(self, tmp_path):
        """Three dirs all sharing an empty subdirectory: match."""
        src = tmp_path / "src"
        src.mkdir()
        dest1 = tmp_path / "dest1"
        dest1.mkdir()
        dest2 = tmp_path / "dest2"
        dest2.mkdir()
        for d in (src, dest1, dest2):
            (d / "empty").mkdir()
        assert run(str(src), str(dest1), str(dest2)) == 0

    @pytest.mark.parametrize("full", [(), ("-f",)], ids=["sizes", "hashes"])
    def test_listings_saved_together_keep_the_empty_dirs_they_share(self, tmp_path, chdir, full):
        """
        A saved listing holds what one made on its own does. Left out of it for
        being in the other tree too, an empty folder was no longer missed in a
        tree without it.
        """
        a, b, bare = (tmp_path / name for name in ("a", "b", "bare"))
        for d in (a, b, bare):
            d.mkdir()
            make_file(d / "clip.mov", b"data")
        for d in (a, b):
            (d / "empty").mkdir()
            (d / "half").mkdir()  # left empty in a
        make_file(b / "half" / "notes.txt", b"x")
        tsv_a, tsv_b, tsv_bare = (chdir / f"molist_{name}.tsv" for name in ("a", "b", "bare"))

        assert run("--molist", *full, str(a), str(b), str(bare)) == 0
        together = tsv_a.read_text(encoding="utf-8")
        marker = "" if full else "-1"
        assert f"{marker}\tempty/\n" in together
        assert f"{marker}\thalf/\n" in together
        assert f"{marker}\tempty/\n" in tsv_b.read_text(encoding="utf-8")
        assert run("--molist", *full, str(a)) == 0
        assert tsv_a.read_text(encoding="utf-8") == together

        # Compared, the folder is missed in the tree without it...
        assert run("--mocompare", str(tsv_a), str(tsv_bare)) == 1
        # ...and where both trees have it, it is no difference for being empty: as when the trees are compared.
        (b / "half" / "notes.txt").unlink()
        assert run("--molist", *full, str(a), str(b)) == 0
        assert run("--mocompare", str(tsv_a), str(tsv_b)) == 0

    def test_three_way_nested_shared_dir_suppressed(self, tmp_path, capsys):
        """Three-way: nested dir on all sides; file missing from dest2 only - no dir markers."""
        src = tmp_path / "src"
        src.mkdir()
        dest1 = tmp_path / "dest1"
        dest1.mkdir()
        dest2 = tmp_path / "dest2"
        dest2.mkdir()
        for d in (src, dest1, dest2):
            (d / "a" / "b").mkdir(parents=True)
        make_file(src / "a" / "b" / "deep.txt", b"deep")
        make_file(dest1 / "a" / "b" / "deep.txt", b"deep")
        assert run(str(src), str(dest1), str(dest2)) == 1
        out = capsys.readouterr().out
        assert f"a{os.sep}b{os.sep}deep.txt" in out
        diff_lines = [line.strip() for line in out.splitlines()]
        assert not any(line.endswith("a/") for line in diff_lines)
        assert not any(line.endswith("a/b/") for line in diff_lines)

    # --- interaction with -e ---

    def test_exclude_all_files_in_shared_dir_gives_match(self, tmp_path):
        """
        -e excludes all differing files in a shared dir; both sides have
        the dir - result should be a match with no empty-dir noise.
        """
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        (src / "logs").mkdir()
        (dest / "logs").mkdir()
        make_file(src / "logs" / "app.log", b"log v1")
        make_file(dest / "logs" / "app.log", b"log v2 longer")
        assert run(str(src), str(dest)) == 1
        assert run("-e", "*.log", str(src), str(dest)) == 0

    def test_three_way_exclude_all_files_in_shared_dir(self, tmp_path):
        """Three-way version of the -e + shared-dir interaction."""
        src = tmp_path / "src"
        src.mkdir()
        dest1 = tmp_path / "dest1"
        dest1.mkdir()
        dest2 = tmp_path / "dest2"
        dest2.mkdir()
        for d in (src, dest1, dest2):
            (d / "logs").mkdir()
        make_file(src / "logs" / "app.log", b"log v1")
        make_file(dest1 / "logs" / "app.log", b"log v2 longer")
        make_file(dest2 / "logs" / "app.log", b"log v3 even longer")
        assert run(str(src), str(dest1), str(dest2)) == 1
        assert run("-e", "*.log", str(src), str(dest1), str(dest2)) == 0


# ---------------------------------------------------------------------------
# Exclude flag (-e) tests
# ---------------------------------------------------------------------------


class TestExclude:
    """
    Tests for the -e / --exclude flag. Works in two-way and three-way modes,
    independently of -i, and can be repeated for multiple patterns.
    """

    def test_exclude_exact_name_turns_mismatch_into_match(self, tmp_path):
        """Excluding the only differing file makes dirs compare equal (two-way)."""
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        make_file(src / "keep.txt", b"same")
        make_file(dest / "keep.txt", b"same")
        make_file(src / "ignore.txt", b"aaa")
        make_file(dest / "ignore.txt", b"bbbb")
        assert run(str(src), str(dest)) == 1
        assert run("-e", "ignore.txt", str(src), str(dest)) == 0

    def test_exclude_wildcard_pattern(self, tmp_path):
        """Wildcard patterns (*.log) exclude all matching files (two-way)."""
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        make_file(src / "data.txt", b"same")
        make_file(dest / "data.txt", b"same")
        make_file(src / "app.log", b"log v1")
        make_file(dest / "app.log", b"log v2 longer")
        make_file(src / "err.log", b"err1")
        make_file(dest / "err.log", b"err2 different")
        assert run(str(src), str(dest)) == 1
        assert run("-e", "*.log", str(src), str(dest)) == 0

    def test_exclude_pattern_is_gitignore_syntax(self, tmp_path):
        """
        -e takes gitignore syntax, the dialect `mhl` and cloudshuttle use: an
        anchored path (`/build/`) prunes that directory and nothing else of the
        same name deeper down; a negation (`!keep.log`) re-admits a file a
        broader pattern excluded.
        """
        src = tmp_path / "src"
        dest = tmp_path / "dest"
        for root in (src, dest):
            (root / "sub").mkdir(parents=True)
            make_file(root / "data.txt", b"same")
            make_file(root / "keep.log", b"same")
            make_file(root / "sub" / "same.txt", b"same")
        (src / "build").mkdir()
        (src / "sub" / "build").mkdir()
        make_file(src / "build" / "out.bin", b"only here")
        make_file(src / "sub" / "build" / "deep.bin", b"only here too")
        make_file(src / "noise.log", b"only here as well")
        assert run(str(src), str(dest)) == 1
        # /build/ prunes the top-level directory; sub/build/ still differs.
        assert run("-e", "/build/", "-e", "*.log", str(src), str(dest)) == 1
        assert run("-e", "build/", "-e", "*.log", str(src), str(dest)) == 0
        # The negation keeps keep.log in play: both sides have it, equal.
        assert run("-e", "build/", "-e", "*.log", "-e", "!keep.log", str(src), str(dest)) == 0
        make_file(dest / "keep.log", b"now different")
        assert run("-e", "build/", "-e", "*.log", "-e", "!keep.log", str(src), str(dest)) == 1

    def test_exclude_multiple_patterns(self, tmp_path):
        """Multiple -e flags are all applied (two-way)."""
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        make_file(src / "keep.txt", b"same")
        make_file(dest / "keep.txt", b"same")
        make_file(src / "skip.log", b"log a")
        make_file(dest / "skip.log", b"log b longer")
        make_file(src / "skip.tmp", b"tmp a")
        make_file(dest / "skip.tmp", b"tmp b longer")
        assert run(str(src), str(dest)) == 1
        assert run("-e", "*.log", "-e", "*.tmp", str(src), str(dest)) == 0

    def test_exclude_three_way_match(self, tmp_path):
        """Three-way: excluding the differing file in all three dirs gives a match."""
        src = tmp_path / "src"
        src.mkdir()
        dest1 = tmp_path / "dest1"
        dest1.mkdir()
        dest2 = tmp_path / "dest2"
        dest2.mkdir()
        for d in (src, dest1, dest2):
            make_file(d / "keep.txt", b"same")
        make_file(src / "noise.log", b"log a")
        make_file(dest1 / "noise.log", b"log b longer")
        make_file(dest2 / "noise.log", b"log c even longer")
        assert run(str(src), str(dest1), str(dest2)) == 1
        assert run("-e", "noise.log", str(src), str(dest1), str(dest2)) == 0

    def test_exclude_three_way_file_missing_from_one(self, tmp_path):
        """Three-way: excluding a file present in only some dirs removes it from diff."""
        src = tmp_path / "src"
        src.mkdir()
        dest1 = tmp_path / "dest1"
        dest1.mkdir()
        dest2 = tmp_path / "dest2"
        dest2.mkdir()
        for d in (src, dest1, dest2):
            make_file(d / "common.txt", b"shared")
        make_file(src / "extra.log", b"only src")
        make_file(dest1 / "extra.log", b"only dest1")
        # dest2 intentionally missing extra.log
        assert run(str(src), str(dest1), str(dest2)) == 1
        assert run("-e", "extra.log", str(src), str(dest1), str(dest2)) == 0

    def test_exclude_without_i_respects_structure(self, tmp_path):
        """
        -e alone does not flatten structure: differently-nested same-named files
        are still a mismatch even after excluding other files.
        """
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        (src / "sub").mkdir()
        (dest / "other").mkdir()
        make_file(src / "sub" / "photo.jpg", b"img")
        make_file(dest / "other" / "photo.jpg", b"img")
        make_file(src / "noise.tmp", b"x")
        make_file(dest / "noise.tmp", b"y")
        assert run("-e", "noise.tmp", str(src), str(dest)) == 1

    def test_exclude_combined_with_i(self, tmp_path):
        """-e and -i compose: flatten structure AND exclude patterns."""
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        (src / "2024").mkdir()
        (dest / "archive").mkdir()
        make_file(src / "2024" / "photo.jpg", b"img")
        make_file(dest / "archive" / "photo.jpg", b"img")
        make_file(src / "2024" / "thumb.tmp", b"t1")
        make_file(dest / "archive" / "thumb.tmp", b"t2 longer")
        assert run("-i", str(src), str(dest)) == 1
        assert run("-i", "-e", "thumb.tmp", str(src), str(dest)) == 0

    def test_exclude_combined_with_i_three_way(self, tmp_path):
        """-e -i compose in three-way mode."""
        src = tmp_path / "src"
        src.mkdir()
        dest1 = tmp_path / "dest1"
        dest1.mkdir()
        dest2 = tmp_path / "dest2"
        dest2.mkdir()
        for d in (src, dest1, dest2):
            (d / "sub").mkdir()
            make_file(d / "sub" / "photo.jpg", b"img")
        make_file(src / "sub" / "cache.tmp", b"c1")
        make_file(dest1 / "sub" / "cache.tmp", b"c2 longer")
        make_file(dest2 / "sub" / "cache.tmp", b"c3 even longer")
        assert run("-i", str(src), str(dest1), str(dest2)) == 1
        assert run("-i", "-e", "cache.tmp", str(src), str(dest1), str(dest2)) == 0

    def test_exclude_full_mode(self, tmp_path):
        """Excluded files are not hashed in -f mode."""
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        make_file(src / "data.txt", b"aaaa")
        make_file(dest / "data.txt", b"aaaa")
        make_file(src / "noise.bin", b"xxxx")
        make_file(dest / "noise.bin", b"yyyy")  # same size, different content
        assert run("-f", str(src), str(dest)) == 1
        assert run("-f", "-e", "noise.bin", str(src), str(dest)) == 0

    def test_exclude_full_mode_three_way(self, tmp_path):
        """Excluded files are not hashed in -f three-way mode."""
        src = tmp_path / "src"
        src.mkdir()
        dest1 = tmp_path / "dest1"
        dest1.mkdir()
        dest2 = tmp_path / "dest2"
        dest2.mkdir()
        for d in (src, dest1, dest2):
            make_file(d / "keep.txt", b"same content")
        make_file(src / "noise.bin", b"xxxx")
        make_file(dest1 / "noise.bin", b"yyyy")  # same size, different content
        make_file(dest2 / "noise.bin", b"zzzz")
        assert run("-f", str(src), str(dest1), str(dest2)) == 1
        assert run("-f", "-e", "noise.bin", str(src), str(dest1), str(dest2)) == 0

    def test_exclude_does_not_affect_non_matching_files(self, tmp_path):
        """A pattern that matches nothing leaves comparison results unchanged."""
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        make_file(src / "alpha.txt", b"aaa")
        make_file(dest / "alpha.txt", b"bbbb")
        assert run("-e", "*.log", str(src), str(dest)) == 1

    def test_exclude_in_subdirectory(self, tmp_path):
        """Pattern matches files by name regardless of subdirectory (two-way)."""
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        (src / "sub").mkdir()
        (dest / "sub").mkdir()
        make_file(src / "sub" / "keep.txt", b"same")
        make_file(dest / "sub" / "keep.txt", b"same")
        make_file(src / "sub" / "ignore.log", b"log a")
        make_file(dest / "sub" / "ignore.log", b"log b longer")
        assert run(str(src), str(dest)) == 1
        assert run("-e", "*.log", str(src), str(dest)) == 0

    def test_exclude_with_log_single_dir(self, tmp_path, chdir):
        """Excluded files should not appear in the saved TSV listing."""
        src = tmp_path / "src"
        src.mkdir()
        make_file(src / "keep.txt", b"data")
        make_file(src / "ignore.log", b"log")
        run("--molist", "-e", "*.log", str(src))
        content = (chdir / f"molist_{src.name}.tsv").read_text()
        assert "keep.txt" in content
        assert "ignore.log" not in content


# ---------------------------------------------------------------------------
# System-directory exclusions
# ---------------------------------------------------------------------------


class TestSystemExclusions:
    def test_system_directories_are_excluded(self, identical_dirs):
        """Hardcoded system directories in EXCLUDED_DIR_PARTS are silently ignored."""
        src, dest = identical_dirs
        for forbidden_name in (
            ".Trashes",
            ".Spotlight-V100",
            ".fseventsd",
            ".DocumentRevisions-V100",
            ".TemporaryItems",
            "lost+found",
            ".Trash-1000",
            "$RECYCLE.BIN",
            "System Volume Information",
        ):
            forbidden = dest / forbidden_name
            forbidden.mkdir()
            make_file(forbidden / "junk.txt", b"junk")
        # All forbidden dirs added to dest - should still match
        assert run(str(src), str(dest)) == 0

    def test_system_directories_excluded_three_way(self, identical_dirs_three):
        """Same exclusion applies in a three-way comparison."""
        src, dest1, dest2 = identical_dirs_three
        trashes = dest2 / ".Trashes"
        trashes.mkdir()
        make_file(trashes / "junk.txt", b"junk")
        assert run(str(src), str(dest1), str(dest2)) == 0


# ---------------------------------------------------------------------------
# OSError / permission handling
# ---------------------------------------------------------------------------


class TestOSErrorHandling:
    def test_unreadable_file_is_skipped_gracefully(self, identical_dirs):
        """
        A file with mode 0o000 cannot be opened for hashing but CAN be stat'd
        on most systems (including Linux running as root in CI).  The walk uses
        stat for size, so the file is visible in src but absent from dest →
        the comparison exits 1 (not a crash).  The important guarantee is that
        the tool does not raise an unhandled exception.
        """
        src, dest = identical_dirs
        unreadable = src / "unreadable.txt"
        make_file(unreadable, b"secret")
        unreadable.chmod(0o000)
        try:
            result = run(str(src), str(dest))
            # Either 0 (file skipped entirely) or 1 (visible but absent from
            # dest) - both are acceptable; a crash/exception is not.
            assert result in (0, 1)
        finally:
            unreadable.chmod(0o644)

    def test_unreadable_file_full_mode(self, identical_dirs):
        """A file that is stat-able but unreadable (chmod 0o000) makes -f
        mode exit cleanly (SystemExit with an error message) when running as
        a non-root user (typical macOS/Linux dev machine).  As root (common
        in CI containers) the open() still succeeds, so the comparison
        completes with 0 or 1.  A raw PermissionError is never acceptable.
        """
        src, dest = identical_dirs
        unreadable = src / "unreadable.txt"
        make_file(unreadable, b"secret")
        unreadable.chmod(0o000)
        try:
            if os.access(unreadable, os.R_OK):
                # Root (or Windows, where mode bits don't block reads): the
                # file is hashed; it's visible in src but absent from dest,
                # so the diff reports a mismatch.
                assert run("-f", str(src), str(dest)) in (0, 1)
            else:
                # Non-root: _hash_all exits with a clean error message.
                with pytest.raises(SystemExit) as exc:
                    run("-f", str(src), str(dest))
                assert exc.value.code != 0
        finally:
            unreadable.chmod(0o644)

    def test_hash_all_missing_file_exits(self, tmp_path):
        """_hash_all exits cleanly (no traceback) when a file can't be read."""
        ghost = tmp_path / "ghost.bin"  # never created
        with pytest.raises(SystemExit) as exc:
            triplecheck._hash_all([str(ghost)], [0], "xxh64")
        assert exc.value.code != 0

    def test_compare_files_stat_failure_exits(self, tmp_path):
        """cmd_compare_files exits cleanly when a file vanishes before stat."""
        a = make_file(tmp_path / "a.bin", b"data")
        b = make_file(tmp_path / "b.bin", b"data")
        with mock.patch("pathlib.Path.stat", side_effect=OSError("gone")), pytest.raises(SystemExit) as exc:
            triplecheck.cmd_compare_files([a, b], "xxh64")
        assert exc.value.code != 0

    def test_unreadable_file_skipped_three_way(self, identical_dirs_three):
        """Same no-crash guarantee in three-way mode."""
        src, dest1, dest2 = identical_dirs_three
        unreadable = src / "unreadable.txt"
        make_file(unreadable, b"secret")
        unreadable.chmod(0o000)
        try:
            result = run(str(src), str(dest1), str(dest2))
            assert result in (0, 1)
        finally:
            unreadable.chmod(0o644)


# ---------------------------------------------------------------------------
# Stress tests
# ---------------------------------------------------------------------------


class TestStress:
    def test_many_files_match(self, tmp_path):
        """1000 files in each directory should compare correctly."""
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        for i in range(1000):
            content = f"file content {i}".encode()
            make_file(src / f"file_{i:04d}.txt", content)
            make_file(dest / f"file_{i:04d}.txt", content)
        assert run(str(src), str(dest)) == 0

    def test_many_files_mismatch(self, tmp_path):
        """1000 files where the last one differs."""
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        for i in range(1000):
            content = f"file content {i}".encode()
            make_file(src / f"file_{i:04d}.txt", content)
            make_file(dest / f"file_{i:04d}.txt", content)
        make_file(dest / "file_0999.txt", b"different")
        assert run(str(src), str(dest)) == 1

    def test_many_files_full_mode(self, tmp_path):
        """1000 files hashed in full mode."""
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        for i in range(1000):
            content = f"file content {i}".encode()
            make_file(src / f"file_{i:04d}.txt", content)
            make_file(dest / f"file_{i:04d}.txt", content)
        assert run("-f", str(src), str(dest)) == 0

    def test_large_file_match(self, tmp_path):
        """A 64 MiB file should hash and compare without error."""
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        data = b"x" * (64 << 20)
        make_file(src / "large.bin", data)
        make_file(dest / "large.bin", data)
        assert run(str(src), str(dest)) == 0
        assert run("-f", str(src), str(dest)) == 0

    def test_large_file_mismatch(self, tmp_path):
        """Two 64 MiB files differing only in the last byte."""
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        data = b"x" * (64 << 20)
        make_file(src / "large.bin", data)
        make_file(dest / "large.bin", data[:-1] + b"y")
        assert run("-f", str(src), str(dest)) == 1

    def test_three_way_many_files_match(self, tmp_path):
        """1000 files across three identical directories."""
        src = tmp_path / "src"
        src.mkdir()
        dest1 = tmp_path / "dest1"
        dest1.mkdir()
        dest2 = tmp_path / "dest2"
        dest2.mkdir()
        for i in range(1000):
            content = f"file content {i}".encode()
            for d in (src, dest1, dest2):
                make_file(d / f"file_{i:04d}.txt", content)
        assert run(str(src), str(dest1), str(dest2)) == 0

    def test_three_way_many_files_one_differs(self, tmp_path):
        """1000 files, three-way, one file differs in dest2."""
        src = tmp_path / "src"
        src.mkdir()
        dest1 = tmp_path / "dest1"
        dest1.mkdir()
        dest2 = tmp_path / "dest2"
        dest2.mkdir()
        for i in range(1000):
            content = f"file content {i}".encode()
            for d in (src, dest1, dest2):
                make_file(d / f"file_{i:04d}.txt", content)
        make_file(dest2 / "file_0500.txt", b"corrupted")
        assert run(str(src), str(dest1), str(dest2)) == 1

    def test_many_unicode_files(self, tmp_path):
        """500 files with unicode names should compare without encoding errors."""
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        names = [f"\u6587\u4ef6_{i:03d}.txt" for i in range(500)]
        for name in names:
            make_file(src / name, b"data")
            make_file(dest / name, b"data")
        assert run(str(src), str(dest)) == 0
        assert run("-f", str(src), str(dest)) == 0

    def test_deeply_nested_many_files(self, tmp_path):
        """Files spread across 10 levels of nesting, 50 files per level."""
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        for depth in range(10):
            parts = "/".join(f"level_{d}" for d in range(depth + 1))
            src_dir = src / parts
            dest_dir = dest / parts
            src_dir.mkdir(parents=True, exist_ok=True)
            dest_dir.mkdir(parents=True, exist_ok=True)
            for i in range(50):
                content = f"depth {depth} file {i}".encode()
                make_file(src_dir / f"file_{i}.txt", content)
                make_file(dest_dir / f"file_{i}.txt", content)
        assert run(str(src), str(dest)) == 0
        assert run("-f", str(src), str(dest)) == 0


# ---------------------------------------------------------------------------
# blake3 algorithm tests
# ---------------------------------------------------------------------------


class TestNormaliseAlgorithmBlake3:
    def test_blake3_alias_recognised(self):
        assert triplecheck.normalise_algorithm("blake3") == "blake3"

    def test_blake3_alias_case_insensitive(self):
        assert triplecheck.normalise_algorithm("BLAKE3") == "blake3"
        assert triplecheck.normalise_algorithm("Blake3") == "blake3"


class TestHashAllBlake3:
    def test_identical_content_gives_same_digest(self, tmp_path):
        f1 = make_file(tmp_path / "a.txt", b"hello world")
        f2 = make_file(tmp_path / "b.txt", b"hello world")
        assert hash_one(f1, "blake3") == hash_one(f2, "blake3")

    def test_different_content_gives_different_digest(self, tmp_path):
        f1 = make_file(tmp_path / "a.txt", b"hello")
        f2 = make_file(tmp_path / "b.txt", b"world")
        assert hash_one(f1, "blake3") != hash_one(f2, "blake3")

    def test_digest_is_hex_string(self, tmp_path):
        f = make_file(tmp_path / "a.txt", b"data")
        digest = hash_one(f, "blake3")
        assert isinstance(digest, str)
        int(digest, 16)  # raises ValueError if not valid hex

    def test_digest_differs_from_xxh64(self, tmp_path):
        f = make_file(tmp_path / "a.txt", b"some content")
        assert hash_one(f, "blake3") != hash_one(f, "xxh64")

    def test_known_digest(self, tmp_path):
        """Cross-check against the blake3 library directly."""
        data = b"triplecheck blake3 test"
        f = make_file(tmp_path / "a.txt", data)
        expected = blake3.blake3(data).hexdigest()
        assert hash_one(f, "blake3") == expected

    def test_large_file_chunked_correctly(self, tmp_path):
        """A file larger than the 1 MiB chunk size must hash identically to
        a direct in-memory blake3 call on the same bytes."""
        data = b"x" * (3 << 20)  # 3 MiB - forces multiple chunks
        f = make_file(tmp_path / "large.bin", data)
        expected = blake3.blake3(data).hexdigest()
        assert hash_one(f, "blake3") == expected


# ---------------------------------------------------------------------------
# Names that are one name once normalised, side by side in one directory
# ---------------------------------------------------------------------------


class _FakeEntry:
    """A directory entry macOS cannot produce: just what the walkers ask of os.DirEntry."""

    def __init__(self, parent: str, name: str, size: int = 0, is_dir: bool = False):
        self.name, self.path, self._size, self._is_dir = name, os.path.join(parent, name), size, is_dir

    def is_dir(self, follow_symlinks=True):
        return self._is_dir

    def is_file(self, follow_symlinks=True):
        return not self._is_dir

    def stat(self, follow_symlinks=True):
        return SimpleNamespace(st_size=self._size)


class _FakeScan(list):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


@pytest.fixture
def volume(monkeypatch):
    """Returns a function planting fake entries in a real directory: plant(dir, (name, size), ...)."""
    planted: dict[str, list[_FakeEntry]] = {}
    planted_folders: set[str] = set()
    real_scandir = os.scandir

    def scandir(path="."):
        real = os.path.realpath(path)
        if real in planted_folders:
            return _FakeScan()  # a planted folder is nowhere but here: it opens, and holds nothing
        fakes = planted.get(real)
        if fakes is None:
            return real_scandir(path)
        with real_scandir(path) as it:
            return _FakeScan([*it, *(_FakeEntry(str(path), e.name, e._size, e._is_dir) for e in fakes)])

    monkeypatch.setattr(os, "scandir", scandir)

    def plant(directory: Path, *entries: tuple[str, int], is_dir: bool = False) -> Path:
        directory.mkdir(parents=True, exist_ok=True)
        real = os.path.realpath(directory)
        planted[real] = [_FakeEntry(str(directory), n, s, is_dir) for n, s in entries]
        if is_dir:
            planted_folders.update(os.path.join(real, name) for name, _size in entries)
        return directory

    return plant


class TestEquivalentNames:
    """
    A normalisation-sensitive volume (exFAT, ext4, NTFS) can hold "rosé.txt"
    composed and decomposed in one directory. Both become the same listing
    path, so pairing them with a copy would fall to the order each directory
    is read in: an identical copy could differ, a copy with the two contents
    swapped could match. The run stops instead, before listing or hashing.

    macOS folds the two forms into one file on every filesystem it mounts, so
    the directory is simulated: os.scandir answers for it with entries no Mac
    can create.
    """

    NFC = "ros\u00e9.txt"
    NFD = "rose\u0301.txt"

    @pytest.fixture
    def twins(self, volume, tmp_path):
        """src holds both forms; dest is an ordinary directory."""
        src = volume(tmp_path / "src", (self.NFC, 3), (self.NFD, 5))
        dest = tmp_path / "dest"
        dest.mkdir()
        make_file(dest / "other.txt", b"x")
        return src, dest

    def test_the_two_forms_are_one_name_only_once_normalised(self):
        """Guards the fixture."""
        assert self.NFC != self.NFD
        assert triplecheck._nfc(self.NFC) == triplecheck._nfc(self.NFD)

    def test_comparison_stops_and_names_both_forms(self, twins, capsys):
        src, dest = twins
        assert run(str(src), str(dest)) == 2
        out, err = capsys.readouterr()
        assert "2 names in source are the same name once normalised" in err
        assert repr(self.NFC.encode()) in err
        assert repr(self.NFD.encode()) in err
        assert "Comparison not run" in out
        assert "match" not in out.lower()

    def test_the_tree_is_named_by_its_position(self, twins, capsys):
        src, dest = twins
        assert run(str(dest), str(src)) == 2
        assert "2 names in dest1 are the same name once normalised" in capsys.readouterr().err

    @pytest.mark.parametrize("flags", [["-f"], ["-i"], ["--diff"], ["-f", "-i"]])
    def test_every_mode_stops_before_reading_a_file(self, twins, monkeypatch, flags):
        src, dest = twins

        def never(*_args, **_kwargs):
            raise AssertionError("hashed a tree that should have been refused")

        monkeypatch.setattr(triplecheck, "_hash_all", never)
        assert run(*flags, str(src), str(dest)) == 2

    def test_identical_twins_in_both_trees_still_stop(self, volume, tmp_path):
        """Even a faithful copy: which twin is which cannot be established from the names."""
        src = volume(tmp_path / "src", (self.NFC, 3), (self.NFD, 5))
        dest = volume(tmp_path / "dest", (self.NFD, 5), (self.NFC, 3))
        assert run(str(src), str(dest)) == 2

    def test_twins_in_a_subdirectory_are_reported_with_their_path(self, volume, tmp_path, capsys):
        src = tmp_path / "src"
        volume(src / "reel" / "clips", (self.NFC, 3), (self.NFD, 5))
        dest = tmp_path / "dest"
        dest.mkdir()
        assert run(str(src), str(dest)) == 2
        assert os.path.join("reel", "clips", self.NFD) in capsys.readouterr().err

    def test_equivalent_directory_names_stop_too(self, volume, tmp_path, capsys):
        src = volume(tmp_path / "src", ("ros\u00e9", 0), ("rose\u0301", 0), is_dir=True)
        dest = tmp_path / "dest"
        dest.mkdir()
        assert run(str(src), str(dest)) == 2
        assert "2 names in source are the same name once normalised" in capsys.readouterr().err

    def test_one_name_listed_twice_stops_too(self, volume, tmp_path):
        """A damaged directory can list one name twice; the listing would be just as ambiguous."""
        src = volume(tmp_path / "src", ("clip.mov", 3), ("clip.mov", 5))
        dest = tmp_path / "dest"
        dest.mkdir()
        assert run(str(src), str(dest)) == 2

    def test_excluded_twins_do_not_stop_the_run(self, twins):
        """Names the listing leaves out cannot collide in it."""
        src, dest = twins
        make_file(src / "other.txt", b"x")
        assert run("-e", "ros*", str(src), str(dest)) == 0

    def test_appledouble_twins_only_count_when_listed(self, volume, tmp_path):
        src = volume(tmp_path / "src", ("._" + self.NFC, 3), ("._" + self.NFD, 5))
        dest = tmp_path / "dest"
        dest.mkdir()
        assert run(str(src), str(dest)) == 0
        assert run("-X", str(src), str(dest)) == 2

    def test_the_same_name_in_different_trees_is_not_a_collision(self, volume, tmp_path):
        """The case normalising is for: one form on each volume."""
        src = volume(tmp_path / "src", (self.NFC, 3))
        dest = volume(tmp_path / "dest", (self.NFD, 3))
        assert run(str(src), str(dest)) == 0

    @pytest.mark.parametrize("flags", [[], ["-f"]])
    def test_molist_saves_nothing(self, twins, chdir, capsys, monkeypatch, flags):
        src, dest = twins
        monkeypatch.setattr(triplecheck, "_hash_all", lambda *_a, **_k: pytest.fail("hashed a refused tree"))
        assert run("--molist", *flags, str(src)) == 2
        assert run("--molist", *flags, str(dest), str(src)) == 2
        out, err = capsys.readouterr()
        assert "2 names in src are the same name once normalised" in err
        assert "No listings saved" in out
        assert list(chdir.iterdir()) == []

    def test_listing_file_is_named_in_nfc(self, tmp_path, chdir):
        """The form a keyboard types, so the saved file can be named on a volume that tells the forms apart."""
        root = tmp_path / "rose\u0301"
        root.mkdir()
        make_file(root / "a.txt", b"x")
        assert run("--molist", str(root)) == 0
        assert [f.name for f in chdir.iterdir()] == ["molist_ros\u00e9.tsv"]

    def test_roots_spelling_one_name_differently_do_not_share_a_listing_file(self, tmp_path, chdir):
        """One folder name, composed on one drive and decomposed on the other: two files, neither overwritten."""
        first, second = tmp_path / "A" / "rose\u0301", tmp_path / "B" / "ros\u00e9"
        for root, data in ((first, b"from A"), (second, b"from B, longer")):
            root.mkdir(parents=True)
            make_file(root / "clip.mov", data)
        assert run("--molist", str(first), str(second)) == 0
        saved = {f.name: f.read_text(encoding="utf-8") for f in chdir.iterdir()}
        assert saved == {
            "molist_ros\u00e9.tsv": "size\tfilepath\n6\tclip.mov\n",
            "molist_ros\u00e9_2.tsv": "size\tfilepath\n14\tclip.mov\n",
        }

    def test_scan_reports_the_names_as_the_directory_spells_them(self, twins):
        src, _dest = twins
        scan = triplecheck.scan_tree(str(src), appledouble=False)
        assert scan.dirs == set()
        assert [sorted(group) for group in scan.equivalent_names] == [sorted([self.NFC, self.NFD])]

    def test_saved_listing_naming_a_path_twice_is_refused(self, tmp_path, chdir, capsys):
        """A listing saved from such a directory by an earlier version: its rows cannot be paired."""
        a = chdir / "molist_a.tsv"
        a.write_text(f"size\tfilepath\n3\t{self.NFC}\n5\t{self.NFD}\n", encoding="utf-8")
        b = chdir / "molist_b.tsv"
        b.write_text(f"size\tfilepath\n3\t{self.NFC}\n", encoding="utf-8")
        with pytest.raises(SystemExit) as exc:
            run("--mocompare", str(a), str(b))
        assert exc.value.code == 2
        assert f"lists '{self.NFC}' more than once" in capsys.readouterr().err

    def test_real_twins_stop_the_run_where_the_filesystem_keeps_both(self, tmp_path, capsys):
        """The same on a real directory, wherever the two forms stay two files (Linux, Windows)."""
        src, dest = tmp_path / "src", tmp_path / "dest"
        src.mkdir()
        dest.mkdir()
        make_file(src / self.NFC, b"aaa")
        make_file(src / self.NFD, b"bbbbb")
        if len(os.listdir(src)) != 2:
            pytest.skip("this filesystem folds the two forms into one name")
        assert run("-f", str(src), str(dest)) == 2
        assert "2 names in source are the same name once normalised" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# Names that are not text (on Linux a file name is bytes)
# ---------------------------------------------------------------------------


class TestNamesThatAreNotText:
    """
    On Linux a file name is bytes and nothing makes them UTF-8: a name written
    by an older system, or a damaged one, reaches Python with each such byte as
    a lone surrogate. It compares like any other name; shown, it is escaped; a
    listing file, being UTF-8 text, refuses it.

    Neither macOS nor Windows can create such a file, so the entries are
    simulated, and the last tests use a real one where the filesystem takes it.
    """

    BAD = "clip\udcff\udcfe.mov"  # b"clip\xff\xfe.mov", as Python decodes it

    @staticmethod
    def shown_escaped(out: str) -> bool:
        """The name as a stream writes it: its bytes escaped (as backslashreplace spells them on Windows)."""
        return re.search(r"clip\\(xff\\xfe|udcff\\udcfe)\.mov", out) is not None

    def test_shown_escaped_where_it_differs(self, volume, tmp_path, capsys):
        src = volume(tmp_path / "src", (self.BAD, 4))
        dest = tmp_path / "dest"
        dest.mkdir()
        assert run(str(src), str(dest)) == 1
        assert self.shown_escaped(capsys.readouterr().out)

    def test_shown_escaped_in_diff_mode(self, volume, tmp_path, capsys):
        src = volume(tmp_path / "src", (self.BAD, 4))
        dest = tmp_path / "dest"
        dest.mkdir()
        assert run("--diff", str(src), str(dest)) == 1
        out = capsys.readouterr().out
        assert out.startswith("< clip")
        assert self.shown_escaped(out)

    def test_same_name_on_both_sides_matches(self, volume, tmp_path):
        src = volume(tmp_path / "src", (self.BAD, 4))
        dest = volume(tmp_path / "dest", (self.BAD, 4))
        assert run(str(src), str(dest)) == 0

    def test_listing_is_refused(self, volume, tmp_path, chdir, capsys):
        src = volume(tmp_path / "src", (self.BAD, 4), ("ok.txt", 2))
        assert run("--molist", str(src)) == 2
        out, err = capsys.readouterr()
        assert f"a name in src is not valid UTF-8: {os.fsencode(self.BAD)!r}" in err
        assert "No listings saved" in out
        assert list(chdir.iterdir()) == []

    def test_no_listing_is_saved_for_the_other_trees_either(self, volume, tmp_path, chdir):
        src = volume(tmp_path / "src", (self.BAD, 4))
        fine = tmp_path / "fine"
        fine.mkdir()
        make_file(fine / "ok.txt", b"ok")
        assert run("--molist", str(fine), str(src)) == 2
        assert list(chdir.iterdir()) == []

    def test_listing_is_saved_once_the_name_is_excluded(self, volume, tmp_path, chdir):
        src = volume(tmp_path / "src", (self.BAD, 4), ("ok.txt", 2))
        assert run("--molist", "-e", "clip*", str(src)) == 0
        assert (chdir / "molist_src.tsv").read_text(encoding="utf-8") == "size\tfilepath\n2\tok.txt\n"

    @pytest.fixture
    def real(self, tmp_path):
        """A directory holding a real file with such a name, where the filesystem takes one (Linux)."""
        src = tmp_path / "src"
        src.mkdir()
        try:
            with open(os.path.join(os.fsencode(src), b"clip\xff\xfe.mov"), "wb") as f:
                f.write(b"data")
        except (OSError, UnicodeError):
            pytest.skip("this filesystem takes no name that is not UTF-8")
        if os.listdir(src) != [self.BAD]:
            pytest.skip("names do not decode as UTF-8 here")
        return src

    def test_real_name_hashes_and_matches_its_copy(self, real, tmp_path):
        dest = tmp_path / "dest"
        shutil.copytree(real, dest)
        assert run("-f", str(real), str(dest)) == 0

    def test_real_name_is_shown_escaped(self, real, tmp_path, capsys):
        dest = tmp_path / "dest"
        dest.mkdir()
        assert run("-f", str(real), str(dest)) == 1
        assert self.shown_escaped(capsys.readouterr().out)


# ---------------------------------------------------------------------------
# Names with a line break in them
# ---------------------------------------------------------------------------


class TestNamesWithLineBreaks:
    """
    A listing file holds one name per row, and a line feed or a carriage return
    in a name ends the row where the file is read back: saved, such a listing
    could not be compared. It is refused when it is made, as one of a name that
    is not text is.

    Windows takes no such name, so the entries are simulated, and the last test
    uses a real one where the filesystem takes it.
    """

    BROKEN = ("line1\nline2.txt", "mid\rdle.txt", "both\r\n.txt", "\nfirst.txt", "last.txt\n")

    @pytest.mark.parametrize("name", BROKEN)
    def test_listing_is_refused(self, volume, tmp_path, chdir, capsys, name):
        src = volume(tmp_path / "src", (name, 4), ("ok.txt", 2))
        assert run("--molist", str(src)) == 2
        out, err = capsys.readouterr()
        assert f"a name in src has a line break in it: {name!r}" in err
        assert "No listings saved: a listing holds one name per line and cannot hold these names." in out
        assert list(chdir.iterdir()) == []

    def test_no_listing_is_saved_for_the_other_trees_either(self, volume, tmp_path, chdir):
        src = volume(tmp_path / "src", ("line1\nline2.txt", 4))
        fine = tmp_path / "fine"
        fine.mkdir()
        make_file(fine / "ok.txt", b"ok")
        assert run("--molist", "-i", str(fine), str(src)) == 2
        assert list(chdir.iterdir()) == []

    def test_listing_is_saved_once_the_name_is_excluded(self, volume, tmp_path, chdir):
        src = volume(tmp_path / "src", ("line1\nline2.txt", 4), ("ok.txt", 2))
        assert run("--molist", "-e", "line1*", str(src)) == 0
        assert (chdir / "molist_src.tsv").read_text(encoding="utf-8") == "size\tfilepath\n2\tok.txt\n"

    def test_the_trees_compare_all_the_same(self, volume, tmp_path):
        src = volume(tmp_path / "src", ("line1\nline2.txt", 4))
        dest = volume(tmp_path / "dest", ("line1\nline2.txt", 4))
        assert run(str(src), str(dest)) == 0

    def test_carriage_return_that_ends_a_name_is_listed_as_it_was(self, volume, tmp_path, chdir):
        """macOS keeps a folder's custom icon in a file named 'Icon\\r': read back, the row ends there."""
        src = volume(tmp_path / "src", ("Icon\r", 0), ("ok.txt", 2))
        assert run("--molist", str(src)) == 0
        assert triplecheck._load_molist(chdir / "molist_src.tsv") == ([(0, "Icon"), (2, "ok.txt")], "size", False)

    def test_real_name_is_refused(self, tmp_path, chdir, capsys):
        src = tmp_path / "src"
        src.mkdir()
        try:
            make_file(src / "line1\nline2.txt", b"data")
        except OSError:
            pytest.skip("this filesystem takes no name with a line feed in it")
        assert run("--molist", "-f", str(src)) == 2
        assert "a name in src has a line break in it: 'line1\\nline2.txt'" in capsys.readouterr().err
        assert list(chdir.iterdir()) == []


# ---------------------------------------------------------------------------
# The entry point
# ---------------------------------------------------------------------------


class TestEntryPoint:
    """What main(), the console script, settles around the run."""

    def test_start_up_comes_first_and_the_run_is_inside_the_pipe_guard(self, monkeypatch):
        calls = []

        @contextlib.contextmanager
        def guard():
            calls.append("guard entered")
            yield
            calls.append("guard left")

        monkeypatch.setattr(triplecheck, "start_up", lambda: calls.append("start_up"))
        monkeypatch.setattr(triplecheck, "quiet_broken_pipe", guard)
        monkeypatch.setattr(triplecheck, "_run", lambda _argv: calls.append("run") or 0)
        assert triplecheck.main(["a", "b"]) == 0
        assert calls == ["start_up", "guard entered", "run", "guard left"]

    @pytest.mark.skipif(os.name == "nt", reason="Windows has no SIGPIPE")
    def test_a_reader_that_stops_early_ends_the_run_quietly(self, tmp_path):
        """`triplecheck a b | head -1`: not a word on stderr, and the status of a process SIGPIPE ended."""
        rows = "".join(f"1\treel_{i:05d}/a_clip_name_long_enough_to_fill_the_pipe_{i:05d}.mov\n" for i in range(3000))
        full, empty = tmp_path / "molist_full.tsv", tmp_path / "molist_empty.tsv"
        full.write_text("size\tfilepath\n" + rows, encoding="utf-8")
        empty.write_text("size\tfilepath\n", encoding="utf-8")
        proc = subprocess.Popen(  # noqa: S603 - this interpreter, on files the test wrote
            [sys.executable, "-m", "triplecheck.triplecheck", "--mocompare", str(full), str(empty)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env={**os.environ, "NO_UPDATE_CHECK": "1"},
        )
        assert proc.stdout is not None
        assert proc.stderr is not None
        try:
            assert proc.stdout.readline()  # the header row, then the reader goes
            proc.stdout.close()
            status = proc.wait(timeout=60)
            err = proc.stderr.read()
        finally:
            proc.kill()
            proc.stderr.close()
        assert status == int(SignalExit.SIGPIPE)
        assert err == b""


# ---------------------------------------------------------------------------
# Order of what is shown and saved
# ---------------------------------------------------------------------------


class TestDisplayOrder:
    """
    Differences and saved listings come out in the preferred order:
    directories ahead of files at every level, digit runs numerically, names
    by Unicode collation. In memory the listings and their merge keep
    code-point order.
    """

    # Only in src, created in an order that is neither code-point nor the expected one.
    NAMES = ("take10.mov", "Zulu.txt", "take2.mov", "alpha.txt", "sub/deep/x.mov", "sub/b.mov", "\u00e9cole.txt")
    EXPECTED = ("sub/deep/x.mov", "sub/b.mov", "alpha.txt", "\u00e9cole.txt", "take2.mov", "take10.mov", "Zulu.txt")

    @pytest.fixture
    def trees(self, tmp_path):
        src, dest = tmp_path / "src", tmp_path / "dest"
        dest.mkdir()
        for name in self.NAMES:
            (src / name).parent.mkdir(parents=True, exist_ok=True)
            make_file(src / name, b"x")
        make_file(src / "same.txt", b"same")
        make_file(dest / "same.txt", b"same")
        return src, dest

    @staticmethod
    def shown_rows(out: str) -> list[str]:
        """The paths on the table rows (skipping the header), in the order printed."""
        native = [line.rsplit("  ", 1)[-1] for line in out.splitlines()[1:]]
        return [path.replace(os.sep, "/") for path in native]

    @staticmethod
    def shown_diff(out: str, sigil: str) -> list[str]:
        """The paths on the --diff lines of one side, in the order printed."""
        native = [line.rsplit(" ", 1)[-1] for line in out.splitlines() if line.startswith(f"{sigil} ")]
        return [path.replace(os.sep, "/") for path in native]

    def test_code_point_order_is_not_the_expected_one(self):
        """Guards the fixture: were the two orders equal, the tests below would prove nothing."""
        assert sorted(self.NAMES) != list(self.EXPECTED)

    def test_triads_follow_the_preferred_order(self, trees, capsys):
        src, dest = trees
        assert run(str(src), str(dest)) == 1
        assert self.shown_rows(capsys.readouterr().out) == list(self.EXPECTED)

    def test_diff_mode_follows_the_preferred_order(self, trees, capsys):
        src, dest = trees
        assert run("--diff", str(src), str(dest)) == 1
        assert self.shown_diff(capsys.readouterr().out, "<") == list(self.EXPECTED)

    def test_diff_mode_keeps_each_pair_together(self, tmp_path, capsys):
        """A file that differs shows as its '<' line then its '>' line, pairs in the preferred order."""
        src, dest = tmp_path / "src", tmp_path / "dest"
        for root, size in ((src, 1), (dest, 2)):
            root.mkdir()
            for name in ("take10.mov", "take2.mov"):
                make_file(root / name, b"x" * size)
        assert run("--diff", str(src), str(dest)) == 1
        assert capsys.readouterr().out.splitlines() == ["< take2.mov", "> take2.mov", "< take10.mov", "> take10.mov"]

    def test_empty_directory_sorts_as_a_directory(self, tmp_path, capsys):
        """An empty directory's marker ranks with the directories, ahead of its sibling files."""
        src, dest = tmp_path / "src", tmp_path / "dest"
        dest.mkdir()
        (src / "zz_empty").mkdir(parents=True)
        make_file(src / "aa.txt", b"x")
        assert run(str(src), str(dest)) == 1
        assert self.shown_rows(capsys.readouterr().out) == ["zz_empty/", "aa.txt"]

    def test_native_separators_are_understood(self, monkeypatch):
        """On Windows the listings carry backslashes; the key is taken from the POSIX form."""
        monkeypatch.setattr(os, "sep", "\\")
        assert triplecheck._display_order("sub\\b.mov")[0] == triplecheck.sort_key("sub/b.mov")[0]
        assert triplecheck._display_order("sub\\empty/")[0] == triplecheck.sort_key("sub/empty", is_dir=True)[0]

    def test_saved_listing_follows_the_preferred_order(self, trees, chdir):
        src, _dest = trees
        assert run("--molist", str(src)) == 0
        rows = (chdir / "molist_src.tsv").read_text(encoding="utf-8").splitlines()
        assert rows[0] == "size\tfilepath"
        saved = [row.split("\t")[1] for row in rows[1:]]
        assert [path for path in saved if path != "same.txt"] == list(self.EXPECTED)
        assert saved.index("same.txt") == saved.index("\u00e9cole.txt") + 1  # among the files, by name

    def test_saved_listings_compare_as_the_trees_do(self, trees, chdir, capsys):
        """The order a listing is saved in is for the reader: loading sorts it again for the merge."""
        src, dest = trees
        assert run("--molist", str(src), str(dest)) == 0
        capsys.readouterr()
        assert run("--mocompare", str(chdir / "molist_src.tsv"), str(chdir / "molist_dest.tsv")) == 1
        assert self.shown_rows(capsys.readouterr().out) == list(self.EXPECTED)

    def test_listings_stay_in_code_point_order(self, trees):
        """The merge depends on it: only the output is reordered."""
        src, _dest = trees
        scan = triplecheck.scan_tree(str(src), appledouble=False)
        listing, _ident, _conflict = triplecheck.list_metadata(scan, ignore=False)
        paths = [path for _size, path in listing]
        assert paths == sorted(paths)


# ---------------------------------------------------------------------------
# crc32c algorithm tests
# ---------------------------------------------------------------------------


class TestCrc32c:
    def test_alias_recognised_case_insensitively(self):
        for alias in ("crc32c", "CRC32C", "Crc32c"):
            assert triplecheck.normalise_algorithm(alias) == "crc32c"

    def test_known_digest(self, tmp_path):
        """The CRC-32C (Castagnoli) check value: "123456789" -> e3069283."""
        f = make_file(tmp_path / "a.txt", b"123456789")
        assert hash_one(f, "crc32c") == "e3069283"

    def test_empty_file(self, tmp_path):
        f = make_file(tmp_path / "empty.bin", b"")
        assert hash_one(f, "crc32c") == "00000000"

    def test_digest_is_eight_hex_digits_with_leading_zeros(self):
        """A CRC with a zero top byte must keep its width, or two listings of
        the same file could disagree on the digest's text."""
        hasher = triplecheck.Crc32c()
        hasher._value = 0x00ABCDEF
        assert hasher.hexdigest() == "00abcdef"

    def test_large_file_chunked_correctly(self, tmp_path):
        """A file read in several chunks must hash identically to a direct
        in-memory fastcrc call on the same bytes."""
        data = bytes(range(256)) * (3 << 12)  # 3 MiB - forces multiple chunks
        f = make_file(tmp_path / "large.bin", data)
        assert hash_one(f, "crc32c") == f"{fastcrc.crc32.iscsi(data):08x}"

    def test_updates_chain(self):
        hasher = triplecheck.Crc32c()
        hasher.update(b"1234")
        hasher.update(memoryview(b"56789"))
        assert hasher.hexdigest() == "e3069283"

    def test_identical_files_match(self, file_a, file_b_identical):
        assert run("-a", "crc32c", str(file_a), str(file_b_identical)) == 0

    def test_different_files_mismatch(self, file_a, file_b_different):
        assert run("-a", "crc32c", str(file_a), str(file_b_different)) == 1

    def test_full_directory_comparison(self, tmp_path):
        src, dest = tmp_path / "src", tmp_path / "dest"
        for d in (src, dest):
            d.mkdir()
            make_file(d / "a.txt", b"same")
        assert run("-f", "-a", "crc32c", str(src), str(dest)) == 0
        make_file(dest / "a.txt", b"diff")
        assert run("-f", "-a", "crc32c", str(src), str(dest)) == 1


class TestMolistSinglePathNotDir:
    """Line 685: --molist with a single path that is a file, not a directory."""

    def test_single_file_path_exits_with_error(self, tmp_path):
        f = make_file(tmp_path / "file.txt", b"data")
        with pytest.raises(SystemExit):
            triplecheck.main(["--molist", str(f)])


# ---------------------------------------------------------------------------
# Unicode normalisation (NFC vs NFD) tests
# ---------------------------------------------------------------------------

NFC_ROSE = "ros\u00e9.txt"  # é as a single code point (NFC, exFAT)
NFD_ROSE = "rose\u0301.txt"  # e + combining acute accent (NFD, APFS)
NFC_DIR = "ros\u00e9_dir"
NFD_DIR = "rose\u0301_dir"


class TestNfcNormalisationMetadataMode:
    """
    cross-normalisation comparisons in default metadata mode.

    The canonical real-world scenario: APFS yields NFD paths, exFAT
    yields NFC paths.  Both represent the same visual filename and must
    compare as equal.
    """

    def test_nfd_src_nfc_dest_match(self, tmp_path):
        """NFD source file matches NFC dest file (same content, same size)."""
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        make_file(src / NFD_ROSE, b"content")
        make_file(dest / NFC_ROSE, b"content")
        assert run(str(src), str(dest)) == 0

    def test_nfc_src_nfd_dest_match(self, tmp_path):
        """NFC source file matches NFD dest file."""
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        make_file(src / NFC_ROSE, b"content")
        make_file(dest / NFD_ROSE, b"content")
        assert run(str(src), str(dest)) == 0

    def test_nfd_vs_nfc_different_content_mismatch(self, tmp_path):
        """Same normalised name but different sizes → mismatch."""
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        make_file(src / NFD_ROSE, b"aaa")
        make_file(dest / NFC_ROSE, b"bbbb")
        assert run(str(src), str(dest)) == 1

    def test_multiple_accented_files_all_match(self, tmp_path):
        """Several files whose NFD/NFC forms differ all round-trip correctly."""
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        pairs = [
            ("re\u0301sume\u0301.pdf", "r\u00e9sum\u00e9.pdf"),  # résumé
            ("na\u00efve.txt", "nai\u0308ve.txt"),  # naïve
            ("Z\u00fcrich.txt", "Zu\u0308rich.txt"),  # Zürich
        ]
        for nfc_name, nfd_name in pairs:
            make_file(src / nfd_name, b"data")
            make_file(dest / nfc_name, b"data")
        assert run(str(src), str(dest)) == 0

    def test_accented_in_subdir_match(self, tmp_path):
        """Accented filenames inside subdirectories also normalise correctly."""
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        (src / "photos").mkdir()
        (dest / "photos").mkdir()
        make_file(src / "photos" / NFD_ROSE, b"img")
        make_file(dest / "photos" / NFC_ROSE, b"img")
        assert run(str(src), str(dest)) == 0

    def test_three_way_nfd_nfc_mix_match(self, tmp_path):
        """Three-way: one NFD tree and two NFC trees compare as equal."""
        src = tmp_path / "src"
        src.mkdir()
        dest1 = tmp_path / "dest1"
        dest1.mkdir()
        dest2 = tmp_path / "dest2"
        dest2.mkdir()
        make_file(src / NFD_ROSE, b"content")
        make_file(dest1 / NFC_ROSE, b"content")
        make_file(dest2 / NFC_ROSE, b"content")
        assert run(str(src), str(dest1), str(dest2)) == 0

    def test_sorting_stable_across_normalisation_forms(self, tmp_path):
        """
        The sorted merge in diff_three relies on path-string order.  Mixed
        NFC/NFD filenames must sort consistently so no spurious diff groups
        are produced.
        """
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        # NFD: bare 'e' (U+0065) + combining acute (U+0301)  →  "rosé"
        # NFC: precomposed 'é' (U+00E9)                       →  "rosé"
        # These are visually identical but byte-different before normalisation.
        names_nfd = [f"file_{i}_rose\u0301.txt" for i in range(5)]  # e + combining
        names_nfc = [f"file_{i}_ros\u00e9.txt" for i in range(5)]  # precomposed é
        for nfd, nfc in zip(names_nfd, names_nfc, strict=True):
            make_file(src / nfd, b"x")
            make_file(dest / nfc, b"x")
        assert run(str(src), str(dest)) == 0


class TestNfcNormalisationFullMode:
    """Same cross-normalisation scenarios under -f (hash every file)."""

    def test_nfd_src_nfc_dest_match_full(self, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        make_file(src / NFD_ROSE, b"content")
        make_file(dest / NFC_ROSE, b"content")
        assert run("-f", str(src), str(dest)) == 0

    def test_nfc_src_nfd_dest_match_full(self, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        make_file(src / NFC_ROSE, b"content")
        make_file(dest / NFD_ROSE, b"content")
        assert run("-f", str(src), str(dest)) == 0

    def test_nfd_vs_nfc_different_content_mismatch_full(self, tmp_path):
        """Same name (NFC≡NFD) but different hash → full mode must catch it."""
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        make_file(src / NFD_ROSE, b"aaa")
        make_file(dest / NFC_ROSE, b"bbb")  # same size different content
        assert run("-f", str(src), str(dest)) == 1

    def test_three_way_nfd_nfc_mix_match_full(self, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        dest1 = tmp_path / "dest1"
        dest1.mkdir()
        dest2 = tmp_path / "dest2"
        dest2.mkdir()
        make_file(src / NFD_ROSE, b"content")
        make_file(dest1 / NFC_ROSE, b"content")
        make_file(dest2 / NFC_ROSE, b"content")
        assert run("-f", str(src), str(dest1), str(dest2)) == 0

    def test_accented_in_subdir_match_full(self, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        (src / "sub").mkdir()
        (dest / "sub").mkdir()
        make_file(src / "sub" / NFD_ROSE, b"img")
        make_file(dest / "sub" / NFC_ROSE, b"img")
        assert run("-f", str(src), str(dest)) == 0


class TestNfcNormalisationIgnoreMode:
    """Cross-normalisation under -i (flat/ignore-structure mode)."""

    def test_nfd_src_nfc_dest_match_ignore(self, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        (src / "sub").mkdir()
        make_file(src / "sub" / NFD_ROSE, b"data")
        make_file(dest / NFC_ROSE, b"data")
        assert run("-i", str(src), str(dest)) == 0

    def test_nfc_src_nfd_dest_match_ignore(self, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        (dest / "sub").mkdir()
        make_file(src / NFC_ROSE, b"data")
        make_file(dest / "sub" / NFD_ROSE, b"data")
        assert run("-i", str(src), str(dest)) == 0

    def test_three_way_nfd_nfc_ignore_match(self, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        dest1 = tmp_path / "dest1"
        dest1.mkdir()
        dest2 = tmp_path / "dest2"
        dest2.mkdir()
        (src / "sub").mkdir()
        make_file(src / "sub" / NFD_ROSE, b"data")
        make_file(dest1 / NFC_ROSE, b"data")
        make_file(dest2 / NFC_ROSE, b"data")
        assert run("-i", str(src), str(dest1), str(dest2)) == 0


class TestNfcNormalisationDiffMode:
    """Cross-normalisation under --diff (lookback-style two-way output)."""

    def test_nfd_src_nfc_dest_match_diff(self, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        make_file(src / NFD_ROSE, b"content")
        make_file(dest / NFC_ROSE, b"content")
        assert run("--diff", str(src), str(dest)) == 0

    def test_nfd_src_nfc_dest_mismatch_diff(self, tmp_path, capsys):
        """Size mismatch with NFD/NFC filenames still surfaces correctly."""
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        make_file(src / NFD_ROSE, b"aaa")
        make_file(dest / NFC_ROSE, b"bbbb")
        assert run("--diff", str(src), str(dest)) == 1
        out = capsys.readouterr().out
        # The normalised (NFC) filename must appear in the diff output
        assert NFC_ROSE in out


class TestNfcNormalisationEmptyDirs:
    """Cross-normalisation with accented directory names and empty-dir markers."""

    def test_accented_dir_shared_both_sides_no_marker(self, tmp_path, capsys):
        """
        An accented directory present on both sides (one NFD, one NFC) should
        not generate a spurious empty-dir marker - the dir must be recognised
        as shared.
        """
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        (src / NFD_DIR).mkdir()
        (dest / NFC_DIR).mkdir()
        make_file(src / NFD_DIR / "file.txt", b"data")
        make_file(dest / NFC_DIR / "file.txt", b"data")
        # Files and directory are equivalent after NFC normalisation → match
        assert run(str(src), str(dest)) == 0

    def test_accented_dir_absent_from_dest_reported(self, tmp_path, capsys):
        """
        An accented directory present only in src must still appear in the
        diff output even after NFC normalisation.
        """
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        (src / NFD_DIR).mkdir()  # no matching dir in dest
        run(str(src), str(dest))
        out = capsys.readouterr().out
        # NFC form of the dir name should appear in the output
        assert NFC_DIR + "/" in out

    def test_accented_dir_file_missing_from_dest_no_dir_marker(self, tmp_path, capsys):
        """
        Shared accented directory (NFD on src, NFC on dest), file missing from
        dest.  Only the file diff should appear - no spurious dir marker.
        """
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        (src / NFD_DIR).mkdir()
        (dest / NFC_DIR).mkdir()
        make_file(src / NFD_DIR / "file.txt", b"data")
        # dest has the dir but not the file
        assert run(str(src), str(dest)) == 1
        out = capsys.readouterr().out
        diff_lines = [line.strip() for line in out.splitlines()]
        assert not any(line.endswith((NFC_DIR + "/", NFD_DIR + "/")) for line in diff_lines)


class TestNfcNormalisationMolist:
    """NFC normalisation is reflected in --molist TSV output."""

    def test_molist_nfd_filename_stored_as_nfc(self, tmp_path, chdir):
        """TSV listing must contain the NFC form of an NFD-named file."""
        src = tmp_path / "src"
        src.mkdir()
        make_file(src / NFD_ROSE, b"data")
        run("--molist", str(src))
        content = (chdir / f"molist_{src.name}.tsv").read_text(encoding="utf-8")
        for line in content.splitlines()[1:]:  # skip header
            path_col = line.split("\t")[-1]
            assert unicodedata.is_normalized("NFC", path_col), f"path in TSV is not NFC: {path_col!r}"
        assert NFC_ROSE in content


# ---------------------------------------------------------------------------
# Fuzz tests
# ---------------------------------------------------------------------------


def _random_ascii_name(rng: random.Random, min_len: int = 3, max_len: int = 20) -> str:
    """Generate a random ASCII filename (no path separators, no NULs)."""
    safe = string.ascii_letters + string.digits + " ._-"
    length = rng.randint(min_len, max_len)
    return "".join(rng.choice(safe) for _ in range(length)) + ".bin"


def _random_content(rng: random.Random, max_bytes: int = 256) -> bytes:
    size = rng.randint(0, max_bytes)
    return bytes(rng.randint(0, 255) for _ in range(size))


class TestFuzz:
    """
    Property-based / randomised tests that exercise triplecheck end-to-end
    with varied file trees, ensuring no crashes and correct exit codes across
    many random inputs.
    """

    SEEDS: ClassVar[list[int]] = list(range(20))  # deterministic; extend for deeper coverage

    @pytest.mark.parametrize("seed", SEEDS)
    def test_fuzz_identical_trees_always_match(self, tmp_path, seed):
        """
        Two identical randomly-generated directory trees must always compare
        as equal (exit 0) in both metadata and full mode.
        """
        rng = random.Random(seed)
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()

        n_files = rng.randint(1, 30)
        n_dirs = rng.randint(0, 5)
        dirs = [""]
        for _ in range(n_dirs):
            parent = rng.choice(dirs)
            name = _random_ascii_name(rng, 3, 10).replace(".", "_")
            dirs.append(f"{parent}/{name}" if parent else name)

        for _ in range(n_files):
            rel_dir = rng.choice(dirs)
            name = _random_ascii_name(rng)
            content = _random_content(rng)
            for root in (src, dest):
                if rel_dir:
                    (root / rel_dir).mkdir(parents=True, exist_ok=True)
                    make_file(root / rel_dir / name, content)
                else:
                    make_file(root / name, content)

        assert run(str(src), str(dest)) == 0
        assert run("-f", str(src), str(dest)) == 0

    @pytest.mark.parametrize("seed", SEEDS)
    def test_fuzz_one_modified_file_always_detected(self, tmp_path, seed):
        """
        After copying a random tree, mutating exactly one file must make -f
        report a mismatch (exit 1).  Metadata mode is allowed to miss
        same-size mutations (and often will), so we only assert on -f.
        """
        rng = random.Random(seed + 100)  # different seed space from above
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()

        n_files = rng.randint(2, 20)
        candidates = []
        for i in range(n_files):
            name = f"file_{i:03d}.bin"
            content = _random_content(rng)
            make_file(src / name, content)
            make_file(dest / name, content)
            candidates.append((name, content))

        # Mutate one file in dest
        victim_name, victim_content = rng.choice(candidates)
        # Produce different content (same or different length - doesn't matter
        # for -f, which hashes)
        new_content = bytes((b ^ 0xFF) for b in victim_content) or b"\x00"
        make_file(dest / victim_name, new_content)

        assert run("-f", str(src), str(dest)) == 1

    @pytest.mark.parametrize("seed", SEEDS)
    def test_fuzz_three_way_identical_always_match(self, tmp_path, seed):
        """Three identical random trees always compare as equal."""
        rng = random.Random(seed + 200)
        src = tmp_path / "src"
        src.mkdir()
        dest1 = tmp_path / "dest1"
        dest1.mkdir()
        dest2 = tmp_path / "dest2"
        dest2.mkdir()

        n_files = rng.randint(1, 20)
        for _ in range(n_files):
            name = _random_ascii_name(rng)
            content = _random_content(rng)
            for root in (src, dest1, dest2):
                make_file(root / name, content)

        assert run(str(src), str(dest1), str(dest2)) == 0
        assert run("-f", str(src), str(dest1), str(dest2)) == 0

    @pytest.mark.parametrize("seed", SEEDS)
    def test_fuzz_extra_file_in_dest_detected(self, tmp_path, seed):
        """An extra file in dest that is absent from src must be reported."""
        rng = random.Random(seed + 300)
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()

        n_files = rng.randint(1, 15)
        for i in range(n_files):
            name = f"shared_{i:03d}.bin"
            content = _random_content(rng)
            make_file(src / name, content)
            make_file(dest / name, content)

        extra_name = "extra_only_in_dest.bin"
        make_file(dest / extra_name, _random_content(rng))

        assert run(str(src), str(dest)) == 1
        assert run("-f", str(src), str(dest)) == 1

    @pytest.mark.parametrize("seed", SEEDS)
    def test_fuzz_missing_file_in_dest_detected(self, tmp_path, seed):
        """A file present in src but absent from dest must be reported."""
        rng = random.Random(seed + 400)
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()

        n_files = rng.randint(2, 15)
        names_contents = []
        for i in range(n_files):
            name = f"file_{i:03d}.bin"
            content = _random_content(rng)
            make_file(src / name, content)
            make_file(dest / name, content)
            names_contents.append(name)

        # Remove one file from dest
        victim = rng.choice(names_contents)
        (dest / victim).unlink()

        assert run(str(src), str(dest)) == 1
        assert run("-f", str(src), str(dest)) == 1

    @pytest.mark.parametrize("seed", SEEDS)
    def test_fuzz_unicode_names_no_crash(self, tmp_path, seed):
        """
        Random unicode filenames - including accented Latin, CJK, Arabic,
        emoji, and mixed NFC/NFD - must never cause an unhandled exception.
        The exit code is not asserted; survival (no crash) is the guarantee.
        """
        rng = random.Random(seed + 500)

        # Pool of tricky name templates
        templates = [
            "ros\u00e9_{}.txt",  # NFC é
            "rose\u0301_{}.txt",  # NFD é
            "\u65e5\u672c\u8a9e_{}.txt",  # CJK
            "\u0645\u0644\u0641_{}.txt",  # Arabic
            "emoji_\U0001f4c1_{}.txt",  # folder emoji
            "na\u00efve_{}.txt",  # NFC ï
            "nai\u0308ve_{}.txt",  # NFD ï
            "r\u00e9sum\u00e9_{}.txt",  # NFC
            "re\u0301sume\u0301_{}.txt",  # NFD
        ]

        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()

        n_files = rng.randint(3, 15)
        for i in range(n_files):
            tpl = rng.choice(templates)
            name = tpl.format(i)
            content = _random_content(rng)
            make_file(src / name, content)
            make_file(dest / name, content)

        # Must not raise
        rc = run(str(src), str(dest))
        assert rc in (0, 1)
        rc = run("-f", str(src), str(dest))
        assert rc in (0, 1)

    @pytest.mark.parametrize("seed", SEEDS)
    def test_fuzz_exclude_patterns_no_crash(self, tmp_path, seed):
        """
        Random trees with random -e patterns applied must not crash and must
        return a valid exit code.
        """
        rng = random.Random(seed + 600)
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()

        extensions = [".log", ".tmp", ".bak", ".bin", ".txt"]
        n_files = rng.randint(2, 20)
        for i in range(n_files):
            ext = rng.choice(extensions)
            name = f"file_{i:03d}{ext}"
            content = _random_content(rng)
            make_file(src / name, content)
            # Randomly omit from dest to exercise mismatch paths too
            if rng.random() > 0.2:
                make_file(dest / name, content)

        # Pick a random subset of extension patterns to exclude
        patterns = rng.sample([f"*{e}" for e in extensions], k=rng.randint(0, 3))
        cmd = []
        for p in patterns:
            cmd += ["-e", p]

        rc = run(*cmd, str(src), str(dest))
        assert rc in (0, 1, 2)

    @pytest.mark.parametrize("seed", SEEDS)
    def test_fuzz_deep_nesting_no_crash(self, tmp_path, seed):
        """
        Randomly deep directory trees (up to 8 levels) must not crash and must
        return a consistent result when src and dest are identical.
        """
        rng = random.Random(seed + 700)
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()

        depth = rng.randint(1, 8)
        path_parts = [f"level_{d}" for d in range(depth)]
        rel = "/".join(path_parts)
        (src / rel).mkdir(parents=True)
        (dest / rel).mkdir(parents=True)

        n_files = rng.randint(1, 10)
        for i in range(n_files):
            name = f"file_{i}.bin"
            content = _random_content(rng)
            make_file(src / rel / name, content)
            make_file(dest / rel / name, content)

        assert run(str(src), str(dest)) == 0
        assert run("-f", str(src), str(dest)) == 0

    @pytest.mark.parametrize("seed", SEEDS)
    def test_fuzz_ignore_mode_scrambled_structure(self, tmp_path, seed):
        """
        Scatter identical files into completely different folder structures in
        src and dest.  Default mode must fail (paths differ); -i must pass
        (flat file list is identical).
        """
        rng = random.Random(seed + 800)
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()

        n_files = rng.randint(5, 30)
        for _ in range(n_files):
            name = _random_ascii_name(rng)
            content = _random_content(rng)

            src_depth = rng.randint(0, 4)
            src_dir = src / "/".join(f"d{rng.randint(0, 9)}" for _ in range(src_depth))
            src_dir.mkdir(parents=True, exist_ok=True)
            make_file(src_dir / name, content)

            dest_depth = rng.randint(0, 4)
            dest_dir = dest / "/".join(f"f{rng.randint(0, 9)}" for _ in range(dest_depth))
            dest_dir.mkdir(parents=True, exist_ok=True)
            make_file(dest_dir / name, content)

        # Structures differ so default mode must report a mismatch.
        assert run(str(src), str(dest)) == 1
        # Flat file lists are identical so -i must report a match.
        assert run("-i", str(src), str(dest)) == 0

    @pytest.mark.parametrize("seed", SEEDS)
    def test_fuzz_conflicting_duplicates_ignore_mode(self, tmp_path, seed):
        """
        Place the same filename with different content in two subdirectories of
        src - a conflicting duplicate under -i.  Must exit 2, never crash.
        """
        rng = random.Random(seed + 900)
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()

        conflict_name = _random_ascii_name(rng)

        dir1 = src / "loc1"
        dir1.mkdir()
        make_file(dir1 / conflict_name, b"version 1")

        dir2 = src / "loc2"
        dir2.mkdir()
        make_file(dir2 / conflict_name, b"version 2 longer")

        make_file(dest / conflict_name, b"version 1")

        # Background noise files that match on both sides.
        for _ in range(rng.randint(1, 10)):
            name = _random_ascii_name(rng)
            content = _random_content(rng)
            make_file(src / name, content)
            make_file(dest / name, content)

        # Default mode sees different paths - just a mismatch, not a collision.
        assert run(str(src), str(dest)) == 1
        # Ignore mode detects the conflicting duplicate and must exit 2.
        assert run("-i", str(src), str(dest)) == 2


# ---------------------------------------------------------------------------
# --molist with no arguments defaults to cwd
# ---------------------------------------------------------------------------


class TestMolistCwdDefault:
    """
    `triplecheck --molist` with no path arguments should use the current
    working directory as the target, rather than erroring or printing help.
    """

    def test_bare_molist_creates_tsv_for_cwd(self, tmp_path, chdir):
        """Bare --molist produces molist_<cwd-name>.tsv in the cwd."""
        make_file(chdir / "alpha.txt", b"aaa")
        make_file(chdir / "beta.txt", b"bbb")
        rc = run("--molist")
        assert rc == 0
        assert (chdir / f"molist_{chdir.name}.tsv").exists()

    def test_bare_molist_tsv_contains_files(self, tmp_path, chdir):
        """The TSV produced by bare --molist lists the files in cwd."""
        make_file(chdir / "file.txt", b"hello")
        run("--molist")
        content = (chdir / f"molist_{chdir.name}.tsv").read_text(encoding="utf-8")
        assert "file.txt" in content

    def test_bare_molist_full_mode_writes_hash_tsv(self, tmp_path, chdir):
        """--molist -f with no path defaults to cwd and writes a hash TSV."""
        f = make_file(chdir / "file.txt", b"hello")
        rc = run("--molist", "-f")
        assert rc == 0
        content = (chdir / f"molist_{chdir.name}.tsv").read_text(encoding="utf-8")
        assert content.startswith("xxh64\tfilepath")
        assert f"{hash_one(f, 'xxh64')}\tfile.txt" in content

    def test_bare_molist_with_exclude(self, tmp_path, chdir):
        """--molist -e with no path defaults to cwd and respects exclusion."""
        make_file(chdir / "keep.txt", b"data")
        make_file(chdir / "skip.log", b"log")
        run("--molist", "-e", "*.log")
        content = (chdir / f"molist_{chdir.name}.tsv").read_text(encoding="utf-8")
        assert "keep.txt" in content
        assert "skip.log" not in content

    def test_bare_molist_empty_cwd_still_succeeds(self, tmp_path, chdir):
        """--molist on an empty cwd should exit 0 and write a header-only TSV."""
        rc = run("--molist")
        assert rc == 0
        tsv = chdir / f"molist_{chdir.name}.tsv"
        assert tsv.exists()
        lines = tsv.read_text(encoding="utf-8").splitlines()
        assert len(lines) == 1  # header only
        assert lines[0].startswith("size\t")

    def test_explicit_path_still_works_alongside_fix(self, tmp_path, chdir):
        """Providing an explicit path with --molist still uses that path (not cwd)."""
        src = tmp_path / "src"
        src.mkdir()
        make_file(src / "deep.txt", b"x")
        rc = run("--molist", str(src))
        assert rc == 0
        assert (chdir / f"molist_{src.name}.tsv").exists()
        # cwd TSV must not have been created
        assert not (chdir / f"molist_{chdir.name}.tsv").exists()


# ---------------------------------------------------------------------------
# Forward slashes in molist TSV output
# ---------------------------------------------------------------------------


class TestMolistForwardSlashes:
    """
    Paths stored in TSV files must always use forward slashes as the path
    separator, regardless of the OS separator (important on Windows where
    os.sep is backslash).
    """

    def test_nested_file_uses_forward_slash(self, tmp_path, chdir):
        """A file in a subdirectory must be stored with '/' not os.sep."""
        src = tmp_path / "src"
        src.mkdir()
        (src / "sub").mkdir()
        make_file(src / "sub" / "file.txt", b"data")
        run("--molist", str(src))
        content = (chdir / f"molist_{src.name}.tsv").read_text(encoding="utf-8")
        # The separator in the TSV must always be '/'
        for line in content.splitlines()[1:]:  # skip header
            path_col = line.split("\t")[-1]
            assert "/" in path_col
            assert "\\" not in path_col, f"backslash found in TSV path: {path_col!r}"

    def test_deeply_nested_file_uses_forward_slash(self, tmp_path, chdir):
        """Forward slashes are used at every level of nesting."""
        src = tmp_path / "src"
        src.mkdir()
        (src / "a" / "b" / "c").mkdir(parents=True)
        make_file(src / "a" / "b" / "c" / "deep.txt", b"deep")
        run("--molist", str(src))
        content = (chdir / f"molist_{src.name}.tsv").read_text(encoding="utf-8")
        assert "a/b/c/deep.txt" in content
        assert "a\\b\\c\\deep.txt" not in content

    def test_flat_file_has_no_separator(self, tmp_path, chdir):
        """A top-level file has no path separator at all - neither / nor \\."""
        src = tmp_path / "src"
        src.mkdir()
        make_file(src / "flat.txt", b"data")
        run("--molist", str(src))
        content = (chdir / f"molist_{src.name}.tsv").read_text(encoding="utf-8")
        for line in content.splitlines()[1:]:
            path_col = line.split("\t")[-1]
            assert "/" not in path_col
            assert "\\" not in path_col

    def test_no_backslashes_in_any_path(self, tmp_path, chdir):
        """Exhaustive check: no backslash appears anywhere in path columns."""
        src = tmp_path / "src"
        src.mkdir()
        (src / "x" / "y").mkdir(parents=True)
        make_file(src / "top.txt", b"t")
        make_file(src / "x" / "mid.txt", b"m")
        make_file(src / "x" / "y" / "bot.txt", b"b")
        run("--molist", str(src))
        content = (chdir / f"molist_{src.name}.tsv").read_text(encoding="utf-8")
        for line in content.splitlines()[1:]:
            path_col = line.split("\t")[-1]
            assert "\\" not in path_col, f"backslash in: {path_col!r}"


# ---------------------------------------------------------------------------
# --mocompare
# ---------------------------------------------------------------------------


class TestMocompare:
    """Tests for comparing two or three saved molist TSV files with --mocompare."""

    # --- basic two-way match / mismatch ---

    def test_two_identical_molists_match(self, identical_dirs, chdir):
        """Two molists from identical dirs compare as equal."""
        src, dest = identical_dirs
        run("--molist", str(src), str(dest))
        tsv_src = chdir / f"molist_{src.name}.tsv"
        tsv_dest = chdir / f"molist_{dest.name}.tsv"
        assert run("--mocompare", str(tsv_src), str(tsv_dest)) == 0

    def test_two_different_molists_mismatch(self, different_dirs, chdir):
        """Two molists from different dirs compare as not equal."""
        src, dest = different_dirs
        run("--molist", str(src), str(dest))
        tsv_src = chdir / f"molist_{src.name}.tsv"
        tsv_dest = chdir / f"molist_{dest.name}.tsv"
        assert run("--mocompare", str(tsv_src), str(tsv_dest)) == 1

    def test_mocompare_match_prints_success(self, identical_dirs, chdir, capsys):
        """A matching mocompare prints the 🎉 message."""
        src, dest = identical_dirs
        run("--molist", str(src), str(dest))
        tsv_src = chdir / f"molist_{src.name}.tsv"
        tsv_dest = chdir / f"molist_{dest.name}.tsv"
        run("--mocompare", str(tsv_src), str(tsv_dest))
        assert "match" in capsys.readouterr().out.lower()

    def test_mocompare_mismatch_prints_diff_lines(self, different_dirs, chdir, capsys):
        """A mismatching mocompare prints column headers and differing rows."""
        src, dest = different_dirs
        run("--molist", str(src), str(dest))
        tsv_src = chdir / f"molist_{src.name}.tsv"
        tsv_dest = chdir / f"molist_{dest.name}.tsv"
        capsys.readouterr()
        run("--mocompare", str(tsv_src), str(tsv_dest))
        lines = capsys.readouterr().out.splitlines()
        assert lines[0] == "src  dest"
        assert "≠" in lines[1]

    def test_mocompare_identifies_missing_file(self, tmp_path, chdir, capsys):
        """A file present in src but absent from dest appears in mocompare output."""
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        make_file(src / "common.txt", b"shared")
        make_file(src / "only_src.txt", b"extra")
        make_file(dest / "common.txt", b"shared")
        run("--molist", str(src), str(dest))
        tsv_src = chdir / f"molist_{src.name}.tsv"
        tsv_dest = chdir / f"molist_{dest.name}.tsv"
        run("--mocompare", str(tsv_src), str(tsv_dest))
        out = capsys.readouterr().out
        assert "only_src.txt" in out
        assert "∄" in out

    # --- three-way ---

    def test_three_identical_molists_match(self, identical_dirs_three, chdir):
        """Three molists from identical dirs compare as equal."""
        src, dest1, dest2 = identical_dirs_three
        run("--molist", str(src), str(dest1), str(dest2))
        tsvs = [chdir / f"molist_{p.name}.tsv" for p in (src, dest1, dest2)]
        assert run("--mocompare", *[str(t) for t in tsvs]) == 0

    def test_three_molists_one_differs(self, dirs_one_differs, chdir):
        """Three molists where one dir differs - mocompare reports mismatch."""
        src, dest1, dest2 = dirs_one_differs
        run("--molist", str(src), str(dest1), str(dest2))
        tsvs = [chdir / f"molist_{p.name}.tsv" for p in (src, dest1, dest2)]
        assert run("--mocompare", *[str(t) for t in tsvs]) == 1

    def test_three_molists_one_differs_shows_symbols(self, dirs_one_differs, chdir, capsys):
        """Three-way mocompare output shows = for matching entries and ≠ for the outlier."""
        src, dest1, dest2 = dirs_one_differs
        run("--molist", str(src), str(dest1), str(dest2))
        tsvs = [chdir / f"molist_{p.name}.tsv" for p in (src, dest1, dest2)]
        run("--mocompare", *[str(t) for t in tsvs])
        out = capsys.readouterr().out
        assert "=" in out
        assert "≠" in out

    def test_three_molists_missing_file_shows_absent_symbol(self, dirs_missing_file_in_one, chdir, capsys):
        """Three-way mocompare shows ∄ when a file is absent from one molist."""
        src, dest1, dest2 = dirs_missing_file_in_one
        run("--molist", str(src), str(dest1), str(dest2))
        tsvs = [chdir / f"molist_{p.name}.tsv" for p in (src, dest1, dest2)]
        run("--mocompare", *[str(t) for t in tsvs])
        out = capsys.readouterr().out
        assert "∄" in out

    # --- --diff flag composing with --mocompare ---

    def test_mocompare_diff_mode_match(self, identical_dirs, chdir):
        """--mocompare --diff on identical molists exits 0."""
        src, dest = identical_dirs
        run("--molist", str(src), str(dest))
        tsv_src = chdir / f"molist_{src.name}.tsv"
        tsv_dest = chdir / f"molist_{dest.name}.tsv"
        assert run("--mocompare", "--diff", str(tsv_src), str(tsv_dest)) == 0

    def test_mocompare_diff_mode_mismatch(self, different_dirs, chdir):
        """--mocompare --diff on differing molists exits 1."""
        src, dest = different_dirs
        run("--molist", str(src), str(dest))
        tsv_src = chdir / f"molist_{src.name}.tsv"
        tsv_dest = chdir / f"molist_{dest.name}.tsv"
        assert run("--mocompare", "--diff", str(tsv_src), str(tsv_dest)) == 1

    def test_mocompare_diff_mode_output_format(self, different_dirs, chdir, capsys):
        """--mocompare --diff output lines start with < or >."""
        src, dest = different_dirs
        run("--molist", str(src), str(dest))
        tsv_src = chdir / f"molist_{src.name}.tsv"
        tsv_dest = chdir / f"molist_{dest.name}.tsv"
        run("--mocompare", "--diff", str(tsv_src), str(tsv_dest))
        out = capsys.readouterr().out
        diff_lines = [ln for ln in out.splitlines() if ln.startswith(("<", ">"))]
        assert len(diff_lines) >= 2
        for line in diff_lines:
            assert line[1] == " ", f"expected space after sigil: {line!r}"

    def test_mocompare_diff_mode_rejected_for_three(self, identical_dirs_three, chdir):
        """--mocompare --diff with three TSVs must exit with an error."""
        src, dest1, dest2 = identical_dirs_three
        run("--molist", str(src), str(dest1), str(dest2))
        tsvs = [chdir / f"molist_{p.name}.tsv" for p in (src, dest1, dest2)]
        with pytest.raises(SystemExit) as exc:
            run("--mocompare", "--diff", *[str(t) for t in tsvs])
        assert exc.value.code != 0

    # --- hash-mode TSVs (produced by --molist -f) ---

    def test_mocompare_rejects_mixed_modes(self, tmp_path, chdir, capsys):
        """A hash TSV and a size TSV cannot be meaningfully compared."""
        sizes = chdir / "molist_sizes.tsv"
        sizes.write_text("size\tfilepath\n4\tfile.bin\n", encoding="utf-8")
        hashes = chdir / "molist_hashes.tsv"
        hashes.write_text("hash\tfilepath\nabcd1234\tfile.bin\n", encoding="utf-8")
        with pytest.raises(SystemExit) as exc:
            run("--mocompare", str(sizes), str(hashes))
        assert exc.value.code == 2
        assert "Error: cannot compare a hash TSV with a size TSV" in capsys.readouterr().err

    def test_mocompare_hash_tsvs_match(self, identical_dirs, chdir, capsys):
        """Hash TSVs from identical dirs match, with hash-mode wording."""
        src, dest = identical_dirs
        run("-f", "--molist", str(src), str(dest))
        capsys.readouterr()
        rc = run("--mocompare", str(chdir / f"molist_{src.name}.tsv"), str(chdir / f"molist_{dest.name}.tsv"))
        assert rc == 0
        assert "hashes" in capsys.readouterr().out.lower()

    @pytest.mark.parametrize("algo", ["xxh64", "xxh128", "blake3", "crc32c"])
    def test_hash_tsv_is_headed_by_its_algorithm(self, identical_dirs, chdir, algo):
        """So that two of them say, before a digest is compared, whether they can be."""
        src, dest = identical_dirs
        assert run("--molist", "-f", "-a", algo, str(src), str(dest)) == 0
        tsvs = [chdir / f"molist_{d.name}.tsv" for d in (src, dest)]
        for tsv in tsvs:
            header, *rows = tsv.read_text(encoding="utf-8").splitlines()
            assert header == f"{algo}\tfilepath"
            assert f"{hash_one(src / 'alpha.txt', algo)}\talpha.txt" in rows
        assert run("--mocompare", *[str(tsv) for tsv in tsvs]) == 0

        # Flat (-i), the second column's header changes and the first does not.
        assert run("--molist", "-f", "-i", "-a", algo, str(src)) == 0
        assert tsvs[0].read_text(encoding="utf-8").splitlines()[0] == f"{algo}\tfilename"

    def test_mocompare_refuses_tsvs_of_different_algorithms(self, identical_dirs, chdir, capsys):
        """
        Their digests never agree: compared, every file of two identical trees
        showed as different, with nothing to say the files were not why.
        """
        src, dest = identical_dirs
        run("--molist", "-f", "-a", "xxh64", str(src))
        run("--molist", "-f", "-a", "blake3", str(dest))
        one, other = (str((chdir / f"molist_{d.name}.tsv").resolve()) for d in (src, dest))
        capsys.readouterr()
        with pytest.raises(SystemExit) as exc:
            run("--mocompare", one, other)
        assert exc.value.code == 2
        assert capsys.readouterr().err == (
            f"Error: cannot compare TSVs hashed with different algorithms: '{one}' is xxh64, '{other}' is blake3"
            " - recreate them with the same -a\n"
        )

        # crc32c is what a bucket's listing holds, and the one a local listing has to be asked for.
        run("--molist", "-f", "-a", "crc32c", str(dest))
        with pytest.raises(SystemExit) as exc:
            run("--mocompare", "--diff", one, other)
        assert exc.value.code == 2
        assert capsys.readouterr().err.endswith(
            f"'{other}' is crc32c - recreate them with the same -a (crc32c if one is a bucket's)\n"
        )

    def test_mocompare_tells_the_algorithm_of_a_tsv_headed_hash(self, identical_dirs, chdir, capsys):
        """
        A listing saved before the header named the algorithm: its digests'
        length tells which.
        """
        src, dest = identical_dirs
        run("--molist", "-f", str(src))  # xxh64
        run("--molist", "-f", "-a", "blake3", str(dest))
        now, other = (chdir / f"molist_{d.name}.tsv" for d in (src, dest))
        before = chdir / "saved_before.tsv"
        before.write_text(now.read_text(encoding="utf-8").replace("xxh64\t", "hash\t", 1), encoding="utf-8")

        # With one of the same algorithm it compares, whichever way that one says it...
        assert run("--mocompare", str(before), str(now)) == 0
        capsys.readouterr()
        # ...and with one of another it is refused, by name.
        with pytest.raises(SystemExit) as exc:
            run("--mocompare", str(before), str(other))
        assert exc.value.code == 2
        assert f"'{before.resolve()}' is xxh64, '{other.resolve()}' is blake3" in capsys.readouterr().err

    def test_mocompare_takes_a_tsv_that_does_not_tell_its_algorithm(self, chdir, capsys):
        """
        Headed 'hash', with nothing in it to tell by: compared with any, as it
        always was.
        """
        untold = chdir / "untold.tsv"
        untold.write_text("hash\tfilepath\n\tempty/\n", encoding="utf-8")
        told = chdir / "told.tsv"
        told.write_text("crc32c\tfilepath\n\tempty/\n", encoding="utf-8")
        third = chdir / "third.tsv"
        third.write_text("blake3\tfilepath\n\tempty/\n", encoding="utf-8")
        assert run("--mocompare", str(untold), str(told)) == 0
        assert "hashes" in capsys.readouterr().out.lower()

        # It is left out of the telling when the others disagree.
        with pytest.raises(SystemExit):
            run("--mocompare", str(untold), str(told), str(third))
        err = capsys.readouterr().err
        assert f"'{told.resolve()}' is crc32c, '{third.resolve()}' is blake3" in err
        assert "untold" not in err

    @pytest.mark.parametrize("full", [(), ("-f",)], ids=["sizes", "hashes"])
    def test_mocompare_refuses_a_tsv_made_with_i_with_one_made_without(self, identical_dirs_three, chdir, capsys, full):
        """
        One holds file names and the other paths: compared, every file in a
        folder of two identical trees showed as missing from both.
        """
        src, dest1, dest2 = identical_dirs_three
        run("--molist", *full, str(src))
        run("--molist", *full, "-i", str(dest1), str(dest2))
        paths, names, names2 = (str((chdir / f"molist_{d.name}.tsv").resolve()) for d in (src, dest1, dest2))
        capsys.readouterr()
        with pytest.raises(SystemExit) as exc:
            run("--mocompare", paths, names)
        assert exc.value.code == 2
        assert capsys.readouterr().err == (
            f"Error: cannot compare a TSV made with -i with one made without: '{paths}' has file paths, "
            f"'{names}' has file names - recreate them the same way\n"
        )

        # Each of them is told of, in the order given.
        with pytest.raises(SystemExit) as exc:
            run("--mocompare", names, paths, names2)
        assert exc.value.code == 2
        assert (
            f"'{names}' has file names, '{paths}' has file paths, '{names2}' has file names" in capsys.readouterr().err
        )

        # Two made with -i compare as they did.
        assert run("--mocompare", names, names2) == 0

    def test_mocompare_hash_tsvs_catch_same_size_corruption(self, tmp_path, chdir, capsys):
        """Same-size, different-content files: size TSVs match, hash TSVs differ."""
        src = tmp_path / "src"
        dest = tmp_path / "dest"
        src.mkdir()
        dest.mkdir()
        make_file(src / "clip.bin", b"aaaa")
        make_file(dest / "clip.bin", b"abca")  # same size, corrupted
        run("--molist", str(src), str(dest))
        size_src = chdir / f"molist_{src.name}.tsv"
        size_dest = chdir / f"molist_{dest.name}.tsv"
        assert run("--mocompare", str(size_src), str(size_dest)) == 0
        run("-f", "--molist", str(src), str(dest))  # overwrites with hash TSVs
        capsys.readouterr()
        assert run("--mocompare", str(size_src), str(size_dest)) == 1
        assert "≠" in capsys.readouterr().out

    def test_mocompare_hash_tsvs_three_way(self, identical_dirs_three, chdir):
        """Three hash TSVs compare with the same machinery."""
        dirs = identical_dirs_three
        run("-f", "--molist", *(str(d) for d in dirs))
        tsvs = [str(chdir / f"molist_{d.name}.tsv") for d in dirs]
        assert run("--mocompare", *tsvs) == 0

    def test_mocompare_hash_tsv_suppresses_shared_empty_dir(self, tmp_path, chdir, capsys):
        """Empty-dir suppression applies to hash TSVs too (marker value is '')."""
        src = tmp_path / "src"
        dest = tmp_path / "dest"
        src.mkdir()
        dest.mkdir()
        (src / "common").mkdir()  # empty in src...
        (dest / "common").mkdir()  # ...but populated in dest
        make_file(dest / "common" / "file.txt", b"data")
        make_file(src / "file.txt", b"data")
        make_file(dest / "file.txt", b"data")
        run("-f", "--molist", str(src), str(dest))
        capsys.readouterr()
        rc = run("--mocompare", str(chdir / f"molist_{src.name}.tsv"), str(chdir / f"molist_{dest.name}.tsv"))
        out = capsys.readouterr().out
        # src's "common/" marker is suppressed (dir exists in dest); only
        # dest's extra file remains as a difference.
        assert not any(line.endswith("common/") for line in out.splitlines())
        assert "common/file.txt" in out
        assert rc == 1

    def test_mocompare_match_message_mentions_size(self, identical_dirs, chdir, capsys):
        """On match, size-mode TSVs produce a message mentioning 'names and sizes'."""
        src, dest = identical_dirs
        run("--molist", str(src), str(dest))
        tsv_src = chdir / f"molist_{src.name}.tsv"
        tsv_dest = chdir / f"molist_{dest.name}.tsv"
        run("--mocompare", str(tsv_src), str(tsv_dest))
        out = capsys.readouterr().out.lower()
        assert "names" in out or "sizes" in out

    # --- error cases ---

    def test_mocompare_rejects_directory_path(self, identical_dirs, chdir):
        """--mocompare with a directory instead of a TSV file must exit with error."""
        src, dest = identical_dirs
        run("--molist", str(src), str(dest))
        tsv_src = chdir / f"molist_{src.name}.tsv"
        with pytest.raises(SystemExit) as exc:
            run("--mocompare", str(tsv_src), str(src))  # src is a dir, not a TSV
        assert exc.value.code != 0

    def test_mocompare_rejects_nonexistent_file(self, identical_dirs, chdir):
        """--mocompare with a path that doesn't exist must exit with error."""
        src, dest = identical_dirs
        run("--molist", str(src), str(dest))
        tsv_src = chdir / f"molist_{src.name}.tsv"
        ghost = chdir / "ghost.tsv"
        with pytest.raises(SystemExit) as exc:
            run("--mocompare", str(tsv_src), str(ghost))
        assert exc.value.code != 0

    def test_mocompare_rejects_malformed_tsv(self, identical_dirs, chdir):
        """A TSV file without the expected header column causes a clean error exit."""
        src, _ = identical_dirs
        run("--molist", str(src))
        bad_tsv = chdir / "bad.tsv"
        bad_tsv.write_text("col1\tcol2\nvalue\tpath\n", encoding="utf-8")
        tsv_src = chdir / f"molist_{src.name}.tsv"
        with pytest.raises(SystemExit) as exc:
            run("--mocompare", str(tsv_src), str(bad_tsv))
        assert exc.value.code != 0

    # --- empty-dir marker suppression (parity with live comparison) ---

    def test_mocompare_suppresses_marker_for_dir_present_in_other_tree(self, tmp_path, chdir, capsys):
        """
        src has subdir/info.txt; dest has subdir/ (empty).  Like a live
        comparison, mocompare must report only the missing file - not a
        spurious 'subdir/' missing-directory line.
        """
        src = tmp_path / "src"
        dest = tmp_path / "dest"
        (src / "subdir").mkdir(parents=True)
        (dest / "subdir").mkdir(parents=True)
        make_file(src / "subdir" / "info.txt", b"info")
        run("--molist", str(src))
        run("--molist", str(dest))
        assert run("--mocompare", str(chdir / "molist_src.tsv"), str(chdir / "molist_dest.tsv")) == 1
        out = capsys.readouterr().out
        assert "subdir/info.txt" in out
        assert not any(line.rstrip().endswith("subdir/") for line in out.splitlines())

    def test_mocompare_still_reports_entirely_absent_dir(self, tmp_path, chdir, capsys):
        """A directory missing from the other tree altogether is still reported."""
        src = tmp_path / "src"
        dest = tmp_path / "dest"
        (src / "only_here").mkdir(parents=True)
        dest.mkdir()
        run("--molist", str(src))
        run("--molist", str(dest))
        assert run("--mocompare", str(chdir / "molist_src.tsv"), str(chdir / "molist_dest.tsv")) == 1
        out = capsys.readouterr().out
        assert "only_here/" in out

    def test_mocompare_suppression_three_way(self, tmp_path, chdir, capsys):
        """Three-way: a dir empty in one tree but populated elsewhere is not
        reported as missing, only its files are."""
        trees = []
        for name in ("src", "dest1", "dest2"):
            tree = tmp_path / name
            (tree / "subdir").mkdir(parents=True)
            trees.append(tree)
        make_file(trees[0] / "subdir" / "info.txt", b"info")
        make_file(trees[1] / "subdir" / "info.txt", b"info")
        for tree in trees:
            run("--molist", str(tree))
        tsvs = [str(chdir / f"molist_{t.name}.tsv") for t in trees]
        assert run("--mocompare", *tsvs) == 1
        out = capsys.readouterr().out
        assert "subdir/info.txt" in out
        assert not any(line.rstrip().endswith("subdir/") for line in out.splitlines())

    # --- round-trip consistency with live comparison ---

    def test_mocompare_matches_live_shared_empty_dir(self, tmp_path, chdir, capsys):
        """TSV comparison prints the same groups as the live comparison when
        one side's shared directory is empty."""
        src = tmp_path / "src"
        dest = tmp_path / "dest"
        (src / "subdir").mkdir(parents=True)
        (dest / "subdir").mkdir(parents=True)
        make_file(src / "subdir" / "info.txt", b"info")
        live_rc = run(str(src), str(dest))
        live_out = capsys.readouterr().out.replace(os.sep, "/")
        run("--molist", str(src))
        run("--molist", str(dest))
        capsys.readouterr()  # drain the "Listing saved to …" lines
        mocompare_rc = run("--mocompare", str(chdir / "molist_src.tsv"), str(chdir / "molist_dest.tsv"))
        mocompare_out = capsys.readouterr().out
        assert live_rc == mocompare_rc
        assert live_out == mocompare_out

    def test_mocompare_matches_live_comparison_result_identical(self, identical_dirs, chdir):
        """mocompare result agrees with a live comparison for identical dirs."""
        src, dest = identical_dirs
        live_rc = run(str(src), str(dest))
        run("--molist", str(src), str(dest))
        tsv_src = chdir / f"molist_{src.name}.tsv"
        tsv_dest = chdir / f"molist_{dest.name}.tsv"
        mocompare_rc = run("--mocompare", str(tsv_src), str(tsv_dest))
        assert live_rc == mocompare_rc

    def test_mocompare_matches_live_comparison_result_different(self, different_dirs, chdir):
        """mocompare result agrees with a live comparison for different dirs."""
        src, dest = different_dirs
        live_rc = run(str(src), str(dest))
        run("--molist", str(src), str(dest))
        tsv_src = chdir / f"molist_{src.name}.tsv"
        tsv_dest = chdir / f"molist_{dest.name}.tsv"
        mocompare_rc = run("--mocompare", str(tsv_src), str(tsv_dest))
        assert live_rc == mocompare_rc

    def test_mocompare_matches_live_three_way_identical(self, identical_dirs_three, chdir):
        """Three-way mocompare agrees with a live three-way comparison (identical)."""
        src, dest1, dest2 = identical_dirs_three
        live_rc = run(str(src), str(dest1), str(dest2))
        run("--molist", str(src), str(dest1), str(dest2))
        tsvs = [chdir / f"molist_{p.name}.tsv" for p in (src, dest1, dest2)]
        mocompare_rc = run("--mocompare", *[str(t) for t in tsvs])
        assert live_rc == mocompare_rc

    def test_mocompare_matches_live_three_way_differs(self, dirs_one_differs, chdir):
        """Three-way mocompare agrees with a live three-way comparison (differs)."""
        src, dest1, dest2 = dirs_one_differs
        live_rc = run(str(src), str(dest1), str(dest2))
        run("--molist", str(src), str(dest1), str(dest2))
        tsvs = [chdir / f"molist_{p.name}.tsv" for p in (src, dest1, dest2)]
        mocompare_rc = run("--mocompare", *[str(t) for t in tsvs])
        assert live_rc == mocompare_rc


# ---------------------------------------------------------------------------
# --mocompare with NFC normalisation
# ---------------------------------------------------------------------------


NFC_ROSE = "ros\u00e9.txt"  # é as a single code point  (NFC)
NFD_ROSE = "rose\u0301.txt"  # e + combining acute accent (NFD)


class TestMocompareNfc:
    """
    TSV files written by --molist always store paths in NFC.  --mocompare
    must normalise paths loaded from TSVs too, so that a TSV produced from
    an APFS volume (NFD) compares correctly against one from an exFAT volume
    (NFC) - the canonical cross-platform use-case.
    """

    def test_mocompare_nfd_vs_nfc_tsv_match(self, tmp_path, chdir):
        """
        Two TSVs where one has an NFD-written filename and the other NFC
        compare as equal, because both are normalised to NFC on load.
        """
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        # Simulate: APFS produced NFD, exFAT produced NFC
        make_file(src / NFD_ROSE, b"content")
        make_file(dest / NFC_ROSE, b"content")
        run("--molist", str(src), str(dest))
        tsv_src = chdir / f"molist_{src.name}.tsv"
        tsv_dest = chdir / f"molist_{dest.name}.tsv"
        # Both TSVs store NFC (written by _write_listing), and mocompare
        # normalises on load - result must be a match.
        assert run("--mocompare", str(tsv_src), str(tsv_dest)) == 0

    def test_mocompare_manually_crafted_nfd_tsv(self, tmp_path, chdir):
        """
        A TSV file crafted by hand with NFD paths (simulating a pre-fix tool
        or a tool on another OS) is still normalised to NFC on load, so it
        compares correctly against an NFC TSV.
        """
        src = tmp_path / "src"
        src.mkdir()
        make_file(src / NFC_ROSE, b"content")

        # Write a TSV manually using NFD paths (as if from an older version)
        nfd_tsv = chdir / "molist_nfd.tsv"
        nfd_tsv.write_text(
            f"size\tfilepath\n7\t{NFD_ROSE}\n",
            encoding="utf-8",
        )

        # Write the live NFC TSV via --molist
        run("--molist", str(src))
        nfc_tsv = chdir / f"molist_{src.name}.tsv"

        # mocompare must treat them as equal
        assert run("--mocompare", str(nfc_tsv), str(nfd_tsv)) == 0

    def test_molist_tsv_paths_are_nfc(self, tmp_path, chdir):
        """
        Every path stored by --molist is in NFC form, regardless of the
        normalisation form the OS handed back.
        """
        src = tmp_path / "src"
        src.mkdir()
        make_file(src / NFD_ROSE, b"data")
        run("--molist", str(src))
        content = (chdir / f"molist_{src.name}.tsv").read_text(encoding="utf-8")
        for line in content.splitlines()[1:]:
            path_col = line.split("\t")[-1]
            assert unicodedata.is_normalized("NFC", path_col), f"TSV path is not NFC: {path_col!r}"

    def test_mocompare_nfd_vs_nfc_size_mismatch_still_differs(self, tmp_path, chdir):
        """
        Even with NFC normalisation, a genuine size difference between
        NFD-named and NFC-named files is still reported as a mismatch.
        """
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        make_file(src / NFD_ROSE, b"aaa")
        make_file(dest / NFC_ROSE, b"bbbb")  # same name (NFC≡NFD), different size
        run("--molist", str(src), str(dest))
        tsv_src = chdir / f"molist_{src.name}.tsv"
        tsv_dest = chdir / f"molist_{dest.name}.tsv"
        assert run("--mocompare", str(tsv_src), str(tsv_dest)) == 1


# ---------------------------------------------------------------------------
# What the walk cannot read ends the run
# ---------------------------------------------------------------------------

_DENIED = PermissionError(errno.EACCES, "Permission denied")


def _walk(root: Path, appledouble: bool = False, exclude: list[str] | None = None) -> triplecheck.Scan:
    """The one walk over `root`, `exclude` being -e patterns."""
    return triplecheck.scan_tree(str(root), appledouble, triplecheck.exclude_spec(exclude) if exclude else None)


class _BrokenScan(_FakeScan):
    """A directory whose listing breaks off part-way: a failing disk, a share that went away."""

    def __iter__(self):
        raise OSError(errno.EIO, "Input/output error")


def _scandir_failing_at(target: Path, error: OSError | None = None):
    """os.scandir that cannot read `target`: it raises `error`, or with none given the listing breaks off."""
    real_scandir = os.scandir

    def scandir(path="."):
        if str(path) != str(target):
            return real_scandir(path)
        if error is None:
            return _BrokenScan()
        raise error

    return scandir


def _scandir_with_entry(name: str, **answers):
    """
    os.scandir whose entry `name` answers is_dir / is_file / stat as `answers`
    says: with the value given, or by raising it when it is an OSError.
    """
    real_scandir = os.scandir

    def scandir(path="."):
        with real_scandir(path) as it:
            entries = list(it)
        for i, entry in enumerate(entries):
            if entry.name == name:
                double = mock.MagicMock(wraps=entry)
                double.name, double.path = entry.name, entry.path
                for call, answer in answers.items():
                    if isinstance(answer, OSError):
                        getattr(double, call).side_effect = answer
                    else:
                        getattr(double, call).return_value = answer
                entries[i] = double
        return _FakeScan(entries)

    return scandir


class TestUnreadableEndsTheRun:
    """
    A folder that cannot be read, or an entry the OS will not answer for, ends
    the run with the OS's reason, in the one walk a tree is given. It
    used to be left out, which made it an empty folder: unreadable in two
    copies, it matched whatever each of them held.

    The refusals are simulated here, so these run everywhere; the class below
    uses real permissions where they bind.
    """

    @pytest.fixture
    def tree(self, tmp_path):
        """src/file.txt and src/sub/inner.txt"""
        src = tmp_path / "src"
        (src / "sub").mkdir(parents=True)
        make_file(src / "file.txt", b"data")
        make_file(src / "sub" / "inner.txt", b"inner")
        return src

    @staticmethod
    def ended(exc, capsys, path: Path, reason: str) -> None:
        """The run ended with the usage status and one line naming `path` and the OS's `reason`."""
        assert exc.value.code == 2
        assert capsys.readouterr().err == f"Error: '{path}' cannot be read: {reason}\n"

    def test_folder_that_cannot_be_opened(self, tree, monkeypatch, capsys):
        monkeypatch.setattr(os, "scandir", _scandir_failing_at(tree / "sub", _DENIED))
        with pytest.raises(SystemExit) as exc:
            _walk(tree)
        self.ended(exc, capsys, tree / "sub", "Permission denied")

    def test_root_that_cannot_be_opened(self, tree, monkeypatch, capsys):
        monkeypatch.setattr(os, "scandir", _scandir_failing_at(tree, _DENIED))
        with pytest.raises(SystemExit) as exc:
            _walk(tree)
        self.ended(exc, capsys, tree, "Permission denied")

    def test_folder_whose_listing_breaks_off(self, tree, monkeypatch, capsys):
        monkeypatch.setattr(os, "scandir", _scandir_failing_at(tree / "sub"))
        with pytest.raises(SystemExit) as exc:
            _walk(tree)
        self.ended(exc, capsys, tree / "sub", "Input/output error")

    @pytest.mark.parametrize(
        "answers",
        [
            {"is_dir": _DENIED},
            {"is_dir": False, "is_file": _DENIED},
            {"is_dir": False, "is_file": True, "stat": _DENIED},
        ],
        ids=["is_dir", "is_file", "stat"],
    )
    def test_entry_the_os_will_not_answer_for(self, tree, monkeypatch, capsys, answers):
        """The last is what a file is in a folder that can be listed but not entered."""
        monkeypatch.setattr(os, "scandir", _scandir_with_entry("file.txt", **answers))
        with pytest.raises(SystemExit) as exc:
            _walk(tree)
        self.ended(exc, capsys, tree / "file.txt", "Permission denied")

    @pytest.mark.parametrize(
        ("name", "exclude"),
        [(".DS_Store", None), ("._clip.mov", None), ("notes.tmp", ["*.tmp"])],
        ids=["built-in exclusion", "AppleDouble without -X", "-e"],
    )
    def test_file_left_out_is_never_asked_about(self, tree, monkeypatch, name, exclude):
        """So nothing the comparison ignores can end it."""
        make_file(tree / name)
        monkeypatch.setattr(os, "scandir", _scandir_with_entry(name, stat=_DENIED))
        _walk(tree, exclude=exclude)

    def test_appledouble_file_is_asked_about_once_it_is_listed(self, tree, monkeypatch, capsys):
        make_file(tree / "._clip.mov")
        monkeypatch.setattr(os, "scandir", _scandir_with_entry("._clip.mov", stat=_DENIED))
        with pytest.raises(SystemExit) as exc:
            _walk(tree, appledouble=True)
        self.ended(exc, capsys, tree / "._clip.mov", "Permission denied")

    @pytest.mark.parametrize(
        ("name", "exclude"), [(".Trashes", None), ("cache", ["cache/"])], ids=["built-in exclusion", "-e"]
    )
    def test_folder_left_out_is_never_opened(self, tree, monkeypatch, name, exclude):
        """.Trashes and its like are shut by macOS itself at the root of a volume."""
        (tree / name).mkdir()
        monkeypatch.setattr(os, "scandir", _scandir_failing_at(tree / name, _DENIED))
        _walk(tree, exclude=exclude)


class TestUnreadableFoldersOnDisk:
    """
    The same through the CLI with real permissions, wherever they keep this
    user out: not on Windows, nor for root.
    """

    @pytest.fixture
    def shut(self, tmp_path):
        """
        Returns shut(mode, name="shut"): two copies of a tree, src and dest,
        each with a folder of that name and mode. dest's holds a file src's
        does not, so the two only match if the folder goes unread.
        """
        folders: list[Path] = []

        def make(mode: int, name: str = "shut") -> tuple[Path, Path]:
            roots = (tmp_path / "src", tmp_path / "dest")
            for root in roots:
                (root / name).mkdir(parents=True)
                make_file(root / "ok.txt", b"ok")
                make_file(root / name / "in.txt", b"in")
            make_file(roots[1] / name / "extra.txt", b"only in dest")
            for root in roots:
                folders.append(root / name)
                (root / name).chmod(mode)
            if os.access(roots[0] / name / "in.txt", os.F_OK):
                pytest.skip("permissions do not keep this user out here")
            return roots

        yield make
        for folder in folders:
            folder.chmod(0o700)

    @pytest.mark.parametrize(
        "flags", [[], ["-f"], ["-i"], ["--diff"], ["-f", "-i"]], ids=lambda flags: " ".join(flags) or "sizes"
    )
    def test_unreadable_in_both_copies_is_not_a_match(self, shut, capsys, monkeypatch, flags):
        src, dest = shut(0o000)
        monkeypatch.setattr(triplecheck, "_hash_all", lambda *_a, **_k: pytest.fail("hashed a tree it cannot read"))
        with pytest.raises(SystemExit) as exc:
            run(*flags, str(src), str(dest))
        assert exc.value.code == 2
        out, err = capsys.readouterr()
        assert f"{os.path.join('src', 'shut')}' cannot be read: Permission denied" in err
        assert out == ""

    def test_listable_but_not_enterable_is_not_a_match(self, shut, capsys):
        """r-- without x: its names can be read, nothing about them can. It used to look empty."""
        src, dest = shut(0o400)
        with pytest.raises(SystemExit) as exc:
            run(str(src), str(dest))
        assert exc.value.code == 2
        out, err = capsys.readouterr()
        assert f"{os.path.join('src', 'shut', 'in.txt')}' cannot be read: Permission denied" in err
        assert out == ""

    def test_given_as_a_path(self, shut, capsys):
        """It used to count as an empty folder."""
        src, dest = shut(0o000)
        with pytest.raises(SystemExit) as exc:
            run(str(src / "shut"), str(dest))
        assert exc.value.code == 2
        assert f"{os.path.join('src', 'shut')}' cannot be read: Permission denied" in capsys.readouterr().err

    def test_no_listing_is_saved(self, shut, chdir):
        src, dest = shut(0o000)
        for paths in ([str(src)], [str(dest), str(src)]):
            with pytest.raises(SystemExit) as exc:
                run("--molist", *paths)
            assert exc.value.code == 2
        assert list(chdir.iterdir()) == []

    def test_left_out_with_e_the_run_goes_on(self, shut):
        src, dest = shut(0o000)
        assert run("-e", "shut/", str(src), str(dest)) == 0

    @pytest.mark.parametrize(
        "name",
        [".Trashes", ".TemporaryItems", "lost+found", ".Trash-1000", "$RECYCLE.BIN", "System Volume Information"],
    )
    def test_folder_triplecheck_never_opens(self, shut, name):
        """OS junk that a volume keeps shut."""
        src, dest = shut(0o000, name=name)
        assert run(str(src), str(dest)) == 0


# ---------------------------------------------------------------------------
# _colourise - TTY colour paths
# ---------------------------------------------------------------------------


class TestColourise:
    """
    _colourise wraps lines in ANSI codes when supports_color approves of stdout.
    The decision itself (TTY, NO_COLOR / FORCE_COLOR, the Windows console mode)
    is mhl-suite's and tested there, so it is stubbed here: patching only
    sys.stdout.isatty leaves the answer to the host, and a Windows runner with
    no console attached says no.
    """

    @pytest.fixture
    def colour(self, monkeypatch):
        monkeypatch.setattr(triplecheck, "supports_color", lambda stream: True)

    @pytest.fixture
    def no_colour(self, monkeypatch):
        monkeypatch.setattr(triplecheck, "supports_color", lambda stream: False)

    @pytest.mark.usefixtures("colour")
    def test_absent_symbol_red(self):
        result = triplecheck._colourise("some line", "∄")
        assert result == f"{triplecheck.RED}some line{triplecheck.RESET}"

    @pytest.mark.usefixtures("colour")
    def test_mismatch_symbol_orange(self):
        result = triplecheck._colourise("some line", "≠")
        assert result == f"{triplecheck.ORANGE}some line{triplecheck.RESET}"

    @pytest.mark.usefixtures("colour")
    def test_secondary_match_group_orange(self):
        assert triplecheck._colourise("=₂", "=₂") == f"{triplecheck.ORANGE}=₂{triplecheck.RESET}"

    @pytest.mark.usefixtures("colour")
    def test_primary_match_group_unchanged(self):
        assert triplecheck._colourise("=₁", "=₁") == "=₁"

    @pytest.mark.usefixtures("colour")
    def test_other_symbol_unchanged(self):
        assert triplecheck._colourise("some line", "=") == "some line"

    @pytest.mark.usefixtures("no_colour")
    def test_no_colour_when_stdout_does_not_take_it(self):
        assert triplecheck._colourise("some line", "∄") == "some line"
        assert triplecheck._colourise("some line", "≠") == "some line"

    def test_asks_about_stdout(self, monkeypatch):
        asked = []
        monkeypatch.setattr(triplecheck, "supports_color", lambda stream: asked.append(stream) or False)
        triplecheck._colourise("some line", "∄")
        assert asked == [sys.stdout]


# ---------------------------------------------------------------------------
# _write_listing OSError + cmd_save unwritable cwd
# ---------------------------------------------------------------------------


class TestWriteListingErrors:
    def test_write_listing_oserror_exits(self, tmp_path, chdir):
        """_write_listing exits cleanly when the TSV cannot be written."""
        with mock.patch("pathlib.Path.open", side_effect=OSError("disk full")), pytest.raises(SystemExit) as exc:
            triplecheck._write_listing("test", [(3, "file.txt")], "size", ignore=False)
        assert exc.value.code != 0

    def test_cmd_save_write_failure_exits(self, tmp_path, chdir):
        """cmd_save exits cleanly when the listing cannot be written."""
        args = argparse.Namespace(full=False, ignore=False)
        src = tmp_path / "src"
        src.mkdir()
        with mock.patch("pathlib.Path.open", side_effect=OSError("read-only fs")), pytest.raises(SystemExit) as exc:
            triplecheck.cmd_save([src], [[(3, "file.txt")]], [[]], [[]], args)
        assert exc.value.code != 0


# ---------------------------------------------------------------------------
# --diff + edge cases in cmd_compare_dirs
# ---------------------------------------------------------------------------


class TestDiffModeEdgeCases:
    def test_diff_conflicting_dupes_exits_2(self, dirs_with_conflicting_dupes):
        """--diff exits 2 when conflicting duplicates are detected under -i."""
        src, dest = dirs_with_conflicting_dupes
        assert run("--diff", "-i", str(src), str(dest)) == 2

    def test_diff_identical_dupes_on_match_prints_warning(self, dirs_with_identical_dupes, capsys):
        """--diff -i on a match with identical dupes: warning is printed to stderr."""
        src, dest = dirs_with_identical_dupes
        rc = run("--diff", "-i", str(src), str(dest))
        assert rc == 0
        assert "👯" in capsys.readouterr().err

    def test_diff_full_mode_match_message(self, identical_dirs, capsys):
        """--diff -f on a match prints the 'file hashes … identical' message."""
        src, dest = identical_dirs
        run("--diff", "-f", str(src), str(dest))
        out = capsys.readouterr().out
        assert "hash" in out.lower()


# ---------------------------------------------------------------------------
# _load_molist edge cases
# ---------------------------------------------------------------------------


class TestLoadMolistEdgeCases:
    def test_blank_lines_in_tsv_are_skipped(self, tmp_path):
        """Blank lines interspersed in a TSV are silently ignored on load."""
        tsv = tmp_path / "molist_test.tsv"
        tsv.write_text("size\tfilepath\n3\talpha.txt\n\n5\tbeta.txt\n\n", encoding="utf-8")
        listing, kind, flat = triplecheck._load_molist(tsv)
        assert kind == "size"
        assert not flat
        assert len(listing) == 2
        paths = [e[1] for e in listing]
        assert "alpha.txt" in paths
        assert "beta.txt" in paths

    def test_malformed_line_no_tab_exits(self, tmp_path):
        """A line without a tab separator causes a clean SystemExit."""
        tsv = tmp_path / "bad.tsv"
        tsv.write_text("size\tfilepath\nNOTAVALIDLINE\n", encoding="utf-8")
        with pytest.raises(SystemExit) as exc:
            triplecheck._load_molist(tsv)
        assert exc.value.code != 0

    def test_oserror_reading_tsv_exits(self, tmp_path):
        """An OSError opening the TSV causes a clean SystemExit."""
        ghost = tmp_path / "ghost.tsv"
        # File does not exist - opening it raises FileNotFoundError (an OSError)
        with pytest.raises(SystemExit) as exc:
            triplecheck._load_molist(ghost)
        assert exc.value.code != 0

    def test_non_numeric_size_exits(self, tmp_path):
        """A size column that isn't an integer causes a clean SystemExit."""
        tsv = tmp_path / "bad.tsv"
        tsv.write_text("size\tfilepath\nnotanumber\tfile.txt\n", encoding="utf-8")
        with pytest.raises(SystemExit) as exc:
            triplecheck._load_molist(tsv)
        assert exc.value.code != 0

    @pytest.mark.parametrize("bad", ["3.5", "¾", "²", "1_000", " 4", "", "--1"])
    def test_non_decimal_sizes_exit(self, tmp_path, bad):
        """Fractions, superscripts, whitespace and other int()-adjacent
        values are rejected - only plain decimal digits (and the -1
        empty-dir marker) are valid sizes."""
        tsv = tmp_path / "bad.tsv"
        tsv.write_text(f"size\tfilepath\n{bad}\tfile.txt\n", encoding="utf-8")
        with pytest.raises(SystemExit) as exc:
            triplecheck._load_molist(tsv)
        assert exc.value.code != 0

    def test_empty_dir_marker_size_accepted(self, tmp_path):
        """The -1 empty-dir marker written by --molist loads back cleanly."""
        tsv = tmp_path / "molist_test.tsv"
        tsv.write_text("size\tfilepath\n-1\tsub/\n", encoding="utf-8")
        assert triplecheck._load_molist(tsv) == ([(-1, "sub/")], "size", False)

    @pytest.mark.parametrize("values", ["size", "xxh64"])
    def test_tsv_made_with_i_says_so(self, tmp_path, values):
        """Its second column is headed 'filename': what it holds are names, not paths."""
        tsv = tmp_path / "molist_test.tsv"
        tsv.write_text(f"{values}\tfilename\n", encoding="utf-8")
        assert triplecheck._load_molist(tsv) == ([], values, True)

    @pytest.mark.parametrize(
        "content",
        [
            b"size\tfilepath\n4\tcaf\xe9.mov\n",  # a name saved as Latin-1
            "size\tfilepath\n4\tcafé.mov\n".encode("utf-16"),  # the whole file saved as UTF-16
        ],
        ids=["latin-1 name", "utf-16 file"],
    )
    def test_tsv_that_is_not_utf8_exits(self, tmp_path, content, capsys):
        """With an error of its own, where it ended in a traceback."""
        tsv = tmp_path / "bad.tsv"
        tsv.write_bytes(content)
        with pytest.raises(SystemExit) as exc:
            triplecheck._load_molist(tsv)
        assert exc.value.code == 2
        assert capsys.readouterr().err == f"Error: '{tsv}' is not a molist TSV: it is not UTF-8 text\n"

    @pytest.mark.parametrize(
        ("algo", "digest"),
        [("crc32c", "9a71bb4c"), ("xxh64", "26c7827d889f6da3"), ("xxh128", "ab" * 16), ("blake3", "cd" * 32)],
    )
    def test_hash_tsv_loads_with_string_values_and_its_algorithm(self, tmp_path, algo, digest):
        """A hash TSV loads as (digest, path) rows, with the algorithm its header names."""
        tsv = tmp_path / "molist_test.tsv"
        tsv.write_text(f"{algo}\tfilepath\n{digest}\tfile.txt\n\tsub/\n", encoding="utf-8")
        assert triplecheck._load_molist(tsv) == ([(digest, "file.txt"), ("", "sub/")], algo, False)

        # One saved before the header named it says 'hash': the digests' length tells which it was.
        tsv.write_text(f"hash\tfilepath\n{digest}\tfile.txt\n\tsub/\n", encoding="utf-8")
        assert triplecheck._load_molist(tsv) == ([(digest, "file.txt"), ("", "sub/")], algo, False)

    def test_hash_tsv_header_takes_the_names_dash_a_takes(self, tmp_path):
        tsv = tmp_path / "molist_test.tsv"
        tsv.write_text("xxhash64\tfilepath\n26c7827d889f6da3\tfile.txt\n", encoding="utf-8")
        assert triplecheck._load_molist(tsv) == ([("26c7827d889f6da3", "file.txt")], "xxh64", False)

    @pytest.mark.parametrize(
        "rows",
        [
            "\tsub/\n",  # no digest at all: the empty-string marker of an empty folder
            "abcd1234\ta.txt\n26c7827d889f6da3\tb.txt\n",  # digests of two lengths
            "abcd12\ta.txt\n",  # of no algorithm's length
        ],
    )
    def test_hash_tsv_that_does_not_tell_its_algorithm(self, tmp_path, rows):
        """
        It loads all the same, as it always did: what it holds is 'hash', and no
        more is known.
        """
        tsv = tmp_path / "molist_test.tsv"
        tsv.write_text(f"hash\tfilepath\n{rows}", encoding="utf-8")
        listing, kind, _flat = triplecheck._load_molist(tsv)
        assert kind == "hash"
        assert len(listing) == rows.count("\n")

    @pytest.mark.parametrize("bad", ["xyz9", "ABCD1234", "12 34", "0x12ab"])
    def test_non_hex_hashes_exit(self, tmp_path, bad, capsys):
        """Hash values must be lowercase hex (or the empty-dir marker)."""
        tsv = tmp_path / "bad.tsv"
        tsv.write_text(f"hash\tfilepath\n{bad}\tfile.txt\n", encoding="utf-8")
        with pytest.raises(SystemExit) as exc:
            triplecheck._load_molist(tsv)
        assert exc.value.code == 2
        assert "has a malformed hash on line 2" in capsys.readouterr().err

    @pytest.mark.parametrize(("algo", "bad"), [("crc32c", "26c7827d889f6da3"), ("xxh64", "9a71bb4c"), ("blake3", "ab")])
    def test_hash_of_another_length_than_its_algorithm_s_exits(self, tmp_path, algo, bad, capsys):
        """A header that names the algorithm says how long its digests are."""
        tsv = tmp_path / "bad.tsv"
        tsv.write_text(f"{algo}\tfilepath\n{bad}\tfile.txt\n", encoding="utf-8")
        with pytest.raises(SystemExit) as exc:
            triplecheck._load_molist(tsv)
        assert exc.value.code == 2
        assert "has a malformed hash on line 2" in capsys.readouterr().err

    @pytest.mark.parametrize("header", ["md5\tfilepath", "HASH\tfilepath", "\tfilepath", "xxh64", ""])
    def test_header_that_is_no_listing_s_exits(self, tmp_path, header, capsys):
        tsv = tmp_path / "bad.tsv"
        tsv.write_text(f"{header}\n26c7827d889f6da3\tfile.txt\n", encoding="utf-8")
        with pytest.raises(SystemExit) as exc:
            triplecheck._load_molist(tsv)
        assert exc.value.code == 2
        err = capsys.readouterr().err
        assert "is not a molist TSV: the first column must be 'size' or a hash algorithm's name" in err


# ---------------------------------------------------------------------------
# cmd_mocompare output details
# ---------------------------------------------------------------------------


class TestMocompareOutputDetails:
    def test_mocompare_diff_match_message(self, identical_dirs, chdir, capsys):
        """--mocompare --diff on matching dirs prints the sizes match message."""
        src, dest = identical_dirs
        run("--molist", str(src), str(dest))
        tsv_src = chdir / f"molist_{src.name}.tsv"
        tsv_dest = chdir / f"molist_{dest.name}.tsv"
        run("--mocompare", "--diff", str(tsv_src), str(tsv_dest))
        assert "names and sizes" in capsys.readouterr().out.lower()

    def test_mocompare_multiple_diff_groups_one_row_each(self, tmp_path, chdir, capsys):
        """When mocompare finds more than one differing file, each gets one row under the header."""
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        make_file(src / "alpha.txt", b"aaa")
        make_file(src / "beta.txt", b"bbb")
        make_file(dest / "alpha.txt", b"aaaa")  # different size
        make_file(dest / "beta.txt", b"bbbbb")  # different size
        run("--molist", str(src), str(dest))
        tsv_src = chdir / f"molist_{src.name}.tsv"
        tsv_dest = chdir / f"molist_{dest.name}.tsv"
        capsys.readouterr()
        run("--mocompare", str(tsv_src), str(tsv_dest))
        lines = capsys.readouterr().out.splitlines()
        assert len(lines) == 3  # header + alpha.txt + beta.txt
        assert lines[0] == "src  dest"
        assert "alpha.txt" in lines[1]
        assert "beta.txt" in lines[2]


# ---------------------------------------------------------------------------
# N-way comparison (4+ paths) and subscripted equivalence classes
# ---------------------------------------------------------------------------


class TestNWay:
    def test_four_dirs_match(self, tmp_path):
        dirs = [tmp_path / f"d{i}" for i in range(1, 5)]
        for d in dirs:
            d.mkdir()
            make_file(d / "clip.mov", b"same")
        assert run(*[str(d) for d in dirs]) == 0

    def test_four_dirs_single_outlier_uses_plain_equals(self, tmp_path, capsys, monkeypatch):
        monkeypatch.setattr(triplecheck, "supports_color", lambda stream: False)
        dirs = [tmp_path / f"D{i}" for i in range(1, 5)]
        for d, data in zip(dirs, (b"aaa", b"aaa", b"aaa", b"different"), strict=True):
            d.mkdir()
            make_file(d / "clip.mov", data)
        assert run(*[str(d) for d in dirs]) == 1
        lines = capsys.readouterr().out.splitlines()
        assert lines == ["D1  D2  D3  D4", "=   =   =   ≠   clip.mov"]

    def test_four_dirs_two_matching_groups_use_subscripts(self, tmp_path, capsys, monkeypatch):
        monkeypatch.setattr(triplecheck, "supports_color", lambda stream: False)
        dirs = [tmp_path / f"D{i}" for i in range(1, 5)]
        for d, data in zip(dirs, (b"aaa", b"aaa", b"bbbbb", b"bbbbb"), strict=True):
            d.mkdir()
            make_file(d / "split.mov", data)
        assert run(*[str(d) for d in dirs]) == 1
        lines = capsys.readouterr().out.splitlines()
        assert lines == ["D1  D2  D3  D4", "=₁  =₁  =₂  =₂  split.mov"]

    def test_six_dirs_subscripts_outlier_and_missing(self, tmp_path, capsys, monkeypatch):
        monkeypatch.setattr(triplecheck, "supports_color", lambda stream: False)
        dirs = [tmp_path / f"D{i}" for i in range(1, 7)]
        for d in dirs:
            d.mkdir()
        for d, data in zip(dirs[:5], (b"aaa", b"aaa", b"bbbbb", b"bbbbb", b"ccccccc"), strict=True):
            make_file(d / "mix.mov", data)
        assert run(*[str(d) for d in dirs]) == 1
        lines = capsys.readouterr().out.splitlines()
        assert lines == ["D1  D2  D3  D4  D5  D6", "=₁  =₁  =₂  =₂  ≠   ∄   mix.mov"]

    def test_four_dirs_fallback_numbers_widen_for_subscripts(self, tmp_path, capsys, monkeypatch):
        monkeypatch.setattr(triplecheck, "supports_color", lambda stream: False)
        names = ("AlphaVolumeOne", "BetaVolumeTwo", "GammaVolumeThree", "DeltaVolumeFour")
        dirs = [tmp_path / name for name in names]
        for d, data in zip(dirs, (b"aaa", b"aaa", b"bbbbb", b"bbbbb"), strict=True):
            d.mkdir()
            make_file(d / "split.mov", data)
        assert run(*[str(d) for d in dirs]) == 1
        lines = capsys.readouterr().out.splitlines()
        assert lines[:4] == [f"{i}  {d.resolve()}" for i, d in enumerate(dirs, start=1)]
        assert lines[4] == ""
        assert lines[5] == "1   2   3   4"
        assert lines[6] == "=₁  =₁  =₂  =₂  split.mov"

    def test_four_files(self, tmp_path, capsys, monkeypatch):
        monkeypatch.setattr(triplecheck, "supports_color", lambda stream: False)
        files = [
            make_file(tmp_path / f"f{i}.bin", data) for i, data in enumerate((b"aa", b"aa", b"bb", b"bb"), start=1)
        ]
        assert run(*[str(f) for f in files]) == 1
        out = capsys.readouterr().out
        assert "=₁" in out
        assert "=₂" in out

    def test_four_way_mocompare(self, tmp_path, chdir):
        dirs = [tmp_path / f"D{i}" for i in range(1, 5)]
        for d in dirs:
            d.mkdir()
            make_file(d / "clip.mov", b"same")
        assert run("--molist", *[str(d) for d in dirs]) == 0
        tsvs = [chdir / f"molist_{d.name}.tsv" for d in dirs]
        assert run("--mocompare", *[str(t) for t in tsvs]) == 0

    def test_four_way_duplicate_warning_labels_dest3(self, tmp_path, capsys):
        dirs = [tmp_path / f"D{i}" for i in range(1, 5)]
        for d in dirs:
            d.mkdir()
            make_file(d / "a.txt", b"same")
        (dirs[3] / "sub").mkdir()
        make_file(dirs[3] / "sub" / "a.txt", b"different")
        assert run("-i", *[str(d) for d in dirs]) == 2
        assert "dest3" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# diff_sorted - the else branch (b's path sorts before a's current path)
# ---------------------------------------------------------------------------


class TestDiffSortedElseBranch:
    def test_b_entry_sorts_before_a_entry(self):
        """Entry only in b that sorts before the next a entry hits the else branch."""
        a = [(1, "beta.txt")]
        b = [(2, "alpha.txt"), (1, "beta.txt")]
        result = list(triplecheck.diff_sorted(a, b))
        assert (">", (2, "alpha.txt")) in result

    def test_interleaved_b_only_entries(self):
        """Multiple b-only entries interspersed with shared entries hit else repeatedly."""
        a = [(1, "b.txt"), (2, "d.txt")]
        b = [(9, "a.txt"), (1, "b.txt"), (9, "c.txt"), (2, "d.txt")]
        result = list(triplecheck.diff_sorted(a, b))
        sigil_paths = [(s, t[1]) for s, t in result]
        assert (">", "a.txt") in sigil_paths
        assert (">", "c.txt") in sigil_paths


# ---------------------------------------------------------------------------
# One walk per tree
# ---------------------------------------------------------------------------


class TestOneWalk:
    """
    A tree is walked once per run. The checks ahead of a comparison (a folder
    that cannot be read, names that are one name once normalised) and the
    tree's listing are built from the same read.
    """

    @pytest.fixture
    def trees(self, tmp_path):
        """src and dest: nested folders, an empty one, one holding only what is skipped; dest has a file more."""
        roots = []
        for name in ("src", "dest"):
            root = tmp_path / name
            (root / "reel" / "clip").mkdir(parents=True)
            (root / "empty").mkdir()
            (root / "only junk").mkdir()
            make_file(root / "only junk" / ".DS_Store", b"junk")
            make_file(root / "top.txt", b"top")
            make_file(root / "reel" / "clip" / "frame.ari", b"frame")
            roots.append(root)
        make_file(roots[1] / "reel" / "extra.txt", b"only in dest")
        return roots

    @pytest.fixture
    def opened(self, monkeypatch):
        """Counts, by folder, the times os.scandir opens it."""
        counts: Counter[str] = Counter()
        real_scandir = os.scandir

        def scandir(path="."):
            counts[os.path.realpath(path)] += 1
            return real_scandir(path)

        monkeypatch.setattr(os, "scandir", scandir)
        return counts

    @staticmethod
    def once_each(*roots: Path) -> dict[str, int]:
        """Every folder of the trees, opened once."""
        return {os.path.realpath(folder): 1 for root in roots for folder, _dirs, _files in os.walk(root)}

    @pytest.mark.parametrize(
        "flags",
        [[], ["-f"], ["-i"], ["-f", "-i"], ["--diff"], ["--molist"], ["--molist", "-f"]],
        ids=lambda flags: " ".join(flags) or "sizes",
    )
    def test_a_run_opens_every_folder_exactly_once(self, trees, opened, chdir, flags):
        src, dest = trees
        expected = self.once_each(src, dest)
        opened.clear()  # os.walk, above, opens folders too
        assert run(*flags, str(src), str(dest)) in (0, 1)
        assert dict(opened) == expected

    def test_a_single_listing_opens_every_folder_exactly_once(self, trees, opened, chdir):
        src, _dest = trees
        expected = self.once_each(src)
        opened.clear()
        assert run("--molist", str(src)) == 0
        assert dict(opened) == expected

    def test_scan_holds_what_the_checks_and_the_listing_need(self, trees):
        src, _dest = trees
        scan = triplecheck.scan_tree(str(src), appledouble=False)
        frame = os.path.join("reel", "clip", "frame.ari")
        assert dict(zip(scan.files, scan.sizes, strict=True)) == {"top.txt": 3, frame: 5}
        assert sorted(scan.empty_dirs) == ["empty", "only junk"]
        assert scan.dirs == {"empty/", "only junk/", "reel/", f"reel{os.sep}clip/"}
        assert scan.equivalent_names == []
        assert all(os.path.isfile(scan.prefix + rel) for rel in scan.files)

    def test_listing_is_built_without_opening_a_folder(self, trees, opened):
        src, dest = trees
        scans = [triplecheck.scan_tree(str(root), appledouble=False) for root in (src, dest)]
        frame = os.path.join("reel", "clip", "frame.ari")
        opened.clear()
        alone, _ident, _conflict = triplecheck.list_metadata(scans[0], ignore=False)
        beside, _ident, _conflict = triplecheck.list_metadata(scans[0], ignore=False, other_dirs=scans[1].dirs)
        assert not opened
        assert alone == [(-1, "empty/"), (-1, "only junk/"), (5, frame), (3, "top.txt")]
        assert beside == [(5, frame), (3, "top.txt")]  # the other tree has both empty folders too

    def test_files_are_hashed_by_the_names_on_disk(self, tmp_path, monkeypatch):
        """A listing shows a name in NFC; its file is opened by the spelling its directory gives."""
        root = tmp_path / "src"
        (root / "rose\u0301").mkdir(parents=True)
        make_file(root / "rose\u0301" / "rose\u0301.mov", b"data")
        on_disk = [
            os.path.join(str(root), folder, name) for folder in os.listdir(root) for name in os.listdir(root / folder)
        ]
        hashed: list[str] = []

        def record(paths, sizes, _algo):
            hashed.extend(paths)
            assert list(sizes) == [4]
            return ["00"]

        monkeypatch.setattr(triplecheck, "_hash_all", record)
        scan = triplecheck.scan_tree(str(root), appledouble=False)
        listing, _ident, _conflict = triplecheck.list_full(scan, "xxh64", ignore=False)
        assert hashed == on_disk
        assert listing == [("00", os.path.join("ros\u00e9", "ros\u00e9.mov"))]


# ---------------------------------------------------------------------------
# scan_tree - direct unit tests for what the walk passes over
# ---------------------------------------------------------------------------


class TestScanTreeSkips:
    def test_excluded_dir_parts_skipped(self, tmp_path):
        """Directories in EXCLUDED_DIR_PARTS are not descended into."""
        root = tmp_path / "root"
        root.mkdir()
        make_file(root / "keep.txt", b"x")
        forbidden = root / ".Trashes"
        forbidden.mkdir()
        make_file(forbidden / "junk.txt", b"junk")
        names = triplecheck.scan_tree(str(root), appledouble=False).files
        assert any("keep.txt" in n for n in names)
        assert not any("junk.txt" in n for n in names)

    def test_non_file_non_dir_entry_skipped(self, tmp_path):
        """A non-file, non-dir entry (e.g. a socket or named pipe) is skipped."""
        root = tmp_path / "root"
        root.mkdir()
        make_file(root / "real.txt", b"data")

        real_scandir = os.scandir

        def patched(path):
            it = real_scandir(path)
            entries = list(it)
            pipe = mock.MagicMock()
            pipe.name = "mypipe"
            pipe.path = str(root / "mypipe")
            pipe.is_dir.return_value = False
            pipe.is_file.return_value = False
            cm = mock.MagicMock()
            cm.__enter__ = mock.Mock(return_value=None)
            cm.__exit__ = mock.Mock(return_value=False)
            cm.__iter__ = mock.Mock(return_value=iter([*entries, pipe]))
            return cm

        with mock.patch("os.scandir", side_effect=patched):
            names = triplecheck.scan_tree(str(root), appledouble=False).files
        assert any("real.txt" in n for n in names)
        assert not any("mypipe" in n for n in names)

    def test_ds_store_skipped(self, tmp_path):
        """Files named .DS_Store are always skipped."""
        root = tmp_path / "root"
        root.mkdir()
        make_file(root / "file.txt", b"data")
        make_file(root / ".DS_Store", b"mac junk")
        names = triplecheck.scan_tree(str(root), appledouble=False).files
        assert any("file.txt" in n for n in names)
        assert not any(".DS_Store" in n for n in names)

    def test_appledouble_skipped_unless_flag_set(self, tmp_path):
        """AppleDouble (._*) files are skipped by default, included with appledouble=True."""
        root = tmp_path / "root"
        root.mkdir()
        make_file(root / "file.txt", b"data")
        make_file(root / "._file.txt", b"mac metadata")
        without = triplecheck.scan_tree(str(root), appledouble=False).files
        with_ = triplecheck.scan_tree(str(root), appledouble=True).files
        assert not any("._file.txt" in n for n in without)
        assert any("._file.txt" in n for n in with_)

    def test_root_with_trailing_separator(self, tmp_path):
        """A root ending in the path separator (like the filesystem root '/')
        must not eat the first character of every relative path."""
        root = tmp_path / "root"
        root.mkdir()
        (root / "sub").mkdir()
        make_file(root / "sub" / "file.txt", b"data")
        scan = triplecheck.scan_tree(str(root) + os.sep, appledouble=False)
        assert scan.files == [f"sub{os.sep}file.txt"]
        assert scan.prefix + scan.files[0] == str(root / "sub" / "file.txt")
