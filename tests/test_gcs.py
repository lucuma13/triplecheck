"""Tests for Google Cloud Storage (`gs://`) support: `gcloud storage objects list` and `gcloud storage folders list`."""

import base64
import json
import os
import subprocess
import sys

import fastcrc
import pytest

from triplecheck import gcs, triplecheck

# gcloud's own words, as the CLI (595.0.0) wrote them to stderr.
_NO_ACCOUNT = (
    "ERROR: (gcloud.storage.objects.list) You do not currently have an active account selected.\n"
    "Please run:\n\n  $ gcloud auth login\n\nto obtain new credentials.\n\n"
    "If you have already logged in with a different account, run:\n\n  $ gcloud config set account ACCOUNT\n\n"
    "to select an already authenticated account to use.\n"
)
_NO_BUCKET = "ERROR: (gcloud.storage.objects.list) gs://{bucket} not found: 404.\n"
_KEEPS_NO_FOLDERS = (
    "ERROR: (gcloud.storage.folders.list) B instance [{bucket}] is the subject of a conflict: "
    "The bucket does not support hierarchical namespace.\n"
)
_NO_FOLDERS_COMMAND = "ERROR: (gcloud.storage) Invalid choice: 'folders'.\nMaybe you meant:\n  gcloud storage buckets\n"
# Stands for whatever gcloud writes ahead of its error (a notice, a warning): a reason is read past it.
_NOISE = "A notice that is not the error.\n"

OBJECTS_CALL = ["/usr/bin/gcloud", "storage", "objects", "list", "{url}", "--format=json(name,size,crc32c_hash)"]
FOLDERS_CALL = ["/usr/bin/gcloud", "storage", "folders", "list", "{url}", "--format=json(name)"]


def _b64_crc(data: bytes) -> str:
    return base64.b64encode(fastcrc.crc32.iscsi(data).to_bytes(4, "big")).decode("ascii")


def _cloud_obj(name: str, data: bytes = b"x", *, crc: str | None = "AUTO") -> dict[str, object]:
    """An object as `gcloud storage objects list --format=json(name,size,crc32c_hash)` gives it."""
    entry: dict[str, object] = {"name": name, "size": len(data)}
    if crc == "AUTO":
        entry["crc32c_hash"] = _b64_crc(data)
    elif crc is not None:
        entry["crc32c_hash"] = crc
    return entry


class _Call:
    """A gcloud call that has been answered: what subprocess.Popen hands back, as far as gcs uses it."""

    def __init__(self, args: list[str], returncode: int, stdout: str, stderr: str) -> None:
        self.args, self.returncode, self._output = args, returncode, (stdout, stderr)

    def communicate(self) -> tuple[str, str]:
        return self._output


class FakeGcloud:
    """
    The gcloud CLI over buckets held in memory, answering the two listings as
    gcloud 595.0.0 was seen to answer them on real buckets:

      * `storage objects list gs://b/p/**` - every object under `p/`, a
        placeholder (a name ending in '/') among them; `[]` and exit 0 when
        there is none. Without the `/**`, the object of exactly that name.
      * `storage folders list gs://b/p` - `p/` and every folder under it, the
        empty ones too, where the bucket has a hierarchical namespace; an error
        where it has not.
      * exit 1 and a 404 for a bucket that is not there.

    `folders` names the buckets with a hierarchical namespace, each with the
    folders it holds beyond those its objects are in. `answer()` queues a reply
    to give in place of the next one of its kind.
    """

    def __init__(
        self, objects: dict[str, list[dict[str, object]]], folders: dict[str, list[str]] | None = None
    ) -> None:
        self.buckets: dict[str, list[dict[str, object]]] = {}
        for url, entries in objects.items():
            self.buckets.setdefault(url.removeprefix("gs://").partition("/")[0], []).extend(entries)
        self.folders = folders or {}
        self.calls: list[list[str]] = []
        self._queued: dict[str, list[tuple[int, str, str]]] = {"objects": [], "folders": []}

    def answer(self, kind: str, returncode: int = 0, stdout: str = "[]", stderr: str = "") -> None:
        self._queued[kind].append((returncode, stdout, stderr))

    def __call__(self, command: list[str], **_kwargs: object) -> _Call:
        self.calls.append(list(command))
        _binary, _storage, kind, _list, url, _format = command
        if self._queued[kind]:
            return _Call(command, *self._queued[kind].pop(0))
        bucket, _, path = url.removeprefix("gs://").partition("/")
        if bucket not in self.buckets:
            return _Call(command, 1, "[]", _NO_BUCKET.format(bucket=bucket))
        names = [str(entry["name"]) for entry in self.buckets[bucket]]
        if kind == "objects":
            under = path.removesuffix("**")
            wanted = (lambda name: name.startswith(under)) if path.endswith("**") else (lambda name: name == path)
            return _Call(command, 0, json.dumps([e for e in self.buckets[bucket] if wanted(str(e["name"]))]), "")
        if bucket not in self.folders:
            return _Call(command, 1, "[]", _KEEPS_NO_FOLDERS.format(bucket=bucket))
        # Every folder an object is in is one, and every folder above a folder.
        held: set[str] = set()
        for inside in [*names, *(f"{folder}/" for folder in self.folders[bucket])]:
            parts = inside.split("/")[:-1]
            held.update("/".join(parts[:depth]) + "/" for depth in range(1, len(parts) + 1))
        under = f"{path}/" if path else ""
        return _Call(command, 0, json.dumps([{"name": name} for name in sorted(held) if name.startswith(under)]), "")


def _mock_gcloud(
    monkeypatch,
    responses: dict[str, list[dict[str, object]]],
    folders: dict[str, list[str]] | None = None,
) -> FakeGcloud:
    """
    Put a FakeGcloud in gcloud's place: `responses` gives, by the URL a test
    lists, the objects its bucket holds (named from the bucket's root).
    """
    fake = FakeGcloud(responses, folders)
    monkeypatch.setattr(gcs.shutil, "which", lambda name: "/usr/bin/gcloud" if name == "gcloud" else None)
    monkeypatch.setattr(gcs.subprocess, "Popen", fake)
    return fake


def _calls(*calls: tuple[list[str], str]) -> list[list[str]]:
    """The gcloud command lines for (OBJECTS_CALL or FOLDERS_CALL, url) pairs."""
    return [[arg.format(url=url) for arg in template] for template, url in calls]


# ---------------------------------------------------------------------------
# Unit tests for triplecheck.gcs
# ---------------------------------------------------------------------------


class TestGcsHelpers:
    def test_is_gcs_url(self):
        assert gcs.is_gcs_url("gs://bucket/prefix")
        assert not gcs.is_gcs_url("/Volumes/drive")

    def test_parse_gcs_url_variants(self):
        assert gcs.parse_gcs_url("gs://my-bucket") == ("my-bucket", "")
        assert gcs.parse_gcs_url("gs://my-bucket/") == ("my-bucket", "")
        assert gcs.parse_gcs_url("gs://my-bucket/day1/A001/") == ("my-bucket", "day1/A001")

    @pytest.mark.parametrize("bad", ["gs://", "gs:///prefix"])
    def test_parse_gcs_url_rejects_missing_bucket(self, bad):
        with pytest.raises(gcs.GcsError, match="not a valid GCS URL"):
            gcs.parse_gcs_url(bad)

    @pytest.mark.parametrize(
        ("bad", "found"),
        [
            ("gs://b/GDM-26121*", "*"),
            ("gs://b/p/**", "*"),
            ("gs://b/day?", "?"),
            ("gs://b/Take [2]", "[ ]"),
            ("gs://b/Take 2]", "]"),
            ("gs://b*/p", "*"),
        ],
    )
    def test_parse_gcs_url_refuses_wildcards(self, bad, found):
        """`*`, `?`, `[` and `]` are what gcloud reads as wildcards, and would expand."""
        with pytest.raises(gcs.GcsError, match="has a wildcard in it") as exc:
            gcs.parse_gcs_url(bad)
        assert f"({found})" in str(exc.value)

    def test_canonical_url(self):
        assert gcs.canonical_url("gs://my-bucket/") == "gs://my-bucket"
        assert gcs.canonical_url("gs://my-bucket/day1/A001/") == "gs://my-bucket/day1/A001"
        with pytest.raises(gcs.GcsError, match="not a valid GCS URL"):
            gcs.canonical_url("gs://")

    def test_crc32c_hex_valid_and_invalid(self):
        assert gcs.crc32c_hex(_b64_crc(b"123456789")) == "e3069283"
        assert gcs.crc32c_hex("AAAAAA==") == "00000000"
        with pytest.raises(gcs.GcsError, match="invalid base64"):
            gcs.crc32c_hex("not!base64!")
        with pytest.raises(gcs.GcsError, match="unexpected crc32c length"):
            gcs.crc32c_hex(base64.b64encode(b"123").decode("ascii"))

    def test_listing_of_a_prefix(self, monkeypatch):
        fake = _mock_gcloud(
            monkeypatch,
            {
                "gs://b/p": [
                    _cloud_obj("p/a.txt", b"hello"),
                    _cloud_obj("p/sub/nocrc.txt", b"hi", crc=None),
                    _cloud_obj("other/unrelated.txt", b"nope"),
                ]
            },
        )
        target = gcs.list_gcs("gs://b/p/")
        assert (target.url, target.bucket, target.prefix, target.is_file) == ("gs://b/p", "b", "p", False)
        assert target.name == "p"
        assert target.parts == ("gs:", "b", "p")
        assert [(o.rel, o.size, o.crc32c) for o in target.objects] == [
            ("a.txt", 5, f"{fastcrc.crc32.iscsi(b'hello'):08x}"),
            ("sub/nocrc.txt", 2, None),
        ]
        assert target.folders == ()
        assert target.folders_unread is None  # a bucket that keeps no folders is no failure
        # One flat listing of the objects, one of the folders, and the object the URL may be the name of.
        assert fake.calls == _calls(
            (OBJECTS_CALL, "gs://b/p/**"), (FOLDERS_CALL, "gs://b/p"), (OBJECTS_CALL, "gs://b/p")
        )

    def test_listing_of_a_bucket_root(self, monkeypatch):
        fake = _mock_gcloud(monkeypatch, {"gs://b": [_cloud_obj("top.txt", b"abc")], "gs://bare": []})
        target = gcs.list_gcs("gs://b")
        assert target.name == "b"
        assert target.parts == ("gs:", "b")
        assert [o.rel for o in target.objects] == ["top.txt"]
        # A bucket's root is no object's name: that call is not made.
        assert fake.calls == _calls((OBJECTS_CALL, "gs://b/**"), (FOLDERS_CALL, "gs://b"))

        # A bucket with nothing in it is there all the same: an empty folder, not a missing one.
        empty = gcs.list_gcs("gs://bare")
        assert (empty.is_file, empty.objects, empty.folders) == (False, (), ())

    def test_single_object_is_found_by_its_exact_name(self, monkeypatch):
        fake = _mock_gcloud(monkeypatch, {"gs://b/p/clip.mov": [_cloud_obj("p/clip.mov", b"123456789")]})
        target = gcs.list_gcs("gs://b/p/clip.mov")
        assert target.is_file
        assert [(o.rel, o.size, o.crc32c) for o in target.objects] == [("", 9, "e3069283")]
        # Nothing is under an object's name: it is the third call that finds it, made with the other two.
        assert fake.calls == _calls(
            (OBJECTS_CALL, "gs://b/p/clip.mov/**"),
            (FOLDERS_CALL, "gs://b/p/clip.mov"),
            (OBJECTS_CALL, "gs://b/p/clip.mov"),
        )

    @pytest.mark.parametrize("url", ["gs://b/nope", "gs://b/p/clip", "gs://b/p/clip.mov/x"])
    def test_nothing_there_is_not_found(self, monkeypatch, url):
        """Neither a folder nor an object: the beginning of a name is not one either."""
        _mock_gcloud(monkeypatch, {"gs://b/p": [_cloud_obj("p/clip.mov")]})
        with pytest.raises(gcs.GcsError) as exc:
            gcs.list_gcs(url)
        assert str(exc.value) == f"'{url}' not found"

    def test_bucket_that_is_not_there(self, monkeypatch):
        _mock_gcloud(monkeypatch, {"gs://b/p": [_cloud_obj("p/clip.mov")]})
        with pytest.raises(gcs.GcsError) as exc:
            gcs.list_gcs("gs://missing/p")
        assert str(exc.value) == "'gs://missing/p' could not be listed: gs://missing not found: 404."

    def test_placeholder_objects_are_folders(self, monkeypatch):
        """In a bucket that keeps no folders, a folder with nothing in it is an object named for it."""
        _mock_gcloud(
            monkeypatch,
            {
                "gs://b/p": [
                    _cloud_obj("p/", b""),  # the prefix's own
                    _cloud_obj("p/THMBNL/", b""),
                    _cloud_obj("p/CLIPS/a.mov", b"hello"),
                    _cloud_obj("empty/", b""),
                ]
            },
        )
        target = gcs.list_gcs("gs://b/p")
        assert [o.rel for o in target.objects] == ["CLIPS/a.mov"]
        assert target.folders == ("THMBNL",)

        # A prefix that is only its placeholder is a folder, and an empty one.
        empty = gcs.list_gcs("gs://b/empty")
        assert (empty.is_file, empty.objects, empty.folders) == (False, (), ())

    def test_folders_of_a_bucket_that_keeps_them(self, monkeypatch):
        _mock_gcloud(
            monkeypatch,
            {"gs://b/p": [_cloud_obj("p/CLIPS/a.mov", b"hello")]},
            folders={"b": ["p/THMBNL", "p/deep/er", "elsewhere"]},
        )
        target = gcs.list_gcs("gs://b/p")
        assert [o.rel for o in target.objects] == ["CLIPS/a.mov"]
        assert target.folders == ("CLIPS", "THMBNL", "deep", "deep/er")
        assert target.folders_unread is None

        # An empty folder is a folder, whatever the call for an object of that name came back with.
        empty = gcs.list_gcs("gs://b/p/THMBNL")
        assert (empty.is_file, empty.objects, empty.folders) == (False, (), ())

    def test_folders_that_cannot_be_listed_leave_the_objects(self, monkeypatch):
        """A gcloud too old to list folders, say: the objects are all there, and the reason is kept."""
        fake = _mock_gcloud(monkeypatch, {"gs://b/p": [_cloud_obj("p/a.txt", b"hello")]})
        fake.answer("folders", 2, "", _NO_FOLDERS_COMMAND)
        target = gcs.list_gcs("gs://b/p")
        assert [o.rel for o in target.objects] == ["a.txt"]
        assert target.folders_unread == "Invalid choice: 'folders'."

        # With no object under it either, a prefix may be a folder of empty folders: there is no telling.
        fake.answer("folders", 2, "", _NO_FOLDERS_COMMAND)
        with pytest.raises(gcs.GcsError) as exc:
            gcs.list_gcs("gs://b/q")
        assert str(exc.value) == f"'gs://b/q' not found (and its folders could not be listed: {target.folders_unread})"

    def test_listing_that_is_not_the_prefix_s_is_refused(self, monkeypatch):
        """
        Objects that are not under the prefix are not its listing. Dropped, they
        would leave an empty folder, and two empty folders match.
        """
        fake = _mock_gcloud(monkeypatch, {"gs://b/p": []})
        fake.answer("objects", stdout=json.dumps([_cloud_obj("p/a.txt"), _cloud_obj("q/b.txt")]))
        with pytest.raises(gcs.GcsError, match=r"it lists 'q/b\.txt', which is not under it"):
            gcs.list_gcs("gs://b/p")

    @pytest.mark.parametrize(
        ("payload", "match"),
        [
            ("not json", "not JSON"),
            ("{}", "JSON array"),
            (json.dumps([{"size": 3}]), "an entry has no name"),
            (json.dumps(["p/a.txt"]), "an entry has no name"),
        ],
    )
    def test_malformed_listing_raises(self, monkeypatch, payload, match):
        fake = _mock_gcloud(monkeypatch, {"gs://b/p": []})
        fake.answer("objects", stdout=payload)
        with pytest.raises(gcs.GcsError, match=match):
            gcs.list_gcs("gs://b/p")

    def test_list_gcs_missing_gcloud_binary(self, monkeypatch):
        monkeypatch.setattr(gcs.shutil, "which", lambda _name: None)
        with pytest.raises(gcs.GcsError, match="needs the gcloud CLI"):
            gcs.list_gcs("gs://b/p")

    @pytest.mark.parametrize(
        ("stderr", "message"),
        [
            # The first ERROR: line, without gcloud's tag, read past what comes before it.
            (
                f"{_NOISE}ERROR: (gcloud.storage.objects.list) HTTPError 403: no access to list objects\nAdvice.\n",
                "'gs://b/p' could not be listed: HTTPError 403: no access to list objects",
            ),
            ("ERROR: permission denied\n", "'gs://b/p' could not be listed: permission denied"),
            # No ERROR: line: the last one written. Nothing written: the exit status.
            ("it broke\nfor this reason\n", "'gs://b/p' could not be listed: for this reason"),
            ("", "'gs://b/p' could not be listed: gcloud exited with status 2"),
            # Twelve lines whose last one is advice for another case: said in one.
            (_NO_ACCOUNT, "gcloud is not logged in: run gcloud auth login"),
            (_NOISE + _NO_ACCOUNT, "gcloud is not logged in: run gcloud auth login"),
        ],
    )
    def test_failure_gives_gcloud_s_reason(self, monkeypatch, stderr, message):
        fake = _mock_gcloud(monkeypatch, {"gs://b/p": []})
        fake.answer("objects", 2, "[]", stderr)
        with pytest.raises(gcs.GcsError) as exc:
            gcs.list_gcs("gs://b/p")
        assert str(exc.value) == message

    def test_failure_of_the_call_for_an_exact_name(self, monkeypatch):
        failed = (1, "[]", "ERROR: (gcloud.storage.objects.list) HTTPError 503: try again\n")
        fake = _mock_gcloud(monkeypatch, {"gs://b/p": [_cloud_obj("p/a.txt", b"hello")]})
        fake.answer("objects")  # nothing under it...
        fake.answer("objects", *failed)  # ...and no telling whether it is an object
        with pytest.raises(gcs.GcsError) as exc:
            gcs.list_gcs("gs://b/p")
        assert str(exc.value) == "'gs://b/p' could not be listed: HTTPError 503: try again"

        # With something under it, what it is has been told: that call is not looked at.
        fake.answer("objects", stdout=json.dumps([_cloud_obj("p/a.txt", b"hello")]))
        fake.answer("objects", *failed)
        assert [o.rel for o in gcs.list_gcs("gs://b/p").objects] == ["a.txt"]


class TestRunTogether:
    """gcs._run_together with real processes: this interpreter in gcloud's place."""

    def test_calls_overlap_and_come_back_in_order(self, tmp_path):
        """Each waits for the other to have started: run one after the other, the first would wait in vain."""
        script = (
            "import os, pathlib, sys, time\n"
            "mine, other = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])\n"
            "mine.touch()\n"
            "deadline = time.monotonic() + 60\n"
            "while not other.exists() and time.monotonic() < deadline:\n"
            "    time.sleep(0.01)\n"
            "print(mine.name, 'saw' if other.exists() else 'never saw', other.name)\n"
            "print('prompts off:', os.environ['CLOUDSDK_CORE_DISABLE_PROMPTS'], file=sys.stderr)\n"
            "sys.exit(int(sys.argv[3]))\n"
        )
        a, b = str(tmp_path / "a"), str(tmp_path / "b")
        first, second = gcs._run_together(
            [[sys.executable, "-c", script, a, b, "0"], [sys.executable, "-c", script, b, a, "3"]]
        )
        assert (first.returncode, first.stdout.strip(), first.stderr.strip()) == (0, "a saw b", "prompts off: 1")
        assert (second.returncode, second.stdout.strip(), second.stderr.strip()) == (3, "b saw a", "prompts off: 1")

    def test_what_ends_the_wait_ends_the_calls(self, tmp_path, monkeypatch):
        """
        Ctrl+C and SIGTERM reach the wait as an exception. So does a second call
        that cannot be started, which is the one a test can raise at will: the
        first, a minute from done, is not left running.
        """
        started: list[subprocess.Popen] = []
        real_popen = subprocess.Popen

        def popen(*args, **kwargs):
            started.append(real_popen(*args, **kwargs))
            return started[-1]

        monkeypatch.setattr(gcs.subprocess, "Popen", popen)
        a_minute = [sys.executable, "-c", "import time; time.sleep(60)"]
        with pytest.raises(OSError):  # noqa: PT011 - how it is worded is the platform's
            gcs._run_together([a_minute, [os.fspath(tmp_path / "no-such-gcloud")]])
        assert len(started) == 1
        assert started[0].wait(timeout=30) != 0  # killed, long before its minute was up


# ---------------------------------------------------------------------------
# Integration with triplecheck CLI
# ---------------------------------------------------------------------------


class TestGcsIntegration:
    def test_local_vs_gcs_metadata_match_and_mismatch(self, tmp_path, monkeypatch, capsys):
        local = tmp_path / "MST01"
        (local / "sub").mkdir(parents=True)
        (local / "sub" / "a.txt").write_bytes(b"hello")
        (local / "b.txt").write_bytes(b"world!")

        _mock_gcloud(
            monkeypatch,
            {
                "gs://BAK01": [_cloud_obj("sub/a.txt", b"hello"), _cloud_obj("b.txt", b"world!")],
            },
        )
        assert triplecheck.main([str(local), "gs://BAK01"]) == 0

        _mock_gcloud(
            monkeypatch,
            {
                "gs://BAK01": [_cloud_obj("sub/a.txt", b"hello"), _cloud_obj("b.txt", b"diff")],
            },
        )
        capsys.readouterr()
        assert triplecheck.main([str(local), "gs://BAK01"]) == 1
        out = capsys.readouterr().out
        assert "b.txt" in out
        assert "≠" in out

    def test_local_vs_gcs_full_defaults_to_crc32c(self, tmp_path, monkeypatch):
        local = tmp_path / "src"
        local.mkdir()
        (local / "a.bin").write_bytes(b"123456789")

        # Bare -f defaults to crc32c for GCS.
        _mock_gcloud(monkeypatch, {"gs://bucket/src": [_cloud_obj("src/a.bin", b"123456789")]})
        assert triplecheck.main(["-f", str(local), "gs://bucket/src"]) == 0

        # Same size, different bytes -> crc32c catches it.
        _mock_gcloud(monkeypatch, {"gs://bucket/src": [_cloud_obj("src/a.bin", b"987654321")]})
        assert triplecheck.main(["-f", str(local), "gs://bucket/src"]) == 1

    def test_gcs_full_rejects_explicit_non_crc32c_algorithm(self, tmp_path, monkeypatch, capsys):
        local = tmp_path / "src"
        local.mkdir()
        _mock_gcloud(monkeypatch, {"gs://bucket/src": [_cloud_obj("src/a.bin", b"x")]})
        with pytest.raises(SystemExit) as exc:
            triplecheck.main(["-f", "-a", "xxh64", str(local), "gs://bucket/src"])
        assert exc.value.code == 2
        assert "pass -a crc32c" in capsys.readouterr().err

    def test_gcs_full_object_missing_crc32c_exits(self, tmp_path, monkeypatch, capsys):
        local = tmp_path / "src"
        local.mkdir()
        _mock_gcloud(monkeypatch, {"gs://bucket/src": [_cloud_obj("src/a.bin", b"x", crc=None)]})
        with pytest.raises(SystemExit) as exc:
            triplecheck.main(["-f", "-a", "crc32c", str(local), "gs://bucket/src"])
        assert exc.value.code == 2
        assert "no crc32c metadata" in capsys.readouterr().err

    def test_single_file_local_vs_gcs_and_gcs_vs_gcs(self, tmp_path, monkeypatch, capsys):
        local_file = tmp_path / "clip.mov"
        local_file.write_bytes(b"123456789")
        _mock_gcloud(
            monkeypatch,
            {
                "gs://b1/clip.mov": [_cloud_obj("clip.mov", b"123456789")],
                "gs://b2/clip.mov": [_cloud_obj("clip.mov", b"different")],
                "gs://b3/clip.mov": [_cloud_obj("clip.mov", b"123456789", crc=None)],
            },
        )
        # Bare file comparison with GCS defaults to crc32c.
        assert triplecheck.main([str(local_file), "gs://b1/clip.mov"]) == 0
        assert triplecheck.main(["gs://b1/clip.mov", "gs://b2/clip.mov"]) == 1

        with pytest.raises(SystemExit) as exc:
            triplecheck.main(["-a", "blake3", str(local_file), "gs://b1/clip.mov"])
        assert exc.value.code == 2
        assert "pass -a crc32c" in capsys.readouterr().err

        with pytest.raises(SystemExit) as exc:
            triplecheck.main([str(local_file), "gs://b3/clip.mov"])
        assert exc.value.code == 2
        assert "no crc32c metadata" in capsys.readouterr().err

    def test_gcs_exclusions_appledouble_ignore_and_empty_dir_suppression(self, tmp_path, monkeypatch):
        local = tmp_path / "src"
        (local / "sub").mkdir(parents=True)
        (local / "empty_in_local").mkdir()
        (local / "sub" / "keep.txt").write_bytes(b"ok")

        objects = [
            _cloud_obj("p/sub/keep.txt", b"ok"),
            _cloud_obj("p/.DS_Store", b"junk"),
            _cloud_obj("p/.Spotlight-V100/idx", b"junk"),
            _cloud_obj("p/._keep.txt", b"appledouble"),
            _cloud_obj("p/skip_dir/file.txt", b"ignored_dir"),
            _cloud_obj("p/skip.tmp", b"ignored_file"),
        ]
        _mock_gcloud(monkeypatch, {"gs://b/p": objects})

        # Empty local dir not in GCS shows up as a diff; remove it and compare with -e.
        assert triplecheck.main(["-e", "skip_dir/", "-e", "*.tmp", str(local), "gs://b/p"]) == 1
        (local / "empty_in_local").rmdir()
        assert triplecheck.main(["-e", "skip_dir/", "-e", "*.tmp", str(local), "gs://b/p"]) == 0

        # Including AppleDouble surfaces ._keep.txt on GCS.
        assert triplecheck.main(["-X", "-e", "skip_dir/", "-e", "*.tmp", str(local), "gs://b/p"]) == 1

        # Flat (-i) mode works in both metadata and full modes.
        assert triplecheck.main(["-i", "-e", "skip_dir/", "-e", "*.tmp", str(local), "gs://b/p"]) == 0
        assert (
            triplecheck.main(["-i", "-f", "-a", "crc32c", "-e", "skip_dir/", "-e", "*.tmp", str(local), "gs://b/p"])
            == 0
        )

    def test_gcs_unicode_equivalent_names_refused(self, tmp_path, monkeypatch, capsys):
        local = tmp_path / "src"
        local.mkdir()
        _mock_gcloud(
            monkeypatch,
            {"gs://b/p": [_cloud_obj("p/ros\u00e9.txt", b"a"), _cloud_obj("p/rose\u0301.txt", b"b")]},
        )
        assert triplecheck.main([str(local), "gs://b/p"]) == 2
        assert "same name once normalised" in capsys.readouterr().err

    def test_molist_single_gcs_metadata_full_and_errors(self, tmp_path, monkeypatch, capsys):
        monkeypatch.chdir(tmp_path)
        _mock_gcloud(
            monkeypatch,
            {
                "gs://b/day1": [_cloud_obj("day1/a.txt", b"hello")],
                "gs://b/one.txt": [_cloud_obj("one.txt", b"hello")],
                "gs://b/twins": [_cloud_obj("twins/ros\u00e9.txt", b"a"), _cloud_obj("twins/rose\u0301.txt", b"b")],
            },
        )
        assert triplecheck.main(["--molist", "gs://b/day1"]) == 0
        assert (tmp_path / "molist_day1.tsv").read_text(encoding="utf-8") == "size\tfilepath\n5\ta.txt\n"

        assert triplecheck.main(["--molist", "-f", "gs://b/day1"]) == 0
        expected_crc = f"{fastcrc.crc32.iscsi(b'hello'):08x}"
        saved = (tmp_path / "molist_day1.tsv").read_text(encoding="utf-8")
        assert saved == f"crc32c\tfilepath\n{expected_crc}\ta.txt\n"  # headed by the one algorithm a bucket has

        with pytest.raises(SystemExit) as exc:
            triplecheck.main(["--molist", "gs://b/one.txt"])
        assert exc.value.code == 2

        with pytest.raises(SystemExit) as exc:
            triplecheck.main(["--molist", "-f", "-a", "xxh64", "gs://b/day1"])
        assert exc.value.code == 2

        assert triplecheck.main(["--molist", "gs://b/twins"]) == 2
        assert "No listings saved" in capsys.readouterr().out

    def test_hash_listing_of_a_local_copy_against_a_bucket_s(self, tmp_path, monkeypatch, capsys):
        """
        Each listed on its own - the two-machines way. A local listing is xxh64
        unless asked, a bucket's crc32c: compared, every file of two identical
        copies used to show as different.
        """
        local = tmp_path / "day1"
        local.mkdir()
        (local / "a.txt").write_bytes(b"hello")
        _mock_gcloud(monkeypatch, {"gs://b/day1": [_cloud_obj("day1/a.txt", b"hello")]})
        for side in ("here", "there"):
            (tmp_path / side).mkdir()
        here, there = tmp_path / "here" / "molist_day1.tsv", tmp_path / "there" / "molist_day1.tsv"

        monkeypatch.chdir(there.parent)
        assert triplecheck.main(["--molist", "-f", "gs://b/day1"]) == 0
        monkeypatch.chdir(here.parent)
        assert triplecheck.main(["--molist", "-f", str(local)]) == 0
        capsys.readouterr()
        with pytest.raises(SystemExit) as exc:
            triplecheck.main(["--mocompare", str(here), str(there)])
        assert exc.value.code == 2
        assert capsys.readouterr().err == (
            f"Error: cannot compare TSVs hashed with different algorithms: '{here.resolve()}' is xxh64, "
            f"'{there.resolve()}' is crc32c - recreate them with the same -a (crc32c if one is a bucket's)\n"
        )

        # Asked for crc32c, the local listing is the bucket's.
        assert triplecheck.main(["--molist", "-f", "-a", "crc32c", str(local)]) == 0
        assert here.read_text(encoding="utf-8") == there.read_text(encoding="utf-8")
        assert triplecheck.main(["--mocompare", str(here), str(there)]) == 0

    def test_gcs_error_duplicate_url_mocompare_and_fallback_legend(self, tmp_path, monkeypatch, capsys):
        monkeypatch.setattr(triplecheck, "supports_color", lambda stream: False)
        _mock_gcloud(
            monkeypatch,
            {
                "gs://VeryLongBucketOne/a": [_cloud_obj("a/x.txt", b"1")],
                "gs://VeryLongBucketTwo/a": [_cloud_obj("a/x.txt", b"22")],
            },
        )
        # A bucket that is not there surfaces as a GcsError, cleanly.
        with pytest.raises(SystemExit) as exc:
            triplecheck.main(["gs://missing/x", "gs://VeryLongBucketOne/a"])
        assert exc.value.code == 2
        assert capsys.readouterr().err == "Error: 'gs://missing/x' could not be listed: gs://missing not found: 404.\n"

        # So does a prefix with nothing at it, worded as a local path that is not there.
        with pytest.raises(SystemExit) as exc:
            triplecheck.main(["gs://VeryLongBucketOne/nope", "gs://VeryLongBucketOne/a"])
        assert exc.value.code == 2
        assert capsys.readouterr().err == "Error: 'gs://VeryLongBucketOne/nope' not found\n"

        # Same GCS URL with/without trailing slash counts as duplicate.
        with pytest.raises(SystemExit) as exc:
            triplecheck.main(["gs://VeryLongBucketOne/a", "gs://VeryLongBucketOne/a/"])
        assert exc.value.code == 2
        assert "all paths must be different" in capsys.readouterr().err

        # --mocompare rejects gs:// URLs.
        with pytest.raises(SystemExit) as exc:
            triplecheck.main(["--mocompare", "gs://VeryLongBucketOne/a", "gs://VeryLongBucketTwo/a"])
        assert exc.value.code == 2
        assert "local molist TSV" in capsys.readouterr().err

        # Long bucket names fall back to 1 / 2 with full gs:// URLs in the legend.
        assert triplecheck.main(["gs://VeryLongBucketOne/a", "gs://VeryLongBucketTwo/a"]) == 1
        lines = capsys.readouterr().out.splitlines()
        assert lines[0] == "1  gs://VeryLongBucketOne/a"
        assert lines[1] == "2  gs://VeryLongBucketTwo/a"


# ---------------------------------------------------------------------------
# A bucket's folders
# ---------------------------------------------------------------------------

CLIP = _cloud_obj("CARD/CLIPS/a.mov", b"hello")


def _rows(out: str) -> list[list[str]]:
    """The rows of a comparison table: each one's symbols, then its path."""
    return [line.split() for line in out.splitlines() if line.split()[:1] and line.split()[0] in {"∃", "∄", "=", "≠"}]


class TestBucketFolders:
    """
    A bucket's folders count as a local tree's do: an empty one is a difference
    when the other side has no such folder, and none when it has. A bucket has
    its folders as gcloud lists them (a hierarchical namespace), as placeholder
    objects (a bucket without one), or as the folders its objects are in.
    """

    @pytest.fixture
    def card(self, tmp_path, monkeypatch):
        """A local card: one clip, and an empty THMBNL folder."""
        monkeypatch.setattr(triplecheck, "supports_color", lambda stream: False)
        card = tmp_path / "CARD"
        (card / "CLIPS").mkdir(parents=True)
        (card / "CLIPS" / "a.mov").write_bytes(b"hello")
        (card / "THMBNL").mkdir()
        return card

    @pytest.fixture(params=["a bucket that keeps folders", "placeholder objects"])
    def bucket(self, request, monkeypatch):
        """Puts bucket `b` in gcloud's place: `objects`, and `empty` folders held the way the parameter says."""

        def make(objects: list[dict[str, object]], empty: list[str]) -> FakeGcloud:
            if request.param == "placeholder objects":
                placeholders = [_cloud_obj(f"{folder}/", b"") for folder in empty]
                return _mock_gcloud(monkeypatch, {"gs://b": [*objects, *placeholders]})
            return _mock_gcloud(monkeypatch, {"gs://b": objects}, folders={"b": empty})

        return make

    @pytest.mark.parametrize("flags", [[], ["-f"], ["--diff"], ["-i"]])
    def test_empty_on_both_sides_is_no_difference(self, card, bucket, flags):
        """It used to be reported as missing from the bucket, which had it."""
        bucket([CLIP], ["CARD/THMBNL"])
        assert triplecheck.main([*flags, str(card), "gs://b/CARD"]) == 0

    @pytest.mark.parametrize("flags", [[], ["-f"]])
    def test_empty_in_the_bucket_alone_is_a_difference(self, card, bucket, capsys, flags):
        """It used to go unseen: the two sides matched."""
        (card / "THMBNL").rmdir()
        bucket([CLIP], ["CARD/THMBNL"])
        assert triplecheck.main([*flags, str(card), "gs://b/CARD"]) == 1
        assert _rows(capsys.readouterr().out) == [["∄", "∃", "THMBNL/"]]

        assert triplecheck.main([*flags, "--diff", str(card), "gs://b/CARD"]) == 1
        assert capsys.readouterr().out.splitlines() == ["> THMBNL/"]

    def test_empty_locally_alone_is_a_difference(self, card, bucket, capsys):
        bucket([CLIP], [])
        assert triplecheck.main([str(card), "gs://b/CARD"]) == 1
        assert _rows(capsys.readouterr().out) == [["∃", "∄", "THMBNL/"]]

    def test_empty_on_one_side_and_not_on_the_other_shows_the_file_alone(self, card, bucket, capsys):
        """The folder is on both sides: what differs is what is in it."""
        frame = os.path.join("THMBNL", "a.jpg")
        bucket([CLIP, _cloud_obj("CARD/THMBNL/a.jpg", b"frame")], [])
        assert triplecheck.main([str(card), "gs://b/CARD"]) == 1
        assert _rows(capsys.readouterr().out) == [["∄", "∃", frame]]

        (card / "THMBNL" / "a.jpg").write_bytes(b"frame")
        bucket([CLIP], ["CARD/THMBNL"])
        assert triplecheck.main([str(card), "gs://b/CARD"]) == 1
        assert _rows(capsys.readouterr().out) == [["∃", "∄", frame]]

    def test_only_the_innermost_empty_folder_is_reported(self, card, bucket, capsys):
        """A folder holding an empty folder is not empty, in a bucket as on a disk."""
        bucket([CLIP], ["CARD/THMBNL", "CARD/A/B"])
        assert triplecheck.main([str(card), "gs://b/CARD"]) == 1
        assert _rows(capsys.readouterr().out) == [["∄", "∃", os.path.join("A", "B") + "/"]]

    def test_folder_holding_only_what_is_skipped_is_empty(self, card, bucket, capsys):
        """As a local folder is that holds a .DS_Store and nothing else."""
        bucket([CLIP, _cloud_obj("CARD/THMBNL/.DS_Store", b"junk")], [])
        assert triplecheck.main([str(card), "gs://b/CARD"]) == 0

        (card / "THMBNL").rmdir()
        assert triplecheck.main([str(card), "gs://b/CARD"]) == 1
        assert _rows(capsys.readouterr().out) == [["∄", "∃", "THMBNL/"]]

    def test_folder_that_is_passed_over_is_not_reported(self, card, bucket, capsys):
        """Nor is anything beneath it: the folders a local walk never enters, and those `-e` names."""
        bucket(
            [CLIP, _cloud_obj("CARD/.Trashes/501/gone.mov", b"junk"), _cloud_obj("CARD/skip/kept.txt", b"text")],
            ["CARD/THMBNL", "CARD/.fseventsd", "CARD/skip/inner"],
        )
        assert triplecheck.main(["-e", "skip/", str(card), "gs://b/CARD"]) == 0

        assert triplecheck.main([str(card), "gs://b/CARD"]) == 1
        kept, inner = os.path.join("skip", "kept.txt"), os.path.join("skip", "inner") + "/"
        assert sorted(_rows(capsys.readouterr().out)) == sorted([["∄", "∃", inner], ["∄", "∃", kept]])

    def test_empty_folder_given_as_the_target(self, card, bucket):
        bucket([CLIP], ["CARD/THMBNL"])
        assert triplecheck.main([str(card / "THMBNL"), "gs://b/CARD/THMBNL"]) == 0
        assert triplecheck.main([str(card / "CLIPS"), "gs://b/CARD/THMBNL"]) == 1

    def test_listing_holds_the_empty_folders(self, card, bucket, monkeypatch, tmp_path):
        """As the listing of a local tree does: the two are the same file, and compare as a match."""
        monkeypatch.chdir(tmp_path)
        bucket([CLIP], ["CARD/THMBNL"])
        assert triplecheck.main(["--molist", "gs://b/CARD"]) == 0
        from_bucket = (tmp_path / "molist_CARD.tsv").read_text(encoding="utf-8")
        assert from_bucket == "size\tfilepath\n5\tCLIPS/a.mov\n-1\tTHMBNL/\n"

        (tmp_path / "molist_CARD.tsv").rename(tmp_path / "bucket.tsv")
        assert triplecheck.main(["--molist", str(card)]) == 0
        assert (tmp_path / "molist_CARD.tsv").read_text(encoding="utf-8") == from_bucket
        assert triplecheck.main(["--mocompare", "molist_CARD.tsv", "bucket.tsv"]) == 0

        assert triplecheck.main(["--molist", "-f", "gs://b/CARD"]) == 0
        crc = f"{fastcrc.crc32.iscsi(b'hello'):08x}"
        assert (tmp_path / "molist_CARD.tsv").read_text(encoding="utf-8") == (
            f"crc32c\tfilepath\n{crc}\tCLIPS/a.mov\n\tTHMBNL/\n"
        )

    def test_bucket_against_bucket(self, monkeypatch, capsys):
        monkeypatch.setattr(triplecheck, "supports_color", lambda stream: False)
        _mock_gcloud(monkeypatch, {"gs://one": [CLIP], "gs://two": [CLIP]}, folders={"one": ["CARD/THMBNL"], "two": []})
        assert triplecheck.main(["gs://one/CARD", "gs://two/CARD"]) == 1
        assert _rows(capsys.readouterr().out) == [["∃", "∄", "THMBNL/"]]

    def test_folders_that_cannot_be_listed_are_warned_of(self, card, monkeypatch, capsys):
        """Every file is still compared, so the run goes on - and says what it could not see."""
        fake = _mock_gcloud(monkeypatch, {"gs://b": [CLIP]})
        fake.answer("folders", 2, "", _NO_FOLDERS_COMMAND)
        (card / "THMBNL").rmdir()
        assert triplecheck.main([str(card), "gs://b/CARD"]) == 0
        warned = "the folders of 'gs://b/CARD' could not be listed, so its empty folders are not compared"
        assert f"{warned}: Invalid choice: 'folders'." in capsys.readouterr().err

    def test_bucket_that_keeps_no_folders_is_not_warned_of(self, card, monkeypatch, capsys):
        _mock_gcloud(monkeypatch, {"gs://b": [CLIP]})
        (card / "THMBNL").rmdir()
        assert triplecheck.main([str(card), "gs://b/CARD"]) == 0
        assert capsys.readouterr().err == ""


# ---------------------------------------------------------------------------
# What is checked before a bucket is listed, and what after
# ---------------------------------------------------------------------------


class TestCheckedBeforeListing:
    """
    A listing can take minutes, so a mistake the arguments give away ends the
    run before gcloud is called. Only what a listing alone tells - whether a
    URL names a folder or a single object - is checked after it.
    """

    @pytest.fixture
    def no_listing(self, monkeypatch):
        """gcloud is installed, and calling it fails the test."""
        monkeypatch.setattr(gcs.shutil, "which", lambda _name: "/usr/bin/gcloud")

        def called(cmd, **_kwargs):
            raise AssertionError(f"gcloud was called: {cmd}")

        monkeypatch.setattr(gcs.subprocess, "Popen", called)

    @pytest.fixture
    def places(self, tmp_path):
        """Local paths for the arguments: two folders, a file, and a path with nothing at it."""
        for name in ("CARD", "COPY"):
            (tmp_path / name).mkdir()
            (tmp_path / name / "a.txt").write_bytes(b"hello")
        (tmp_path / "clip.mov").write_bytes(b"123456789")
        return {
            "dir": str(tmp_path / "CARD"),
            "dir2": str(tmp_path / "COPY"),
            "file": str(tmp_path / "clip.mov"),
            "ghost": str(tmp_path / "ghost"),
        }

    @pytest.mark.parametrize(
        ("argv", "message"),
        [
            # A wildcard: two different folders given this way used to come back as a match.
            (["gs://b/GDM-25107*", "gs://b/GDM-26121*"], "'gs://b/GDM-25107*' has a wildcard in it (*)"),
            (["-f", "gs://b/GDM-25107?", "gs://b/GDM-26121?"], "has a wildcard in it (?)"),
            (["{dir}", "gs://b/Take [2]"], "has a wildcard in it ([ ])"),
            (["gs://", "{dir}"], "is not a valid GCS URL"),
            # A local path that is not there, whichever side of the URL it is given.
            (["gs://b/p", "{ghost}"], "not found"),
            # The same prefix twice.
            (["gs://b/p", "gs://b/p/"], "all paths must be different"),
            # Modes that take no URL, or two paths only.
            (["--mocompare", "gs://b/p", "gs://b/q"], "--mocompare expects local molist TSV files"),
            (["--diff", "gs://b/p", "{dir}", "{dir2}"], "--diff only supports a 2-way comparison"),
            (["--diff", "gs://b/p", "gs://b/q", "gs://b/r"], "--diff only supports a 2-way comparison"),
            # A hash a bucket does not have: folders are hashed with -f, files always.
            (["-f", "-a", "xxh64", "{dir}", "gs://b/p"], "pass -a crc32c"),
            (["-a", "blake3", "{file}", "gs://b/clip.mov"], "pass -a crc32c"),
            (["--molist", "-f", "-a", "xxh64", "gs://b/p"], "pass -a crc32c"),
            # Local paths of the wrong kind.
            (["--molist", "{file}", "gs://b/p"], "--molist requires directory paths"),
            (["{file}", "{dir}", "gs://b/p"], "all paths must be of the same type"),
        ],
    )
    @pytest.mark.usefixtures("no_listing")
    def test_refused_without_a_listing(self, places, capsys, argv, message):
        with pytest.raises(SystemExit) as exc:
            triplecheck.main([arg.format(**places) for arg in argv])
        assert exc.value.code == 2
        assert message in capsys.readouterr().err

    @pytest.mark.usefixtures("no_listing")
    def test_wildcard_url_saves_no_listing(self, tmp_path, monkeypatch):
        """It used to save one with no rows in it."""
        monkeypatch.chdir(tmp_path)
        with pytest.raises(SystemExit) as exc:
            triplecheck.main(["--molist", "gs://b/GDM-26121*"])
        assert exc.value.code == 2
        assert not list(tmp_path.glob("*.tsv"))

    def test_what_only_a_listing_tells_is_checked_after_it(self, places, monkeypatch, capsys):
        _mock_gcloud(
            monkeypatch,
            {
                "gs://b/one.txt": [_cloud_obj("one.txt", b"hello")],
                "gs://b/two.txt": [_cloud_obj("two.txt", b"world")],
            },
        )
        # A URL that names a single object, against a folder...
        with pytest.raises(SystemExit) as exc:
            triplecheck.main([places["dir"], "gs://b/one.txt"])
        assert exc.value.code == 2
        assert "all paths must be of the same type" in capsys.readouterr().err

        # ...and as one of the listings to save.
        with pytest.raises(SystemExit) as exc:
            triplecheck.main(["--molist", places["dir"], "gs://b/one.txt"])
        assert exc.value.code == 2
        assert "--molist requires directory paths" in capsys.readouterr().err

        # Two URLs that both name an object: files, so compared by hash.
        with pytest.raises(SystemExit) as exc:
            triplecheck.main(["-a", "xxh64", "gs://b/one.txt", "gs://b/two.txt"])
        assert exc.value.code == 2
        assert "pass -a crc32c" in capsys.readouterr().err

        # Without -f the same -a is of no account for two folders, and is not refused.
        _mock_gcloud(monkeypatch, {"gs://b/p": [_cloud_obj("p/a.txt", b"hello")]})
        assert triplecheck.main(["-a", "xxh64", places["dir"], "gs://b/p"]) == 0
