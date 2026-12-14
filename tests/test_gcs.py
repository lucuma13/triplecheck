"""Tests for Google Cloud Storage (`gs://`) support via `gcloud storage ls -r --json`."""

import base64
import json
import subprocess
from types import SimpleNamespace

import fastcrc
import pytest

from triplecheck import gcs, triplecheck


def _b64_crc(data: bytes) -> str:
    return base64.b64encode(fastcrc.crc32.iscsi(data).to_bytes(4, "big")).decode("ascii")


def _cloud_obj(name: str, data: bytes = b"x", *, crc: str | None = "AUTO") -> dict[str, object]:
    meta: dict[str, object] = {"name": name, "size": str(len(data))}
    if crc == "AUTO":
        meta["crc32c"] = _b64_crc(data)
    elif crc is not None:
        meta["crc32c"] = crc
    return {"url": f"gs://b/{name}", "type": "cloud_object", "metadata": meta}


def _mock_gcloud(monkeypatch, responses: dict[str, list[dict[str, object]]]) -> None:
    """Stub shutil.which and subprocess.run so `gcloud storage ls -r --json <url>` returns canned JSON."""
    monkeypatch.setattr(gcs.shutil, "which", lambda name: "/usr/bin/gcloud" if name == "gcloud" else None)

    def fake_run(cmd, **_kwargs):
        url = cmd[-1]
        if url not in responses:
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr=f"ERROR: {url} matched no objects\n")
        return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(responses[url]), stderr="")

    monkeypatch.setattr(gcs.subprocess, "run", fake_run)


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

    def test_crc32c_hex_valid_and_invalid(self):
        assert gcs.crc32c_hex(_b64_crc(b"123456789")) == "e3069283"
        assert gcs.crc32c_hex("AAAAAA==") == "00000000"
        with pytest.raises(gcs.GcsError, match="invalid base64"):
            gcs.crc32c_hex("not!base64!")
        with pytest.raises(gcs.GcsError, match="unexpected crc32c length"):
            gcs.crc32c_hex(base64.b64encode(b"123").decode("ascii"))

    def test_parse_listing_ignores_prefixes_placeholders_and_unrelated_names(self):
        items = [
            {"url": "gs://b/p/sub/", "type": "prefix"},
            _cloud_obj("p/sub/", b""),  # directory placeholder
            _cloud_obj("p/a.txt", b"hello"),
            _cloud_obj("other/unrelated.txt", b"nope"),
            _cloud_obj("p/nocrc.txt", b"hi", crc=None),
        ]
        target = gcs.parse_listing(json.dumps(items), "gs://b/p", "b", "p")
        assert not target.is_file
        assert target.name == "p"
        assert target.parts == ("gs:", "b", "p")
        assert [(o.rel, o.size, o.crc32c is not None) for o in target.objects] == [
            ("a.txt", 5, True),
            ("nocrc.txt", 2, False),
        ]

    def test_parse_listing_bucket_root(self):
        items = [_cloud_obj("top.txt", b"abc")]
        target = gcs.parse_listing(json.dumps(items), "gs://b", "b", "")
        assert target.name == "b"
        assert target.parts == ("gs:", "b")
        assert [o.rel for o in target.objects] == ["top.txt"]

    def test_parse_listing_single_object(self):
        items = [_cloud_obj("p/clip.mov", b"123456789")]
        target = gcs.parse_listing(json.dumps(items), "gs://b/p/clip.mov", "b", "p/clip.mov")
        assert target.is_file
        assert target.objects[0].crc32c == "e3069283"

    @pytest.mark.parametrize(
        ("payload", "match"),
        [
            ("not json", "not JSON"),
            ("{}", "JSON array"),
            (json.dumps([{"type": "cloud_object", "metadata": "bad"}]), "missing object metadata"),
        ],
    )
    def test_parse_listing_malformed_raises(self, payload, match):
        with pytest.raises(gcs.GcsError, match=match):
            gcs.parse_listing(payload, "gs://b/p", "b", "p")

    def test_list_gcs_missing_gcloud_binary(self, monkeypatch):
        monkeypatch.setattr(gcs.shutil, "which", lambda _name: None)
        with pytest.raises(gcs.GcsError, match="needs the gcloud CLI"):
            gcs.list_gcs("gs://b/p")

    def test_list_gcs_subprocess_failure_with_and_without_stderr(self, monkeypatch):
        monkeypatch.setattr(gcs.shutil, "which", lambda _name: "/usr/bin/gcloud")
        monkeypatch.setattr(
            gcs.subprocess,
            "run",
            lambda cmd, **_kw: SimpleNamespace(returncode=1, stdout="", stderr="ERROR: permission denied\n"),
        )
        with pytest.raises(gcs.GcsError, match="permission denied"):
            gcs.list_gcs("gs://b/p")

        monkeypatch.setattr(
            gcs.subprocess,
            "run",
            lambda cmd, **_kw: SimpleNamespace(returncode=2, stdout="", stderr=""),
        )
        with pytest.raises(gcs.GcsError, match="exited with status 2"):
            gcs.list_gcs("gs://b/p")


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
        assert (tmp_path / "molist_day1.tsv").read_text(encoding="utf-8") == f"hash\tfilepath\n{expected_crc}\ta.txt\n"

        with pytest.raises(SystemExit) as exc:
            triplecheck.main(["--molist", "gs://b/one.txt"])
        assert exc.value.code == 2

        with pytest.raises(SystemExit) as exc:
            triplecheck.main(["--molist", "-f", "-a", "xxh64", "gs://b/day1"])
        assert exc.value.code == 2

        assert triplecheck.main(["--molist", "gs://b/twins"]) == 2
        assert "No listings saved" in capsys.readouterr().out

    def test_gcs_error_duplicate_url_mocompare_and_fallback_legend(self, tmp_path, monkeypatch, capsys):
        monkeypatch.setattr(triplecheck, "supports_color", lambda stream: False)
        _mock_gcloud(
            monkeypatch,
            {
                "gs://VeryLongBucketOne/a": [_cloud_obj("a/x.txt", b"1")],
                "gs://VeryLongBucketTwo/a": [_cloud_obj("a/x.txt", b"22")],
            },
        )
        # Missing bucket/prefix surfaces GcsError cleanly.
        with pytest.raises(SystemExit) as exc:
            triplecheck.main(["gs://missing/x", "gs://VeryLongBucketOne/a"])
        assert exc.value.code == 2
        assert "matched no objects" in capsys.readouterr().err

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
