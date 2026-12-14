# triplecheck

[![PyPI Version](https://img.shields.io/pypi/v/triplecheck.svg)](https://pypi.org/project/triplecheck/)
![OS](https://img.shields.io/badge/OS-macOS%20%7C%20Windows%20%7C%20Linux-lightgrey)
[![Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)
[![ty](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ty/main/assets/badge/v0.json)](https://github.com/astral-sh/ty)
[![CI](https://github.com/lucuma13/triplecheck/actions/workflows/ci.yml/badge.svg)](https://github.com/lucuma13/triplecheck/actions/workflows/ci.yml)
[![codecov](https://codecov.io/gh/lucuma13/triplecheck/graph/badge.svg?token=AJWXWV3EOX)](https://codecov.io/gh/lucuma13/triplecheck)

`triplecheck` is a file and directory comparison tool:
* For files it compares their hashes.
* For directories, it either compares the hashes of every file (full comparison mode), or compares file names and sizes (default). And it contains an optional `-i` flag to ignore folder structure and focus exclusively on files (useful if directories have been nested, moved around or renamed in one of your copies).

Three hash functions are available: [xxhash](https://pypi.org/project/xxhash) for high-throughput, [blake3](https://pypi.org/project/blake3) for cryptographic hashing and [crc32c](https://pypi.org/project/fastcrc) for cloud composite objects.

### 🚀 Installation

1. Install the `uv` package manager with the [official installer](https://docs.astral.sh/uv/getting-started/installation/), and optionally [gcloud CLI](https://cloud.google.com/sdk/docs/install) or:
* macOS: `brew install uv gcloud-cli`
* Windows: `winget install astral-sh.uv Google.CloudSDK`
* Linux (Debian): `apt-get install uv google-cloud-cli`
<!--
* Linux (RHEL): `yum install uv google-cloud-cli`
* Linux (SUSE): `zypper install python-uv`
* Linux (Arch): `pacman -S uv google-cloud-cli`
-->

2. Install the tool:

```bash
uv tool install triplecheck
```

3. Test the installation (if the command is not recognised try `uv tool update-shell` and restart Terminal):

```bash
triplecheck --version
```

#### Alternative (macOS only)

Install with [Homebrew](https://brew.sh/): `brew install lucuma13/dit/triplecheck`



### 📖 Usage examples

Compare two files:

```bash
triplecheck "path/to/file1" "path/to/file2"
```

Compare two or more directories:

```bash
triplecheck "path/to/dir1" "path/to/dir2" "path/to/dir3"         # metadata-only comparison (filenames and file sizes)
triplecheck -f "path/to/dir1" "path/to/dir2"                     # full  comparison: hash every file
triplecheck -i "path/to/dir1" "path/to/dir2"                     # ignore folder structure
triplecheck -e "*.mhl" -e "*.txt" "path/to/dir1" "path/to/dir2"  # exclude .mhl and .txt files
triplecheck "path/to/dir1" "gs://my-bucket/prefix"                # compare local paths and cloud objects (GCS)
```

Compare two or more directories on different machines:

```bash
triplecheck --molist "path/to/local/dir1"                        # creates "molist_dir1.tsv"
triplecheck --molist "path/to/remote/dir2"                       # creates "molist_dir2.tsv"
triplecheck --mocompare "molist_dir1.tsv" "molist_dir2.tsv"
```

Compare a local directory with a GCS bucket:

```bash
triplecheck --molist -f -a crc32c "path/to/local/dir1"           # creates "molist_dir1.tsv", hashed with crc32c
triplecheck --molist -f "gs://my-bucket/dir2"                    # creates "molist_dir2.tsv"
triplecheck --mocompare "molist_dir1.tsv" "molist_dir2.tsv"
```

Check that the destination contains all of the files from the source
```bash
triplecheck --diff "path/to/src" "path/to/dst" | grep "<"
```

Output is a table. In the example below `IMG_0421.mov` exists only in `PRJ_MST01`, while `IMG_0422.mov` exists everywhere but the copy on `PRJ_BAK02` differs from the others.
```
$ triplecheck /Volumes/PRJ_MST01 /Volumes/PRJ_BAK01 /Volumes/PRJ_BAK02
MST01  BAK01  BAK02
  ∃      ∄      ∄    IMG_0421.mov
  =      =      ≠    IMG_0422.mov
```

Two-way comparison with `--diff` offers an alternative output format for those familiar with `diff`. Lines starting with `<` are unique to the first path, `>` lines are unique to the second path:

```
$ triplecheck --diff /Volumes/PRJ_MST01 /Volumes/PRJ_BAK01
< IMG_0421.mov
> IMG_0422.mov
```

Run `triplecheck --help` to see the full list of options.


### 🤝 Acknowledgments

A special thank you to Mohammad Ayyash for initiating me into the dark magic of Python and Bash, and writing the first "molist" commands from which this utility evolved.
