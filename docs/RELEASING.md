# KariDNS release number and release procedure

## NAME

**RELEASING** — where the release number of KariDNS lives, how to change it, and how a release is tagged and built.

## THE RELEASE NUMBER

The file **`VERSION`** at the top of the source tree is the one source of the release number: one line, three numbers, `x.y.z` (for example `0.7.1`). Every program of the tree reports it:

| Component | How it gets the number |
|---|---|
| `karidns`, `dag`, `karicheck`, `karictl`, `karidns-dbloader`, `karidns-zone` (C) | The `Makefile` reads `VERSION` and compiles it in (`-DKARIDNS_VERSION`); after `./configure` it reads the copy in `config.mk` (`VERSION_FILE`), which `make set-version` keeps in step. Every object depends on `VERSION`, so a new number rebuilds them. `make VERSION=x.y.z` overrides it for one build. Built without the `Makefile`, they say `dev`. |
| `karidns-signer`, `karidns-webadmin` (Node.js) | They read the `version` of their own `package.json` when they start (`node/lib/version.js`); the packages install it next to the program. |
| The web interface (`webadmin/ui/`) | `GUI_VERSION` in `webadmin/ui/js/version.js`: the files are served to a browser as they are, so they cannot read anything. The page compares it with the service's number and asks for a reload when they differ. |
| The packages (`packaging/*/build_*.sh`) | The first argument, or the file `VERSION` when it is left out or empty (`packaging/version.sh`). A different number is allowed for a test build and is warned about. |

`package.json`, `package-lock.json` (of `signer/` and `webadmin/`) and `webadmin/ui/js/version.js` keep **copies** of the number, because npm and the browser need them there. Do not edit them by hand: `make set-version` writes all of them. `tests/run_version_test.sh` (in `tests/run_all_suite.sh`, and in the release workflow before anything is built) fails when a copy differs from `VERSION`, when some other source holds a number of its own, or when a built program reports another number.

## CHANGING THE NUMBER

From the top of the source tree:

```sh
make set-version V=0.7.1          # or: sh tools/set_version.sh 0.7.1
sh tests/run_version_test.sh
git diff --stat                   # VERSION, signer/ and webadmin/ package.json and package-lock.json, webadmin/ui/js/version.js
```

`set-version` takes three numbers only (no `v`, no suffix such as `-rc1`). It changes the package's own version in the lock files and leaves the versions of the dependencies alone.

A `config.mk` written by `./configure` (`docs/building.md`) holds the number it read; `tools/set_version.sh` updates that line when the file exists, so the next `make` builds the new number. Run `./configure` again if `VERSION` was changed any other way.

## MANUAL PAGES

The manual pages (`man/*.1`, `man/*.5`, `man/*.8`) are generated from the Markdown manuals in `docs/` and committed, so that building and packaging need no converter. **Run `make man` after changing a manual** and commit the pages with it:

```sh
make man                          # man/generate.sh: perl man/md2man.pl for each page; needs perl
git status man/                   # the pages whose text changed (their date becomes today's)
sh tests/run_md2man_test.sh       # fresh pages, mandoc -T lint, the converter's fixtures
```

`man/generate.sh` names the pages and the options of each (`karidns.conf(5)` is the configuration part of `docs/karidns.md`, which `karidns(8)` then leaves out); `man/md2man.pl` understands the Markdown the manuals use (its header lists it). A page keeps its date while its text is unchanged. CI fails when a committed page is not what `make man` makes of the manual, or when `mandoc -T lint` finds anything at WARNING or worse. Check a page in a terminal with `mandoc -T utf8 -O width=80 man/karictl.8 | less`.

## THE PACKAGES

| Platform | Script | Built from |
|---|---|---|
| FreeBSD | `packaging/freebsd/build_pkg.sh [--db none\|sqlite3\|postgresql\|both]`, `build_signer_pkg.sh`, `build_webadmin_pkg.sh`, `build_tools_pkg.sh`, `build_ctrl_pkg.sh` (FreeBSD 14: `--openssl /usr/local`) | `./configure --march=none`, `make`, then `make install-... DESTDIR=<stage>`; the package lists every staged file with its mode and root:wheel (`packaging/freebsd/pkg_files.sh`) |
| Linux (x86_64 on `ubuntu-24.04`: the deb must start with its OpenSSL 3.0; aarch64 on the native `ubuntu-24.04-arm` runner, no emulation) | `packaging/linux/build_linux_pkgs.sh` (tar.gz, deb, rpm with `packaging/linux/dag.spec`) | `make dag dnsqps dnsswarm` (dnsqps with `DQ_XDP_CFLAGS=`: no AF_XDP, no libxdp dependency); the deb and the rpm with `make install-dag install-man-dag DESTDIR=...` |
| Debian and Ubuntu, the WebAdmin: built on Ubuntu 24.04 (amd64 on `ubuntu-24.04`, arm64 on the native `ubuntu-24.04-arm` runner) | `packaging/linux/build_webadmin_deb.sh` (`karidns-tools`, `karidns-webadmin`: deb) | `./configure --prefix=/usr --sysconfdir=/etc --march=none`, `make karidns-zone karicheck`, `npm ci --omit=dev`, then `make install-webadmin-program install-man-webadmin install-docs-webadmin install-db-sql DESTDIR=...` with the files of `packaging/linux/webadmin/` |
| Debian 13 and Ubuntu 26.04, `karidns-ctrl`: built on the same runners | `packaging/linux/build_ctrl_deb.sh` (`karidns-ctrl`: deb; it shares `packaging/linux/deb_common.sh` with the script above) | `./configure --prefix=/usr --march=none`, `make karidns-ctrl`; the dependency on `libssl3t64 (>= 3.5)` is in the script |
| macOS | `packaging/macos/build_dmg.sh` (dmg, tar.gz) | `make dag dnsqps dnsswarm`; the three programs, `man/dag.1`, `man/dnsqps.1`, `man/dnsswarm.1` and the manuals copied |
| Homebrew | `packaging/homebrew/update_formula.sh <tag>` (writes `Formula/dag.rb` from `dag.rb.template`) | the tag's source tarball; the formula runs `./configure`, `make dag`, `make dnsswarm` and `make dnsqps` |
| Windows | `packaging/windows/build_windows_zip.sh` | `make dag dnsqps dnsswarm` (MSYS2 UCRT64) |

What goes where is the `Makefile`'s list (docs/building.md "INSTALLING"); a file that a package should hold is added there, and `tests/install_manifest.txt` with it. The release build (`.github/workflows/release-build.yml`, see MAKING A RELEASE) builds every package on its platform and checks it:

- **FreeBSD** (14 and 15, in a VM): the plain package is installed with `pkg add` (the libraries are the base system's OpenSSL, no AVX-512, the files are there, `dag` answers); the three database packages one after the other (the loader and `karidns-zone` report the drivers of the package); the signer and the WebAdmin on top of `karidns-sqlite3` (the user, the wrapper, `--version`); the WebAdmin on top of `karidns-tools`, which then refuses `karidns-sqlite3`; and last `karidns-ctrl` (its self-test, the two users, the state directory), for which FreeBSD 14 gets the port `security/openssl` then, after everything else is built.
- **Linux**: every file of the deb, the tarball and the rpm belongs to root and only root can write it (`tests/run_linux_pkg_owner_test.sh`; the WebAdmin debs too); the rpm in a Rocky Linux container, the deb and the tarball on Ubuntu, each installed and run; the deb is installed after that of 0.7.1 is purged (as docs/UPGRADING.md says), and every file of the package is then root's.
- The install tests reach outside the run: Docker Hub (the images), the archives of the systems, NodeSource, nodejs.org and GitHub (Node.js and its key) and a public resolver (8.8.8.8). The publication waits for them: when one is down or a key has changed, the release is not published until the failed job is run again, or the manual and the test are corrected.
- **The WebAdmin** (amd64 and arm64): both debs in a fresh `ubuntu:24.04` container with systemd (`tests/run_webadmin_deb_container.sh`): refused without Node.js 22.13, Node.js installed with the tarball commands of the manual (which install nothing on a bad signature or checksum), installed, the service started, a login and a new zone over HTTP on SQLite3 and PostgreSQL, upgraded, removed and purged. Node.js is not in the packages. The same debs and the same test then run in `ubuntu:26.04` (on the `ubuntu-26.04` runners; Node.js from the archive) and `debian:13` (Node.js from NodeSource with the commands of the manual) containers, amd64 and arm64, and the `dag` deb is installed there and `dag`, `dnsqps` and `dnsswarm` are started.
- **`karidns-ctrl`** (deb, amd64 and arm64; `tests/run_ctrl_deb_container.sh`): in fresh `debian:13` and `ubuntu:26.04` containers it is installed, passes its self-test, makes a key, sends a handshake to a port of the host on which nobody answers, and is purged; `ubuntu:24.04` has to refuse it. The container test of the WebAdmin also runs it under the systemd unit of the service. No server is asked: that needs FreeBSD (`tests/run_ctrl_test.sh`).
- **macOS**: the tarball and the dmg; **Homebrew**: the formula is written for the tag.

Before a release, on the FreeBSD build host (an ordinary user; nothing is installed):

```sh
sh tests/run_install_test.sh      # make install against tests/install_manifest.txt (BSD make, GNU make), uninstall, other
                                  # directories, and that the packages list exactly what make install stages
sh tests/run_md2man_test.sh
sh tests/run_signer_pkg_test.sh; sh tests/run_webadmin_pkg_test.sh
```

To look at a package without installing it: `pkg info -F <file>`, `pkg info -l -F <file>` (the files), `pkg info -R -F <file>` (the whole manifest: scripts, conflicts, provides, requires), `tar -tvf <file>` (modes and owners).

## MAKING A RELEASE

1. On a branch: `make set-version V=x.y.z`, update the documents that name the release, `make man` (and commit the pages that changed), run the tests (the full suite on the FreeBSD build host), open a pull request and merge it.
2. Tag the merge commit on `main` with **`v` + the number** and push the tag:

   ```sh
   git tag vx.y.z
   git push origin vx.y.z
   ```

   A fix release of an earlier line (0.7.2 while `main` is 0.8) is made on a branch `release/x.y.z` from the last tag of that line, with the fix only: steps 1 and 3 hold, the tag goes on that branch, and `main` gets the fix and the sections of CHANGES.md and UPGRADING.md by a pull request of its own, never by a merge of the release branch.

3. The release workflow (`.github/workflows/release.yml`, started by the pushed tag only) calls the reusable build `.github/workflows/release-build.yml`, which starts with the job "Check the tag against the file VERSION": it runs `tests/run_version_test.sh` and **refuses a tag that is not `v` + the number of `VERSION`** (the fix is `make set-version`, a new commit, and the tag on that commit). Then it builds and tests the packages of every platform with the number without its `v` (each build runs `./configure --march=none`: the baseline instruction set, not the CPU of the build host), and then `release.yml` publishes a draft release with the files (every artifact of the build, the debs of the WebAdmin and of `karidns-ctrl` too) and `SHA256SUMS.txt` and pushes the formula to the Homebrew tap (the only job with `contents: write` and the tap token).
4. Check the draft release and publish it. The macOS files are those of the macOS 15 job. `.github/scripts/collect-release-assets.sh` has gathered them (up to 0.7.1 the files of both macOS jobs were written into one directory at once, and some of the published macOS tarballs are damaged) and failed the publication unless every file of its list is there once, no other file is there, and each passes the check of its kind: `.tar.gz` `gzip -t` without a warning and the list read by `tar`; `.deb` the lists of the control and data archives; `.pkg` `zstd -t` and the list; `.rpm` `rpm -K --nosignature` (the digests, not a signature); `.zip` `unzip -t`; `.dmg` the SHA-256 that the macOS job recorded after `hdiutil verify`. These find damage of a file; they do not try the programs, which is the work of the build jobs. The same script is the last job of `release-build.yml`, so a test build runs it too. A new or renamed package is added to the script's list.

**FreeBSD 15 aarch64 packages** are not built by the release workflow (GitHub has no FreeBSD arm64 runner at hardware speed); they are built by hand on a FreeBSD 15 arm64 host (a Raspberry Pi 4 or newer, or a VM on Apple Silicon) and attached to the draft release. They are **optional**: a release that has only the amd64 packages is complete, and FreeBSD 14 is amd64 only. Release steps 1 to 3 come first (the tag exists and the draft release has the amd64 files and `SHA256SUMS.txt`); then, as an ordinary user on the arm64 host, in a clean checkout of the tag with `pkgconf`, `perl5`, `node24`, `npm-node24`, `sqlite3`, `postgresql17-client` and `libidn2` installed (and **no** ports `openssl` package, so the binaries link the base system OpenSSL; `build_pkg.sh` refuses ports OpenSSL; install `gh` too if uploading from the arm64 host rather than another machine):

```sh
./configure --march=none --with-db-drivers="sqlite3 postgresql" && make all karidns-dbloader karidns-zone
sh tests/run_install_test.sh; sh tests/run_md2man_test.sh
sh tests/run_signer_pkg_test.sh; sh tests/run_webadmin_pkg_test.sh     # check any SKIP line before continuing
mkdir dist
sh packaging/freebsd/build_pkg.sh --db none "" ./dist
sh packaging/freebsd/build_pkg.sh --db sqlite3 "" ./dist
sh packaging/freebsd/build_pkg.sh --db postgresql "" ./dist
sh packaging/freebsd/build_pkg.sh --db both "" ./dist
sh packaging/freebsd/build_signer_pkg.sh "" ./dist
sh packaging/freebsd/build_webadmin_pkg.sh "" ./dist
sh packaging/freebsd/build_tools_pkg.sh "" ./dist
sh packaging/freebsd/build_ctrl_pkg.sh "" ./dist
```

The scripts are the ones of the amd64 build; the ABI in the file names comes from `pkg config ABI` (`pkg_abi` in `packaging/freebsd/pkg_files.sh`, which spells the machine `aarch64`, not `arm64`), so the eight files are `karidns-X.Y.Z-FreeBSD-15-aarch64.pkg`, `karidns-sqlite3-...`, `karidns-postgresql-...`, `karidns-db-...`, `karidns-signer-...`, `karidns-webadmin-...`, `karidns-tools-...` and `karidns-ctrl-...`. Check that every file name ends in `-FreeBSD-15-aarch64.pkg` and that `pkg info -F FILE` shows `Architecture: FreeBSD:15:aarch64`. Then download the draft release's `SHA256SUMS.txt`, append the new checksums and attach everything (the draft stays a draft until all are there):

```sh
gh release download vX.Y.Z -p SHA256SUMS.txt
(cd dist && sha256 -r *-FreeBSD-15-aarch64.pkg | awk '{ print $1 "  " $2 }') >> SHA256SUMS.txt   # "hash  name", two spaces, as sha256sum writes
gh release upload vX.Y.Z dist/*-FreeBSD-15-aarch64.pkg --clobber
gh release upload vX.Y.Z SHA256SUMS.txt --clobber
```

Nothing is installed on the build host (no `pkg add`), and the work goes to a tmpfs or a disk that may be written to.

**A test build of the packages** is the workflow `.github/workflows/release-test.yml` (Actions, "Release test build", Run workflow; or `gh workflow run release-test.yml --ref <branch> -f version=0.0.1`). It calls the same `release-build.yml` with the version typed in, keeps the packages as the artifacts of the run (`freebsd-*-packages`, `freebsd-*-db-packages`, `linux-packages-x86_64`, `linux-packages-aarch64`, `webadmin-linux-packages-amd64`, `webadmin-linux-packages-arm64`, `macos-*-packages`, `windows-packages`; download them with `gh run download <run-id>`) and publishes nothing: it has read-only permissions and no secret, so it creates no release and does not touch the Homebrew tap. Its last job collects and checks the files as a release does (`collect-release-assets.sh`). A number other than `VERSION` only gives a warning. GitHub starts a workflow by hand only when its file is on the default branch: a change to `release-test.yml` or `release-build.yml` is tried right after it was merged, from `main`.

**The zone store's format.** A release that changes the format of the zone store (`STORE_FORMAT_VERSION` in `dns_store.h`) or of `settings.dat` says so in its release notes and its upgrade notes: the first start quarantines the old store, so the secondaries lose their stored copies, their expire clocks and the settings their primaries sent (they start as before 0.7: their file or nothing, then a transfer), and the database zones are read from the database again (karidns(8) "Secondary zones: the copies in the zone store", "The store is the only copy").

**Release notes.** Every release updates [CHANGES.md](../CHANGES.md) and [UPGRADING.md](UPGRADING.md) (what changes, what breaks, how to fix it, and the checklist for operators). Every pull request that changes behaviour adds its line to CHANGES.md (with its number) in the same pull request; a release that changes a default, a configuration statement, the database schema or the store format also updates UPGRADING.md.

## SEE ALSO

[distribution.md](distribution.md) (the packages and how to install them), [building.md](building.md) (`make install`), `tests/run_version_test.sh`, `tools/set_version.sh`, `packaging/version.sh`, `man/generate.sh`, `tests/run_install_test.sh`, `tests/run_md2man_test.sh`.

---

## AUTHORS

Copyright (c) 2026 Noel Minamino. Made with AI Assistance(Gemini, Claude)
