# KariDNS & dag Distribution Guide

This document describes how to install and use KariDNS and its accompanying toolset (`dag`, `karictl`, `karicheck`) across supported operating systems. Release packages are built by the GitHub Actions release workflow (`.github/workflows/release.yml`, which calls `release-build.yml`) with the scripts under `packaging/`, and are published on [GitHub Releases](https://github.com/NoelMinamino/KariDNS/releases). They are built for the baseline instruction set of their architecture (`./configure --march=none`), so they run on any compatible CPU.

In the commands below, replace `?.?.?` with the release version (for example `0.7.1`).

Report problems with a package as an issue at <https://github.com/NoelMinamino/KariDNS/issues>. The maintainer address in the package metadata is a no-reply address; mail sent to it is not read.

---

## 1. Distribution Matrix

| OS / Platform | Artifact | Included Binaries / Assets | Installation Method |
|---|---|---|---|
| **FreeBSD** 14.x / 15.x (amd64), 15.x (aarch64) | `karidns-?.?.?-FreeBSD-14-amd64.pkg`, `karidns-?.?.?-FreeBSD-15-amd64.pkg`, `karidns-?.?.?-FreeBSD-15-aarch64.pkg` (FreeBSD 14 is amd64 only; the aarch64 packages are built by hand on a FreeBSD 15 arm64 host and attached to a release when they are ready, so a release may have none); with a database loader: `karidns-sqlite3-?.?.?-FreeBSD-14-amd64.pkg`, `karidns-postgresql-...`, `karidns-db-...`, each for FreeBSD 14 and 15 amd64 and, when published, FreeBSD 15 aarch64 (see [§2.5](#25-packages-with-the-database-loader)); the daemons on top of a database package: `karidns-signer-...` ([§2.6](#26-the-signer-package)) and `karidns-webadmin-...` ([§2.7](#27-the-webadmin-package)); for a WebAdmin host without the server `karidns-tools-...` ([§2.8](#28-the-tools-package)) | `karidns`, `karictl`, `karicheck`, `karidns-tapstat`, `dag`, sample configs, rc.d script, manual pages and manuals (database packages: `karidns-dbloader`, `karidns-zone` and the SQL files) | `pkg add` |
| **Linux (RPM)** RHEL 9 / Rocky / AlmaLinux / Fedora (x86_64) | `dag-?.?.?-1.el9.x86_64.rpm` | `dag`, `dnsqps`, `dnsswarm`, `dag(1)`, `dnsqps(1)`, `dnsswarm(1)` | `dnf install` / `rpm -ivh` |
| **Linux (DEB)** Ubuntu / Debian (amd64) | `dag_?.?.?_amd64.deb` | `dag`, `dnsqps`, `dnsswarm`, `dag(1)`, `dnsqps(1)`, `dnsswarm(1)` | `apt-get install ./dag_...deb` |
| **Linux (RPM)** RHEL 9 / Rocky / AlmaLinux / Fedora (aarch64) | `dag-?.?.?-1.el9.aarch64.rpm` | as the x86_64 rpm | `dnf install` / `rpm -ivh` |
| **Linux (DEB)** Ubuntu / Debian (arm64) | `dag_?.?.?_arm64.deb` | as the amd64 deb | `apt-get install ./dag_...deb` |
| **Debian 13, Ubuntu 24.04 and 26.04, the WebAdmin** (amd64, arm64; from 0.8) | `karidns-tools_?.?.?_amd64.deb`, `karidns-webadmin_?.?.?_amd64.deb`, and `..._arm64.deb` | `karidns-zone`, `karicheck`, the SQL files; the WebAdmin service with its systemd unit; manual pages ([§3.4](#34-the-webadmin-on-debian-and-ubuntu)) | `apt-get install` |
| **Debian 13, Ubuntu 26.04, remote control** (amd64, arm64; from 0.8) | `karidns-ctrl_?.?.?_amd64.deb`, `karidns-ctrl_?.?.?_arm64.deb` | `karidns-ctrl` (the client commands) and its manual page ([§3.5](#35-the-client-of-the-remote-control-channel-on-debian-and-ubuntu)) | `apt-get install` |
| **Linux (Generic)** aarch64 | `dag-?.?.?-linux-aarch64.tar.gz` | as the x86_64 tarball | Extract & copy to `/usr/local/bin` |
| **Linux (Generic)** x86_64 | `dag-?.?.?-linux-x86_64.tar.gz` | `dag`, `dnsqps`, `dnsswarm` (standalone binaries), `dag.1`, `dnsqps.1`, `dnsswarm.1` | Extract & copy to `/usr/local/bin` |
| **macOS** Apple Silicon (arm64) | `dag-?.?.?-macos-arm64.dmg`, `dag-?.?.?-macos-arm64.tar.gz` | `dag`, `dnsqps`, `dnsswarm` (arm64 binaries), `dag.1`, `dnsqps.1`, `dnsswarm.1` | Mount DMG / extract tarball |
| **Homebrew** (macOS, Linux) | Formula `dag.rb` in `NoelMinamino/homebrew-tap` | `dag`, `dnsqps`, `dnsswarm` (built from the source tarball), `dag(1)`, `dnsqps(1)`, `dnsswarm(1)` | `brew install NoelMinamino/tap/dag` |
| **Windows** x86_64 | `dag-?.?.?-windows-x86_64.zip` | `dag.exe`, `dnsqps.exe`, `dnsswarm.exe` and the MinGW-w64 (UCRT64) runtime DLLs, if any they need | Extract & copy to a directory in `%PATH%` |

Each release also contains `SHA256SUMS.txt` (see [§7](#7-verifying-downloads)).

No macOS x86_64 (Intel) package is built at present; on Intel Macs, install with Homebrew or build from source (`make dag`).

---

## 2. FreeBSD Installation (`pkg`)

### 2.1 Installing from Pre-built Package
Download the appropriate package for your FreeBSD release from GitHub Releases and install as root (`su -`). The package depends on `libidn2`; `pkg add` of a downloaded file does not fetch it from the package repository, so install it first:

```sh
# Switch to root
su -

# Runtime dependency (skip if already installed)
pkg install -y libidn2

# For FreeBSD 14.x
pkg add https://github.com/NoelMinamino/KariDNS/releases/download/v?.?.?/karidns-?.?.?-FreeBSD-14-amd64.pkg

# For FreeBSD 15.x
pkg add https://github.com/NoelMinamino/KariDNS/releases/download/v?.?.?/karidns-?.?.?-FreeBSD-15-amd64.pkg

# For FreeBSD 15.x on aarch64 (Raspberry Pi 4 and newer, Ampere, Apple Silicon VMs; only when the release has the file)
pkg add https://github.com/NoelMinamino/KariDNS/releases/download/v?.?.?/karidns-?.?.?-FreeBSD-15-aarch64.pkg
```

Use `pkg add -f` to replace an already installed version in place.

### 2.2 Installed Components
The packages are staged with `make install` (docs/building.md "INSTALLING") and hold exactly what it puts there, owned by root:wheel. Programs and scripts are mode 0555, the samples 0644, the manual pages, manuals and SQL files 0444.

- **Binaries:**
  - `/usr/local/sbin/karidns` (Authoritative DNS daemon)
  - `/usr/local/bin/karictl` (Control channel client)
  - `/usr/local/bin/karicheck` (Configuration & zone syntax checker)
  - `/usr/local/libexec/karidns-tls` (the DNS-over-TLS listeners, started by `karidns`)
  - `/usr/local/bin/karidns-tapstat` (dnstap query statistics, see `karidns-tapstat.md`)
  - `/usr/local/bin/dnsqps` (the DNS query load generator, see `dnsqps.md`)
  - `/usr/local/bin/dnsswarm` (many simulated DNS clients, see `dnsswarm.md`)
  - `/usr/local/bin/dag` (DNS query client & fuzzer)
- **Configuration & Zones:**
  - `/usr/local/etc/karidns/karidns.conf.sample`
  - `/usr/local/etc/karidns/karictl.conf.sample`
  - `/usr/local/etc/karidns/zones/example.test.zone.sample`
- **Service Management:**
  - `/usr/local/etc/rc.d/karidns`
- **Manual pages** (`man karidns`, generated from the Markdown manuals):
  - `/usr/local/share/man/man8/karidns.8.gz`, `man5/karidns.conf.5.gz` (the configuration file), `man8/karictl.8.gz`, `man8/karicheck.8.gz`, `man1/karidns-tapstat.1.gz`, `man1/dnsqps.1.gz`, `man1/dnsswarm.1.gz`, `man1/dag.1.gz`
- **Manuals:**
  - `/usr/local/share/doc/karidns/` (`karidns.md`, `karictl.md`, `karicheck.md`, `karidns-tapstat.md`, `dnsqps.md`, `dnsswarm.md`, `dag.md`, `dag_replay.md`)
- **Created by the package** (not in its file list): the user and group `karidns` and the directories `/var/run/karidns` and `/var/log/named` (§2.4), and `/var/db/karidns` (made root:wheel, 0755 when it does not exist; an existing one is never changed, its owner and mode are the operator's: a SQLite3 database in it may need a directory the service and the loader can write, `docs/karidns-webadmin.md`; `/var/run/karidns` is root:wheel 0755 at every install and every start of the rc script). With `pkg -r DIR` the scripts of the packages work in DIR: `pw -R DIR` makes the user and group there, the directories are made below DIR and the programs they need (`karidns-zone`, `karicheck`) are looked for there, not on the host. The last one is what makes **the zone store** work by default: with a `database { }` block and no `store` option the server keeps a copy of the zone images of the database in `/var/db/karidns/store` (made by the server at the first start, mode 0700, owned by the user it runs as; the start logs a NOTICE that names it; a binary installed without the package, started as root, makes `/var/db/karidns` itself, root 0755). It takes about as much disk as the zones take in memory (the compact images, a kilobyte or so for a small zone) plus about 150 bytes of tables and indexes per zone and a journal of at most 100 MiB (400 MiB while the first fill of a large database runs; see `store.journal.boost` in `karictl.md`); `karictl store` shows the figures. `store none;` in the `database { }` block turns it off, `store "<directory>";` puts it elsewhere (`karidns.md`, "The zone store"). `make install` makes `/var/db/karidns` too (`VARDB`); `pkg delete` and `make uninstall` leave it, as the database files may be in it.
- **Not in these packages:** `karidns-ctrl` and `karidns-ctrl-tx`, the remote control channel. They are the package `karidns-ctrl` (§2.9).
- **Database packages only** (§2.5):
  - `/usr/local/libexec/karidns-dbloader` (the database loader, root:wheel, 0555)
  - `/usr/local/bin/karidns-zone` (the zone importer and exporter, with the same drivers, root:wheel, 0555)
  - `/usr/local/share/karidns/db/*.sql` (extension tables, change-log triggers, role script of the packaged drivers)
  - `/usr/local/share/man/man8/karidns-dbloader.8.gz`, `/usr/local/share/man/man8/karidns-zone.8.gz`
  - `/usr/local/share/doc/karidns/karidns-dbloader.md`
  - `/usr/local/share/doc/karidns/karidns-zone.md`

### 2.3 Starting the Service
1. Copy the configuration and sample zone, then edit them (`user`, `group`, secrets, zones):
   ```sh
   cp /usr/local/etc/karidns/karidns.conf.sample /usr/local/etc/karidns/karidns.conf
   cp /usr/local/etc/karidns/zones/example.test.zone.sample /usr/local/etc/karidns/zones/example.test.zone
   ```
2. Enable and start:
   ```sh
   sysrc karidns_enable="YES"
   service karidns start
   ```

The rc.d script supports these `rc.conf` variables:

| Variable | Default | Description |
|---|---|---|
| `karidns_enable` | `NO` | Start `karidns` at boot. |
| `karidns_config` | `/usr/local/etc/karidns/karidns.conf` | Configuration file. |
| `karidns_flags` | `${karidns_config}` | Arguments passed to `karidns`. |
| `karidns_log_dir` | `/var/log/named` | The log directory the script creates when it is missing (§2.4). |
| `karidns_log_owner` | (the configuration's) | `user` or `user:group`: the owner the script gives that directory when it creates it, instead of `options { user; group; }` of the configuration (§2.4). |

Before starting, the script validates the configuration with `karicheck conf`, creates `/var/run/karidns` (root:wheel, 0755) and, only when it is missing, `/var/log/named` (for the user the server runs as, §2.4; an existing one is never changed). `service karidns reload` runs `karictl reload` (or sends `SIGHUP` when `karictl` is not installed), and `service karidns checkconf` runs `karicheck conf`.

### 2.4 The user karidns

The server starts as root, binds its ports and opens its files, then drops to the user and group of `options { user "..."; group "..."; }` in its configuration (karidns(8)). The server packages create that user:

- **Pre-install** creates the group and the user `karidns` when they are missing (`pw groupadd karidns`, `pw useradd karidns -g karidns -h - -d /nonexistent -s /usr/sbin/nologin`: no password, no login shell, no home), as the signer and WebAdmin packages create theirs; `pw` chooses the uid and gid (no number is registered with the ports). **Post-install** creates `/var/run/karidns` (root:wheel, 0755); it does not create `/var/log/named`, whose owner depends on the configuration (below).
- **The sample configuration** (`karidns.conf.sample`) names `user "karidns"; group "karidns";`, so a fresh installation from the sample runs as `karidns`.
- **The rc script and `/var/log/named`.** An existing `/var/log/named` (`karidns_log_dir`) is never changed: its owner and mode are yours. When it is missing, the script creates it (mode 0755) for, in this order:

| Case | Owner and group of the new directory |
  |---|---|
| `karidns_log_owner="user"` or `"user:group"` in `rc.conf` | that user, and that group or else the user's primary group |
| else `options { user "u"; }` in the configuration | `u`, and `options { group }` or else the primary group of `u` |
| the user named by one of these does not exist | the start is refused (karidns would refuse it too) |
| no `user` in `options`, or the script cannot read it | the start is refused, with a message: set `karidns_log_owner` or create the directory |

  The script reads `options` with the tokens of the server's parser: `#`, `//` and `/* */` comments, quoted or bare values, `options` on one line, the last `user` and `group`, and `include "file";` one level deep (relative to `options { directory }` when it comes first, else to the directory of the configuration file). An `include` inside an included file, a file it cannot read, an unclosed comment or string make it unable to tell. (`user"karidns";` without a space is one word for the server, which refuses it.) There is no fallback to `bind` or `named`: FreeBSD always has the user `bind`, so such a fallback would always be taken, and up to 0.6 the script gave `/var/log/named` to `bind` at every start whatever the configuration said.
- **Upgrades.** An installation of an earlier version keeps its `karidns.conf`, and with it the user it names (`bind`, the FreeBSD user of BIND, or `named`): the server goes on running as that user. `/var/log/named` already exists (up to 0.6 the rc script made it, owned by `bind`), so the script leaves it as it is. The package creates the user `karidns` all the same, unused until the configuration names it. To move to `karidns`, change `user` and `group`, give the files and directories the server writes (`chown -R karidns:karidns /var/log/named`, a `directory` with writable data) to `karidns`, and restart.
- **Removal.** `pkg delete` leaves the user and group `karidns`, `/var/run/karidns` and `/var/log/named` (a configuration and the logs may still use them; the signer and WebAdmin packages leave their users too) and says so; `pw userdel karidns` removes the user and its group.

### 2.5 Packages with the database loader

Zones can be served from a PowerDNS 5.1 SQLite3 or PostgreSQL database ([`karidns-dbloader(8)`](karidns-dbloader.md)). The server never links a database library; only the loader `karidns-dbloader` does, so the loader and its dependencies decide which package you install. There are four FreeBSD packages, built from the same server and tools by `packaging/freebsd/build_pkg.sh --db none|sqlite3|postgresql|both`. They install the same files, so only one can be installed: `pkg add` refuses a second one because its files are already there (the manifests list no `conflicts`: pkg 2.8 does not act on them, and pkg 2.9 refuses to register a package whose `conflicts` name a package that is not installed). The database packages `provide` `karidns-zone`, which the signer and WebAdmin packages `require`; every server package provides `karicheck`:

| Package | `--db` | `karidns-dbloader` | Dependencies besides `libidn2` |
|---|---|---|---|
| `karidns` | `none` (default) | not installed | none |
| `karidns-sqlite3` | `sqlite3` | SQLite3 driver | `databases/sqlite3` |
| `karidns-postgresql` | `postgresql` | PostgreSQL driver | `databases/postgresqlNN-client` (libpq; NN is the version installed on the build host) |
| `karidns-db` | `both` | both drivers | both |


The release workflow builds and publishes all four packages for each FreeBSD version on amd64 (FreeBSD 15 aarch64: built by hand, see [RELEASING.md](RELEASING.md); the database packages with `build_pkg.sh --db sqlite3`, `--db postgresql` and `--db both` in a VM that has `sqlite3` and `postgresql17-client` installed, so the PostgreSQL packages depend on `postgresql17-client`), and checks that the loader of each reports exactly the drivers of its package. To build one yourself, use a FreeBSD host that has the library, as a normal user, from the top of the source tree (each run starts with `make clean`; the version is the first argument and defaults to the file `VERSION` of the source tree, see [RELEASING.md](RELEASING.md); another number than the file's is a test build and the script warns):

```sh
sh packaging/freebsd/build_pkg.sh --db sqlite3 "" ./dist          # the number of the file VERSION
pkg add ./dist/karidns-sqlite3-0.7.1-FreeBSD-15-amd64.pkg                   # FreeBSD-15-aarch64.pkg on an arm64 host
```

`pkg add` of a downloaded file does not fetch dependencies: install `libidn2` and `sqlite3` (or `postgresqlNN-client`) first, as in §2.1. The packages with a loader also install the SQL files that create the KariDNS tables and triggers (`/usr/local/share/karidns/db/`, for example `sqlite3 /var/db/karidns/zones.sqlite3 < /usr/local/share/karidns/db/karidns_ext.sqlite3.sql`) and the manual. `karidns` refuses a `database { driver x; }` that the installed loader does not have, and `karicheck db` in the plain package says `DB support is not installed`. To go from one package to another, remove the installed one first (`pkg delete karidns`) and install the other; the configuration files you created are not touched.

### 2.6 The signer package

[`karidns-signer`](karidns-signer.md) (the daemon that keeps database zones signed) is a package of its own, built by `packaging/freebsd/build_signer_pkg.sh [version] [output_dir]` (Node.js, no compiler; the build host needs `node24` and `npm-node24`; the script runs `npm ci --omit=dev --ignore-scripts` in `signer/`). It installs `/usr/local/libexec/karidns-signer/` (the program and its `node_modules`, root:wheel), `/usr/local/sbin/karidns-signer` (wrapper), `/usr/local/etc/rc.d/karidns_signer`, `/usr/local/etc/karidns/karidns-signer.conf.sample`, `/usr/local/share/man/man8/karidns-signer.8.gz` and `/usr/local/share/doc/karidns/karidns-signer.md`, and creates the user and group `karidns-signer` (pre-install script). It depends on `node24` (0.8: no `bind-tools`; it signs with `karidns-signzone`, which comes with `karidns-zone`). It also needs `karidns-zone`, which `karidns-sqlite3`, `karidns-postgresql` and `karidns-db` install; those three conflict with each other, so a dependency cannot name one of them: the package `requires` `karidns-zone`, which the three `provide`, and `pkg add` refuses it while none of them is installed (`Missing provide karidns-zone`). A database package of 0.6 or earlier provides nothing, so the order of an upgrade matters (checked with pkg 2.8 in a private root, `pkg -r`, with packages that declare the same `provides` and `requires`):

| Installed | Command | What pkg does |
  |---|---|---|
| `karidns-sqlite3` 0.6.x (with or without `karidns-signer` 0.6.x) | `pkg add karidns-signer-0.7.0-*.pkg` | refuses it: `Missing provide karidns-zone required by karidns-signer`; nothing is changed (a 0.6.x signer stays) |
| the same | `pkg add karidns-sqlite3-0.7.0-*.pkg`, then `pkg add karidns-signer-0.7.0-*.pkg` | upgrades the database package (`already installed, forced install`), then installs or upgrades the signer |
| the same | `pkg upgrade` or `pkg upgrade karidns-signer` (a repository with the 0.7 packages) | upgrades both in one transaction |
| `karidns-sqlite3` 0.6.x | `pkg install karidns-signer` (repository) | upgrades the database package to 0.7 and installs the signer |

So with files: `pkg add` the 0.7 database package first, then the signer (and the WebAdmin); with a repository nothing has to be ordered. The same holds for `karidns-postgresql` and `karidns-db`. The pre-install script also refuses the installation when `/usr/local/bin/karidns-zone` is missing. Install a database package first (`pkg add` of a downloaded file does not fetch dependencies: install `node24` first, as in §2.1), then the signer; `karidns-zone` must have the driver of the signer's database (`karidns-signer --check` says if not). The release workflow builds and installs it for each FreeBSD version on amd64 (FreeBSD 15 aarch64: built by hand, see [RELEASING.md](RELEASING.md)).

### 2.7 The WebAdmin package

[`karidns-webadmin`](karidns-webadmin.md) (the HTTP API of a database: logins, users and grants, zones, change sets, versions and templates; [API reference](karidns-api.md)) is a package of its own, built by `packaging/freebsd/build_webadmin_pkg.sh [version] [output_dir]` (Node.js, no compiler; the build host needs `node24` and `npm-node24`; the script runs `npm ci --omit=dev --ignore-scripts` in `webadmin/`). It installs `/usr/local/libexec/karidns-webadmin/` (the program in `webadmin/`, the code it shares with the signer in `node/`, and the one dependency in `node_modules`; root:wheel, read-only), `/usr/local/sbin/karidns-webadmin` (wrapper), `/usr/local/etc/rc.d/karidns_webadmin`, `/usr/local/etc/karidns/karidns-webadmin.conf.sample`, `/usr/local/share/man/man8/karidns-webadmin.8.gz`, `/usr/local/share/doc/karidns/karidns-webadmin.md`, `karidns-api.md`, `karidns-webadmin-gui.md` and `karidns-webadmin-gui-checklist.md`, and creates the user and group `karidns-webadmin` (pre-install script; no login shell, no password). It depends on `node24` only. It needs `karidns-zone` and `karicheck`, which `karidns-sqlite3`, `karidns-postgresql`, `karidns-db` and (0.8, without the server) `karidns-tools` install; those four conflict with each other, so a dependency cannot name one of them: the package `requires` both, which the four `provide` (with `pkg add`, upgrade a database package of 0.6 first, as in §2.6), and the pre-install script refuses the installation when either program is missing. Install a database package or `karidns-tools` first, then `node24` (`pkg add` does not fetch dependencies), then the WebAdmin; `karidns-zone` must have the driver of the database (`karidns-webadmin --check` says if not). The SQL files of the roles and the schema are in `/usr/local/share/karidns/db/` (database packages). The release workflow builds and installs it for each FreeBSD version on amd64 (FreeBSD 15 aarch64: built by hand, see [RELEASING.md](RELEASING.md)); `tests/run_webadmin_pkg_test.sh` builds it, unpacks it and runs the program and the rc script from the unpacked tree.

**Upgrading to 0.7: files that are refused now**. A 0.6 installation can stop at the first start of 0.7; `service karidns_signer configtest` and `service karidns_webadmin configtest` name the file and the command that fixes it. (1) The configuration files `karidns-signer.conf` and `karidns-webadmin.conf` must be regular files (not symbolic links) owned by root or by the service user, with no write bit for the group or other users: `chown root <file>; chmod go-w <file>` (the documented `root:karidns-webadmin 0640` is fine). (2) The SQLite3 database of the signer (`sqlite-file`, it holds the private keys) must not be readable by other users: `chmod o-rwx <file>` (group access, the documented way to share it with the loader, is fine; 0.6 only warned).

### 2.8 The tools package

`karidns-tools` (0.8) holds `karidns-zone`, `karicheck` and their manual pages, and nothing else: no server, no loader, no service, no `node24`. It is for a host that runs `karidns-webadmin` but not the server. `packaging/freebsd/build_tools_pkg.sh [--db sqlite3|postgresql|both] [--no-build] [version] [output_dir]` builds it; the published package has both drivers and depends on `libidn2`, `sqlite3` and `postgresql17-client`.

- **It goes with none of the server packages.** `karidns`, `karidns-sqlite3`, `karidns-postgresql` and `karidns-db` hold `karicheck` too (the last three also `karidns-zone`), so `pkg add` refuses the second package: its files are already there.
- **The plain `karidns` package has no `karidns-zone`**, so `karidns-webadmin` can be installed neither beside it alone nor with `karidns-tools` added. On a DNS host take one of the three database packages instead: they hold the same server.
- `karicheck` checks configurations and zone files here. `karicheck db` does not work: it runs `karidns-dbloader`, which is not in this package.

| Host | Packages |
|---|---|
| DNS server | `karidns` or a database package |
| DNS server and WebAdmin on one host | a database package, `karidns-webadmin` |
| WebAdmin alone (a remote PostgreSQL) | `karidns-tools`, `karidns-webadmin` |
| WebAdmin for several servers without a database (`mode = stateless`) | `karidns-tools`, `karidns-webadmin`, `karidns-ctrl` |

---

### 2.9 The remote control package

`karidns-ctrl` (0.8, optional): `/usr/local/bin/karidns-ctrl` and `/usr/local/libexec/karidns-ctrl-tx` with the manual page and the manual ([karidns-ctrl.md](karidns-ctrl.md)). It is needed on a server that is to be controlled from other hosts (a `remote-control` block in `karidns.conf`), and on a FreeBSD host that controls one. It depends on no other package of KariDNS.

- It creates the users `karidns-ctrl` and `karidns-ctrl-tx`, each with a group of its own (no password, no login shell, no home), and `/var/db/karidns/ctrl` (mode 0700, of `karidns-ctrl`) when it does not exist. Removing the package leaves all of this: the directory has the key of the server and the list of its peers.
- There is no service: `karidns` starts the two programs. After an update of either package update the other one too, and restart `karidns`.
- **OpenSSL 3.5 or later.** On FreeBSD 15 the program uses the one of the base system. FreeBSD 14 has 3.0 there: the package for 14 depends on the port `security/openssl` (3.5), and only `karidns-ctrl` uses it; the server stays with the base system.
- To build it: `packaging/freebsd/build_ctrl_pkg.sh`, on FreeBSD 14 with `--openssl /usr/local`.

**Linux.** The client has packages for Debian 13 and Ubuntu 26.04: [§3.5](#35-the-client-of-the-remote-control-channel-on-debian-and-ubuntu).

## 3. Linux Installation (`dag`)

The RPM is built in a Rocky Linux 9 container (glibc 2.34); the DEB and the tarball are packed on an Ubuntu 24.04 runner from the same programs, which need OpenSSL 3.0 or newer. The aarch64 (arm64) packages are built the same way, natively on GitHub's ARM runner (`ubuntu-24.04-arm`); the file names carry `aarch64` (tarball, rpm) or `arm64` (deb) instead of `x86_64`/`amd64`.

### 3.1 RPM-based (RHEL 9, Rocky Linux 9, AlmaLinux 9, Fedora)
```sh
sudo dnf install https://github.com/NoelMinamino/KariDNS/releases/download/v?.?.?/dag-?.?.?-1.el9.x86_64.rpm

# Or with a downloaded file
sudo rpm -ivh dag-?.?.?-1.el9.x86_64.rpm
```

### 3.2 DEB-based (Ubuntu, Debian)
```sh
curl -LO https://github.com/NoelMinamino/KariDNS/releases/download/v?.?.?/dag_?.?.?_amd64.deb
sudo apt-get install ./dag_?.?.?_amd64.deb          # apt brings the libraries it needs
```

### 3.3 Tarball (Generic Linux)
The rpm and the deb install `dag`, `dnsqps` and `dnsswarm` in `/usr/bin` and their manual pages in `/usr/share/man/man1` (`man dag`, `man dnsqps`, `man dnsswarm`). `dnsqps` is built without the AF_XDP path in the packages (so they need no `libxdp` or `libbpf`); `dnsqps --io=xdp` is an error there and `--io=auto` uses sockets: build from source (`make dnsqps` with `libxdp-dev libbpf-dev`) for AF_XDP. The tarball contains a `dag-?.?.?/` directory with `dag`, `dnsqps`, `dnsswarm`, the manual pages `dag.1`, `dnsqps.1` and `dnsswarm.1`, `LICENSE`, `README.md`, `dag.md` and `dag_replay.md`:
```sh
curl -LO https://github.com/NoelMinamino/KariDNS/releases/download/v?.?.?/dag-?.?.?-linux-x86_64.tar.gz
tar -xzf dag-?.?.?-linux-x86_64.tar.gz
sudo cp dag-?.?.?/dag dag-?.?.?/dnsqps dag-?.?.?/dnsswarm /usr/local/bin/
```

### 3.4 The WebAdmin on Debian and Ubuntu

Two packages for a host that runs [`karidns-webadmin`](karidns-webadmin.md) apart from the DNS servers, amd64 and arm64, from 0.8. **The DNS server and its database loader are for FreeBSD only.** One file per architecture serves all the supported systems:

| System | Node.js in its archive (the package needs >= 22.13) |
|---|---|
| Ubuntu 24.04 | 18: install a newer one first |
| Ubuntu 26.04 | 22.22 (`universe`): `apt-get` installs it with the package |
| Debian 13 | 20: install a newer one first |

Debian 12 is not supported by these packages (its glibc is older than the one they need), and there is no package for RHEL and its relatives.

| Package | Holds | Depends on |
|---|---|---|
| `karidns-tools` | `/usr/bin/karidns-zone` (SQLite3 and PostgreSQL), `/usr/bin/karicheck`, their manual pages, `/usr/share/karidns/db/*.sql` | `libssl3t64`, `libsqlite3-0`, `libpq5`, `libidn2-0` |
| `karidns-webadmin` | `/usr/lib/karidns-webadmin/`, `/usr/sbin/karidns-webadmin` (wrapper), `karidns-webadmin.service`, `/etc/karidns/karidns-webadmin.conf` (a conffile), the manual page and the manuals | `karidns-tools` of the same version or newer, `nodejs (>= 22.13)`, `adduser` |

**Install Node.js first** on Ubuntu 24.04 and Debian 13. Node.js is not in the package, so that its security updates come from where you take it: the NodeSource repository, or as the alternative the official tarball made into a small package. The commands are in [karidns-webadmin(8)](karidns-webadmin.md#nodejs-on-debian-and-ubuntu), "DEBIAN AND UBUNTU". Then:

```sh
B=https://github.com/NoelMinamino/KariDNS/releases/download/v?.?.?
curl -fLO $B/karidns-tools_?.?.?_amd64.deb -fLO $B/karidns-webadmin_?.?.?_amd64.deb          # _arm64.deb on arm64
sudo apt-get install ./karidns-tools_?.?.?_amd64.deb ./karidns-webadmin_?.?.?_amd64.deb
sudoedit /etc/karidns/karidns-webadmin.conf
sudo -u karidns-webadmin karidns-webadmin --check
sudo systemctl enable --now karidns-webadmin
```

The installation makes the user `karidns-webadmin` and `/var/lib/karidns-webadmin` (0700) and neither enables nor starts the service. An upgrade keeps your configuration and restarts the service only when it runs. `apt-get remove` keeps the configuration and `/var/lib/karidns-webadmin`; `apt-get purge` deletes both, the keys and SQLite3 databases in that directory with it, and leaves the user and the files you made in `/etc/karidns`. `karicheck db` does not work here (it needs `karidns-dbloader`). To manage several servers without a database (`mode = stateless`) the service runs `karidns-ctrl`, a package of its own for Debian 13 and Ubuntu 26.04 ([§3.5](#35-the-client-of-the-remote-control-channel-on-debian-and-ubuntu)); **on Ubuntu 24.04 this mode cannot ask a server, because it needs OpenSSL 3.5.**

`packaging/linux/build_webadmin_deb.sh [--no-build] [version] [output_dir]` builds both on Ubuntu 24.04, as an ordinary user. The libraries they are linked with are those of 24.04; the release build installs and uses the same files on Ubuntu 26.04 and Debian 13 too. Other releases of Ubuntu and Debian are not tested.

### 3.5 The client of the remote control channel on Debian and Ubuntu

`karidns-ctrl` (from 0.8, amd64 and arm64) holds `/usr/bin/karidns-ctrl` with the client commands (`enroll`, `call`, `keygen`, `rotate`, `reset-clock`) and the manual page [karidns-ctrl(8)](karidns-ctrl.md). It is for a host that controls KariDNS servers: a script, or a WebAdmin with `mode = stateless`. The part for a server is in the FreeBSD package of the same name ([§2.9](#29-the-remote-control-package)).

| System | OpenSSL | |
|---|---|---|
| Debian 13, Ubuntu 26.04 | 3.5 | supported |
| Ubuntu 24.04 | 3.0, without ML-KEM and ML-DSA | `apt-get` refuses the package (`libssl3t64 (>= 3.5)`) |

```sh
curl -fLO https://github.com/NoelMinamino/KariDNS/releases/download/v?.?.?/karidns-ctrl_?.?.?_amd64.deb          # _arm64.deb on arm64
sudo apt-get install ./karidns-ctrl_?.?.?_amd64.deb
karidns-ctrl --self-test
```

It depends on `libc6` and `libssl3t64` only, makes no user and starts nothing. The keys are in the home directory of the user who runs it (`~/.karidns-ctrl`); removing the package leaves them.

`packaging/linux/build_ctrl_deb.sh [--no-build] [version] [output_dir]` builds it on Ubuntu 24.04, as an ordinary user. On another Linux build the program from source (`make karidns-ctrl`; with an OpenSSL 3.5 of your own: `make CTRL_OPENSSL=PREFIX karidns-ctrl`).

---

## 4. macOS Installation (`dag`, Apple Silicon)

### 4.1 Generic Tarball (.tar.gz)
```sh
curl -LO https://github.com/NoelMinamino/KariDNS/releases/download/v?.?.?/dag-?.?.?-macos-arm64.tar.gz
tar -xzf dag-?.?.?-macos-arm64.tar.gz
sudo cp dag-?.?.?/dag dag-?.?.?/dnsqps dag-?.?.?/dnsswarm /usr/local/bin/
```

### 4.2 Standalone DMG (.dmg)
1. Download `dag-?.?.?-macos-arm64.dmg` from GitHub Releases.
2. Double click to mount the DMG (volume name `DAG`). It contains `bin/dag`, `bin/dnsqps`, `bin/dnsswarm`, the manual pages `dag.1`, `dnsqps.1` and `dnsswarm.1`, `INSTALL.txt`, `LICENSE`, `README.md`, `dag.md` and `dag_replay.md`.
3. Copy `bin/dag`, `bin/dnsqps` and `bin/dnsswarm` to `/usr/local/bin` and the pages to `/usr/local/share/man/man1`:
   ```sh
   sudo cp /Volumes/DAG/bin/dag /Volumes/DAG/bin/dnsqps /Volumes/DAG/bin/dnsswarm /usr/local/bin/
   sudo mkdir -p /usr/local/share/man/man1 && sudo cp /Volumes/DAG/dag.1 /Volumes/DAG/dnsqps.1 /Volumes/DAG/dnsswarm.1 /usr/local/share/man/man1/
   ```
   The tarball of §4.1 holds the pages as well.

### 4.3 Homebrew Tap
The release workflow publishes the formula to `NoelMinamino/homebrew-tap`. It builds `dag`, `dnsqps` and `dnsswarm` from the release source tarball, installs their manual pages (from 0.7), and depends on `openssl@3` and `zlib` (`libidn2` is optional, `--with-libidn2`):
```sh
brew install NoelMinamino/tap/dag
```

---

## 5. Windows Installation (`dag.exe`)

1. Download `dag-?.?.?-windows-x86_64.zip` from [GitHub Releases](https://github.com/NoelMinamino/KariDNS/releases).
2. Extract the archive. The `dag-?.?.?-windows-x86_64` folder contains `dag.exe`, `dnsqps.exe`, `dnsswarm.exe`, the MinGW-w64 (UCRT64) runtime DLLs, if any they need, `README.md`, `LICENSE` and `docs/`. Keep the DLLs next to `dag.exe` and add that folder to your `%PATH%` (or copy all of them into a directory in `%PATH%`).
3. Test query in Command Prompt or PowerShell:
   ```cmd
   dag.exe example.com A @192.0.2.53
   ```

---

## 6. Using `dag` (DNS Anomaly Generator)

`dag` is a lightweight, high-performance DNS test client and protocol inspector. See [`dag(1)`](dag.md) for all options.

```sh
# Standard UDP Query
dag example.test A @127.0.0.1

# TCP Query with DNSSEC & EDNS
dag example.test A @127.0.0.1 +tcp +dnssec +edns

# Query several servers and compare the answers
dag example.test A @192.0.2.1,198.51.100.1,203.0.113.1

# Anomaly testing / packet fuzzing (local test servers only)
dag example.test A @127.0.0.1 --break qdcount=2
```

---

## 7. Verifying Downloads

Each release has a `SHA256SUMS.txt` file with the SHA-256 checksums of all release assets. Download it into the same directory as the packages and check them:

```sh
# FreeBSD
sha256 -c "$(grep ' karidns-?.?.?-FreeBSD-15-amd64.pkg$' SHA256SUMS.txt | cut -d' ' -f1)" karidns-?.?.?-FreeBSD-15-amd64.pkg
# FreeBSD 15 aarch64 (when the release has the file)
sha256 -c "$(grep ' karidns-?.?.?-FreeBSD-15-aarch64.pkg$' SHA256SUMS.txt | cut -d' ' -f1)" karidns-?.?.?-FreeBSD-15-aarch64.pkg

# Linux
sha256sum --ignore-missing -c SHA256SUMS.txt

# macOS
shasum -a 256 --ignore-missing -c SHA256SUMS.txt
```

---

## AUTHORS

Copyright (c) 2026 Noel Minamino. Made with AI Assistance(Gemini, Claude)
