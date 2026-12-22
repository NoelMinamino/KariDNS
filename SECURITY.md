# Security policy

## Reporting a vulnerability

Report a vulnerability **only** through GitHub's private vulnerability reporting:

**<https://github.com/NoelMinamino/KariDNS/security/advisories/new>**

The report is private: only you and the maintainers see it until an advisory is published. Please do not open a public issue, pull request or discussion for it, and do not post the details elsewhere before a fix is released. There is no other channel for vulnerability reports.

If you are not sure whether a bug is a security problem, report it as one.

## Supported versions

| Version | Security fixes |
|---|---|
| The latest release | Yes |
| `main` (the next release) | Yes |
| Older releases | No: upgrade to the latest release ([docs/UPGRADING.md](docs/UPGRADING.md)) |

## What to include

- The version (`karidns -V`), the operating system and its version (FreeBSD: `freebsd-version -ku` and `uname -m`), and how KariDNS was installed (package, port, source).
- The component: `karidns`, the database loader, the signer, the WebAdmin or API, `dag`, or another tool.
- What an attacker needs (network access, a TSIG key, a login, a local account) and what they get.
- The steps or a packet that reproduce it, with the smallest configuration and zone that still show it.
- When it helps: the file of `karictl support-report` ([karictl(8)](docs/karictl.md)), or the text of a crash record (`karidns.crash`).

Do not include secrets, also not in a private report: no TSIG keys, passwords, private keys or tokens, and no core file (it holds the memory of the server). `karictl support-report` always redacts secrets and, by default, replaces names, addresses and paths. Read the file before you attach it.

## What happens then

The maintainers answer in the advisory, confirm or decline the report with the reason, and prepare the fix there. The fix, the release that has it and the advisory are published together, with credit to the reporter unless they do not want it. KariDNS is a small project: there is no bug bounty and no guaranteed response time.

## No telemetry

KariDNS never sends telemetry, usage data or crash reports to its developers or to anyone else. `karictl support-report` and the crash records are local files. The maintainers learn of a problem only when you report it.
