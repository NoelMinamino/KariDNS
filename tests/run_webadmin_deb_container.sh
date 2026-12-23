#!/bin/sh
# run_webadmin_deb_container.sh - tests/run_webadmin_deb_test.sh in a fresh Ubuntu 24.04 container that has booted systemd (CI: ci.yml and release-build.yml).
#
#   sh tests/run_webadmin_deb_container.sh DIR [NODE_DIR]
#
# DIR holds the two .deb files; NODE_DIR is an unpacked Node.js (default: the one of `node` in PATH, as actions/setup-node installs it).  It needs docker and a
# host with cgroup v2.  The container is privileged (systemd in it makes the namespaces of the unit) and is removed at the end.
set -eu
[ $# -ge 1 ] || { echo "usage: run_webadmin_deb_container.sh DIR [NODE_DIR]" >&2; exit 2; }
DIR=$(cd "$1" && pwd)
ROOT=$(cd "$(dirname "$0")/.." && pwd)
NODE_DIR=${2:-$(dirname "$(dirname "$(readlink -f "$(command -v node)")")")}
[ -x "$NODE_DIR/bin/node" ] || { echo "run_webadmin_deb_container.sh: no Node.js in $NODE_DIR" >&2; exit 2; }
NAME=karidns-deb-$$
trap 'docker rm -f "$NAME" > /dev/null 2>&1 || true; docker rmi -f "$NAME" > /dev/null 2>&1 || true' EXIT
trap 'exit 130' INT TERM

# (the package lists stay in the image: the test installs with apt-get.  A mirror that fails is tried again.)
docker build -q -t "$NAME" - <<'DOCKERFILE'
FROM ubuntu:24.04
RUN for i in 1 2 3; do apt-get -o Acquire::Retries=3 update && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=3 install -y --no-install-recommends systemd systemd-sysv dbus openssl postgresql && exit 0; sleep 15; done; exit 1
# (policy-rc.d of the image forbids every start and stop by a package: this is a system that runs)
RUN systemctl disable postgresql && systemctl mask systemd-resolved systemd-networkd-wait-online && rm -f /usr/sbin/policy-rc.d
CMD ["/sbin/init"]
DOCKERFILE

docker run -d --name "$NAME" --privileged --cgroupns=private --tmpfs /run --tmpfs /run/lock --tmpfs /tmp:exec \
    -v "$ROOT:/src:ro" -v "$DIR:/debs:ro" -v "$NODE_DIR:/node:ro" "$NAME" > /dev/null
i=0
while [ $i -lt 60 ]; do
    case "$(docker exec "$NAME" systemctl is-system-running 2> /dev/null || true)" in running|degraded) break ;; esac
    sleep 1; i=$((i + 1))
done
[ $i -lt 60 ] || { echo "systemd did not start in the container"; docker logs "$NAME" | tail -20; exit 1; }
docker exec -e KARIDNS_DEB_TEST=1 -e KARIDNS_TEST_REQUIRE="${KARIDNS_TEST_REQUIRE:-0}" -e NODE_DIR=/node "$NAME" sh /src/tests/run_webadmin_deb_test.sh /debs
