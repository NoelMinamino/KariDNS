#!/bin/sh
# run_webadmin_deb_container.sh - tests/run_webadmin_deb_test.sh in a fresh container that has booted systemd (CI: ci.yml and release-build.yml).
#
#   sh tests/run_webadmin_deb_container.sh DIR
#
# DIR holds the two .deb files.  KARIDNS_DEB_IMAGE names the system, which also says where Node.js comes from (docs/karidns-webadmin.md, "DEBIAN AND UBUNTU"):
#   ubuntu:24.04 (default)  a package made of the official tarball, with the commands of the manual
#   ubuntu:26.04            the nodejs of the Ubuntu archive
#   debian:13               the tarball commands, then the NodeSource repository, both with the commands of the manual
# KARIDNS_DEB_DAG names a directory with the dag_*.deb of this architecture: it is installed in a second container of the plain image, and dag, dnsqps and
# dnsswarm are started there.  It needs docker and a host with cgroup v2.  The container is privileged (systemd in it makes the namespaces of the unit) and is
# removed at the end.  The kernel is the host's, not that of the system in the container.
set -eu
[ $# -eq 1 ] || { echo "usage: run_webadmin_deb_container.sh DIR" >&2; exit 2; }
DIR=$(cd "$1" && pwd)
ROOT=$(cd "$(dirname "$0")/.." && pwd)
IMAGE=${KARIDNS_DEB_IMAGE:-ubuntu:24.04}
case $IMAGE in
    ubuntu:24.04) NODE_FROM=tarball ;;
    ubuntu:26.04) NODE_FROM=archive ;;
    debian:13) NODE_FROM=nodesource ;;
    *) echo "run_webadmin_deb_container.sh: KARIDNS_DEB_IMAGE=$IMAGE is not a system of the packages" >&2; exit 2 ;;
esac

# the image, up to 3 times: Docker Hub does not always answer
i=1
until docker pull -q "$IMAGE" > /dev/null; do
    [ $i -lt 3 ] || { echo "run_webadmin_deb_container.sh: $IMAGE cannot be pulled" >&2; exit 1; }
    i=$((i + 1)); sleep 30
done

if [ -n "${KARIDNS_DEB_DAG:-}" ]; then
    DAG_DIR=$(cd "$KARIDNS_DEB_DAG" && pwd)
    echo "-- the dag package in a plain $IMAGE"
    docker run --rm -v "$DAG_DIR:/dag:ro" "$IMAGE" sh -ec '
        grep PRETTY_NAME /etc/os-release
        # (apt, as docs/distribution.md tells: it brings the libraries the package names, which a plain image does not all have)
        # again(): a mirror or the public resolver that does not answer once is not a fault of the package
        again() { "$@" && return 0; sleep 15; "$@" && return 0; sleep 30; "$@"; }
        export DEBIAN_FRONTEND=noninteractive
        again apt-get -o Acquire::Retries=3 update
        again apt-get -o Acquire::Retries=3 install -y --no-install-recommends /dag/dag_*_"$(dpkg --print-architecture)".deb
        dag -v
        dnsqps --version
        dnsswarm --version
        again dag www.google.com A @8.8.8.8
        again dag google.com TXT @8.8.8.8 +tcp
        echo "[ OK ] the dag package: dag, dnsqps and dnsswarm start"'
fi

NAME=karidns-deb-$$
trap 'docker rm -f "$NAME" > /dev/null 2>&1 || true; docker rmi -f "$NAME" > /dev/null 2>&1 || true' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT TERM

# (the package lists stay in the image: the test installs with apt-get.  A mirror that fails is tried again.)
docker build -q -t "$NAME" --build-arg "IMAGE=$IMAGE" - <<'DOCKERFILE'
ARG IMAGE
FROM ${IMAGE}
RUN for i in 1 2 3; do apt-get -o Acquire::Retries=3 update && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=3 install -y --no-install-recommends systemd systemd-sysv dbus openssl postgresql procps && exit 0; sleep 15; done; exit 1
# (policy-rc.d of the image forbids every start and stop by a package: this is a system that runs)
RUN systemctl disable postgresql && systemctl mask systemd-resolved systemd-networkd-wait-online && rm -f /usr/sbin/policy-rc.d
CMD ["/sbin/init"]
DOCKERFILE

docker run -d --name "$NAME" --privileged --cgroupns=private --tmpfs /run --tmpfs /run/lock --tmpfs /tmp:exec \
    -v "$ROOT:/src:ro" -v "$DIR:/debs:ro" "$NAME" > /dev/null
i=0
while [ $i -lt 60 ]; do
    case "$(docker exec "$NAME" systemctl is-system-running 2> /dev/null || true)" in running|degraded) break ;; esac
    sleep 1; i=$((i + 1))
done
[ $i -lt 60 ] || { echo "systemd did not start in the container"; docker logs "$NAME" | tail -20; exit 1; }
docker exec "$NAME" sh -c 'grep PRETTY_NAME /etc/os-release; systemctl --version | head -1'
docker exec -e KARIDNS_DEB_TEST=1 -e KARIDNS_TEST_REQUIRE="${KARIDNS_TEST_REQUIRE:-0}" -e KARIDNS_DEB_NODE="$NODE_FROM" "$NAME" \
    sh /src/tests/run_webadmin_deb_test.sh /debs
