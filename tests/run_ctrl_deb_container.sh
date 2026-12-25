#!/bin/sh
# run_ctrl_deb_container.sh - tests/run_ctrl_deb_test.sh in fresh containers (CI: ci.yml and release-build.yml).
#
#   sh tests/run_ctrl_deb_container.sh DIR [IMAGE...]      # DIR holds the .deb; default: debian:13 ubuntu:26.04 ubuntu:24.04 (which has to refuse the package)
#
# It needs docker.  The containers are removed at the end.  The kernel is the host's, not that of the system in the container.
set -eu
[ $# -ge 1 ] || { echo "usage: run_ctrl_deb_container.sh DIR [IMAGE...]" >&2; exit 2; }
DIR=$(cd "$1" && pwd); shift
ROOT=$(cd "$(dirname "$0")/.." && pwd)
[ $# -gt 0 ] || set -- debian:13 ubuntu:26.04 ubuntu:24.04
for IMAGE in "$@"; do
    i=1
    until docker pull -q "$IMAGE" > /dev/null; do      # (Docker Hub does not always answer)
        [ $i -lt 3 ] || { echo "run_ctrl_deb_container.sh: $IMAGE cannot be pulled" >&2; exit 1; }
        i=$((i + 1)); sleep 30
    done
    echo "== $IMAGE"
    docker run --rm -v "$ROOT:/src:ro" -v "$DIR:/debs:ro" -e KARIDNS_DEB_TEST=1 "$IMAGE" sh -c '
        grep PRETTY_NAME /etc/os-release
        i=1
        until apt-get -o Acquire::Retries=3 -o APT::Update::Error-Mode=any update > /tmp/update 2>&1; do
            [ $i -lt 3 ] || { cat /tmp/update; exit 1; }
            i=$((i + 1)); sleep 15
        done
        sh /src/tests/run_ctrl_deb_test.sh /debs'
done
