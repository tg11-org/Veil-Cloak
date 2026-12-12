#!/usr/bin/env bash
# Runs the leak tests in a container without network access. Needs Docker and
# a kernel with WireGuard. Arguments go to unittest, for example: Bypass
set -euo pipefail
cd "$(dirname "$0")/.."
docker build --file tests/integration/Dockerfile --tag veil-cloak-test .
# The tests create network namespaces and change kernel network settings inside
# them, which needs --privileged. The host's network is not touched.
docker run --rm --privileged --network none veil-cloak-test "$@"
