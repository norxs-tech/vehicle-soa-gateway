#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
# (c) 2026 norxs Technology LLC. All rights reserved.
#
# Installs Ubuntu packages in CI. Each attempt has a time limit, so that a
# stalled package mirror fails the step after three attempts. Packages that the
# runner already has stay as they are: an upgrade would bring many others with it.
# Usage: apt-install.sh <package or apt-get option>...
set -euo pipefail

readonly ATTEMPTS=3
readonly UPDATE_LIMIT_S=120
readonly INSTALL_LIMIT_S=240

apt() {
  local limit=$1
  shift
  sudo timeout --kill-after=10 "${limit}" env DEBIAN_FRONTEND=noninteractive \
    apt-get -o Acquire::Retries=2 -o Acquire::http::Timeout=20 -o DPkg::Lock::Timeout=60 "$@"
}

for ((attempt = 1; attempt <= ATTEMPTS; attempt++)); do
  if apt "${UPDATE_LIMIT_S}" update && apt "${INSTALL_LIMIT_S}" install -y --no-upgrade "$@"; then
    exit 0
  fi
  echo "Attempt ${attempt} of ${ATTEMPTS} failed." >&2
  sudo timeout --kill-after=10 60 dpkg --configure -a || true
done
exit 1
