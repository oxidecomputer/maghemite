#!/usr/bin/env bash
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

# Run by Renovate after it bumps .github/renovate-last-omicron-release.toml
# (see .github/renovate.json). Renovate looks for this script which is just a
# front for the real work in an xtask

set -euo pipefail
cd "$(dirname "$0")/.."
exec cargo xtask update-prev-release
