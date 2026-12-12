#!/usr/bin/env bash
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

# Run by Renovate after it bumps the "oxide-release" marker in tests/Cargo.toml
# (see .github/renovate.json). Renovate only allows this exact command, so the
# work lives in xtask/src/prev_release.rs.

set -euo pipefail
cd "$(dirname "$0")/.."
exec cargo xtask renovate-prev-release
