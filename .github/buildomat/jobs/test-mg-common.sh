#!/bin/bash
#:
#: name = "test-mg-common"
#: variety = "basic"
#: target = "helios-3.0"
#: rust_toolchain = "stable"
#: output_rules = [
#:   "/work/*.log",
#: ]
#:

set -o xtrace
set -o errexit
set -o pipefail

source .github/buildomat/test-common.sh
banner mg-common
cargo nextest run -p mg-common --nocapture
