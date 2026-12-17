#!/bin/bash
#:
#: name = "test-ddm-trio"
#: variety = "basic"
#: target = "helios-3.0"
#: rust_toolchain = "stable"
#: output_rules = [
#:   "/work/*.log",
#: ]

source .github/buildomat/test-ddm-common.sh

#
# trio tests
#

banner "trio"
pfexec cargo test --release -p mg-tests test_trio_v3 -- --nocapture

# banner "trio-prev-release"
# pfexec cargo test --release -p mg-tests test_trio_prev_release -- --nocapture
