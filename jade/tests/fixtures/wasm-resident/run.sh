#!/bin/sh
# Run inside an isolated worktree group, with the locked dependencies cached.
set -eu
cd "$(dirname "$0")/../.."
export CARGO_NET_OFFLINE=true
export RESIDENT_WAZ="$PWD/output/counter/build"
(
  cd pishoo
  python3 tools/package-sdk.py --offline
  tar -xzf target/sdk-dist/pishoo-sdk-0.2.1.tar.gz -C target/sdk-dist
  sh tests/fixtures/resident-probe/build.sh
)
(cd gmutils && cargo build --locked -p jade)
python3 integration/wasm-resident/build.py
(cd gmutils && cargo test --locked -p jade resident_contract -- --ignored)
(
  cd pishoo
  cargo test --locked --lib lifecycle::resident -- --include-ignored --nocapture
  cargo test --locked --lib only_the_drain_owner
  python3 ../integration/wasm-resident/verify.py
)
