# Resident WAZ acceptance fixture

This fixture exercises Jade's HTTP-only, worker-only and dual-entry builds against
the packaged Pishoo SDK. It needs the matching Pishoo feature branch and its
host-side probes. It uses temporary certificates, a loopback store and a real
Pishoo child process. It never uses a developer signing identity.

Place the checkouts in sibling directories named `pishoo` and `gmutils`.
From their parent, stage this directory in a fresh `integration/wasm-resident`
directory to preserve the relative Cargo paths. Run with the locked Rust
dependencies already cached, the wasm32-wasip2 target, Python 3.11+, OpenSSL 3
and local TCP and UDP access.

```sh
mkdir -p integration
cp -R gmutils/jade/tests/fixtures/wasm-resident integration/wasm-resident
sh integration/wasm-resident/run.sh > resident.log 2>&1
python3 integration/wasm-resident/evidence.py resident.log > resident.json
```

The test host uses version 99.0.0 for the unreleased capability and a test trust
anchor in a private staging copy. The HTTP/3 client uses four Tokio workers.
No signed package, key or test executable belongs in this fixture.
