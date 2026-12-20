# Post-quantum wallet migration: offline authorization and recovery
Navid Bazrkar — public code review release v1.0.0, 20 December 2026.

This package selects the two defensive authorization/recovery fixtures from the
v100 research supplement. It does not contain the unpublished manuscript,
internal research notes, optimization benchmark, private keys, or live wallet data.
The related manuscript has been submitted, not accepted or published. Code and
documentation were developed with AI assistance. This is an experimental
demonstrator, not an independently reviewed or production-ready wallet.

## Contents
- protocol_v097: local dual-signature authorization, nonce/epoch checks,
  SQLite transaction, replay rejection and concurrency tests.
- protocol_v098: emergency freeze, guardian-quorum recovery, delay, cancellation,
  and local crash/rollback comparison tests.
- current_rerun_20261220: newly generated CSV and JSON from the execution below.
  Original recorded results and the 19 December reruns remain alongside the code.

## Reproduce
Use Python 3.12 and OpenSSL 3.5+ on PATH, with ML-DSA-65 and
SLH-DSA-SHA2-128f supported. No external Python packages or network access required.
Use a scratch copy; tests regenerate the result files in their own directories.

    cd protocol_v097
    python test_protocol.py
    cd ../protocol_v098
    python test_protocol_v098.py

The 20 December 2026 rerun on Python 3.12.16, OpenSSL 3.5.10 and SQLite
3.55.0 returned 50/50 and 32/32 specified checks passing, respectively.
Timings may vary. Each test suite creates temporary ephemeral signing keys
and synthetic local data; no real wallets, funds or transactions are involved.
These counts are test assertions, not a proof or independent validation.

## Limitations
Read the individual protocol specifications. The storage and enrollment are
trusted, the reviewer credential is simulated, crash testing is local,
external rollback protection is not implemented, and there is no chain
integration or production security claim. Do not use for asset custody.

## Release status
The author approved public release of these selected research artifacts under the MIT License (see LICENSE). The wider research archive and unpublished manuscript are intentionally not included. No affiliation, endorsement, or compatibility with any particular blockchain or foundation is implied.
