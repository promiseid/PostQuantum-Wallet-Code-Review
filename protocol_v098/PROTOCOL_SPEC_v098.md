# Experimental recovery state machine v0.9.8
Navid Bazrkar — 2026-12-19. AI-assisted research prototype, not a peer-reviewed or independently audited implementation.

## Design
All requests are synthetic, local and have no financial effect. Distinct pre-enrolled fixture identities: four eligible owners, three emergency guardians, one reviewer. Every required role uses both ML-DSA-65 and SLH-DSA-SHA2-128f. All signatures bind the canonical envelope and a role-specific domain separator, including next nonce, epoch, expiry and recovery target. No keys are retained or published. A reviewer is a simulated signing credential, not an actual human approval process. No AI advisor is trusted; the advice argument is ignored.

| Current mode | Operation | Requirements besides reviewer | Next mode |
|---|---|---|---|
| staged | activate | active owner | active |
| active | mock_action | active owner | active |
| active | rotate | active owner + eligible target proof | active, epoch + 1, retire predecessor |
| active | freeze | active owner | frozen |
| active | emergency_freeze | at least 2 distinct guardians out of 3 | frozen |
| frozen | start_recovery | 2 of 3 guardians + eligible target proof | pending with target and illustrative 600-second wait |
| pending | finish_recovery | 2 of 3 fresh guardian approvals + target proof + elapsed wait + matching pending target | active, epoch + 1, retire predecessor |
| pending | cancel_recovery | active owner | frozen; clear pending target and wait |

All other operations deny. Retired owners cannot be reused. Nonce, phase, epoch, pending target, last accepted wall clock, retired owner records and accepted audit row commit in one SQLite transaction. Delay and expiry use wall-clock time; successful writes reject clock regressions relative to the last accepted timestamp. Test hooks use a fixed clock and subprocess-exit fault, never exposed in an external API. Snapshot hashing is a local comparison against an independently held expected hash, not a remotely anchored log. The hash covers state, retired owners and accepted audit, not the pre-enrolled key registry. An old database can still authorize if no trusted external hash check is performed; no production rollback solution is claimed.

## Experimental results
32/32 specified checks passed on OpenSSL 3.5.10, Python 3.12.16 and SQLite 3.55.0. The suite uses actual fresh ephemeral signature pairs, including incorrect signatures and missing role tests. Subprocess exited with code 73 after writes but before commit; on reopen state/audit/retired records were unchanged, and the same valid request was accepted subsequently. The stale snapshot was detected against a freshly computed expected checkpoint. Final state active, epoch 2, nonce 8, 8 audit rows, two retired owners. No new quantum simulation. Results are one test suite, not independent samples or formal verification.

## Limitations
Trust the registry, local database, process, clock, enrollment and reviewer; no protection against a compromised majority or malicious reviewer. A compromised current owner with reviewer cooperation can cancel recovery; there is no liveness guarantee or dispute workflow. The cooldown is illustrative and not a production recommendation. No independent review, formal refinement proof, real chain integration, device loss, power-failure or distributed backup tests; subprocess exit is not a hardware power outage. Expiry is checked at transaction start, not commit. The same two guardians may be used for both stages. Guardian rotation/revocation is not implemented. Signature byte totals count raw signatures only (20,397 bytes/role; 61,191 minimum for emergency freeze and 81,588 for each recovery stage); no network, hardware or on-chain costs are measured. Production use is out of scope.

## Reproduction
With Python 3.12 and OpenSSL 3.5+ supporting both algorithms on PATH, run `python test_protocol_v098.py` locally. No Python third-party package required. Tests generate temporary keys and a SQLite fixture; only a CSV and JSON summary are written. No real assets, keys, transaction data or chain access. Check all assertions and compare the recorded results; timings may vary.
