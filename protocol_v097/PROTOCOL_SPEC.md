# Offline defensive authorization state machine — v0.9.7
Navid Bazrkar — 18 December 2026

This local research demonstrator accepts no actual transactions. Enrollment is assumed trusted, before legacy authorization is retired; it is not a solution for already-compromised legacy keys. Five synthetic identities (three eligible owner identities, one recovery authority, one reviewer) are pre-enrolled with distinct ML-DSA-65 and SLH-DSA-SHA2-128f pairs. All private keys and the database are temporary. A reviewer signature represents a simulated approval credential, not a human-subject experiment or actual human confirmation. AI advice is ignored by authorization. The default OpenSSL provider was used; no module certification is claimed.

| Mode | Operation | Required authority | Additional proof | Next mode / epoch |
|---|---|---|---|---|
| staged | activate | active owner + reviewer | none | active / unchanged |
| active | mock_action | active owner + reviewer | none | active / unchanged |
| active | rotate | active owner + reviewer | target owner | active / +1 |
| active | freeze | active owner + reviewer | none | frozen / unchanged |
| frozen | recover | pre-enrolled recovery + reviewer | target owner | active / +1 |

All other transitions deny. Each listed identity signs with both algorithms. Every signature binds a role-specific domain prefix and the same canonical JSON envelope, including operation, account, domain, epoch, next nonce, expiry, payload, and eligible target. On success, increment nonce, apply transition and insert an audit digest in one BEGIN IMMEDIATE transaction. Reject stale epochs, skipped/repeated nonces, expiration, wrong context, missing/corrupted signatures, unknown operations or unauthorized target. Denials must not change state or accepted audit. A test hook injects a failure after updating state and before adding audit. SQLite rolls back both on exception. A single database and fixed registry are trusted; the code is not a distributed ledger.

Threat assumptions and limits: no real seed phrase, key, assets, address or chain. An adversary may submit arbitrary requests, replay signed messages, suggest actions via AI and contend for the same nonce; trusted reviewer and recovery signing processes, storage and enrollment are assumed uncompromised. No remote endpoint, HSM, secure approval UI, independent recovery quorum, emergency freeze without the current owner, cooldown, recovery credential rotation, external audit anchoring, snapshot rollback defense, OS process kill/power loss test, clock rollback defense, resource exhaustion analysis, side-channel test, consensus, or cryptographic proof. Expiry checked at transaction start, not commit. All owner keys are pre-enrolled; rotation is not arbitrary new-key registration and previously enrolled keys may be selected again if authorized. Test harness uses fixed clock and synthetic keys. Production use prohibited until independent security design and review. SQLite serialization does not ensure external payment exactly-once semantics. The AI gate is isolation by non-use, not a trained adversarial AI evaluator.

Run `python test_protocol.py` in this directory with Python 3 and OpenSSL 3.5+ supporting the selected algorithms; the results CSV and JSON are regenerated. No private keys or signatures are exported. Measured latency includes subprocess verification, temporary files and database transaction, excludes signing, network and chain fees. This is descriptive timing, not a hardware performance guarantee.
