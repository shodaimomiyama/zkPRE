# Audit Record

Date: 2026-07-07
Scope: `src/` (CapabilityManager, EncryptionKeyRegistry, interfaces, 3 reference policies), `docs/SPEC.md`, `ercs/erc-draft-capability-based-encrypted-data-sharing.md`, `test/`.
Method: two independent internal review passes — (A) adversarial security audit with PoC confirmation, (B) standards-editor conformance review (interface consistency, MUST-rule test coverage, EIP-1 format). This is an internal review, not a substitute for a third-party audit before any mainnet deployment.

## Security findings and resolutions

### SEC-1 [Medium] Global nullifier namespace enabled cross-policy nullifier burning — FIXED

- **Finding:** consumed nullifiers were stored keyed only by the raw 32-byte value. Any policy could consume a value "belonging" to another policy. For policies deriving nullifiers from public data (e.g. `keccak256(subject)`), an attacker could pre-compute and burn a victim's nullifier via any capability referencing a permissive policy, permanently locking the victim out of an unrelated honest capability. Confirmed with a Foundry PoC (two independent grants, shared nullifier value; victim's claim reverted with `NullifierAlreadyConsumed`).
- **Fix:** consumption key is now `keccak256(abi.encode(policy, nullifier))` (`CapabilityManager.claim`), and `isNullifierConsumed` takes `(address policy, bytes32 nullifier)`. SPEC R-CAP-8 and the ERC extension rule now mandate the scoping. Regression test: `test_Nullifier_ScopedPerPolicy`.

### SEC-2 [Low] Unbounded delegation depth makes chain checks O(depth) — ACCEPTED, DOCUMENTED

- **Finding:** `claim`/`delegate`/`fulfill`/`isValid` walk the ancestor chain; a chain as deep as the root's `maxDelegationDepth` (uint32) could make deep nodes unusably expensive.
- **Assessment:** self-limited — building depth D costs O(D²) in sequential transactions, an attacker cannot extend a chain *above* a victim's node, and chains only walk upward, so only the builder of an over-deep subtree is harmed. `revoke` stays O(1).
- **Resolution:** accepted without a hard cap (a protocol constant would ossify the standard). Documented in SPEC §6.8 and ERC Security Considerations #10 with guidance to keep `maxDelegationDepth` small.

### SEC-Info (no action or minor)

- Malicious policies run under `staticcall` (all policy entry points are `view`): no state-changing reentrancy; a lying policy only compromises capabilities that reference it, and `ERC165Checker` swallows reverts. Documented in ERC Security Considerations #6.
- `clearEncryptionKey` emits even when no binding exists — harmless; kept for gas simplicity.
- Expiry monotonicity across the whole chain holds by induction on the immediate-parent check (a zero-expiry node necessarily has all-zero-expiry ancestors). Verified, no change.
- `SignatureChallengePolicy` replay bounds verified: digest binds `(capabilityId, subject, deadline)`; `capabilityId` embeds chainid and manager address, blocking cross-manager and cross-chain replay; OZ `SignatureChecker` rejects malleable signatures.

Specifically checked and found not exploitable: access-control bypass on revoke/fulfill, delegation resource substitution, revocation escape via re-delegation, salt/id front-running, `abi.decode` on attacker-controlled evidence (self-DoS only).

## Conformance findings and resolutions

| ID | Finding | Resolution |
|----|---------|-----------|
| M1 | ERC escalated R-KEY-4 (SHOULD) to MUST in Security Considerations | Downgraded to non-normative prose in ERC; SPEC SHOULD retained |
| M2 | R-POL-3 (policy is a public predicate) missing from ERC | Added to ERC Access Policy section |
| M3 | R-CAP-19 (double revoke) missing from ERC | "MUST revert" added to both ERC and SPEC (SPEC previously allowed no-op) |
| M4 | ERC omitted the `NullifierConsumed` emission requirement | Added MUST emit |
| M5 | R-CAP-6 (`CapabilityClaimed` MUST) descriptive in ERC | Made normative |
| M6 | Fulfill paragraph lacked RFC-2119 keywords | Rewritten with MUSTs |
| M7 | Grantor-liveness documentation MUST dropped from ERC | Added to Specification preamble |
| M8 | Registry MUST scope differed between SPEC and ERC | SPEC gained R-KEY-0 (deployment MUST) and explicit no-admin-override MUST |
| M9 | SPEC referenced nonexistent docs/AUDIT.md | This file |
| M10/F10 | Reference implementation was MIT; ERC assets must be CC0 | All `src/` and `test/` relicensed CC0-1.0 |
| F2 | `discussions-to` contained a parenthetical | Bare URL (topic to be created at submission) |
| F3 | RFC-2119 boilerplate missing RFC 8174 / OPTIONAL | Fixed in both documents |
| F4 | Reference implementation cited an external repository | Rewritten to the `../assets/eip-XXXX/` convention |
| F5 | Unlinked EIP/ERC mentions (1271, 712, 20, 5630) | Linked relatively |
| F7 | Non-ASCII operators (`≥`, `→`) in normative text | Replaced with ASCII |
| F8 | Normative MUSTs inside Security Considerations | Downgraded to prose |
| F1/F6/F9 | `eip: TBD`, `../LICENSE.md` target, filename — resolvable only at submission time | Tracked in README submission checklist |

## Test-coverage gaps closed

Added: `test_Claim_RevertRevokedAncestor` (R-CAP-4 chain walk in claim), `test_Delegate_RevertRevokedAncestor` (R-CAP-12 chain walk), `test_Delegate_AppliesGrantValidation` (R-CAP-16, all three grant-time reverts via delegate), `test_Claim_ContractAccountClaimant` (R-CAP-7), `test_Fulfill_RepeatAllowed` (R-CAP-11), `NullifierConsumed` emission assertion (R-CAP-8), `CapabilityExists` selector assertion on duplicate salt, `test_Nullifier_ScopedPerPolicy` (SEC-1 regression).

Post-fix status: `forge test` — 50 passed, 0 failed. Every MUST rule in SPEC §2–4 is enforced by the implementation and covered by at least one test (R-KEY-1's admin path is untestable by construction: no such entry point exists; R-POL-1 is enforced by the compiler via `view`).
