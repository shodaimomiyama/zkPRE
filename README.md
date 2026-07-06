# Capability-Based Access Control for Encrypted Data Sharing

An ERC draft + reference implementation of an on-chain **control plane** for sharing locally encrypted data with subjects that satisfy programmable conditions — issue, claim, fulfill, delegate and revoke *receive-capabilities* whose validity anyone can verify on Ethereum, while plaintext and keys never leave local custody.

Derived from the Mitou IT proposal「暗号化データ共有のための自己主権的アクセス制御 capability 共有基盤」(`mitou_v5_figures.md`), restructured as an Ethereum-ecosystem contribution: standard first, application later.

## Layout

| Path | Content |
|------|---------|
| `docs/REQUIREMENTS.md` | 要件定義（提案意図の抽出、設計判断、機能/非機能要件）|
| `docs/SPEC.md` | Canonical interface specification (normative, RFC-2119) |
| `docs/AUDIT.md` | Internal audit record: findings, fixes, coverage |
| `ercs/erc-draft-capability-based-encrypted-data-sharing.md` | ERC draft (EIP-1 format) |
| `src/` | Reference implementation (Solidity 0.8.28, CC0) |
| `test/` | Foundry test suite (50 tests, one per MUST rule and finding regression) |

## Architecture (one paragraph)

Recipients bind an encryption public key in `EncryptionKeyRegistry` (EIP-5630 semantics). A grantor encrypts data locally, then `grant`s a capability referencing an `IAccessPolicy` (token-holding, role, EIP-712/ERC-1271 attestation, or any custom contract — including future zk policies via the `IEvidenceNullifier` extension). An eligible subject `claim`s; the grantor's runtime, watching `CapabilityClaimed`, wraps the DEK to the claimant's bound key and `fulfill`s, emitting the envelope. Claimants can `delegate` strictly narrower children; issuers `revoke` with O(1) gas and lazy subtree propagation. `isValid(capabilityId, subject)` is the single third-party verification point.

## Build & test

```bash
forge build
forge test
```

## ERC submission checklist (remaining items resolvable only at PR time)

- [ ] Open an Ethereum Magicians thread; set the real `discussions-to` URL
- [ ] Rename `ercs/erc-draft-...md` to `ERCS/erc-<PR number>.md`; set the `eip:` preamble field to that number
- [ ] Move `src/` + `test/` into `assets/erc-<number>/` of the ercs repo (already CC0)
- [ ] Run `eipw` locally; verify the `[CC0](../LICENSE.md)` link resolves in-repo
- [ ] Third-party security audit before any mainnet deployment (out of scope here; internal audit in `docs/AUDIT.md`)
