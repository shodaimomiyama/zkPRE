---
eip: TBD
title: Capability-Based Access Control for Encrypted Data Sharing
description: A control plane to grant, claim, delegate and revoke receive-capabilities for locally encrypted data, verified on Ethereum without custodial intermediaries.
author: Shodai Momiyama (@shodaimomiyama)
discussions-to: https://ethereum-magicians.org/t/capability-based-access-control-for-encrypted-data-sharing
status: Draft
type: Standards Track
category: ERC
created: 2026-07-07
requires: 165, 712, 1271, 5630
---

## Abstract

This ERC standardizes an on-chain **control plane** for sharing encrypted data with subjects that satisfy programmable conditions. Data is encrypted locally and never leaves the owner's custody in plaintext; the chain records only opaque **resource commitments**, **capability** lifecycle state (grant, claim, fulfill, delegate, revoke), **policy references**, **encryption key bindings**, and **nullifiers**. Three interfaces are defined: an `IEncryptionKeyRegistry` binding encryption public keys to addresses, a pluggable `IAccessPolicy` eligibility predicate (with an optional `IEvidenceNullifier` extension for privacy-preserving proofs), and an `ICapabilityManager` that enforces lifecycle rules any third party can verify with a single `view` call. Key material is delivered off-chain as **key envelopes** (data encryption keys wrapped to the recipient's bound public key), driven by standardized events.

## Motivation

Existing approaches to sharing secrets each concentrate trust somewhere users cannot verify:

- **Custodial secret managers** (cloud KMS, vaults) make the vendor the arbiter of access.
- **Conditional decryption networks** (threshold-encryption services) replace the vendor with a bespoke network that must stay honest and live.
- **On-chain privacy protocols** hide state transitions but do not model the *lifecycle of a receive-permission* — who may obtain a key, how that right is delegated, and how it is revoked.

Meanwhile the set of subjects is widening from human account holders to programmatic actors (autonomous agents, contract accounts). "Share with this person" is being replaced by "share with whatever subject satisfies this condition" — token holders, role bearers, attested counterparties. That reframing needs a standard, verifiable substrate:

1. **Self-sovereignty** — secrets and decryption ability stay local; the chain verifies *validity*, not content.
2. **Capabilities, not ACL rows** — the unit of sharing is a first-class object that can be granted, claimed, delegated with strictly narrowing scope, and revoked with subtree effect.
3. **Policy modularity** — the standard fixes only the eligibility *interface*; token-holding, role, attestation or zero-knowledge policies are interchangeable external contracts.
4. **Agent readiness** — subjects are addresses; [ERC-1271](./eip-1271.md) makes contract accounts (AA wallets, agents) first-class claimants and attesters.

A common interface lets wallets, agent frameworks and data platforms interoperate on "who may receive this key" without agreeing on storage, transport, or policy semantics.

## Specification

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in RFC 2119 and RFC 8174 when, and only when, they appear in all capitals.

Conforming implementations MUST document the grantor-liveness assumption of the claim/fulfill flow (see "Data flow" below).

### Roles

- **Grantor** — encrypts data locally under a data encryption key (DEK), publishes a capability.
- **Subject / claimant** — an EOA or ERC-1271 contract account that claims a capability by presenting evidence.
- **Delegate** — a claimant that issues a narrower child capability.
- **Policy** — an external contract deciding eligibility.

### Encryption Key Registry

Every conforming deployment MUST expose an `IEncryptionKeyRegistry`:

```solidity
interface IEncryptionKeyRegistry {
    event EncryptionKeySet(address indexed subject, bytes32 indexed algorithm, bytes publicKey);
    event EncryptionKeyCleared(address indexed subject);

    function setEncryptionKey(bytes32 algorithm, bytes calldata publicKey) external;
    function clearEncryptionKey() external;
    function encryptionKeyOf(address subject) external view returns (bytes32 algorithm, bytes memory publicKey);
}
```

- Only `msg.sender` can set or clear its own binding; implementations MUST NOT expose an administrative override.
- `setEncryptionKey` MUST revert on an empty `publicKey`; re-binding overwrites and emits `EncryptionKeySet`.
- `algorithm` identifies the wrapping scheme (e.g. `keccak256("x25519-xsalsa20-poly1305")`, consistent with [EIP-5630](./eip-5630.md) semantics: encryption keys are distinct from signing keys).

### Access Policy

```solidity
interface IAccessPolicy {
    function isEligible(bytes32 capabilityId, address subject, bytes calldata policyData, bytes calldata evidence)
        external view returns (bool);
}
```

- Policies MUST be side-effect free (`view`); uniqueness state is consumed by the manager, never the policy.
- Policies MUST implement [ERC-165](./eip-165.md) and return `true` for `type(IAccessPolicy).interfaceId`.
- A policy MUST NOT assume it is called only by a manager; `isEligible` is a public predicate.
- `policyData` is fixed by the issuer at grant time; `evidence` is supplied by the claimant.

#### Evidence nullifier extension (OPTIONAL)

```solidity
interface IEvidenceNullifier {
    function extractNullifier(bytes32 capabilityId, bytes calldata evidence) external view returns (bytes32);
}
```

A policy whose evidence carries a uniqueness marker (e.g. a zero-knowledge proof exposing a nullifier as a public input) MAY advertise `IEvidenceNullifier` via ERC-165. When it does, the manager MUST consume the extracted non-zero nullifier at claim time, MUST reject a claim whose nullifier was already consumed, and MUST emit `NullifierConsumed`. Consumption MUST be scoped to the policy — the stored key is `keccak256(abi.encode(policy, nullifier))` — so that no policy can consume nullifiers in another policy's namespace. Policies needing per-capability uniqueness derive the nullifier from `capabilityId`. This is the designated interconnection point for commitment/nullifier-style privacy policies; the core standard remains zero-knowledge-agnostic.

### Capability Manager

```solidity
struct Capability {
    address issuer;
    bytes32 parentId;            // bytes32(0) for roots
    bytes32 resourceCommitment;  // opaque commitment to the encrypted resource
    address policy;              // IAccessPolicy, or address(0) for recipient-only grants
    address recipient;           // if nonzero, only this subject may claim
    bytes policyData;
    uint64 expiry;               // unix seconds; 0 = none
    uint32 maxDelegationDepth;   // delegation levels allowed below this node
    bool revoked;
}

interface ICapabilityManager {
    event CapabilityGranted(bytes32 indexed capabilityId, address indexed issuer, bytes32 indexed resourceCommitment,
        address policy, address recipient, bytes policyData, uint64 expiry, uint32 maxDelegationDepth);
    event CapabilityClaimed(bytes32 indexed capabilityId, address indexed claimant);
    event CapabilityFulfilled(bytes32 indexed capabilityId, address indexed recipient, bytes keyEnvelope);
    event CapabilityDelegated(bytes32 indexed parentId, bytes32 indexed childId, address indexed delegator);
    event CapabilityRevoked(bytes32 indexed capabilityId, address indexed revoker);
    event NullifierConsumed(bytes32 indexed nullifier, bytes32 indexed capabilityId, address indexed subject);

    function grant(bytes32 resourceCommitment, address policy, address recipient, bytes calldata policyData,
        uint64 expiry, uint32 maxDelegationDepth, bytes32 salt) external returns (bytes32 capabilityId);
    function claim(bytes32 capabilityId, bytes calldata evidence) external;
    function fulfill(bytes32 capabilityId, address recipient, bytes calldata keyEnvelope) external;
    function delegate(bytes32 parentCapabilityId, address policy, address recipient, bytes calldata policyData,
        uint64 expiry, uint32 maxDelegationDepth, bytes32 salt) external returns (bytes32 childCapabilityId);
    function revoke(bytes32 capabilityId) external;

    function isValid(bytes32 capabilityId, address subject) external view returns (bool);
    function isEligible(bytes32 capabilityId, address subject, bytes calldata evidence) external view returns (bool);
    function isClaimed(bytes32 capabilityId, address subject) external view returns (bool);
    function isNullifierConsumed(address policy, bytes32 nullifier) external view returns (bool);
    function getCapability(bytes32 capabilityId) external view returns (Capability memory);
}
```

`capabilityId` MUST be derived as `keccak256(abi.encode(block.chainid, manager, issuer, parentId, salt))`; creation MUST revert on collision.

**Grant.** MUST revert when `policy` and `recipient` are both zero (an unconditioned grant); when `policy` is nonzero but does not advertise `IAccessPolicy` via ERC-165; or when `expiry` is nonzero and not in the future.

**Claim.** `msg.sender` is the claimant. MUST revert unless the capability's full ancestor chain (self included) is unrevoked and unexpired, `recipient` is zero or equals the claimant, and the policy (if any) reports eligibility. A subject MUST NOT claim the same capability twice. A successful claim MUST emit `CapabilityClaimed`, which is the trigger for off-chain fulfillment. Nullifier consumption follows the extension rule above.

**Fulfill.** MUST revert unless `msg.sender` is the capability's issuer, `recipient` has claimed the capability, and the chain is alive. `fulfill` MUST emit `CapabilityFulfilled` carrying the **key envelope** — the DEK wrapped to the recipient's bound encryption key — or a reference to one. The manager stores nothing about envelope contents. Repeated fulfillment for the same `(capabilityId, recipient)` MAY be performed (key rotation).

**Delegate.** MUST revert unless the delegator has claimed the parent, the parent chain is alive, and `parent.maxDelegationDepth >= 1`. The child's `maxDelegationDepth` MUST be strictly less than the parent's; the child's effective expiry MUST NOT outlive any bounded ancestor; the child MUST inherit the parent's `resourceCommitment`. The grant-time validation rules above apply to `delegate` as they do to `grant`.

**Revoke.** Only the capability's issuer may revoke it; revocation MUST invalidate all descendants, and revoking an already-revoked capability MUST revert. Implementations SHOULD revoke lazily (flip one flag, let validity checks walk the parent chain) so revocation is O(1) and checks are O(depth), with depth bounded by the strictly decreasing delegation depth.

**Validity.** `isValid(capabilityId, subject)` MUST return true iff the capability exists, its full chain is alive, and `subject` has claimed it. This is the single integration point for third-party verification.

### Data flow (informative)

1. Recipient (or prospective recipients) bind encryption keys in the registry.
2. Grantor encrypts data locally, computes `resourceCommitment`, and calls `grant` referencing a policy — or a direct `recipient`.
3. An eligible subject calls `claim(evidence)`; `CapabilityClaimed` fires.
4. The grantor's local runtime, watching for `CapabilityClaimed`, looks up the claimant's bound key, wraps the DEK (e.g. HPKE), and calls `fulfill`, emitting the envelope.
5. The claimant decrypts the envelope locally and then the data. Any verifier checks `isValid` at any time.

Steps 4–5 require the issuer's runtime to be reachable ("grantor liveness"). Removing this interactivity (proxy re-encryption, witness encryption) is deliberately left to extension ERCs, because every known non-interactive scheme reintroduces an external trust assumption that this standard's core refuses to mandate.

## Rationale

- **Control plane / data plane split.** Standardizing ciphertext storage or transport would couple the ERC to storage networks and block adoption. Everything a verifier needs — who may receive, whether the right is alive — is on chain; everything secret stays off chain.
- **`claim`/`fulfill` two-phase flow** mirrors the reality that recipients of conditional shares are unknown at grant time. The event pair gives local runtimes a deterministic, indexer-free trigger (plain `eth_getLogs`).
- **Lazy revocation** was chosen over eager subtree traversal because revocation must not cost gas proportional to the number of descendants an adversary can mint. The strictly decreasing `maxDelegationDepth` bounds the validity walk.
- **Policies are `view`** so that eligibility is a public predicate — walletable, simulatable, and free of reentrancy surface. All state consumption (claims, nullifiers) lives in the manager.
- **`recipient` shortcut** (policy-free direct grants) avoids forcing a trivial allowlist policy deployment for the most common case.
- **Nullifiers in the core, zk in extensions.** The nullifier registry costs little and gives privacy policies a consumption point; mandating a proof system would ossify the standard.
- **ERC-1271 throughout** (claimants are `msg.sender`; attesters verified via `SignatureChecker`) makes account-abstraction wallets and autonomous agents first-class subjects, which is the population this standard anticipates.

## Backwards Compatibility

No conflicts with existing standards. The registry is compatible with [EIP-5630](./eip-5630.md) key semantics; policies compose with [ERC-20](./eip-20.md), OpenZeppelin AccessControl, [EIP-712](./eip-712.md) and [ERC-1271](./eip-1271.md) deployments as-is.

## Reference Implementation

A complete Foundry implementation with a 50-case test suite accompanies this proposal in `../assets/eip-XXXX/` (to be placed there on submission): `CapabilityManager`, `EncryptionKeyRegistry`, and three reference policies — `ERC20HoldingPolicy`, `RoleRegistryPolicy` (AccessControl-compatible), and `SignatureChallengePolicy` ([EIP-712](./eip-712.md) + [ERC-1271](./eip-1271.md) attestations). The implementation and tests are licensed CC0.

## Security Considerations

1. **Envelope confidentiality is off-chain.** The chain never sees DEKs or plaintext. Compromise of a subject's bound private key or local runtime defeats the scheme for that subject only.
2. **Key binding integrity.** Only `msg.sender` can bind; there is no admin path. Front-running `setEncryptionKey` is harmless — an attacker can only bind a key to its own address. Grantors should wrap to the key bound *at fulfillment time* and treat a re-bound key as a new identity; envelopes wrapped to superseded keys remain readable by whoever held them.
3. **Transient eligibility.** Balance-based policies are snapshot checks and can be satisfied momentarily (flash loans). Issuers SHOULD prefer non-transferable positions, role registries, or attestations where this matters; the reference balance policy documents the hazard.
4. **Revocation/claim races.** A claim mined before a revoke remains a claim; `fulfill` re-checks chain validity, and grantor runtimes SHOULD re-check `isValid` before wrapping keys. Revocation cannot claw back envelopes already delivered — revocation governs *future* fulfillment and third-party validity, not past disclosure.
5. **Privacy scope.** Core claims are transparent: the claimant address, policy and timing are public. This standard does not hide *who* claimed; that is exactly what `IEvidenceNullifier`-style extensions with zero-knowledge policies are for. Implementations should never advertise the core flow as anonymity-preserving.
6. **Malicious policies.** A policy is issuer-chosen code executed via `staticcall`; it cannot reenter state-changingly, but it can lie about eligibility or grief with gas. Claimants and verifiers SHOULD treat unknown policies as untrusted inputs and rely on `isValid` (manager state), never on policy calls alone.
7. **Delegation scope creep.** Children inherit `resourceCommitment` immutably and strictly decrease delegation depth; expiry cannot outlive bounded ancestors. A delegator can, however, choose a *weaker policy* than its parent's — issuers that need policy monotonicity SHOULD set `maxDelegationDepth = 0` or wrap delegation in a policy that constrains children.
8. **Id squatting.** `capabilityId` derivation includes the issuer address, so third parties cannot front-run another issuer's salt.
9. **Nullifier namespace isolation.** Consumption is keyed by `(policy, nullifier)`. Without this scoping, a hostile policy could pre-consume predictable nullifier values (e.g. a hash of a victim's address) and permanently lock honest subjects out of unrelated capabilities — a griefing vector confirmed against an unscoped prototype of this design.
10. **Delegation depth and gas.** Validity checks walk the ancestor chain and cost O(depth); depth is bounded by the root's strictly decreasing `maxDelegationDepth`. An over-deep subtree only harms the party that built it (chains walk upward only), but issuers should keep `maxDelegationDepth` small.

## Copyright

Copyright and related rights waived via [CC0](../LICENSE.md).
