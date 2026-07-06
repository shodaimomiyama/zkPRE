# Specification: Capability-Based Access Control for Encrypted Data Sharing

Version: 0.1.0 (draft)
Status: Canonical specification for the reference implementation. The ERC draft in `ercs/` is generated from this document; on conflict, this document governs until the ERC is finalized.

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in RFC 2119 and RFC 8174 when, and only when, they appear in all capitals.

---

## 1. Overview

This standard defines an on-chain **control plane** for sharing encrypted data with subjects that satisfy programmable conditions. Plaintext data and data encryption keys (DEKs) never appear on chain. The chain records only:

- **resource commitments** — opaque 32-byte identifiers of encrypted resources,
- **capabilities** — grants of the right to receive a wrapped DEK, with lifecycle (grant → claim → fulfill → delegate → revoke),
- **policy references** — addresses of external contracts that decide eligibility,
- **key bindings** — encryption public keys bound to addresses,
- **nullifiers** — uniqueness markers preventing double use.

The **data plane** (where ciphertexts live, how DEKs are wrapped) is explicitly out of scope; the standard only guarantees that the right party can learn *whether* and *to whom* a key envelope is owed, and provides the events that drive off-chain fulfillment.

### 1.1 Roles

- **Grantor**: encrypts data locally, publishes a capability referencing a policy.
- **Subject / Claimant**: an EOA or ERC-1271 contract account (including AA wallets and AI agents) that claims a capability by presenting evidence.
- **Delegate**: a claimant that issues a narrower child capability.
- **Policy**: an external contract implementing `IAccessPolicy`.

### 1.2 Trust model

Trust roots are the Ethereum L1 state and the participants' local runtimes. No third-party service, threshold network, or indexer is required for correctness. Open grants (recipient unknown at grant time) require the issuer's local runtime to be reachable to fulfill claims; this liveness assumption is inherent to the model and MUST be documented by implementations. Non-interactive fulfillment (proxy re-encryption, witness encryption) is a candidate for extension standards.

## 2. Encryption Key Registry

Binds an encryption public key to a subject address, following the semantics of EIP-5630 (encryption keys are distinct from signing keys).

```solidity
interface IEncryptionKeyRegistry {
    /// @notice Emitted when `subject` binds an encryption public key.
    event EncryptionKeySet(address indexed subject, bytes32 indexed algorithm, bytes publicKey);
    /// @notice Emitted when `subject` clears its binding.
    event EncryptionKeyCleared(address indexed subject);

    /// @notice Bind an encryption public key to `msg.sender`.
    /// @param algorithm Identifier of the encryption scheme, e.g. keccak256("x25519-xsalsa20-poly1305").
    /// @param publicKey Raw public key bytes; length is scheme-defined and MUST be non-empty.
    function setEncryptionKey(bytes32 algorithm, bytes calldata publicKey) external;

    /// @notice Remove the binding of `msg.sender`.
    function clearEncryptionKey() external;

    /// @notice Returns the binding of `subject`; `publicKey` is empty if none.
    function encryptionKeyOf(address subject)
        external view returns (bytes32 algorithm, bytes memory publicKey);
}
```

Rules:

- R-KEY-1: A subject MUST only be able to set or clear its own binding (`msg.sender`). Implementations MUST NOT expose an administrative override.
- R-KEY-0: Every conforming deployment MUST expose an `IEncryptionKeyRegistry`.
- R-KEY-2: `setEncryptionKey` MUST revert on empty `publicKey`.
- R-KEY-3: Re-binding MUST overwrite the previous key and emit `EncryptionKeySet`.
- R-KEY-4: Grantors SHOULD treat a re-bound key as a new identity: envelopes wrapped to a superseded key remain decryptable by whoever held that key.

## 3. Access Policy Interface

```solidity
interface IAccessPolicy {
    /// @notice Pure eligibility decision. MUST NOT modify state (view).
    /// @param capabilityId The capability under evaluation.
    /// @param subject The candidate claimant.
    /// @param policyData Parameters fixed at grant time by the issuer.
    /// @param evidence Claimant-supplied proof material (may be empty).
    function isEligible(
        bytes32 capabilityId,
        address subject,
        bytes calldata policyData,
        bytes calldata evidence
    ) external view returns (bool);
}
```

Rules:

- R-POL-1: Policies MUST be `view` from the manager's perspective; state consumption (nullifiers) is the manager's job.
- R-POL-2: Policies MUST implement ERC-165 and answer `true` for `type(IAccessPolicy).interfaceId`.
- R-POL-3: A policy MUST NOT assume it is called only by a manager; `isEligible` is a public predicate.

### 3.1 Nullifier extension (optional)

Policies whose evidence carries a uniqueness marker (e.g. a zk proof with a nullifier) MAY implement:

```solidity
interface IEvidenceNullifier {
    /// @notice Extracts the nullifier committed to by `evidence`, or bytes32(0) if none.
    function extractNullifier(bytes32 capabilityId, bytes calldata evidence)
        external view returns (bytes32);
}
```

If a policy advertises `IEvidenceNullifier` via ERC-165, the manager MUST consume the extracted nullifier at claim time (see R-CAP-8). This is the interconnection point for privacy-preserving (commitment/nullifier + zk verifier) policies without making the core standard zk-dependent.

## 4. Capability Manager

### 4.1 Data model

```solidity
struct Capability {
    address issuer;              // grantor (root) or delegator (child)
    bytes32 parentId;            // bytes32(0) for roots
    bytes32 resourceCommitment;  // opaque; SHOULD be a hash binding ciphertext + context
    address policy;              // IAccessPolicy, or address(0) for recipient-only grants
    address recipient;           // if != address(0), only this subject may claim
    bytes policyData;            // issuer-fixed policy parameters
    uint64 expiry;               // unix seconds; 0 = no expiry
    uint32 maxDelegationDepth;   // how many further delegation levels are allowed below this node
    bool revoked;
}
```

`capabilityId = keccak256(abi.encode(block.chainid, manager, issuer, parentId, salt))` where `salt` is caller-chosen. Creation MUST revert if the id already exists.

### 4.2 Interface

```solidity
interface ICapabilityManager {
    event CapabilityGranted(
        bytes32 indexed capabilityId, address indexed issuer, bytes32 indexed resourceCommitment,
        address policy, address recipient, bytes policyData, uint64 expiry, uint32 maxDelegationDepth);
    event CapabilityClaimed(bytes32 indexed capabilityId, address indexed claimant);
    event CapabilityFulfilled(bytes32 indexed capabilityId, address indexed recipient, bytes keyEnvelope);
    event CapabilityDelegated(bytes32 indexed parentId, bytes32 indexed childId, address indexed delegator);
    event CapabilityRevoked(bytes32 indexed capabilityId, address indexed revoker);
    event NullifierConsumed(bytes32 indexed nullifier, bytes32 indexed capabilityId, address indexed subject);

    function grant(
        bytes32 resourceCommitment, address policy, address recipient,
        bytes calldata policyData, uint64 expiry, uint32 maxDelegationDepth, bytes32 salt
    ) external returns (bytes32 capabilityId);

    function claim(bytes32 capabilityId, bytes calldata evidence) external;

    function fulfill(bytes32 capabilityId, address recipient, bytes calldata keyEnvelope) external;

    function delegate(
        bytes32 parentCapabilityId, address policy, address recipient,
        bytes calldata policyData, uint64 expiry, uint32 maxDelegationDepth, bytes32 salt
    ) external returns (bytes32 childCapabilityId);

    function revoke(bytes32 capabilityId) external;

    function isValid(bytes32 capabilityId, address subject) external view returns (bool);
    function isEligible(bytes32 capabilityId, address subject, bytes calldata evidence) external view returns (bool);
    function isClaimed(bytes32 capabilityId, address subject) external view returns (bool);
    function isNullifierConsumed(address policy, bytes32 nullifier) external view returns (bool);
    function getCapability(bytes32 capabilityId) external view returns (Capability memory);
}
```

### 4.3 Rules

**Grant**

- R-CAP-1: `grant` MUST revert if both `policy == address(0)` and `recipient == address(0)` (an unconditioned open grant is meaningless and dangerous).
- R-CAP-2: If `policy != address(0)`, `grant` MUST verify via ERC-165 that it implements `IAccessPolicy`, and revert otherwise.
- R-CAP-3: `grant` MUST revert if `expiry != 0 && expiry <= block.timestamp`.

**Claim**

- R-CAP-4: `claim` MUST revert unless the capability exists, its full ancestor chain (self included) is unrevoked and unexpired, and the claimant is *authorized*: (`recipient == address(0)` or `recipient == msg.sender`) **and** (`policy == address(0)` or `policy.isEligible(...)` returns true).
- R-CAP-5: A subject MUST NOT be able to claim the same capability twice; the manager records `(capabilityId, subject)` claims.
- R-CAP-6: `claim` MUST emit `CapabilityClaimed` — this event is the trigger for off-chain fulfillment.
- R-CAP-7: `msg.sender` is the claimant; contract accounts (ERC-1271) participate natively since eligibility evidence is policy-defined.
- R-CAP-8: If the policy advertises `IEvidenceNullifier` and extracts a non-zero nullifier, the manager MUST revert if it was already consumed, and otherwise mark it consumed and emit `NullifierConsumed`. Consumption MUST be scoped to the policy — the stored key is `keccak256(abi.encode(policy, nullifier))` — so that no policy can consume (and thereby burn) nullifiers in another policy's namespace. Uniqueness across capabilities *within* one policy is intentional; policies needing per-capability uniqueness derive the nullifier from `capabilityId`.

**Fulfill**

- R-CAP-9: `fulfill` MUST revert unless `msg.sender` is the capability's issuer, `recipient` has claimed it, and the capability chain is still valid.
- R-CAP-10: `fulfill` emits `CapabilityFulfilled` carrying the key envelope (or a reference to it). The manager stores nothing about envelope contents; envelope confidentiality is the wrapping scheme's job.
- R-CAP-11: `fulfill` MAY be called multiple times for the same `(capabilityId, recipient)` (e.g. after key rotation).

**Delegate**

- R-CAP-12: `delegate` MUST revert unless `msg.sender` has claimed the parent, the parent chain is valid, and `parent.maxDelegationDepth >= 1`.
- R-CAP-13: The child's `maxDelegationDepth` MUST be `< parent.maxDelegationDepth` (strict decrease guarantees termination).
- R-CAP-14: The child's effective expiry MUST NOT outlive any ancestor: if a parent has non-zero expiry, the child MUST have non-zero expiry `<=` parent's.
- R-CAP-15: The child inherits the parent's `resourceCommitment`; a delegator MUST NOT be able to point a child at a different resource.
- R-CAP-16: R-CAP-1..3 apply to `delegate` as they do to `grant`.

**Revoke**

- R-CAP-17: Only the capability's issuer can revoke it.
- R-CAP-18: Revocation MUST propagate to all descendants. Implementations SHOULD use lazy evaluation (validity checks walk the parent chain) rather than eager traversal, bounding gas at O(1) for revoke and O(depth) for checks.
- R-CAP-19: Revoking an already-revoked capability MUST revert.

**Validity**

- R-CAP-20: `isValid(capabilityId, subject)` returns true iff the capability exists, its full chain is unrevoked and unexpired, and `subject` has claimed it. It MUST be a `view` function usable by any third party as the single integration point.

## 5. Reference policies (informative)

- **ERC20HoldingPolicy** — `policyData = abi.encode(address token, uint256 minBalance)`; eligible iff `IERC20(token).balanceOf(subject) >= minBalance`. Note: balance-based policies are snapshot checks and are vulnerable to flash-loan style transient eligibility; issuers SHOULD prefer non-transferable positions or combine with challenges.
- **RoleRegistryPolicy** — `policyData = abi.encode(address registry, bytes32 role)`; eligible iff `IAccessControl(registry).hasRole(role, subject)` (OpenZeppelin AccessControl-compatible).
- **SignatureChallengePolicy** — `policyData = abi.encode(address attester)`; `evidence = abi.encode(uint64 deadline, bytes signature)` where `signature` is an EIP-712 signature by `attester` over `Challenge(bytes32 capabilityId, address subject, uint64 deadline)`. Verification uses ERC-1271-aware `SignatureChecker`, so both EOAs and contract accounts can act as attesters. `deadline` bounds replay in time; the (capabilityId, subject) binding prevents cross-capability and cross-subject replay, and single-claim semantics (R-CAP-5) make on-chain replay moot.

## 6. Security considerations (summary; full list in docs/AUDIT.md)

1. **Envelope confidentiality is off-chain.** The chain never sees DEKs. A compromised local runtime or leaked bound private key defeats the scheme for that subject only.
2. **Key binding hijack**: only `msg.sender` can bind (R-KEY-1); there is no admin path. Front-running `setEncryptionKey` is harmless — an attacker can only bind a key to *their own* address.
3. **Transient eligibility** (flash loans) for balance policies — documented; mitigations in §5.
4. **Revocation race**: a claim that lands before `revoke` is still fulfillable at the grantor's discretion; grantors SHOULD re-check `isValid` before fulfilling (the manager enforces chain validity in `fulfill`, R-CAP-9).
5. **Privacy**: core claims are transparent (claimant address visible). The `IEvidenceNullifier` hook is the designated path to subject-hiding claims; the core standard deliberately does not overpromise privacy.
6. **Griefing via salt squatting**: capabilityId derivation includes `issuer`, so ids cannot be front-run by third parties.
7. **Nullifier namespace isolation**: nullifier consumption is keyed by `(policy, nullifier)` (R-CAP-8). Without this scoping, a hostile policy could pre-consume predictable nullifier values (e.g. `keccak256(subject)`) and permanently lock honest subjects out of unrelated capabilities.
8. **Delegation depth and gas**: validity checks walk the ancestor chain and are O(depth); depth is bounded by the root's `maxDelegationDepth` because it strictly decreases. Issuers SHOULD keep `maxDelegationDepth` small (single digits); an over-deep subtree only harms the party that built it, since chains walk upward only.
