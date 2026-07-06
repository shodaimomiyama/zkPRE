// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.24;

/// @notice On-chain record of a receive-capability for an encrypted resource.
/// @dev `resourceCommitment` is opaque to the manager; it SHOULD bind ciphertext and
///      context (e.g. keccak256 of ciphertext hash || domain info) off-chain.
struct Capability {
    address issuer; // grantor (root) or delegator (child)
    bytes32 parentId; // bytes32(0) for roots
    bytes32 resourceCommitment;
    address policy; // IAccessPolicy, or address(0) for recipient-only grants
    address recipient; // if != address(0), only this subject may claim
    bytes policyData; // issuer-fixed policy parameters
    uint64 expiry; // unix seconds; 0 = no expiry
    uint32 maxDelegationDepth; // further delegation levels allowed below this node
    bool revoked;
}

/// @title Capability Manager
/// @notice Control plane for encrypted data sharing: grant, claim, fulfill, delegate and
///         revoke receive-capabilities whose validity any party can verify on-chain.
///         Key material never appears on-chain; `CapabilityFulfilled` carries an opaque
///         key envelope (a DEK wrapped to the recipient's bound encryption key) or a
///         reference to one.
interface ICapabilityManager {
    event CapabilityGranted(
        bytes32 indexed capabilityId,
        address indexed issuer,
        bytes32 indexed resourceCommitment,
        address policy,
        address recipient,
        bytes policyData,
        uint64 expiry,
        uint32 maxDelegationDepth
    );
    event CapabilityClaimed(bytes32 indexed capabilityId, address indexed claimant);
    event CapabilityFulfilled(bytes32 indexed capabilityId, address indexed recipient, bytes keyEnvelope);
    event CapabilityDelegated(bytes32 indexed parentId, bytes32 indexed childId, address indexed delegator);
    event CapabilityRevoked(bytes32 indexed capabilityId, address indexed revoker);
    event NullifierConsumed(bytes32 indexed nullifier, bytes32 indexed capabilityId, address indexed subject);

    /// @notice Publish a root capability for `resourceCommitment`.
    /// @dev MUST revert if `policy` and `recipient` are both zero, if `policy` is set but
    ///      does not advertise IAccessPolicy via ERC-165, or if `expiry` is in the past.
    function grant(
        bytes32 resourceCommitment,
        address policy,
        address recipient,
        bytes calldata policyData,
        uint64 expiry,
        uint32 maxDelegationDepth,
        bytes32 salt
    ) external returns (bytes32 capabilityId);

    /// @notice Claim a capability as `msg.sender`, presenting policy-defined `evidence`.
    /// @dev Emits `CapabilityClaimed`, the trigger for off-chain fulfillment.
    function claim(bytes32 capabilityId, bytes calldata evidence) external;

    /// @notice Deliver a key envelope to a claimant. Callable only by the capability's issuer.
    function fulfill(bytes32 capabilityId, address recipient, bytes calldata keyEnvelope) external;

    /// @notice Issue a narrower child capability under a claimed parent.
    function delegate(
        bytes32 parentCapabilityId,
        address policy,
        address recipient,
        bytes calldata policyData,
        uint64 expiry,
        uint32 maxDelegationDepth,
        bytes32 salt
    ) external returns (bytes32 childCapabilityId);

    /// @notice Revoke a capability (issuer only). Invalidates all descendants lazily.
    function revoke(bytes32 capabilityId) external;

    /// @notice True iff the capability chain is alive and `subject` has claimed it.
    ///         Single integration point for third-party validity checks.
    function isValid(bytes32 capabilityId, address subject) external view returns (bool);

    /// @notice True iff `subject` would currently be authorized to claim.
    function isEligible(bytes32 capabilityId, address subject, bytes calldata evidence)
        external
        view
        returns (bool);

    function isClaimed(bytes32 capabilityId, address subject) external view returns (bool);

    /// @notice True iff `nullifier` has been consumed within `policy`'s namespace.
    /// @dev Nullifiers are scoped per policy: consumption records the key
    ///      keccak256(abi.encode(policy, nullifier)), so no policy can exhaust
    ///      another policy's nullifier space.
    function isNullifierConsumed(address policy, bytes32 nullifier) external view returns (bool);

    function getCapability(bytes32 capabilityId) external view returns (Capability memory);
}
