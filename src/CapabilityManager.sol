// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.24;

import {ERC165} from "@openzeppelin/contracts/utils/introspection/ERC165.sol";
import {ERC165Checker} from "@openzeppelin/contracts/utils/introspection/ERC165Checker.sol";
import {ICapabilityManager, Capability} from "./interfaces/ICapabilityManager.sol";
import {IAccessPolicy} from "./interfaces/IAccessPolicy.sol";
import {IEvidenceNullifier} from "./interfaces/IEvidenceNullifier.sol";

/// @title CapabilityManager
/// @notice Reference implementation of ICapabilityManager. Revocation propagates lazily:
///         `revoke` flips one flag (O(1)) and every validity check walks the parent
///         chain (O(depth)), so revoking a subtree never enumerates descendants.
contract CapabilityManager is ERC165, ICapabilityManager {
    using ERC165Checker for address;

    error CapabilityUnknown(bytes32 capabilityId);
    error CapabilityExists(bytes32 capabilityId);
    error CapabilityNotAlive(bytes32 capabilityId);
    error UnconditionedGrant();
    error InvalidPolicy(address policy);
    error ExpiryInPast();
    error ExpiryExceedsParent();
    error NotRecipient();
    error NotEligible();
    error AlreadyClaimed(bytes32 capabilityId, address subject);
    error NotClaimed(bytes32 capabilityId, address subject);
    error NotIssuer();
    error AlreadyRevoked(bytes32 capabilityId);
    error DelegationDepthExhausted(bytes32 parentCapabilityId);
    error DelegationDepthNotDecreasing();
    error NullifierAlreadyConsumed(bytes32 nullifier);

    mapping(bytes32 => Capability) private _capabilities;
    mapping(bytes32 => mapping(address => bool)) private _claims;
    mapping(bytes32 => bool) private _consumedNullifiers;

    // ---------------------------------------------------------------------
    // Lifecycle
    // ---------------------------------------------------------------------

    /// @inheritdoc ICapabilityManager
    function grant(
        bytes32 resourceCommitment,
        address policy,
        address recipient,
        bytes calldata policyData,
        uint64 expiry,
        uint32 maxDelegationDepth,
        bytes32 salt
    ) external returns (bytes32 capabilityId) {
        capabilityId = _create(
            bytes32(0), resourceCommitment, policy, recipient, policyData, expiry, maxDelegationDepth, salt
        );
    }

    /// @inheritdoc ICapabilityManager
    function delegate(
        bytes32 parentCapabilityId,
        address policy,
        address recipient,
        bytes calldata policyData,
        uint64 expiry,
        uint32 maxDelegationDepth,
        bytes32 salt
    ) external returns (bytes32 childCapabilityId) {
        Capability storage parent = _requireKnown(parentCapabilityId);
        if (!_claims[parentCapabilityId][msg.sender]) revert NotClaimed(parentCapabilityId, msg.sender);
        if (!_isChainAlive(parentCapabilityId)) revert CapabilityNotAlive(parentCapabilityId);
        if (parent.maxDelegationDepth == 0) revert DelegationDepthExhausted(parentCapabilityId);
        if (maxDelegationDepth >= parent.maxDelegationDepth) revert DelegationDepthNotDecreasing();
        if (parent.expiry != 0 && (expiry == 0 || expiry > parent.expiry)) revert ExpiryExceedsParent();

        childCapabilityId = _create(
            parentCapabilityId,
            parent.resourceCommitment,
            policy,
            recipient,
            policyData,
            expiry,
            maxDelegationDepth,
            salt
        );
        emit CapabilityDelegated(parentCapabilityId, childCapabilityId, msg.sender);
    }

    /// @inheritdoc ICapabilityManager
    function claim(bytes32 capabilityId, bytes calldata evidence) external {
        Capability storage cap = _requireKnown(capabilityId);
        if (!_isChainAlive(capabilityId)) revert CapabilityNotAlive(capabilityId);
        if (_claims[capabilityId][msg.sender]) revert AlreadyClaimed(capabilityId, msg.sender);
        if (cap.recipient != address(0) && cap.recipient != msg.sender) revert NotRecipient();

        if (cap.policy != address(0)) {
            if (!IAccessPolicy(cap.policy).isEligible(capabilityId, msg.sender, cap.policyData, evidence)) {
                revert NotEligible();
            }
            if (cap.policy.supportsInterface(type(IEvidenceNullifier).interfaceId)) {
                bytes32 nullifier = IEvidenceNullifier(cap.policy).extractNullifier(capabilityId, evidence);
                if (nullifier != bytes32(0)) {
                    // Scoped to the policy so a hostile policy cannot pre-consume
                    // nullifiers in an honest policy's namespace.
                    bytes32 nullifierKey = keccak256(abi.encode(cap.policy, nullifier));
                    if (_consumedNullifiers[nullifierKey]) revert NullifierAlreadyConsumed(nullifier);
                    _consumedNullifiers[nullifierKey] = true;
                    emit NullifierConsumed(nullifier, capabilityId, msg.sender);
                }
            }
        }

        _claims[capabilityId][msg.sender] = true;
        emit CapabilityClaimed(capabilityId, msg.sender);
    }

    /// @inheritdoc ICapabilityManager
    function fulfill(bytes32 capabilityId, address recipient, bytes calldata keyEnvelope) external {
        Capability storage cap = _requireKnown(capabilityId);
        if (cap.issuer != msg.sender) revert NotIssuer();
        if (!_claims[capabilityId][recipient]) revert NotClaimed(capabilityId, recipient);
        if (!_isChainAlive(capabilityId)) revert CapabilityNotAlive(capabilityId);
        emit CapabilityFulfilled(capabilityId, recipient, keyEnvelope);
    }

    /// @inheritdoc ICapabilityManager
    function revoke(bytes32 capabilityId) external {
        Capability storage cap = _requireKnown(capabilityId);
        if (cap.issuer != msg.sender) revert NotIssuer();
        if (cap.revoked) revert AlreadyRevoked(capabilityId);
        cap.revoked = true;
        emit CapabilityRevoked(capabilityId, msg.sender);
    }

    // ---------------------------------------------------------------------
    // Views
    // ---------------------------------------------------------------------

    /// @inheritdoc ICapabilityManager
    function isValid(bytes32 capabilityId, address subject) external view returns (bool) {
        if (_capabilities[capabilityId].issuer == address(0)) return false;
        return _claims[capabilityId][subject] && _isChainAlive(capabilityId);
    }

    /// @inheritdoc ICapabilityManager
    function isEligible(bytes32 capabilityId, address subject, bytes calldata evidence)
        external
        view
        returns (bool)
    {
        Capability storage cap = _capabilities[capabilityId];
        if (cap.issuer == address(0)) return false;
        if (!_isChainAlive(capabilityId)) return false;
        if (cap.recipient != address(0) && cap.recipient != subject) return false;
        if (cap.policy != address(0)) {
            return IAccessPolicy(cap.policy).isEligible(capabilityId, subject, cap.policyData, evidence);
        }
        return true;
    }

    /// @inheritdoc ICapabilityManager
    function isClaimed(bytes32 capabilityId, address subject) external view returns (bool) {
        return _claims[capabilityId][subject];
    }

    /// @inheritdoc ICapabilityManager
    function isNullifierConsumed(address policy, bytes32 nullifier) external view returns (bool) {
        return _consumedNullifiers[keccak256(abi.encode(policy, nullifier))];
    }

    /// @inheritdoc ICapabilityManager
    function getCapability(bytes32 capabilityId) external view returns (Capability memory) {
        Capability memory cap = _capabilities[capabilityId];
        if (cap.issuer == address(0)) revert CapabilityUnknown(capabilityId);
        return cap;
    }

    function supportsInterface(bytes4 interfaceId) public view override returns (bool) {
        return interfaceId == type(ICapabilityManager).interfaceId || super.supportsInterface(interfaceId);
    }

    // ---------------------------------------------------------------------
    // Internals
    // ---------------------------------------------------------------------

    function _create(
        bytes32 parentId,
        bytes32 resourceCommitment,
        address policy,
        address recipient,
        bytes calldata policyData,
        uint64 expiry,
        uint32 maxDelegationDepth,
        bytes32 salt
    ) private returns (bytes32 capabilityId) {
        if (policy == address(0) && recipient == address(0)) revert UnconditionedGrant();
        if (policy != address(0) && !policy.supportsInterface(type(IAccessPolicy).interfaceId)) {
            revert InvalidPolicy(policy);
        }
        if (expiry != 0 && expiry <= block.timestamp) revert ExpiryInPast();

        capabilityId = keccak256(abi.encode(block.chainid, address(this), msg.sender, parentId, salt));
        if (_capabilities[capabilityId].issuer != address(0)) revert CapabilityExists(capabilityId);

        _capabilities[capabilityId] = Capability({
            issuer: msg.sender,
            parentId: parentId,
            resourceCommitment: resourceCommitment,
            policy: policy,
            recipient: recipient,
            policyData: policyData,
            expiry: expiry,
            maxDelegationDepth: maxDelegationDepth,
            revoked: false
        });

        emit CapabilityGranted(
            capabilityId, msg.sender, resourceCommitment, policy, recipient, policyData, expiry, maxDelegationDepth
        );
    }

    /// @dev Walks the parent chain; alive iff every node up to the root is unrevoked and
    ///      unexpired. Depth is bounded by strictly decreasing maxDelegationDepth.
    function _isChainAlive(bytes32 capabilityId) private view returns (bool) {
        bytes32 cursor = capabilityId;
        while (cursor != bytes32(0)) {
            Capability storage cap = _capabilities[cursor];
            if (cap.revoked) return false;
            if (cap.expiry != 0 && cap.expiry <= block.timestamp) return false;
            cursor = cap.parentId;
        }
        return true;
    }

    function _requireKnown(bytes32 capabilityId) private view returns (Capability storage cap) {
        cap = _capabilities[capabilityId];
        if (cap.issuer == address(0)) revert CapabilityUnknown(capabilityId);
    }
}
