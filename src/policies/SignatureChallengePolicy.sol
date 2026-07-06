// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.24;

import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {SignatureChecker} from "@openzeppelin/contracts/utils/cryptography/SignatureChecker.sol";
import {ERC165} from "@openzeppelin/contracts/utils/introspection/ERC165.sol";
import {IAccessPolicy} from "../interfaces/IAccessPolicy.sol";

/// @title SignatureChallengePolicy
/// @notice Eligible iff an issuer-designated attester has signed an EIP-712 challenge
///         binding (capabilityId, subject, deadline).
///         `policyData = abi.encode(address attester)`;
///         `evidence  = abi.encode(uint64 deadline, bytes signature)`.
/// @dev Uses ERC-1271-aware SignatureChecker, so both EOAs and contract accounts
///      (AA wallets, agents) can act as attesters. The (capabilityId, subject) binding
///      prevents cross-capability and cross-subject replay; single-claim semantics in
///      the manager make on-chain replay moot; `deadline` bounds the signature in time.
contract SignatureChallengePolicy is ERC165, EIP712, IAccessPolicy {
    bytes32 private constant CHALLENGE_TYPEHASH =
        keccak256("Challenge(bytes32 capabilityId,address subject,uint64 deadline)");

    constructor() EIP712("SignatureChallengePolicy", "1") {}

    function isEligible(bytes32 capabilityId, address subject, bytes calldata policyData, bytes calldata evidence)
        external
        view
        returns (bool)
    {
        address attester = abi.decode(policyData, (address));
        (uint64 deadline, bytes memory signature) = abi.decode(evidence, (uint64, bytes));
        if (deadline < block.timestamp) return false;
        bytes32 digest = _hashTypedDataV4(keccak256(abi.encode(CHALLENGE_TYPEHASH, capabilityId, subject, deadline)));
        return SignatureChecker.isValidSignatureNow(attester, digest, signature);
    }

    /// @notice Exposed so off-chain attesters can compute the digest they must sign.
    function challengeDigest(bytes32 capabilityId, address subject, uint64 deadline)
        external
        view
        returns (bytes32)
    {
        return _hashTypedDataV4(keccak256(abi.encode(CHALLENGE_TYPEHASH, capabilityId, subject, deadline)));
    }

    function supportsInterface(bytes4 interfaceId) public view override returns (bool) {
        return interfaceId == type(IAccessPolicy).interfaceId || super.supportsInterface(interfaceId);
    }
}
