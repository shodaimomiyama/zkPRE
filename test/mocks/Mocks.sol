// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.24;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";
import {ERC165} from "@openzeppelin/contracts/utils/introspection/ERC165.sol";
import {IAccessPolicy} from "../../src/interfaces/IAccessPolicy.sol";
import {IEvidenceNullifier} from "../../src/interfaces/IEvidenceNullifier.sol";

contract MockERC20 is ERC20 {
    constructor() ERC20("Mock", "MCK") {}

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }
}

contract MockRoleRegistry is AccessControl {
    constructor(address admin) {
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
    }
}

/// @notice Always-eligible policy whose evidence is `abi.encode(bytes32 nullifier)`,
///         standing in for a zk policy that exposes a nullifier as a public input.
contract MockNullifierPolicy is ERC165, IAccessPolicy, IEvidenceNullifier {
    function isEligible(bytes32, address, bytes calldata, bytes calldata) external pure returns (bool) {
        return true;
    }

    function extractNullifier(bytes32, bytes calldata evidence) external pure returns (bytes32) {
        if (evidence.length == 0) return bytes32(0);
        return abi.decode(evidence, (bytes32));
    }

    function supportsInterface(bytes4 interfaceId) public view override returns (bool) {
        return interfaceId == type(IAccessPolicy).interfaceId || interfaceId == type(IEvidenceNullifier).interfaceId
            || super.supportsInterface(interfaceId);
    }
}

/// @notice Contract that is NOT an IAccessPolicy (for grant validation tests).
contract NotAPolicy is ERC165 {}

/// @notice Minimal contract account acting as a claimant (stands in for an AA
///         wallet or agent; claimants are identified by msg.sender).
contract ContractClaimant {
    function doClaim(address manager, bytes32 capabilityId, bytes calldata evidence) external {
        (bool ok, bytes memory ret) =
            manager.call(abi.encodeWithSignature("claim(bytes32,bytes)", capabilityId, evidence));
        if (!ok) {
            assembly {
                revert(add(ret, 0x20), mload(ret))
            }
        }
    }
}
