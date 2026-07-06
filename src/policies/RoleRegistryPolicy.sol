// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.24;

import {IAccessControl} from "@openzeppelin/contracts/access/IAccessControl.sol";
import {ERC165} from "@openzeppelin/contracts/utils/introspection/ERC165.sol";
import {IAccessPolicy} from "../interfaces/IAccessPolicy.sol";

/// @title RoleRegistryPolicy
/// @notice Eligible iff the subject holds `role` on an OpenZeppelin
///         AccessControl-compatible registry.
///         `policyData = abi.encode(address registry, bytes32 role)`.
contract RoleRegistryPolicy is ERC165, IAccessPolicy {
    function isEligible(bytes32, address subject, bytes calldata policyData, bytes calldata)
        external
        view
        returns (bool)
    {
        (address registry, bytes32 role) = abi.decode(policyData, (address, bytes32));
        return IAccessControl(registry).hasRole(role, subject);
    }

    function supportsInterface(bytes4 interfaceId) public view override returns (bool) {
        return interfaceId == type(IAccessPolicy).interfaceId || super.supportsInterface(interfaceId);
    }
}
