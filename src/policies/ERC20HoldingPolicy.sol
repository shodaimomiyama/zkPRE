// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.24;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {ERC165} from "@openzeppelin/contracts/utils/introspection/ERC165.sol";
import {IAccessPolicy} from "../interfaces/IAccessPolicy.sol";

/// @title ERC20HoldingPolicy
/// @notice Eligible iff the subject holds at least `minBalance` of `token`.
///         `policyData = abi.encode(address token, uint256 minBalance)`.
/// @dev Balance checks are snapshots: a subject can borrow tokens (flash loan) to pass.
///      Issuers SHOULD use non-transferable positions or combine with a signature
///      challenge when transient eligibility matters.
contract ERC20HoldingPolicy is ERC165, IAccessPolicy {
    function isEligible(bytes32, address subject, bytes calldata policyData, bytes calldata)
        external
        view
        returns (bool)
    {
        (address token, uint256 minBalance) = abi.decode(policyData, (address, uint256));
        return IERC20(token).balanceOf(subject) >= minBalance;
    }

    function supportsInterface(bytes4 interfaceId) public view override returns (bool) {
        return interfaceId == type(IAccessPolicy).interfaceId || super.supportsInterface(interfaceId);
    }
}
