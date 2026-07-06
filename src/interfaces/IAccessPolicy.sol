// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.24;

/// @title Access Policy
/// @notice Pluggable eligibility predicate referenced by capabilities. Policies decide
///         *whether* a subject qualifies; they never touch key material and never
///         consume state (nullifier consumption is the manager's job).
/// @dev Implementations MUST support ERC-165 and answer true for
///      `type(IAccessPolicy).interfaceId`.
interface IAccessPolicy {
    /// @notice Pure eligibility decision. MUST NOT modify state.
    /// @param capabilityId The capability under evaluation.
    /// @param subject The candidate claimant.
    /// @param policyData Parameters fixed at grant time by the issuer.
    /// @param evidence Claimant-supplied proof material (may be empty).
    function isEligible(bytes32 capabilityId, address subject, bytes calldata policyData, bytes calldata evidence)
        external
        view
        returns (bool);
}
