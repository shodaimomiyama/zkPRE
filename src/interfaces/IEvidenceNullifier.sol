// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.24;

/// @title Evidence Nullifier extension
/// @notice Optional policy extension for evidence that carries a uniqueness marker
///         (e.g. a zk proof exposing a nullifier as a public input). If a policy
///         advertises this interface via ERC-165, the capability manager consumes the
///         extracted nullifier at claim time, rejecting reuse. This is the designated
///         interconnection point for privacy-preserving (commitment/nullifier) policies
///         without making the core standard zk-dependent.
interface IEvidenceNullifier {
    /// @notice Extracts the nullifier committed to by `evidence`, or bytes32(0) if none.
    function extractNullifier(bytes32 capabilityId, bytes calldata evidence) external view returns (bytes32);
}
