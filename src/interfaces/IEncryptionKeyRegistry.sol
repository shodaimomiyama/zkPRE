// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.24;

/// @title Encryption Key Registry
/// @notice Binds an encryption public key (distinct from the signing key, per EIP-5630
///         semantics) to a subject address. Grantors wrap data encryption keys to the
///         bound key off-chain; the registry is the sole on-chain source of truth for
///         "which key does this subject receive under".
interface IEncryptionKeyRegistry {
    /// @notice Emitted when `subject` binds an encryption public key.
    event EncryptionKeySet(address indexed subject, bytes32 indexed algorithm, bytes publicKey);

    /// @notice Emitted when `subject` clears its binding.
    event EncryptionKeyCleared(address indexed subject);

    /// @notice Bind an encryption public key to `msg.sender`, overwriting any previous binding.
    /// @param algorithm Identifier of the encryption scheme, e.g. keccak256("x25519-xsalsa20-poly1305").
    /// @param publicKey Raw public key bytes; length is scheme-defined and MUST be non-empty.
    function setEncryptionKey(bytes32 algorithm, bytes calldata publicKey) external;

    /// @notice Remove the binding of `msg.sender`.
    function clearEncryptionKey() external;

    /// @notice Returns the binding of `subject`; `publicKey` is empty if none.
    function encryptionKeyOf(address subject) external view returns (bytes32 algorithm, bytes memory publicKey);
}
