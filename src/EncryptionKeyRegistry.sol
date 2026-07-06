// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.24;

import {ERC165} from "@openzeppelin/contracts/utils/introspection/ERC165.sol";
import {IEncryptionKeyRegistry} from "./interfaces/IEncryptionKeyRegistry.sol";

/// @title EncryptionKeyRegistry
/// @notice Reference implementation of IEncryptionKeyRegistry. Self-sovereign by
///         construction: only `msg.sender` can set or clear its own binding and there is
///         no admin path.
contract EncryptionKeyRegistry is ERC165, IEncryptionKeyRegistry {
    struct Binding {
        bytes32 algorithm;
        bytes publicKey;
    }

    error EmptyPublicKey();

    mapping(address => Binding) private _bindings;

    /// @inheritdoc IEncryptionKeyRegistry
    function setEncryptionKey(bytes32 algorithm, bytes calldata publicKey) external {
        if (publicKey.length == 0) revert EmptyPublicKey();
        _bindings[msg.sender] = Binding({algorithm: algorithm, publicKey: publicKey});
        emit EncryptionKeySet(msg.sender, algorithm, publicKey);
    }

    /// @inheritdoc IEncryptionKeyRegistry
    function clearEncryptionKey() external {
        delete _bindings[msg.sender];
        emit EncryptionKeyCleared(msg.sender);
    }

    /// @inheritdoc IEncryptionKeyRegistry
    function encryptionKeyOf(address subject) external view returns (bytes32 algorithm, bytes memory publicKey) {
        Binding storage b = _bindings[subject];
        return (b.algorithm, b.publicKey);
    }

    function supportsInterface(bytes4 interfaceId) public view override returns (bool) {
        return interfaceId == type(IEncryptionKeyRegistry).interfaceId || super.supportsInterface(interfaceId);
    }
}
