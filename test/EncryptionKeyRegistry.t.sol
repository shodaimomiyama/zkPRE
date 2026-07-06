// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {EncryptionKeyRegistry} from "../src/EncryptionKeyRegistry.sol";
import {IEncryptionKeyRegistry} from "../src/interfaces/IEncryptionKeyRegistry.sol";

contract EncryptionKeyRegistryTest is Test {
    EncryptionKeyRegistry internal registry;
    address internal alice = makeAddr("alice");

    bytes32 internal constant ALGO = keccak256("x25519-xsalsa20-poly1305");

    function setUp() public {
        registry = new EncryptionKeyRegistry();
    }

    function test_SetAndReadKey() public {
        vm.prank(alice);
        registry.setEncryptionKey(ALGO, hex"aabbcc");
        (bytes32 algo, bytes memory pk) = registry.encryptionKeyOf(alice);
        assertEq(algo, ALGO);
        assertEq(pk, hex"aabbcc");
    }

    function test_RevertOnEmptyKey() public {
        vm.prank(alice);
        vm.expectRevert(EncryptionKeyRegistry.EmptyPublicKey.selector);
        registry.setEncryptionKey(ALGO, "");
    }

    function test_RebindOverwrites() public {
        vm.startPrank(alice);
        registry.setEncryptionKey(ALGO, hex"aabbcc");
        vm.expectEmit(true, true, false, true);
        emit IEncryptionKeyRegistry.EncryptionKeySet(alice, ALGO, hex"ddeeff");
        registry.setEncryptionKey(ALGO, hex"ddeeff");
        vm.stopPrank();
        (, bytes memory pk) = registry.encryptionKeyOf(alice);
        assertEq(pk, hex"ddeeff");
    }

    function test_ClearKey() public {
        vm.startPrank(alice);
        registry.setEncryptionKey(ALGO, hex"aabbcc");
        registry.clearEncryptionKey();
        vm.stopPrank();
        (, bytes memory pk) = registry.encryptionKeyOf(alice);
        assertEq(pk.length, 0);
    }

    function test_BindingIsPerSender() public {
        vm.prank(alice);
        registry.setEncryptionKey(ALGO, hex"aabbcc");
        (, bytes memory pk) = registry.encryptionKeyOf(makeAddr("bob"));
        assertEq(pk.length, 0);
    }

    function test_SupportsInterface() public view {
        assertTrue(registry.supportsInterface(type(IEncryptionKeyRegistry).interfaceId));
    }
}
