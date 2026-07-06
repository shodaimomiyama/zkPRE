// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {IAccessPolicy} from "../src/interfaces/IAccessPolicy.sol";
import {ERC20HoldingPolicy} from "../src/policies/ERC20HoldingPolicy.sol";
import {RoleRegistryPolicy} from "../src/policies/RoleRegistryPolicy.sol";
import {SignatureChallengePolicy} from "../src/policies/SignatureChallengePolicy.sol";
import {MockERC20, MockRoleRegistry} from "./mocks/Mocks.sol";

contract PoliciesTest is Test {
    ERC20HoldingPolicy internal holding;
    RoleRegistryPolicy internal rolePolicy;
    SignatureChallengePolicy internal sigPolicy;
    MockERC20 internal token;
    MockRoleRegistry internal registry;

    address internal admin = makeAddr("admin");
    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");

    bytes32 internal constant CAP_ID = keccak256("cap");
    bytes32 internal constant READER_ROLE = keccak256("READER");

    function setUp() public {
        holding = new ERC20HoldingPolicy();
        rolePolicy = new RoleRegistryPolicy();
        sigPolicy = new SignatureChallengePolicy();
        token = new MockERC20();
        registry = new MockRoleRegistry(admin);
    }

    function test_Holding_BoundaryConditions() public {
        bytes memory data = abi.encode(address(token), 100e18);
        token.mint(alice, 100e18);
        token.mint(bob, 100e18 - 1);
        assertTrue(holding.isEligible(CAP_ID, alice, data, ""));
        assertFalse(holding.isEligible(CAP_ID, bob, data, ""));
    }

    function test_Role_GrantAndRevoke() public {
        bytes memory data = abi.encode(address(registry), READER_ROLE);
        assertFalse(rolePolicy.isEligible(CAP_ID, alice, data, ""));

        vm.prank(admin);
        registry.grantRole(READER_ROLE, alice);
        assertTrue(rolePolicy.isEligible(CAP_ID, alice, data, ""));

        vm.prank(admin);
        registry.revokeRole(READER_ROLE, alice);
        assertFalse(rolePolicy.isEligible(CAP_ID, alice, data, ""));
    }

    function _signChallenge(uint256 pk, bytes32 capId, address subject, uint64 deadline)
        internal
        view
        returns (bytes memory)
    {
        bytes32 digest = sigPolicy.challengeDigest(capId, subject, deadline);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    function test_Signature_ValidAttestation() public {
        (address attester, uint256 attesterPk) = makeAddrAndKey("attester");
        uint64 deadline = uint64(block.timestamp + 1 hours);
        bytes memory sig = _signChallenge(attesterPk, CAP_ID, alice, deadline);
        assertTrue(sigPolicy.isEligible(CAP_ID, alice, abi.encode(attester), abi.encode(deadline, sig)));
    }

    function test_Signature_RejectsWrongSubject() public {
        (address attester, uint256 attesterPk) = makeAddrAndKey("attester");
        uint64 deadline = uint64(block.timestamp + 1 hours);
        bytes memory sig = _signChallenge(attesterPk, CAP_ID, alice, deadline);
        assertFalse(sigPolicy.isEligible(CAP_ID, bob, abi.encode(attester), abi.encode(deadline, sig)));
    }

    function test_Signature_RejectsWrongCapability() public {
        (address attester, uint256 attesterPk) = makeAddrAndKey("attester");
        uint64 deadline = uint64(block.timestamp + 1 hours);
        bytes memory sig = _signChallenge(attesterPk, CAP_ID, alice, deadline);
        assertFalse(sigPolicy.isEligible(keccak256("other-cap"), alice, abi.encode(attester), abi.encode(deadline, sig)));
    }

    function test_Signature_RejectsExpiredDeadline() public {
        (address attester, uint256 attesterPk) = makeAddrAndKey("attester");
        uint64 deadline = uint64(block.timestamp + 1);
        bytes memory sig = _signChallenge(attesterPk, CAP_ID, alice, deadline);
        vm.warp(block.timestamp + 2);
        assertFalse(sigPolicy.isEligible(CAP_ID, alice, abi.encode(attester), abi.encode(deadline, sig)));
    }

    function test_Signature_RejectsWrongAttester() public {
        (, uint256 malloryPk) = makeAddrAndKey("mallory");
        address attester = makeAddr("attester");
        uint64 deadline = uint64(block.timestamp + 1 hours);
        bytes memory sig = _signChallenge(malloryPk, CAP_ID, alice, deadline);
        assertFalse(sigPolicy.isEligible(CAP_ID, alice, abi.encode(attester), abi.encode(deadline, sig)));
    }

    function test_AllPoliciesAdvertiseInterface() public view {
        assertTrue(holding.supportsInterface(type(IAccessPolicy).interfaceId));
        assertTrue(rolePolicy.supportsInterface(type(IAccessPolicy).interfaceId));
        assertTrue(sigPolicy.supportsInterface(type(IAccessPolicy).interfaceId));
    }
}
