// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {CapabilityManager} from "../src/CapabilityManager.sol";
import {ICapabilityManager, Capability} from "../src/interfaces/ICapabilityManager.sol";
import {ERC20HoldingPolicy} from "../src/policies/ERC20HoldingPolicy.sol";
import {ContractClaimant, MockERC20, MockNullifierPolicy, NotAPolicy} from "./mocks/Mocks.sol";

contract CapabilityManagerTest is Test {
    CapabilityManager internal manager;
    ERC20HoldingPolicy internal holdingPolicy;
    MockNullifierPolicy internal nullifierPolicy;
    MockERC20 internal token;

    address internal grantor = makeAddr("grantor");
    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");
    address internal carol = makeAddr("carol");

    bytes32 internal constant RESOURCE = keccak256("ciphertext-commitment");

    function setUp() public {
        manager = new CapabilityManager();
        holdingPolicy = new ERC20HoldingPolicy();
        nullifierPolicy = new MockNullifierPolicy();
        token = new MockERC20();
    }

    function _grantToRecipient(address recipient, uint64 expiry, uint32 depth) internal returns (bytes32) {
        vm.prank(grantor);
        return manager.grant(RESOURCE, address(0), recipient, "", expiry, depth, bytes32(uint256(1)));
    }

    // ------------------------------------------------------------------ grant

    function test_Grant_RevertUnconditioned() public {
        vm.prank(grantor);
        vm.expectRevert(CapabilityManager.UnconditionedGrant.selector);
        manager.grant(RESOURCE, address(0), address(0), "", 0, 0, 0);
    }

    function test_Grant_RevertNonPolicyContract() public {
        NotAPolicy notPolicy = new NotAPolicy();
        vm.prank(grantor);
        vm.expectRevert(abi.encodeWithSelector(CapabilityManager.InvalidPolicy.selector, address(notPolicy)));
        manager.grant(RESOURCE, address(notPolicy), address(0), "", 0, 0, 0);
    }

    function test_Grant_RevertExpiryInPast() public {
        vm.warp(1000);
        vm.prank(grantor);
        vm.expectRevert(CapabilityManager.ExpiryInPast.selector);
        manager.grant(RESOURCE, address(0), alice, "", 999, 0, 0);
    }

    function test_Grant_RevertDuplicateSalt() public {
        bytes32 id = _grantToRecipient(alice, 0, 0);
        vm.prank(grantor);
        vm.expectRevert(abi.encodeWithSelector(CapabilityManager.CapabilityExists.selector, id));
        manager.grant(RESOURCE, address(0), alice, "", 0, 0, bytes32(uint256(1)));
    }

    function test_Grant_StoresCapability() public {
        bytes32 id = _grantToRecipient(alice, 0, 3);
        Capability memory cap = manager.getCapability(id);
        assertEq(cap.issuer, grantor);
        assertEq(cap.resourceCommitment, RESOURCE);
        assertEq(cap.recipient, alice);
        assertEq(cap.maxDelegationDepth, 3);
        assertEq(cap.parentId, bytes32(0));
    }

    // ------------------------------------------------------------------ claim

    function test_Claim_RecipientOnly() public {
        bytes32 id = _grantToRecipient(alice, 0, 0);
        vm.prank(alice);
        vm.expectEmit(true, true, false, false);
        emit ICapabilityManager.CapabilityClaimed(id, alice);
        manager.claim(id, "");
        assertTrue(manager.isValid(id, alice));
    }

    function test_Claim_RevertWrongRecipient() public {
        bytes32 id = _grantToRecipient(alice, 0, 0);
        vm.prank(bob);
        vm.expectRevert(CapabilityManager.NotRecipient.selector);
        manager.claim(id, "");
    }

    function test_Claim_RevertDouble() public {
        bytes32 id = _grantToRecipient(alice, 0, 0);
        vm.startPrank(alice);
        manager.claim(id, "");
        vm.expectRevert(abi.encodeWithSelector(CapabilityManager.AlreadyClaimed.selector, id, alice));
        manager.claim(id, "");
        vm.stopPrank();
    }

    function test_Claim_WithPolicy_EligibleAndIneligible() public {
        token.mint(alice, 100e18);
        vm.prank(grantor);
        bytes32 id =
            manager.grant(RESOURCE, address(holdingPolicy), address(0), abi.encode(address(token), 100e18), 0, 0, 0);

        vm.prank(bob);
        vm.expectRevert(CapabilityManager.NotEligible.selector);
        manager.claim(id, "");

        vm.prank(alice);
        manager.claim(id, "");
        assertTrue(manager.isValid(id, alice));
    }

    function test_Claim_RevertExpired() public {
        vm.warp(1000);
        bytes32 id = _grantToRecipient(alice, 2000, 0);
        vm.warp(2000);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(CapabilityManager.CapabilityNotAlive.selector, id));
        manager.claim(id, "");
    }

    function test_Claim_RevertRevoked() public {
        bytes32 id = _grantToRecipient(alice, 0, 0);
        vm.prank(grantor);
        manager.revoke(id);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(CapabilityManager.CapabilityNotAlive.selector, id));
        manager.claim(id, "");
    }

    function test_Claim_RevertUnknown() public {
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(CapabilityManager.CapabilityUnknown.selector, bytes32(uint256(42))));
        manager.claim(bytes32(uint256(42)), "");
    }

    function test_Claim_RevertRevokedAncestor() public {
        vm.prank(grantor);
        bytes32 parent = manager.grant(RESOURCE, address(0), alice, "", 0, 2, 0);
        vm.startPrank(alice);
        manager.claim(parent, "");
        bytes32 child = manager.delegate(parent, address(0), bob, "", 0, 1, 0);
        vm.stopPrank();

        vm.prank(grantor);
        manager.revoke(parent);

        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(CapabilityManager.CapabilityNotAlive.selector, child));
        manager.claim(child, "");
    }

    function test_Claim_ContractAccountClaimant() public {
        ContractClaimant wallet = new ContractClaimant();
        vm.prank(grantor);
        bytes32 id = manager.grant(RESOURCE, address(0), address(wallet), "", 0, 0, 0);
        wallet.doClaim(address(manager), id, "");
        assertTrue(manager.isValid(id, address(wallet)));
    }

    // -------------------------------------------------------------- nullifier

    function test_Claim_ConsumesNullifier() public {
        vm.prank(grantor);
        bytes32 id = manager.grant(RESOURCE, address(nullifierPolicy), address(0), "", 0, 0, 0);
        bytes32 nullifier = keccak256("one-time-secret");

        vm.prank(alice);
        vm.expectEmit(true, true, true, false);
        emit ICapabilityManager.NullifierConsumed(nullifier, id, alice);
        manager.claim(id, abi.encode(nullifier));
        assertTrue(manager.isNullifierConsumed(address(nullifierPolicy), nullifier));

        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(CapabilityManager.NullifierAlreadyConsumed.selector, nullifier));
        manager.claim(id, abi.encode(nullifier));
    }

    function test_Claim_ZeroNullifierNotConsumed() public {
        vm.prank(grantor);
        bytes32 id = manager.grant(RESOURCE, address(nullifierPolicy), address(0), "", 0, 0, 0);
        vm.prank(alice);
        manager.claim(id, "");
        assertFalse(manager.isNullifierConsumed(address(nullifierPolicy), bytes32(0)));
    }

    function test_Nullifier_ScopedPerPolicy() public {
        MockNullifierPolicy otherPolicy = new MockNullifierPolicy();
        bytes32 nullifier = keccak256("shared-value");

        vm.startPrank(grantor);
        bytes32 idA = manager.grant(RESOURCE, address(nullifierPolicy), address(0), "", 0, 0, bytes32(uint256(10)));
        bytes32 idB = manager.grant(RESOURCE, address(otherPolicy), address(0), "", 0, 0, bytes32(uint256(11)));
        vm.stopPrank();

        // Consuming a nullifier under policy A must not burn it for policy B.
        vm.prank(alice);
        manager.claim(idA, abi.encode(nullifier));
        assertTrue(manager.isNullifierConsumed(address(nullifierPolicy), nullifier));
        assertFalse(manager.isNullifierConsumed(address(otherPolicy), nullifier));

        vm.prank(bob);
        manager.claim(idB, abi.encode(nullifier));
        assertTrue(manager.isValid(idB, bob));
    }

    // ---------------------------------------------------------------- fulfill

    function test_Fulfill_EmitsEnvelope() public {
        bytes32 id = _grantToRecipient(alice, 0, 0);
        vm.prank(alice);
        manager.claim(id, "");

        vm.prank(grantor);
        vm.expectEmit(true, true, false, true);
        emit ICapabilityManager.CapabilityFulfilled(id, alice, hex"c0ffee");
        manager.fulfill(id, alice, hex"c0ffee");
    }

    function test_Fulfill_RepeatAllowed() public {
        bytes32 id = _grantToRecipient(alice, 0, 0);
        vm.prank(alice);
        manager.claim(id, "");
        vm.startPrank(grantor);
        manager.fulfill(id, alice, hex"c0ffee");
        manager.fulfill(id, alice, hex"deadbeef"); // key rotation re-delivery
        vm.stopPrank();
    }

    function test_Fulfill_RevertNotIssuer() public {
        bytes32 id = _grantToRecipient(alice, 0, 0);
        vm.prank(alice);
        manager.claim(id, "");
        vm.prank(bob);
        vm.expectRevert(CapabilityManager.NotIssuer.selector);
        manager.fulfill(id, alice, hex"c0ffee");
    }

    function test_Fulfill_RevertNotClaimed() public {
        bytes32 id = _grantToRecipient(alice, 0, 0);
        vm.prank(grantor);
        vm.expectRevert(abi.encodeWithSelector(CapabilityManager.NotClaimed.selector, id, alice));
        manager.fulfill(id, alice, hex"c0ffee");
    }

    function test_Fulfill_RevertAfterRevoke() public {
        bytes32 id = _grantToRecipient(alice, 0, 0);
        vm.prank(alice);
        manager.claim(id, "");
        vm.startPrank(grantor);
        manager.revoke(id);
        vm.expectRevert(abi.encodeWithSelector(CapabilityManager.CapabilityNotAlive.selector, id));
        manager.fulfill(id, alice, hex"c0ffee");
        vm.stopPrank();
    }

    // --------------------------------------------------------------- delegate

    function _grantAndClaim(address subject, uint64 expiry, uint32 depth) internal returns (bytes32 id) {
        vm.prank(grantor);
        id = manager.grant(RESOURCE, address(0), subject, "", expiry, depth, bytes32(uint256(99)));
        vm.prank(subject);
        manager.claim(id, "");
    }

    function test_Delegate_HappyPath() public {
        bytes32 parent = _grantAndClaim(alice, 0, 2);
        vm.prank(alice);
        bytes32 child = manager.delegate(parent, address(0), bob, "", 0, 1, 0);

        Capability memory cap = manager.getCapability(child);
        assertEq(cap.issuer, alice);
        assertEq(cap.parentId, parent);
        assertEq(cap.resourceCommitment, RESOURCE, "child inherits resource");

        vm.prank(bob);
        manager.claim(child, "");
        assertTrue(manager.isValid(child, bob));
    }

    function test_Delegate_RevertWithoutClaim() public {
        bytes32 parent = _grantToRecipient(alice, 0, 2);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(CapabilityManager.NotClaimed.selector, parent, alice));
        manager.delegate(parent, address(0), bob, "", 0, 1, 0);
    }

    function test_Delegate_RevertDepthExhausted() public {
        bytes32 parent = _grantAndClaim(alice, 0, 0);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(CapabilityManager.DelegationDepthExhausted.selector, parent));
        manager.delegate(parent, address(0), bob, "", 0, 0, 0);
    }

    function test_Delegate_RevertDepthNotDecreasing() public {
        bytes32 parent = _grantAndClaim(alice, 0, 2);
        vm.prank(alice);
        vm.expectRevert(CapabilityManager.DelegationDepthNotDecreasing.selector);
        manager.delegate(parent, address(0), bob, "", 0, 2, 0);
    }

    function test_Delegate_RevertExpiryExceedsParent() public {
        vm.warp(1000);
        bytes32 parent = _grantAndClaim(alice, 5000, 2);
        vm.startPrank(alice);
        vm.expectRevert(CapabilityManager.ExpiryExceedsParent.selector);
        manager.delegate(parent, address(0), bob, "", 6000, 1, 0);
        // unbounded child under bounded parent is also rejected
        vm.expectRevert(CapabilityManager.ExpiryExceedsParent.selector);
        manager.delegate(parent, address(0), bob, "", 0, 1, 0);
        vm.stopPrank();
    }

    function test_Delegate_RevertRevokedAncestor() public {
        bytes32 parent = _grantAndClaim(alice, 0, 3);
        vm.prank(grantor);
        manager.revoke(parent);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(CapabilityManager.CapabilityNotAlive.selector, parent));
        manager.delegate(parent, address(0), bob, "", 0, 1, 0);
    }

    function test_Delegate_AppliesGrantValidation() public {
        NotAPolicy notPolicy = new NotAPolicy();
        bytes32 parent = _grantAndClaim(alice, 0, 3);
        vm.startPrank(alice);
        vm.expectRevert(CapabilityManager.UnconditionedGrant.selector);
        manager.delegate(parent, address(0), address(0), "", 0, 1, 0);
        vm.expectRevert(abi.encodeWithSelector(CapabilityManager.InvalidPolicy.selector, address(notPolicy)));
        manager.delegate(parent, address(notPolicy), address(0), "", 0, 1, 0);
        vm.warp(1000);
        vm.expectRevert(CapabilityManager.ExpiryInPast.selector);
        manager.delegate(parent, address(0), bob, "", 999, 1, 0);
        vm.stopPrank();
    }

    function test_Revoke_RootInvalidatesDescendants() public {
        bytes32 parent = _grantAndClaim(alice, 0, 2);
        vm.prank(alice);
        bytes32 child = manager.delegate(parent, address(0), bob, "", 0, 1, 0);
        vm.prank(bob);
        manager.claim(child, "");
        assertTrue(manager.isValid(child, bob));

        vm.prank(grantor);
        manager.revoke(parent);
        assertFalse(manager.isValid(child, bob), "revoking root kills the subtree");
        assertFalse(manager.isValid(parent, alice));
    }

    function test_Revoke_ChildOnlyKillsChild() public {
        bytes32 parent = _grantAndClaim(alice, 0, 2);
        vm.prank(alice);
        bytes32 child = manager.delegate(parent, address(0), bob, "", 0, 1, 0);
        vm.prank(bob);
        manager.claim(child, "");

        vm.prank(alice);
        manager.revoke(child);
        assertFalse(manager.isValid(child, bob));
        assertTrue(manager.isValid(parent, alice), "parent unaffected");
    }

    function test_Revoke_RevertNotIssuer() public {
        bytes32 id = _grantToRecipient(alice, 0, 0);
        vm.prank(alice);
        vm.expectRevert(CapabilityManager.NotIssuer.selector);
        manager.revoke(id);
    }

    function test_Revoke_RevertDouble() public {
        bytes32 id = _grantToRecipient(alice, 0, 0);
        vm.startPrank(grantor);
        manager.revoke(id);
        vm.expectRevert(abi.encodeWithSelector(CapabilityManager.AlreadyRevoked.selector, id));
        manager.revoke(id);
        vm.stopPrank();
    }

    // ------------------------------------------------------------------ views

    function test_IsValid_FalseForUnknownUnclaimedExpired() public {
        assertFalse(manager.isValid(bytes32(uint256(7)), alice));

        vm.warp(1000);
        bytes32 id = _grantToRecipient(alice, 2000, 0);
        assertFalse(manager.isValid(id, alice), "unclaimed");

        vm.prank(alice);
        manager.claim(id, "");
        assertTrue(manager.isValid(id, alice));

        vm.warp(2000);
        assertFalse(manager.isValid(id, alice), "expired");
    }

    function test_IsEligible_View() public {
        token.mint(alice, 1e18);
        vm.prank(grantor);
        bytes32 id =
            manager.grant(RESOURCE, address(holdingPolicy), address(0), abi.encode(address(token), 1e18), 0, 0, 0);
        assertTrue(manager.isEligible(id, alice, ""));
        assertFalse(manager.isEligible(id, bob, ""));
        assertFalse(manager.isEligible(bytes32(uint256(7)), alice, ""));
    }

    function test_SupportsInterface() public view {
        assertTrue(manager.supportsInterface(type(ICapabilityManager).interfaceId));
    }
}
