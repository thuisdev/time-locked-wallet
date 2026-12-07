// SPDX-License-Identifier: MIT
pragma solidity 0.8.27;

import {Test} from "forge-std/Test.sol";
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

import {TimeLockWallet} from "../src/TimeLockWallet.sol";

/// @title ReentrancyProbe – non-reverting attacker that records why a re-entry failed
/// @notice Plays beneficiary (claim, batch), depositor (reclaim) or owner (fee withdrawal). When it receives ETH it
///         tries ONE re-entry into the function that is paying it, via a low-level call, and stores the outcome.
/// @dev The old attacker re-entered with a normal call, so any failure bubbled up as TransferFailed and the test could
///      not tell the guard, CEI or an empty wallet apart. A low-level call does not revert the caller: it returns
///      (ok, returnData). receive() therefore never reverts, the outer payout succeeds, and the test can assert the
///      exact error selector and the exact amount received.
contract ReentrancyProbe {
    /// @notice Which wallet function receive() re-enters.
    enum AttackMode {
        Claim,
        Batch,
        Reclaim,
        WithdrawFees
    }

    /// @notice The wallet under attack, fixed at deployment.
    TimeLockWallet private immutable WALLET;

    /// @notice Total ETH this probe has received from the wallet.
    uint256 public received;

    /// @notice True once receive() has attempted its single re-entry.
    bool public reentered;

    /// @notice True if the re-entry call succeeded (must stay false).
    bool public reentrySucceeded;

    /// @notice Error selector returned by the failed re-entry.
    bytes4 public reentryError;

    AttackMode private _mode;
    uint256 private _targetLockId;
    uint256[] private _targetLockIds;
    uint256 private _targetAmount;

    /// @param wallet_ The wallet this probe will target.
    constructor(TimeLockWallet wallet_) {
        WALLET = wallet_;
    }

    /// @notice Records the payout and tries exactly one re-entry without ever reverting.
    receive() external payable {
        received += msg.value;

        // Re-enter only once, otherwise a vulnerable wallet would loop until it runs out of gas
        if (reentered) {
            return;
        }
        reentered = true;

        (bool ok, bytes memory ret) = address(WALLET).call(_reentryCalldata());
        reentrySucceeded = ok;
        if (!ok && ret.length >= 4) {
            reentryError = bytes4(ret);
        }
    }

    /// @notice Lets the probe act as a depositor so it can attack reclaimLock.
    function createLock(address beneficiary, uint64 unlockTime) external payable returns (uint256 lockId) {
        lockId = WALLET.createLock{value: msg.value}(beneficiary, unlockTime);
    }

    /// @notice Accepts a pending ownership transfer so the probe can attack withdrawFees as owner.
    function acceptOwnership() external {
        WALLET.acceptOwnership();
    }

    function attackClaim(uint256 lockId) external {
        _mode = AttackMode.Claim;
        _targetLockId = lockId;
        WALLET.claimLock(lockId);
    }

    function attackBatch(uint256[] calldata lockIds) external {
        _mode = AttackMode.Batch;
        _targetLockIds = lockIds;
        WALLET.claimBatch(lockIds);
    }

    function attackReclaim(uint256 lockId) external {
        _mode = AttackMode.Reclaim;
        _targetLockId = lockId;
        WALLET.reclaimLock(lockId);
    }

    function attackWithdrawFees(uint256 amount) external {
        _mode = AttackMode.WithdrawFees;
        _targetAmount = amount;
        WALLET.withdrawFees(address(this), amount);
    }

    /// @dev Builds the calldata for the same function that is currently paying the probe.
    function _reentryCalldata() private view returns (bytes memory) {
        if (_mode == AttackMode.Claim) {
            return abi.encodeCall(TimeLockWallet.claimLock, (_targetLockId));
        } else if (_mode == AttackMode.Batch) {
            return abi.encodeCall(TimeLockWallet.claimBatch, (_targetLockIds));
        } else if (_mode == AttackMode.Reclaim) {
            return abi.encodeCall(TimeLockWallet.reclaimLock, (_targetLockId));
        } else {
            return abi.encodeCall(TimeLockWallet.withdrawFees, (address(this), _targetAmount));
        }
    }
}

/// @title TimeLockWallet tests
/// @notice Proves that every value-moving path is protected by the reentrancy guard (not just by CEI or an empty
///         wallet), covers every function with happy path, revert and time-boundary tests, and fuzzes the
///         fee accounting.
contract TimeLockWalletTest is Test {
    uint256 private constant LOCK_AMOUNT = 1 ether;

    /// @dev Another user's funds that sit in the wallet during every test, so a double payout is possible to steal.
    uint256 private constant LOOT_AMOUNT = 10 ether;

    address private owner = makeAddr("owner");
    address private depositor = makeAddr("depositor");
    address private beneficiary = makeAddr("beneficiary");
    address private recipient = makeAddr("recipient");
    address private stranger = makeAddr("stranger");
    address private whale = makeAddr("whale");
    address private otherBeneficiary = makeAddr("otherBeneficiary");

    TimeLockWallet private timeLock;
    ReentrancyProbe private probe;

    uint256 private lootLockId;
    uint256 private feePerLock;

    function setUp() public {
        timeLock = new TimeLockWallet(owner);
        probe = new ReentrancyProbe(timeLock);
        feePerLock = (LOCK_AMOUNT * timeLock.FEE_BPS()) / timeLock.BPS_DENOMINATOR();

        vm.deal(depositor, 100 ether);
        vm.deal(whale, LOOT_AMOUNT);

        // The loot: unrelated lock that unlocks far in the future and must survive every test
        uint64 lootUnlockTime = uint64(block.timestamp + 365 days);
        vm.prank(whale);
        lootLockId = timeLock.createLock{value: LOOT_AMOUNT}(otherBeneficiary, lootUnlockTime);
    }

    // =========================================================================
    // Reentrancy
    // =========================================================================

    function test_claimLock_reentry_blockedByGuard() public {
        uint256 lockId = _createMaturedLock(address(probe));

        probe.attackClaim(lockId);

        _assertGuardBlockedReentry();
        assertEq(probe.received(), LOCK_AMOUNT - feePerLock, "exactly one payout");
        _assertStatus(lockId, TimeLockWallet.LockStatus.Claimed);
        assertEq(address(timeLock).balance, LOOT_AMOUNT + feePerLock, "only loot and fee left");
        _assertLootUntouched();
    }

    function test_claimBatch_reentry_blockedByGuard() public {
        uint256[] memory lockIds = new uint256[](2);
        lockIds[0] = _createMaturedLock(address(probe));
        lockIds[1] = _createMaturedLock(address(probe));

        probe.attackBatch(lockIds);

        _assertGuardBlockedReentry();
        assertEq(probe.received(), 2 * (LOCK_AMOUNT - feePerLock), "exactly one batch payout");
        _assertStatus(lockIds[0], TimeLockWallet.LockStatus.Claimed);
        _assertStatus(lockIds[1], TimeLockWallet.LockStatus.Claimed);
        assertEq(address(timeLock).balance, LOOT_AMOUNT + 2 * feePerLock, "only loot and fees left");
        _assertLootUntouched();
    }

    function test_reclaimLock_reentry_blockedByGuard() public {
        vm.deal(address(probe), LOCK_AMOUNT);
        uint64 unlockTime = uint64(block.timestamp + timeLock.MIN_DELAY());
        uint256 lockId = probe.createLock{value: LOCK_AMOUNT}(beneficiary, unlockTime);
        vm.warp(unlockTime + timeLock.GRACE_PERIOD());

        probe.attackReclaim(lockId);

        _assertGuardBlockedReentry();
        assertEq(probe.received(), LOCK_AMOUNT, "exactly one full refund");
        _assertStatus(lockId, TimeLockWallet.LockStatus.Reclaimed);
        assertEq(address(timeLock).balance, LOOT_AMOUNT, "only loot left");
        _assertLootUntouched();
    }

    function test_withdrawFees_reentry_blockedByGuard() public {
        uint256 fees = _accrueOneFee();

        // Hand ownership to the probe (Ownable2Step: transfer, then accept)
        vm.prank(owner);
        timeLock.transferOwnership(address(probe));
        probe.acceptOwnership();

        probe.attackWithdrawFees(fees);

        _assertGuardBlockedReentry();
        assertEq(probe.received(), fees, "exactly one withdrawal");
        assertEq(timeLock.accruedFees(), 0);
        assertEq(address(timeLock).balance, LOOT_AMOUNT, "only loot left");
        _assertLootUntouched();
    }

    // =========================================================================
    // Create and views
    // =========================================================================

    function test_createLock_validInput_storesAndIndexesLock() public {
        uint64 unlockTime = uint64(block.timestamp + timeLock.MIN_DELAY());

        vm.prank(depositor);
        uint256 lockId = timeLock.createLock{value: LOCK_AMOUNT}(beneficiary, unlockTime);

        TimeLockWallet.Lock memory lock = timeLock.getLock(lockId);
        assertEq(lock.depositor, depositor);
        assertEq(lock.beneficiary, beneficiary);
        assertEq(lock.amount, LOCK_AMOUNT);
        assertEq(lock.unlockTime, unlockTime);
        _assertStatus(lockId, TimeLockWallet.LockStatus.Open);

        uint256[] memory ids = timeLock.getBeneficiaryLockIds(beneficiary);
        assertEq(ids.length, 1);
        assertEq(ids[0], lockId);
        assertEq(timeLock.nextLockId(), lockId + 1);
    }

    function test_createLock_zeroBeneficiary_reverts() public {
        uint64 unlockTime = uint64(block.timestamp + timeLock.MIN_DELAY());

        vm.prank(depositor);
        vm.expectRevert(TimeLockWallet.ZeroAddress.selector);
        timeLock.createLock{value: LOCK_AMOUNT}(address(0), unlockTime);
    }

    function test_createLock_zeroValue_reverts() public {
        uint64 unlockTime = uint64(block.timestamp + timeLock.MIN_DELAY());

        vm.prank(depositor);
        vm.expectRevert(TimeLockWallet.ZeroAmount.selector);
        timeLock.createLock{value: 0}(beneficiary, unlockTime);
    }

    function test_getLock_unknownId_reverts() public {
        vm.expectRevert(abi.encodeWithSelector(TimeLockWallet.LockNotFound.selector, 999));
        timeLock.getLock(999);
    }

    function test_getBeneficiaryLockIds_noLocks_returnsEmpty() public view {
        assertEq(timeLock.getBeneficiaryLockIds(stranger).length, 0);
    }

    function test_getBeneficiaryLockIdsPage_slicesAndClamps() public {
        uint256[] memory ids = new uint256[](5);
        for (uint256 i = 0; i < 5; ++i) {
            (ids[i],) = _createLock(beneficiary);
        }

        (uint256[] memory page, uint256 total) = timeLock.getBeneficiaryLockIdsPage(beneficiary, 1, 2);
        assertEq(total, 5);
        assertEq(page.length, 2);
        assertEq(page[0], ids[1]);
        assertEq(page[1], ids[2]);

        // Limit larger than what is left: returns only the rest, no overflow with type(uint256).max
        (page,) = timeLock.getBeneficiaryLockIdsPage(beneficiary, 3, type(uint256).max);
        assertEq(page.length, 2);
        assertEq(page[1], ids[4]);

        // Offset past the end: empty page, total still reported
        (page, total) = timeLock.getBeneficiaryLockIdsPage(beneficiary, 5, 10);
        assertEq(page.length, 0);
        assertEq(total, 5);
    }

    // =========================================================================
    // Direct ETH and unknown calls
    // =========================================================================

    function test_receive_plainEth_reverts() public {
        vm.prank(depositor);
        (bool success, bytes memory data) = address(timeLock).call{value: LOCK_AMOUNT}("");

        assertFalse(success);
        assertEq(bytes4(data), TimeLockWallet.DirectEthNotAccepted.selector);
    }

    function test_fallback_unknownCalldata_reverts() public {
        (bool success, bytes memory data) = address(timeLock).call(abi.encodeWithSignature("doesNotExist()"));

        assertFalse(success);
        assertEq(bytes4(data), TimeLockWallet.FallbackNotSupported.selector);
    }

    // =========================================================================
    // Claim and claimTo
    // =========================================================================

    /// @dev Boundary pattern: t - 1 reverts, t succeeds.
    function test_claimLock_unlockTimeBoundary() public {
        (uint256 lockId, uint64 unlockTime) = _createLock(beneficiary);

        vm.warp(unlockTime - 1);
        vm.prank(beneficiary);
        vm.expectRevert(abi.encodeWithSelector(TimeLockWallet.FundsStillLocked.selector, unlockTime - 1, unlockTime));
        timeLock.claimLock(lockId);

        vm.warp(unlockTime);
        vm.prank(beneficiary);
        timeLock.claimLock(lockId);

        assertEq(beneficiary.balance, LOCK_AMOUNT - feePerLock);
        _assertStatus(lockId, TimeLockWallet.LockStatus.Claimed);
    }

    function test_claimLock_twice_reverts() public {
        uint256 lockId = _createMaturedLock(beneficiary);

        vm.startPrank(beneficiary);
        timeLock.claimLock(lockId);
        vm.expectRevert(
            abi.encodeWithSelector(TimeLockWallet.LockNotOpen.selector, lockId, TimeLockWallet.LockStatus.Claimed)
        );
        timeLock.claimLock(lockId);
        vm.stopPrank();
    }

    function test_claimTo_paysRecipientNotCaller() public {
        uint256 lockId = _createMaturedLock(beneficiary);

        vm.prank(beneficiary);
        timeLock.claimTo(lockId, recipient);

        assertEq(recipient.balance, LOCK_AMOUNT - feePerLock);
        assertEq(beneficiary.balance, 0);
        assertEq(timeLock.accruedFees(), feePerLock);
        _assertStatus(lockId, TimeLockWallet.LockStatus.Claimed);
    }

    function test_claimTo_zeroRecipient_reverts() public {
        uint256 lockId = _createMaturedLock(beneficiary);

        vm.prank(beneficiary);
        vm.expectRevert(TimeLockWallet.ZeroAddress.selector);
        timeLock.claimTo(lockId, address(0));
    }

    function test_claimTo_notBeneficiary_reverts() public {
        uint256 lockId = _createMaturedLock(beneficiary);

        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(TimeLockWallet.NotBeneficiary.selector, stranger));
        timeLock.claimTo(lockId, stranger);
    }

    // =========================================================================
    // Reclaim
    // =========================================================================

    /// @dev Boundary pattern: unlockTime + GRACE_PERIOD - 1 reverts, unlockTime + GRACE_PERIOD refunds the full amount.
    function test_reclaimLock_gracePeriodBoundary() public {
        (uint256 lockId, uint64 unlockTime) = _createLock(beneficiary);
        uint256 reclaimableAt = unlockTime + timeLock.GRACE_PERIOD();
        uint256 balanceBefore = depositor.balance;

        vm.warp(reclaimableAt - 1);
        vm.prank(depositor);
        vm.expectRevert(
            abi.encodeWithSelector(TimeLockWallet.FundsNotAvailableToReclaim.selector, reclaimableAt - 1, reclaimableAt)
        );
        timeLock.reclaimLock(lockId);

        vm.warp(reclaimableAt);
        vm.prank(depositor);
        timeLock.reclaimLock(lockId);

        assertEq(depositor.balance, balanceBefore + LOCK_AMOUNT, "full amount, no fee");
        assertEq(timeLock.accruedFees(), 0);
        _assertStatus(lockId, TimeLockWallet.LockStatus.Reclaimed);
    }

    function test_reclaimLock_notDepositor_reverts() public {
        (uint256 lockId, uint64 unlockTime) = _createLock(beneficiary);
        vm.warp(unlockTime + timeLock.GRACE_PERIOD());

        vm.prank(beneficiary);
        vm.expectRevert(abi.encodeWithSelector(TimeLockWallet.NotDepositor.selector, beneficiary));
        timeLock.reclaimLock(lockId);
    }

    function test_reclaimLock_afterClaim_reverts() public {
        (uint256 lockId, uint64 unlockTime) = _createLock(beneficiary);
        vm.warp(unlockTime + timeLock.GRACE_PERIOD());

        vm.prank(beneficiary);
        timeLock.claimLock(lockId);

        vm.prank(depositor);
        vm.expectRevert(
            abi.encodeWithSelector(TimeLockWallet.LockNotOpen.selector, lockId, TimeLockWallet.LockStatus.Claimed)
        );
        timeLock.reclaimLock(lockId);
    }

    // =========================================================================
    // Batch claim
    // =========================================================================

    function test_claimBatch_emptyList_reverts() public {
        uint256[] memory lockIds = new uint256[](0);

        vm.prank(beneficiary);
        vm.expectRevert(TimeLockWallet.EmptyBatch.selector);
        timeLock.claimBatch(lockIds);
    }

    function test_claimBatch_overCap_reverts() public {
        uint256 count = timeLock.MAX_BATCH() + 1;
        uint256[] memory lockIds = new uint256[](count);

        vm.prank(beneficiary);
        vm.expectRevert(abi.encodeWithSelector(TimeLockWallet.BatchTooLarge.selector, count, timeLock.MAX_BATCH()));
        timeLock.claimBatch(lockIds);
    }

    function test_claimBatch_duplicateIds_reverts() public {
        uint256 lockId = _createMaturedLock(beneficiary);
        uint256[] memory lockIds = new uint256[](2);
        lockIds[0] = lockId;
        lockIds[1] = lockId;

        vm.prank(beneficiary);
        vm.expectRevert(
            abi.encodeWithSelector(TimeLockWallet.LockNotOpen.selector, lockId, TimeLockWallet.LockStatus.Claimed)
        );
        timeLock.claimBatch(lockIds);
    }

    /// @dev One ineligible ID (someone else's lock) reverts the whole batch, so the valid lock stays Open too.
    function test_claimBatch_oneForeignLock_revertsWholeBatch() public {
        uint256[] memory lockIds = new uint256[](2);
        lockIds[0] = _createMaturedLock(beneficiary);
        lockIds[1] = lootLockId;

        vm.prank(beneficiary);
        vm.expectRevert(abi.encodeWithSelector(TimeLockWallet.NotBeneficiary.selector, beneficiary));
        timeLock.claimBatch(lockIds);

        _assertStatus(lockIds[0], TimeLockWallet.LockStatus.Open);
    }

    function test_claimBatchTo_paysRecipientNotCaller() public {
        uint256[] memory lockIds = new uint256[](2);
        lockIds[0] = _createMaturedLock(beneficiary);
        lockIds[1] = _createMaturedLock(beneficiary);

        vm.prank(beneficiary);
        timeLock.claimBatchTo(lockIds, recipient);

        assertEq(recipient.balance, 2 * (LOCK_AMOUNT - feePerLock));
        assertEq(beneficiary.balance, 0);
        assertEq(timeLock.accruedFees(), 2 * feePerLock);
        _assertStatus(lockIds[0], TimeLockWallet.LockStatus.Claimed);
        _assertStatus(lockIds[1], TimeLockWallet.LockStatus.Claimed);
    }

    function test_claimBatchTo_zeroRecipient_reverts() public {
        uint256[] memory lockIds = new uint256[](1);
        lockIds[0] = _createMaturedLock(beneficiary);

        vm.prank(beneficiary);
        vm.expectRevert(TimeLockWallet.ZeroAddress.selector);
        timeLock.claimBatchTo(lockIds, address(0));
    }

    // =========================================================================
    // Fees
    // =========================================================================

    function test_withdrawFees_owner_paysAndDeducts() public {
        uint256 fees = _accrueOneFee();

        vm.prank(owner);
        timeLock.withdrawFees(recipient, fees);

        assertEq(recipient.balance, fees);
        assertEq(timeLock.accruedFees(), 0);
        _assertLootUntouched();
    }

    function test_withdrawFees_notOwner_reverts() public {
        uint256 fees = _accrueOneFee();

        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, stranger));
        timeLock.withdrawFees(stranger, fees);
    }

    /// @dev The wallet holds 10 ETH of loot, but the owner may only take accrued fees.
    function test_withdrawFees_moreThanAccrued_reverts() public {
        uint256 fees = _accrueOneFee();

        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(TimeLockWallet.InsufficientFees.selector, fees, fees + 1));
        timeLock.withdrawFees(owner, fees + 1);
    }

    function test_withdrawFees_zeroAmountOrZeroTo_reverts() public {
        _accrueOneFee();

        vm.startPrank(owner);
        vm.expectRevert(TimeLockWallet.ZeroAmount.selector);
        timeLock.withdrawFees(owner, 0);
        vm.expectRevert(TimeLockWallet.ZeroAddress.selector);
        timeLock.withdrawFees(address(0), 1);
        vm.stopPrank();
    }

    // =========================================================================
    // Pause
    // =========================================================================

    function test_pause_blocksAllValuePaths() public {
        uint256 lockId = _createMaturedLock(beneficiary);
        uint256[] memory lockIds = new uint256[](1);
        lockIds[0] = lockId;
        // Computed up front: MIN_DELAY() is an external call and would consume vm.prank / vm.expectRevert
        uint64 unlockTime = uint64(block.timestamp + timeLock.MIN_DELAY());

        vm.prank(owner);
        timeLock.pause();

        vm.prank(depositor);
        vm.expectRevert(Pausable.EnforcedPause.selector);
        timeLock.createLock{value: LOCK_AMOUNT}(beneficiary, unlockTime);

        vm.startPrank(beneficiary);
        vm.expectRevert(Pausable.EnforcedPause.selector);
        timeLock.claimLock(lockId);
        vm.expectRevert(Pausable.EnforcedPause.selector);
        timeLock.claimTo(lockId, recipient);
        vm.expectRevert(Pausable.EnforcedPause.selector);
        timeLock.claimBatch(lockIds);
        vm.expectRevert(Pausable.EnforcedPause.selector);
        timeLock.claimBatchTo(lockIds, recipient);
        vm.stopPrank();

        vm.prank(depositor);
        vm.expectRevert(Pausable.EnforcedPause.selector);
        timeLock.reclaimLock(lockId);

        vm.prank(owner);
        vm.expectRevert(Pausable.EnforcedPause.selector);
        timeLock.withdrawFees(owner, 1);
    }

    function test_unpause_restoresClaims() public {
        uint256 lockId = _createMaturedLock(beneficiary);

        vm.startPrank(owner);
        timeLock.pause();
        timeLock.unpause();
        vm.stopPrank();

        vm.prank(beneficiary);
        timeLock.claimLock(lockId);
        _assertStatus(lockId, TimeLockWallet.LockStatus.Claimed);
    }

    function test_pauseAndUnpause_notOwner_reverts() public {
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, stranger));
        timeLock.pause();

        vm.prank(owner);
        timeLock.pause();

        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, stranger));
        timeLock.unpause();
    }

    // =========================================================================
    // Fuzz
    // =========================================================================

    /// @dev For any amount: payout + fee == amount, the fee follows FEE_BPS, and the wallet holds exactly loot + fees.
    function testFuzz_claimLock_anyAmount_accountingHolds(uint256 amount) public {
        amount = bound(amount, 1, 1_000_000 ether);
        vm.deal(depositor, amount);

        uint64 unlockTime = uint64(block.timestamp + timeLock.MIN_DELAY());
        vm.prank(depositor);
        uint256 lockId = timeLock.createLock{value: amount}(beneficiary, unlockTime);
        vm.warp(unlockTime);

        vm.prank(beneficiary);
        timeLock.claimLock(lockId);

        uint256 expectedFee = (amount * timeLock.FEE_BPS()) / timeLock.BPS_DENOMINATOR();
        assertEq(timeLock.accruedFees(), expectedFee);
        assertEq(beneficiary.balance, amount - expectedFee);
        assertEq(address(timeLock).balance, LOOT_AMOUNT + timeLock.accruedFees());
    }

    /// @dev For any batch size up to MAX_BATCH, one transfer pays the sum and fees are accrued once.
    function testFuzz_claimBatch_anyCount_accountingHolds(uint256 count) public {
        count = bound(count, 1, timeLock.MAX_BATCH());

        uint256[] memory lockIds = new uint256[](count);
        for (uint256 i = 0; i < count; ++i) {
            lockIds[i] = _createMaturedLock(beneficiary);
        }

        vm.prank(beneficiary);
        timeLock.claimBatch(lockIds);

        assertEq(timeLock.accruedFees(), count * feePerLock);
        assertEq(beneficiary.balance, count * (LOCK_AMOUNT - feePerLock));
        assertEq(address(timeLock).balance, LOOT_AMOUNT + timeLock.accruedFees());
    }

    /// @dev Nobody except the beneficiary can claim, for any caller address.
    function testFuzz_claimLock_anyNonBeneficiary_reverts(address caller) public {
        vm.assume(caller != beneficiary);
        uint256 lockId = _createMaturedLock(beneficiary);

        vm.prank(caller);
        vm.expectRevert(abi.encodeWithSelector(TimeLockWallet.NotBeneficiary.selector, caller));
        timeLock.claimLock(lockId);
    }

    /// @dev Any unlock time earlier than now + MIN_DELAY is rejected.
    function testFuzz_createLock_tooEarly_reverts(uint256 delay) public {
        delay = bound(delay, 0, timeLock.MIN_DELAY() - 1);
        uint64 unlockTime = uint64(block.timestamp + delay);
        uint256 earliestAllowed = block.timestamp + timeLock.MIN_DELAY();

        vm.prank(depositor);
        vm.expectRevert(abi.encodeWithSelector(TimeLockWallet.UnlockTimeTooEarly.selector, unlockTime, earliestAllowed));
        timeLock.createLock{value: LOCK_AMOUNT}(beneficiary, unlockTime);
    }

    // =========================================================================
    // Helpers
    // =========================================================================

    /// @dev Creates a 1 ETH lock from the depositor without moving time.
    function _createLock(address lockBeneficiary) internal returns (uint256 lockId, uint64 unlockTime) {
        unlockTime = uint64(block.timestamp + timeLock.MIN_DELAY());

        vm.prank(depositor);
        lockId = timeLock.createLock{value: LOCK_AMOUNT}(lockBeneficiary, unlockTime);
    }

    /// @dev Creates a 1 ETH lock and warps to its unlock time.
    function _createMaturedLock(address lockBeneficiary) internal returns (uint256 lockId) {
        uint64 unlockTime;
        (lockId, unlockTime) = _createLock(lockBeneficiary);
        vm.warp(unlockTime);
    }

    /// @dev Runs one normal claim so the wallet has accrued fees to withdraw.
    function _accrueOneFee() internal returns (uint256 fees) {
        uint256 lockId = _createMaturedLock(beneficiary);
        vm.prank(beneficiary);
        timeLock.claimLock(lockId);
        fees = timeLock.accruedFees();
    }

    /// @dev The re-entry was attempted, failed, and failed because of the guard. Not because of CEI (LockNotOpen /
    ///      InsufficientFees) and not because the wallet was empty.
    function _assertGuardBlockedReentry() internal view {
        assertTrue(probe.reentered(), "receive() never ran");
        assertFalse(probe.reentrySucceeded(), "re-entry succeeded");
        assertEq(probe.reentryError(), ReentrancyGuard.ReentrancyGuardReentrantCall.selector, "not the guard");
    }

    function _assertLootUntouched() internal view {
        TimeLockWallet.Lock memory loot = timeLock.getLock(lootLockId);
        assertEq(uint256(loot.status), uint256(TimeLockWallet.LockStatus.Open), "loot lock touched");
        assertEq(loot.amount, LOOT_AMOUNT);
        assertGe(address(timeLock).balance, LOOT_AMOUNT, "loot ETH gone");
    }

    function _assertStatus(uint256 lockId, TimeLockWallet.LockStatus expected) internal view {
        assertEq(uint256(timeLock.getLock(lockId).status), uint256(expected));
    }
}