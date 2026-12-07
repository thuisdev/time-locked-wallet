# Time-Locked Wallet – Reentrancy-Safe ETH Vesting

A time-locked ETH wallet. Anyone can lock ETH for a beneficiary until a future unlock time. The
beneficiary claims after unlock (to themselves or to a chosen recipient, one lock or up to 32 at once),
a depositor can reclaim an unclaimed lock after a grace period, and a 0.5% protocol fee is accrued on
claims and withdrawn separately by the owner.

**Highlights**

- Every ETH-moving path is protected twice: checks-effects-interactions **and** `nonReentrant`
- Reentrancy tests that prove the **guard** blocks the attack, not just "something reverted", verified with mutation testing
- Batch claim of up to 32 locks with a single ETH transfer, to the caller or to any recipient
- Paginated lock lookup, so spammed beneficiaries can still load their locks
- Storage packing: the `Lock` struct uses 3 slots instead of 5
- Internal fee accounting instead of `address(this).balance`, so force-sent ETH can't break it
- 37 Foundry tests (4 fuzz tests, 256 runs each), ~96% line coverage, 100% function coverage

**Stack:** Solidity 0.8.27 · Foundry · OpenZeppelin v5 (`Ownable2Step`, `ReentrancyGuard`, `Pausable`, `SafeCast`)

> Built as part of Metana's Full Stack Web3 Bootcamp.

```bash
forge install                       # fetch OpenZeppelin + forge-std (lib/ is not committed)
forge build
forge test                          # 37 tests, 4 fuzz tests
forge test -vvvv --mt reentry       # watch the guard block every re-entry in the traces
forge coverage
```

---

## How it works

```mermaid
stateDiagram-v2
    [*] --> Open: createLock (depositor sends ETH)
    Open --> Claimed: claimLock / claimTo / claimBatch / claimBatchTo<br/>beneficiary, after unlockTime<br/>0.5% fee accrued
    Open --> Reclaimed: reclaimLock<br/>depositor, after unlockTime + grace period<br/>full refund, no fee
    Claimed --> [*]
    Reclaimed --> [*]
```

A lock can only ever be in one of three states. After the grace period both sides may act;
whoever comes first wins, and the status check guarantees exactly one payout.

| Function | Who | What |
|---|---|---|
| `createLock(beneficiary, unlockTime)` | anyone | Locks `msg.value` until `unlockTime` (at least 1 day ahead) |
| `claimLock(id)` / `claimTo(id, recipient)` | beneficiary | Pays one matured lock minus the fee |
| `claimBatch(ids)` / `claimBatchTo(ids, recipient)` | beneficiary | Claims up to 32 locks with one transfer |
| `reclaimLock(id)` | depositor | Full refund after `unlockTime + GRACE_PERIOD` |
| `withdrawFees(to, amount)` | owner | Withdraws accrued fees, never more than `accruedFees` |
| `pause()` / `unpause()` | owner | Blocks / restores every value-moving function |
| `getLock`, `getBeneficiaryLockIds`, `getBeneficiaryLockIdsPage` | anyone | Read a lock, or a beneficiary's lock IDs (full or paginated) |

| Parameter | Value | Why |
|---|---|---|
| `MIN_DELAY` | 1 day | Long enough to be a real lock, short enough to test easily |
| `GRACE_PERIOD` | 30 days | Gives the beneficiary a fair window before the depositor can take the funds back |
| `MAX_BATCH` | 32 | Keeps a batch claim far below the block gas limit |
| `FEE_BPS` | 50 (0.5%) | Small protocol fee, calculated in basis points |

---

## Security Design

**Checks-effects-interactions everywhere.** Every ETH-moving function is written in the same three
blocks: validate, update storage, then make exactly one external call. In the batch claim, all locks
are marked `Claimed` and `accruedFees` is updated before the single transfer at the end.

**Reentrancy guard as a second layer.** Even if a CEI mistake slipped in, `nonReentrant` blocks the
re-entry. The tests assert the guard's own error, so removing it makes them fail.

**Internal workers, guarded entry points.** `claimLock` / `claimTo` call the internal `_claim`, and
`claimBatch` / `claimBatchTo` call the internal `_claimBatch`. The modifiers sit on the external
functions and the workers have no external door, so pause and reentrancy protection can't be bypassed.
The recipient only changes where the money goes: the beneficiary check always uses `msg.sender`.

**Internal accounting.** ETH can be forced into a contract (e.g. via `selfdestruct`) even with a
reverting `receive()`. `accruedFees` is tracked in its own variable and is the only source of truth
for the fee withdrawal.

**Invalid states are unrepresentable.** A `LockStatus` enum (`Open`, `Claimed`, `Reclaimed`) instead
of two bools. Two bools would allow "claimed AND reclaimed".

**Plain ETH and unknown calls are rejected.** `receive()` and `fallback()` both revert, so ETH can only
enter through `createLock`.

**Design decisions I made on purpose:**
- `Ownable2Step` instead of `AccessControl`. There is exactly one admin role; two permission systems would mean two "bosses" and a bigger attack surface. `AccessControl` would make sense with separate roles (e.g. a pauser and a treasury multisig).
- `claimBatchTo` mirrors `claimTo`, so single and batch claims have the same API.
- An empty batch reverts with `EmptyBatch`. Otherwise it would send a 0 ETH transfer, which is almost certainly a frontend bug.
- `getBeneficiaryLockIds` returns an empty array for unknown addresses instead of reverting. "No locks yet" is a valid answer, not an error.
- **Paginated lookup.** Anyone can create 1-wei locks for any beneficiary and the list only grows, so the full view could eventually exceed an RPC gas cap. `getBeneficiaryLockIdsPage(beneficiary, offset, limit)` returns a bounded slice plus the total count. On-chain claims are not affected, because they take IDs directly. A separate name instead of an overload keeps it easy to call from viem/ethers.
- **The grace period keeps running while paused.** After a long pause a lock can become reclaimable before the beneficiary had a chance to claim, and both race at `unpause()`. An accepted trade-off to keep the timing rules simple; documented in the NatSpec of `reclaimLock`.

---

## Gas & Storage

**Storage packing.** The `Lock` struct uses 3 slots instead of 5:
`address` | `address` | `uint128 amount` + `uint64 unlockTime` + `LockStatus`. `uint128` is still far
more than all ETH that exists. `SafeCast.toUint128` makes an oversized `msg.value` revert instead of
being silently truncated. (With `uint96` it would fit in 2 slots; I kept `uint128` for readability.)

**Fees in basis points.** 0.5% is `amount * 50 / 10_000`. Multiplying first matters: `50 / 10_000`
alone is `0`. Division rounds down, so amounts under 200 wei pay no fee and rounding always favours
the user.

**Bounded loops.** The batch caps at 32 IDs and does constant work per ID, with `unchecked { ++i; }`
because the counter can never overflow.

---

## Tests

37 Foundry tests: every function has its happy path, its revert conditions and, where time matters,
both boundaries.

**Reentrancy, proven by the guard itself.** A `ReentrancyProbe` contract plays every role that
receives ETH and re-enters the paying function once from its `receive()`:

- It re-enters with a **low-level call**, which returns `(ok, returnData)` instead of reverting. The
  outer payout succeeds, and the probe records whether the re-entry worked, the exact error selector,
  and how much ETH it received.
- A 10 ETH lock of an unrelated user sits in the wallet in every test, so a double payout would
  actually be possible.
- Each test asserts the error is exactly `ReentrancyGuardReentrantCall` (not `LockNotOpen` from CEI),
  that the probe received exactly one payout, and that the unrelated lock is untouched.

| Test | Probe plays | Path |
|---|---|---|
| `test_claimLock_reentry_blockedByGuard` | beneficiary | single claim |
| `test_claimBatch_reentry_blockedByGuard` | beneficiary of 2 locks | batch claim |
| `test_reclaimLock_reentry_blockedByGuard` | depositor | reclaim |
| `test_withdrawFees_reentry_blockedByGuard` | owner (via `transferOwnership` + `acceptOwnership`) | fee withdrawal |

**Mutation testing.** I broke the contract on purpose to check the tests: removing `nonReentrant` from
any of the four paths, or removing it **and** breaking CEI, makes the matching test fail (8/8 mutants
caught).

**Time boundaries.** `vm.warp(t - 1)` must revert and `vm.warp(t)` must succeed, for both `unlockTime`
(claim) and `unlockTime + GRACE_PERIOD` (reclaim).

**Rules and access control.**
- Pause blocks all six value paths; `unpause` restores them; both are owner-only.
- `claimTo` / `claimBatchTo` pay the recipient, not the caller, and reject the zero address.
- Empty, oversized (33 IDs), duplicate (`[id, id]`) and foreign-lock batches all revert as a whole.
- The owner can't withdraw more than `accruedFees`, even while the wallet holds 10 ETH of other users' funds.
- Plain ETH and unknown calldata are rejected; unknown lock IDs revert; the paginated view clamps a huge `limit` and returns an empty page past the end.

**Fuzz tests (256 runs each).**
- `testFuzz_claimLock_anyAmount_accountingHolds`: for any amount from 1 wei to 1M ETH, payout + fee = amount, the fee matches `FEE_BPS`, and the wallet holds exactly the other users' locks plus `accruedFees`. This also covers the rounding edge case.
- `testFuzz_claimBatch_anyCount_accountingHolds`: for any batch size from 1 to 32, one transfer pays the correct sum.
- `testFuzz_claimLock_anyNonBeneficiary_reverts`: no address except the beneficiary can claim.
- `testFuzz_createLock_tooEarly_reverts`: every unlock time below `now + MIN_DELAY` is rejected.

**Not covered yet:** the `TransferFailed` branches (they need a recipient that rejects ETH), event
assertions with `vm.expectEmit`, and stateful invariant tests with a handler.

---

## Problems & Solutions

**1. Every new lock overwrote the previous one.** I wrote `nextLockId = id++`. Post-increment returns
the *old* value, so `nextLockId` stayed at 1 forever and every lock got ID 1. The first depositor's
ETH would have been lost. Fix: `nextLockId = lockId + 1`.

**2. I compared a point in time with a duration.** My first check was `unlockTime <= MIN_DELAY`,
which compares a timestamp (~1.7 billion) with 86,400 seconds, so it never triggered. The correct
check is `unlockTime < block.timestamp + MIN_DELAY`. I also fixed an off-by-one: "at least" means
exactly `now + MIN_DELAY` must be allowed (`<`, not `<=`). Renaming the variable to `earliestAllowed`
made the difference between time point and duration impossible to miss.

**3. My maturity check was the wrong way round.** `if (block.timestamp > lock.unlockTime) revert`
would have allowed claims before unlock and blocked them forever after. Fix: revert when
`block.timestamp < unlockTime`.

**4. A `memory` copy would have allowed infinite claims.** Setting the status on a `Lock memory`
changes nothing in the mapping, so the same lock could be claimed again and again. The internal
helpers `_getOpenLock` and `_getClaimableLock` return a `Lock storage` pointer.

**5. Foundry: `vm.prank` and `vm.expectRevert` apply to the next external call, any call.**
`createLock(beneficiary, uint64(block.timestamp + timeLock.MIN_DELAY()))` makes `MIN_DELAY()` the
next call, so it consumed the cheatcode and my pause test failed with "next call did not revert as
expected". Fix: compute the unlock time in a variable before `vm.prank` / `vm.expectRevert`.

**6. My first reentrancy tests passed, but proved nothing.** The first attacker re-entered with a
normal call. The guard reverted it inside the attacker's `receive()`, the wallet's low-level call only
saw `success = false`, and every test received `TransferFailed`:

```
ReentrantAttacker::attackClaim(1)
 └─ TimeLockWallet::claimLock(1)
     ├─ emit FundsClaimed(...)                     ← effects already done (CEI)
     ├─ ReentrantAttacker::receive{value: 0.995 ETH}
     │   └─ TimeLockWallet::claimLock(1)
     │       └─ ← [Revert] ReentrancyGuardReentrantCall()
     └─ ← [Revert] TransferFailed()
```

The trace looked convincing, but the *test* only saw `TransferFailed`, and that result is the same
whether the guard blocked the re-entry, CEI blocked it, or the wallet simply had no ETH for a second
payout. On top of that, the wallet only held the attacker's own lock, so even a fully vulnerable
contract couldn't pay twice. Removing `nonReentrant` still passed the suite.

Fix: the non-reverting `ReentrancyProbe` described above, plus an unrelated 10 ETH lock in every test,
plus asserting the guard's exact error selector and exactly one payout. Now every mutant fails.

---

## What I Learned

- **A test that cannot fail proves nothing.** "It reverted" is not evidence. Assert the exact reason and the end state, and break the code on purpose to see whether the test notices.
- **CEI is a habit, not a rule you check at the end.** Writing every function in the same three blocks keeps the order obvious in review.
- **`storage` vs `memory` is a security question**, not just a gas question.
- **Reuse checks with internal functions, not modifiers.** The batch claim runs the same checks for every ID inside a loop, and a modifier only runs once at function entry. So the checks live in a helper chain: `_claim` / `_claimBatch` → `_getClaimableLock` (beneficiary, matured) → `_getOpenLock` (exists, open). Every check exists exactly once.
- **Solidity traps that don't exist in JavaScript:** `msg.value < 0` is always false (`uint`), structs are built with `Lock({...})` not `new`, re-declaring a named return variable shadows it and returns an empty struct, a variable declared inside a `for` loop is reset each iteration, and an `external` function can't be called internally.