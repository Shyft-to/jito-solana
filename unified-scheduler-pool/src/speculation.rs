//! Shadow (speculative) replay, enabled with `AGAVE_SHADOW_REPLAY=1`.
//!
//! Transactions that are blocked on arrival (buffered behind a conflicting
//! one) are also executed early on a few speculation threads per scheduler
//! ([`Speculator`]; `AGAVE_SHADOW_REPLAY_THREADS`, default
//! [`DEFAULT_SPECULATION_THREADS`]), against the bank being replayed. They
//! take requests from one shared queue, each request exactly once. The early
//! result is never committed: when a handler later executes the transaction
//! for real, it checks whether any account the transaction locks changed in
//! between ([`AccountVersions`]), commits as usual, and hands both results to
//! the speculation threads, which compare them and count
//! `agave_shadow_replay_total{event}`.
//!
//! Safety properties (shadow mode must not be able to crash the node or touch
//! the wrong bank):
//! - Programs are never loaded by an early execution (see
//!   `Bank::speculatively_load_and_execute_transactions`).
//! - A block can't finish while early executions are in flight: before a
//!   session ends, the scheduler thread drains the requests still queued and
//!   waits until every other request it handed off this session was
//!   acknowledged ([`SchedulerSpeculation::wait_for_outstanding`]). A
//!   speculation thread drops each request (and its bank reference) before
//!   acknowledging it, even if the early execution panics ([`AckOnDrop`]).
//! - Early executions only run on the bank being replayed: each request
//!   carries that session's bank, cannot outlive the session (above), and takes
//!   the bank's execution gate (refused once the bank is being retired).
//!
//! Commit mode (`AGAVE_SHADOW_REPLAY_COMMIT=1`, off by default): early
//! executions record what replay records, and a handler commits an early
//! result instead of executing its transaction when [`commit_decision`] proves
//! the real execution would have exactly the same inputs; the bank re-checks
//! age, status cache and nonce at commit
//! (`Bank::commit_speculatively_executed_transactions`). This changes what is
//! committed, so any hole in that proof would change the bank hash. The proof
//! also covers the program data of every LoaderV3 program among the account
//! keys, which the SVM loads implicitly and which may be outside the lock set:
//! by its program's version, plus its contents for a commit by value (see
//! [`commit_decision`]). A commit by value re-reads only the inputs not
//! proven unchanged by version ([`by_value_inputs`]), which relies on
//! `version_bump_set` being complete per account, as the prefetch does.
//!
//! Prefetch (replay pipeline, `AGAVE_REPLAY_PIPELINE=1`): when an early result
//! is not committed, the real execution takes from it the accounts proven
//! unchanged by version ([`prefetch_set`]) instead of loading them from
//! accounts-db (`install_prefetched_accounts`). The proof is the same as for a
//! commit by version, per account. Those accounts then look the same to both
//! executions by construction, so the input comparison below is biased for
//! them unless the prefetch is verified (`AGAVE_REPLAY_PIPELINE_VERIFY=1`).
//!
//! Preload reuse (`AGAVE_REPLAY_PRELOAD_REUSE=1`, with preload): the early
//! execution takes, from the task's own preload, the account keys (no programs)
//! whose version is unchanged since the versions the result carries were read,
//! BEFORE the preload's loads, instead of loading them again. The result keeps
//! those versions, so a commit by version still proves that no commit touched
//! these accounts after their values were loaded, and a commit by value re-reads
//! the bank. Its captured `inputs` hold the preloaded values for those keys,
//! which the real execution's prefetch can then take by the same rule. An early
//! execution holds no locks, so in verify mode a commit can show as
//! `preload_reuse_mismatch` without any error: one whose write lands after the
//! preload's loads and whose version bump lands after the re-check, or one
//! landing between the re-check and a load.
//!
//! Versions: every commit bumps the versions of the accounts it may have changed
//! (`version_bump_set`) BEFORE the handler reports the task finished, with
//! `Release`; an early execution reads the versions of all accounts its
//! transaction locks with `Acquire` BEFORE loading anything. So if those
//! versions are unchanged when the real execution starts, no commit changed any
//! of those accounts between the early execution's loads and the real one.
//!
//! Metrics only: for every task dispatched as blocked, where its early execution
//! stood when its real execution started is counted once
//! (`agave_shadow_replay_blocked_outcome_total`, see [`BlockedOutcome`]), and
//! each request's wait in the speculation queue is observed
//! (`agave_shadow_replay_queue_wait_us`), and where each early execution's time
//! goes (`agave_shadow_replay_part_duration_us`, see [`PartsSample`]). None of
//! them changes what is executed or committed.

use {
    crate::{CheckPoint, sleepless_testing},
    crossbeam_channel::{Receiver, Sender, TryRecvError},
    log::warn,
    solana_metrics::pipeline_metrics::{
        REPLAY_PREFETCH_ACCOUNTS_TOTAL, SHADOW_REPLAY_BLOCKED_OUTCOME_CHILDREN,
        SHADOW_REPLAY_BLOCKED_OUTCOMES, SHADOW_REPLAY_COMPARE_DROPPED, SHADOW_REPLAY_DURATION_US,
        SHADOW_REPLAY_PART_DURATION_CHILDREN, SHADOW_REPLAY_PARTS, SHADOW_REPLAY_QUEUE_FULL,
        SHADOW_REPLAY_QUEUE_WAIT_US, SHADOW_REPLAY_READY_LEAD_US,
        SHADOW_REPLAY_SESSION_END_WAIT_US, SHADOW_REPLAY_TOTAL,
    },
    solana_pubkey::Pubkey,
    solana_runtime::{
        bank::{Bank, BankId, LoadAndExecuteTransactionsOutput},
        transaction_execution::{
            LoadedInputs, PrefetchCounts, PrefetchedAccounts, TransactionEffects,
            enable_committed_effects_capture, install_prefetched_accounts,
            is_speculation_candidate, loaded_inputs_unchanged, preload_account_keys,
            program_inputs, set_committed_effects_wanted, start_loaded_inputs_capture,
            take_committed_effects, take_loaded_inputs, transaction_effects,
            upgradeable_program_data,
        },
    },
    solana_runtime_transaction::transaction_with_meta::TransactionWithMeta,
    solana_svm::transaction_processor::ExecutionRecordingConfig,
    solana_svm_timings::{ExecuteTimingType, ExecuteTimings},
    solana_transaction_error::TransactionError,
    solana_unified_scheduler_logic::{OrderedTaskId, Task},
    std::{
        collections::{HashMap, HashSet},
        fmt, mem,
        sync::{
            Arc, LazyLock, Mutex, MutexGuard, PoisonError, Weak,
            atomic::{AtomicBool, AtomicU64, Ordering},
        },
        thread::sleep,
        time::{Duration, Instant},
    },
};

/// Environment variable enabling shadow replay (value `1`), read when the
/// scheduler pool is created.
pub(crate) const SHADOW_REPLAY_ENV: &str = "AGAVE_SHADOW_REPLAY";

/// Whether `AGAVE_SHADOW_REPLAY=1` is set.
#[cfg_attr(test, allow(dead_code))]
pub(crate) fn shadow_replay_requested_by_env() -> bool {
    std::env::var(SHADOW_REPLAY_ENV).is_ok_and(|value| value == "1")
}

/// Speculation threads per scheduler; see [`speculation_threads`].
pub(crate) const SHADOW_REPLAY_THREADS_ENV: &str = "AGAVE_SHADOW_REPLAY_THREADS";
pub(crate) const DEFAULT_SPECULATION_THREADS: usize = 4;
pub(crate) const MAX_SPECULATION_THREADS: usize = 16;

/// Speculation threads per scheduler for an `AGAVE_SHADOW_REPLAY_THREADS`
/// value: a number clamped to `1..=MAX_SPECULATION_THREADS` (so `0` means 1;
/// shadow replay is turned off with `AGAVE_SHADOW_REPLAY` instead), or
/// [`DEFAULT_SPECULATION_THREADS`] if unset or not a number.
pub(crate) fn speculation_threads(value: Option<&str>) -> usize {
    value
        .and_then(|value| value.trim().parse::<usize>().ok())
        .map_or(DEFAULT_SPECULATION_THREADS, |threads| {
            threads.clamp(1, MAX_SPECULATION_THREADS)
        })
}

/// [`speculation_threads`] for the environment.
#[cfg_attr(test, allow(dead_code))]
pub(crate) fn speculation_threads_from_env() -> usize {
    speculation_threads(std::env::var(SHADOW_REPLAY_THREADS_ENV).ok().as_deref())
}

/// Upper bound of an idle speculation thread's sleep, in microseconds; see
/// [`max_idle_sleep`].
pub(crate) const SHADOW_REPLAY_MAX_IDLE_SLEEP_ENV: &str = "AGAVE_SHADOW_REPLAY_MAX_IDLE_SLEEP_US";
pub(crate) const DEFAULT_MAX_IDLE_SLEEP: Duration = Duration::from_micros(100);
const MAX_IDLE_SLEEP_LIMIT: Duration = Duration::from_millis(1);

/// The idle-sleep cap for an `AGAVE_SHADOW_REPLAY_MAX_IDLE_SLEEP_US` value: a
/// number of microseconds clamped to `MIN_IDLE_SLEEP..=MAX_IDLE_SLEEP_LIMIT`
/// (50 to 1000), or [`DEFAULT_MAX_IDLE_SLEEP`] if unset or not a number. A
/// shorter cap makes an idle thread notice new requests sooner (fewer
/// `too_late`) at the cost of more wakeups.
pub(crate) fn max_idle_sleep(value: Option<&str>) -> Duration {
    value
        .and_then(|value| value.trim().parse::<u64>().ok())
        .map_or(DEFAULT_MAX_IDLE_SLEEP, |micros| {
            Duration::from_micros(micros).clamp(MIN_IDLE_SLEEP, MAX_IDLE_SLEEP_LIMIT)
        })
}

/// [`max_idle_sleep`] for the environment.
#[cfg_attr(test, allow(dead_code))]
pub(crate) fn max_idle_sleep_from_env() -> Duration {
    max_idle_sleep(
        std::env::var(SHADOW_REPLAY_MAX_IDLE_SLEEP_ENV)
            .ok()
            .as_deref(),
    )
}

/// Environment variable enabling commit mode (value `1`; only together with
/// `AGAVE_SHADOW_REPLAY=1`): an early result proven to have the inputs the
/// real execution would have is committed instead of executing again. See
/// [`commit_decision`].
pub(crate) const SHADOW_REPLAY_COMMIT_ENV: &str = "AGAVE_SHADOW_REPLAY_COMMIT";

/// Whether `value` (of `AGAVE_SHADOW_REPLAY_COMMIT`) enables commit mode.
pub(crate) fn commit_requested(value: Option<&str>) -> bool {
    value == Some("1")
}

/// [`commit_requested`] for the environment.
#[cfg_attr(test, allow(dead_code))]
pub(crate) fn commit_requested_by_env() -> bool {
    commit_requested(std::env::var(SHADOW_REPLAY_COMMIT_ENV).ok().as_deref())
}

/// The highest compute-unit limit of a transaction executed early; see
/// [`max_compute_unit_limit`].
pub(crate) const SHADOW_REPLAY_MAX_CU_LIMIT_ENV: &str = "AGAVE_SHADOW_REPLAY_MAX_CU_LIMIT";
/// The protocol's per-transaction compute-unit maximum (a transaction's limit
/// is already capped at it): a cap at this value means no cap.
pub(crate) const MAX_SPECULATIVE_COMPUTE_UNIT_LIMIT_CEILING: u32 = 1_400_000;

/// The early-execution compute-unit cap for an `AGAVE_SHADOW_REPLAY_MAX_CU_LIMIT`
/// value: a whole number clamped to `1..=MAX_SPECULATIVE_COMPUTE_UNIT_LIMIT_CEILING`
/// (so any larger number means no cap), or [`MAX_SPECULATIVE_COMPUTE_UNIT_LIMIT`]
/// if unset or not a number (negative, or beyond `u64`). It only changes which
/// blocked transactions are executed early; whether an early result may be
/// committed is still decided by [`commit_decision`].
pub(crate) fn max_compute_unit_limit(value: Option<&str>) -> u32 {
    value
        .and_then(|value| value.trim().parse::<u64>().ok())
        .map_or(MAX_SPECULATIVE_COMPUTE_UNIT_LIMIT, |limit| {
            let limit = limit.clamp(1, u64::from(MAX_SPECULATIVE_COMPUTE_UNIT_LIMIT_CEILING));
            u32::try_from(limit).unwrap_or(MAX_SPECULATIVE_COMPUTE_UNIT_LIMIT_CEILING)
        })
}

/// [`max_compute_unit_limit`] for the environment.
#[cfg_attr(test, allow(dead_code))]
pub(crate) fn max_compute_unit_limit_from_env() -> u32 {
    max_compute_unit_limit(
        std::env::var(SHADOW_REPLAY_MAX_CU_LIMIT_ENV)
            .ok()
            .as_deref(),
    )
}

/// What replay records when executing (logs, CPI, return data, balances), which
/// early executions must record too in commit mode so a committed result is
/// identical to a real execution.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Recording {
    /// `ExecutionRecordingConfig::new_single_setting(record)`: whether a
    /// transaction status sender is present.
    pub(crate) record: bool,
    pub(crate) log_messages_bytes_limit: Option<usize>,
}

/// A pool's shadow replay settings.
#[derive(Debug)]
pub(crate) struct ShadowReplayConfig {
    /// Shared by all schedulers of the pool.
    pub(crate) versions: Arc<AccountVersions>,
    /// Speculation threads per scheduler, at least 1.
    pub(crate) threads: usize,
    /// Upper bound of an idle speculation thread's sleep.
    pub(crate) max_idle_sleep: Duration,
    /// Commit mode (`AGAVE_SHADOW_REPLAY_COMMIT=1`).
    pub(crate) commit: bool,
    /// Transactions with a higher compute-unit limit are not executed early
    /// (`AGAVE_SHADOW_REPLAY_MAX_CU_LIMIT`, see [`max_compute_unit_limit`]).
    pub(crate) max_compute_unit_limit: u32,
}

/// The default early-execution compute-unit cap (see
/// [`max_compute_unit_limit`]): transactions with a higher limit are not
/// executed early. The cap bounds how long one early execution holds the
/// bank's execution gate, which cannot be interrupted, and so delays the end
/// of the block. With several speculation threads, the end of a block (and a
/// bank's quiesce) can wait for up to one such execution per thread
/// (`agave_shadow_replay_session_end_wait_us`).
pub(crate) const MAX_SPECULATIVE_COMPUTE_UNIT_LIMIT: u32 = 400_000;
/// Requests waiting for the speculation threads; when full, new ones are
/// counted as `queue_full` and skipped.
pub(crate) const SPECULATION_QUEUE_CAPACITY: usize = 64;
/// Comparisons waiting for the speculation threads; when full, new ones are
/// counted as `compare_dropped` and skipped.
pub(crate) const COMPARE_QUEUE_CAPACITY: usize = 1024;
/// Bits of the version table index used in production (8 MiB of versions).
#[cfg_attr(test, allow(dead_code))]
pub(crate) const PRODUCTION_VERSION_BITS: u32 = 20;

// The speculation threads poll instead of blocking in recv(), so the scheduler
// and handler threads never pay for waking them up (same design as the conflict
// analyzer). An idle thread sleeps from this up to its cap (`max_idle_sleep`),
// doubling each time: at the default 100 µs cap it wakes up about 10,000 times
// a second (1000 at a 1 ms cap). Idle pooled schedulers keep their threads, so
// this applies to them too.
const MIN_IDLE_SLEEP: Duration = Duration::from_micros(50);

/// At most this many `valid_mismatch` transactions are logged per process.
const MAX_MISMATCH_LOGS: u64 = 100;
static MISMATCH_LOGS: AtomicU64 = AtomicU64::new(0);

/// Per-account version counters, shared by all schedulers of a pool, indexed
/// by a hash of the address. Collisions only make results look stale, never
/// valid.
pub(crate) struct AccountVersions {
    versions: Box<[AtomicU64]>,
    /// `64 - bits`: the index is the top `bits` bits of the hash.
    shift: u32,
}

impl fmt::Debug for AccountVersions {
    // Not derived: the table has a million entries.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountVersions")
            .field("len", &self.versions.len())
            .finish()
    }
}

impl AccountVersions {
    /// `bits` in `1..=32`: the table has `2^bits` entries.
    pub(crate) fn new(bits: u32) -> Self {
        let bits = bits.clamp(1, 32);
        Self {
            versions: (0..1u64 << bits).map(|_| AtomicU64::new(0)).collect(),
            shift: 64u32.saturating_sub(bits),
        }
    }

    fn version(&self, address: &Pubkey) -> Option<&AtomicU64> {
        // Fold all 32 bytes, then Fibonacci hashing (top bits of a
        // multiplication), so addresses that differ anywhere spread evenly.
        let folded = address
            .to_bytes()
            .as_chunks::<8>()
            .0
            .iter()
            .map(|chunk| u64::from_le_bytes(*chunk))
            .fold(0u64, |folded, word| folded ^ word);
        let hash = folded.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        usize::try_from(hash.checked_shr(self.shift).unwrap_or(0))
            .ok()
            .and_then(|index| self.versions.get(index))
    }

    fn load(&self, address: &Pubkey) -> u64 {
        self.version(address)
            .map_or(0, |version| version.load(Ordering::Acquire))
    }

    /// Current versions of `addresses`, in order.
    pub(crate) fn read(&self, addresses: &[Pubkey]) -> Vec<u64> {
        addresses.iter().map(|address| self.load(address)).collect()
    }

    /// Whether `addresses` still have the `versions` read earlier.
    #[cfg(test)]
    pub(crate) fn unchanged(&self, addresses: &[Pubkey], versions: &[u64]) -> bool {
        addresses.len() == versions.len()
            && addresses
                .iter()
                .zip(versions)
                .all(|(address, version)| self.load(address) == *version)
    }

    /// For each of `addresses`, whether its version is no longer the one in
    /// `versions` (all true if the lengths differ).
    pub(crate) fn changed(&self, addresses: &[Pubkey], versions: &[u64]) -> Vec<bool> {
        if addresses.len() != versions.len() {
            return vec![true; addresses.len()];
        }
        addresses
            .iter()
            .zip(versions)
            .map(|(address, version)| self.load(address) != *version)
            .collect()
    }

    pub(crate) fn bump(&self, addresses: &[Pubkey]) {
        for address in addresses {
            if let Some(version) = self.version(address) {
                version.fetch_add(1, Ordering::Release);
            }
        }
    }
}

/// The `event` label values of `agave_shadow_replay_total`; see its doc.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Event {
    QueueFull,
    Offered,
    Cancelled,
    TooLate,
    Ineligible,
    Refused,
    CacheMiss,
    NotProcessed,
    Speculated,
    ValidMatch,
    ValidMismatch,
    StaleMatch,
    StaleMismatch,
    CommittedUnprocessed,
    CompareDropped,
    InputsUnavailable,
    ValidInputsDiffer,
    StaleSameInputsMatch,
    StaleSameInputsMismatch,
    ValidMatchBeforeUnblock,
    SameInputsMatchBeforeUnblock,
    CommittedByVersion,
    CommittedByValue,
    CommitFallback,
    Preloaded,
    PreloadSkipped,
    PreloadUsedNoEarlyResult,
    PreloadUsedWhilePending,
    PreloadMismatch,
    /// Counted in addition to `TooLate` when the speculation had already started.
    TooLateAfterStart,
    /// Counted in addition to `Ineligible` when the compute-unit cap is the only reason.
    IneligibleCuLimit,
    /// Preload reuse: an early execution was served at least one account from its preload.
    PreloadReused,
    /// Preload reuse, verify mode: preloaded accounts that differed from accounts-db.
    PreloadReuseMismatch,
}

const EVENT_COUNT: usize = 33;

impl Event {
    fn label(self) -> &'static str {
        match self {
            Self::QueueFull => "queue_full",
            Self::Offered => "offered",
            Self::Cancelled => "cancelled",
            Self::TooLate => "too_late",
            Self::Ineligible => "ineligible",
            Self::Refused => "refused",
            Self::CacheMiss => "cache_miss",
            Self::NotProcessed => "not_processed",
            Self::Speculated => "speculated",
            Self::ValidMatch => "valid_match",
            Self::ValidMismatch => "valid_mismatch",
            Self::StaleMatch => "stale_match",
            Self::StaleMismatch => "stale_mismatch",
            Self::CommittedUnprocessed => "committed_unprocessed",
            Self::CompareDropped => "compare_dropped",
            Self::InputsUnavailable => "inputs_unavailable",
            Self::ValidInputsDiffer => "valid_inputs_differ",
            Self::StaleSameInputsMatch => "stale_same_inputs_match",
            Self::StaleSameInputsMismatch => "stale_same_inputs_mismatch",
            Self::ValidMatchBeforeUnblock => "valid_match_before_unblock",
            Self::SameInputsMatchBeforeUnblock => "same_inputs_match_before_unblock",
            Self::CommittedByVersion => "committed_by_version",
            Self::CommittedByValue => "committed_by_value",
            Self::CommitFallback => "commit_fallback",
            Self::Preloaded => "preloaded",
            Self::PreloadSkipped => "preload_skipped",
            Self::PreloadUsedNoEarlyResult => "preload_used_no_early_result",
            Self::PreloadUsedWhilePending => "preload_used_while_pending",
            Self::PreloadMismatch => "preload_mismatch",
            Self::TooLateAfterStart => "too_late_after_start",
            Self::IneligibleCuLimit => "ineligible_cu_limit",
            Self::PreloadReused => "preload_reused",
            Self::PreloadReuseMismatch => "preload_reuse_mismatch",
        }
    }
}

/// Where a blocked task's early execution stood when its real execution started
/// (metrics only; `agave_shadow_replay_blocked_outcome_total{outcome}`, whose doc
/// defines each). The discriminant indexes `SHADOW_REPLAY_BLOCKED_OUTCOMES`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BlockedOutcome {
    CommitReady,
    StaleValues,
    StaleOther,
    ValidNotCommitted,
    Running,
    NoResult,
    NotStarted,
}

const BLOCKED_OUTCOME_COUNT: usize = 7;
const _: () = assert!(BLOCKED_OUTCOME_COUNT == SHADOW_REPLAY_BLOCKED_OUTCOMES.len());

/// What [`Speculator::preload`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
enum PreloadStep {
    /// A preload was stored in the task's entry; with preload reuse on, a copy
    /// of its accounts for the early execution.
    Stored(Option<LoadedInputs>),
    /// Nothing stored: not a candidate, the session's budget spent, or the loads
    /// stopped (refused or cancelled). The early execution goes on.
    NotStored,
    /// The real execution took the entry meanwhile.
    Taken,
}

/// Indexes of `SHADOW_REPLAY_PARTS` set outside [`early_execution_parts`].
const PART_FINISH: usize = 12;
const PART_PREPARE: usize = 13;
const PART_PRELOAD: usize = 14;
/// How many leading parts [`early_execution_parts`] returns.
const EXECUTION_PARTS: usize = 12;
const _: () = assert!(PART_PRELOAD + 1 == SHADOW_REPLAY_PARTS.len());

/// The execution parts of `agave_shadow_replay_part_duration_us` (the first
/// [`EXECUTION_PARTS`] of `SHADOW_REPLAY_PARTS`, in that order) for an early
/// execution that took `total` and recorded `timings`. `untimed` subtracts the
/// same timed parts as replay's (`balances` included) and saturates at 0: each
/// timer truncates to whole microseconds, and they may add up to more than the
/// wall time.
fn early_execution_parts(total: Duration, timings: &ExecuteTimings) -> [u64; EXECUTION_PARTS] {
    let metric = |timing_type| timings.metrics[timing_type].0;
    let total_us = u64::try_from(total.as_micros()).unwrap_or(u64::MAX);
    let check = metric(ExecuteTimingType::CheckUs);
    let validate_fees = metric(ExecuteTimingType::ValidateFeesUs);
    let load = metric(ExecuteTimingType::LoadUs);
    let execute = metric(ExecuteTimingType::ExecuteUs);
    let balances = metric(ExecuteTimingType::CollectBalancesUs);
    let timed = [check, validate_fees, load, execute, balances]
        .into_iter()
        .fold(0u64, u64::saturating_add);
    [
        total_us,
        check,
        validate_fees,
        load,
        execute,
        metric(ExecuteTimingType::FilterExecutableUs)
            .saturating_add(metric(ExecuteTimingType::ProgramCacheUs)),
        timings.execute_accessories.process_message_us.0,
        timings.details.execute_us.0,
        timings.details.serialize_us.0,
        timings.details.create_vm_us.0,
        balances,
        total_us.saturating_sub(timed),
    ]
}

/// One speculation request's `agave_shadow_replay_part_duration_us` values
/// (indexed as `SHADOW_REPLAY_PARTS`; `None` = not observed), observed when
/// dropped: at the end of `do_speculate`, after the result was stored, so the
/// observes never delay a result. They do run before the request is
/// acknowledged, adding a few hundred nanoseconds per request still running to
/// a block end's wait (`agave_shadow_replay_session_end_wait_us`).
#[derive(Default)]
struct PartsSample {
    values_us: [Option<u64>; SHADOW_REPLAY_PARTS.len()],
}

impl PartsSample {
    fn set(&mut self, part: usize, elapsed: Duration) {
        if let Some(value) = self.values_us.get_mut(part) {
            *value = Some(u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX));
        }
    }

    fn set_execution(&mut self, parts: [u64; EXECUTION_PARTS]) {
        for (value, part) in self.values_us.iter_mut().zip(parts) {
            *value = Some(part);
        }
    }
}

impl Drop for PartsSample {
    fn drop(&mut self) {
        for (child, value) in SHADOW_REPLAY_PART_DURATION_CHILDREN
            .iter()
            .zip(self.values_us)
        {
            if let Some(value) = value {
                child.observe(value as f64);
            }
        }
    }
}

/// The outcome of a blocked task whose early result was taken: `committable`
/// (proven committable, commit mode), `valid` (no account it locks changed
/// version) and `values_changed` (the by-value check ran and found a changed
/// input; commit mode only).
fn result_outcome(committable: bool, valid: bool, values_changed: bool) -> BlockedOutcome {
    if committable {
        BlockedOutcome::CommitReady
    } else if valid {
        BlockedOutcome::ValidNotCommitted
    } else if values_changed {
        BlockedOutcome::StaleValues
    } else {
        BlockedOutcome::StaleOther
    }
}

/// Identifies a task within a session: its allocation plus its id, so a
/// reused id can't be mistaken for another task.
type TaskKey = (usize, OrderedTaskId);

fn task_key(task: &Task) -> TaskKey {
    (Arc::as_ptr(task) as usize, task.task_id())
}

/// Every account the scheduler locks for `transaction`: its account keys, then
/// its implicit read locks (e.g. program data accounts); and how many of them
/// are account keys.
fn lock_set(transaction: &impl TransactionWithMeta) -> (Vec<Pubkey>, usize) {
    let account_keys = transaction.account_keys();
    let lock_set = account_keys
        .iter()
        .chain(transaction.implicit_read_locks())
        .copied()
        .collect();
    (lock_set, account_keys.len())
}

fn signature_of(transaction: &impl TransactionWithMeta) -> String {
    transaction.signature().to_string()
}

/// An early execution's result, kept until the real execution.
pub(crate) struct SpeculativeResult {
    /// The account keys, then the implicit read locks.
    lock_set: Vec<Pubkey>,
    /// How many of `lock_set` are account keys.
    account_keys_len: usize,
    /// Versions of `lock_set`, read before the early execution loaded anything.
    versions: Vec<u64>,
    effects: TransactionEffects,
    /// The accounts the early execution loaded, `None` if not captured.
    inputs: Option<LoadedInputs>,
    /// The bank it was executed on.
    bank_id: BankId,
    /// When the early result was ready.
    finished_at: Instant,
    /// Commit mode: the whole output, recorded as replay records, and the bank
    /// it was executed on.
    output: Option<(LoadAndExecuteTransactionsOutput, BankId)>,
}

impl fmt::Debug for SpeculativeResult {
    // Not derived: the output has no `Debug`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpeculativeResult")
            .field("lock_set", &self.lock_set)
            .field("versions", &self.versions)
            .field("effects", &self.effects)
            .field("has_output", &self.output.is_some())
            .finish_non_exhaustive()
    }
}

/// How an early result was proven committable; see [`commit_decision`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CommitBy {
    /// No account it locks changed version.
    Version,
    /// Some did, but every account it loaded still has the loaded contents.
    Value,
}

/// Commit mode: whether an early result may be committed instead of executing
/// its transaction, which must produce exactly the same state:
/// - `changed[i]`: whether `lock_set[i]` changed version since the early
///   execution read it; `lock_set` is the account keys (the first
///   `account_keys_len`) then the implicit read locks; the implicit read locks
///   must all be unchanged by version;
/// - `program_inputs`: the loaded accounts that are executable or owned by a
///   loader. A program's code can change without the program account
///   changing (an upgrade rewrites program data), but every such change bumps
///   the program's version (see `version_bump_set`). So a program input in the
///   lock set must be unchanged by version, never merely by value;
/// - `program_data`: `(program data, program)` for every upgradeable program
///   among the loaded inputs (see `upgradeable_program_data`), called only if
///   a program input is outside the lock set. The SVM loads the program data
///   of every LoaderV3 program among the account keys, and under
///   `loaderv3_programdata_size_floor` replay loads no implicit read locks, so
///   it is outside the lock set. Such a program input is accepted only if it
///   is the program data of a program that is an account key unchanged by
///   version: every change to the program's code since the early execution
///   bumped the program, and from this decision to the commit this
///   transaction read-locks the program, which the loader instructions that
///   change its code or its program data's length require writable (the
///   loader invariants in `version_bump_set`). Any other program input
///   outside the lock set is refused;
/// - `inputs_unchanged`: whether every loaded account, program data
///   included, still has the loaded contents (called last, it loads
///   accounts). The caller may skip re-reading inputs proven unchanged by
///   version (see [`by_value_inputs`]): that relies on `version_bump_set`
///   being complete per account, as a commit by version and the prefetch do.
///
/// The caller also checks that the result was produced on the same bank; the
/// bank re-checks age, status cache and nonce at commit.
pub(crate) fn commit_decision(
    lock_set: &[Pubkey],
    changed: &[bool],
    account_keys_len: usize,
    program_inputs: &[Pubkey],
    program_data: impl FnOnce() -> Vec<(Pubkey, Pubkey)>,
    inputs_unchanged: impl FnOnce() -> bool,
) -> Option<CommitBy> {
    if lock_set.len() != changed.len() || account_keys_len > lock_set.len() {
        return None;
    }
    if !changed.iter().any(|changed| *changed) {
        return Some(CommitBy::Version);
    }
    if changed[account_keys_len..].iter().any(|changed| *changed) {
        return None;
    }
    let unchanged_in = |locks: &[Pubkey], address: &Pubkey| {
        locks
            .iter()
            .position(|locked| locked == address)
            .is_some_and(|index| !changed[index])
    };
    let mut outside = Vec::new();
    for program in program_inputs {
        if lock_set.contains(program) {
            if !unchanged_in(lock_set, program) {
                return None;
            }
        } else {
            outside.push(program);
        }
    }
    if !outside.is_empty() {
        let program_data = program_data();
        let covered = |input: &&Pubkey| {
            program_data.iter().any(|(data, program)| {
                data == *input && unchanged_in(&lock_set[..account_keys_len], program)
            })
        };
        if !outside.iter().all(covered) {
            return None;
        }
    }
    inputs_unchanged().then_some(CommitBy::Value)
}

/// Commit by value: the inputs whose contents must still be compared with the
/// bank (see `commit_decision`'s `inputs_unchanged`). Of `inputs`, those NOT
/// proven unchanged by version: an input is skipped only if its address is in
/// `lock_set` and no occurrence of it there changed version (`changed`, as for
/// [`commit_decision`]; more conservative than `commit_decision`'s own lookup,
/// which uses the first occurrence). Inputs outside the lock set (LoaderV3
/// program data under `loaderv3_programdata_size_floor`) and changed ones are
/// kept.
///
/// Sound for the same reason as a commit by version, per account: the versions
/// were read before the early execution loaded anything, and every commit
/// bumps what it may have changed (`version_bump_set`) before its locks are
/// released, so an unchanged version means the loaded contents are still the
/// bank's. Called while the task holds all its locks.
fn by_value_inputs(lock_set: &[Pubkey], changed: &[bool], inputs: &LoadedInputs) -> LoadedInputs {
    let proven_unchanged = |address: &Pubkey| {
        let mut occurrences = lock_set
            .iter()
            .zip(changed)
            .filter(|(locked, _)| *locked == address)
            .peekable();
        occurrences.peek().is_some() && occurrences.all(|(_, changed)| !changed)
    };
    inputs
        .iter()
        .filter(|(address, _)| !proven_unchanged(address))
        .cloned()
        .collect()
}

/// Replay pipeline: the accounts the real execution may take from the early
/// run instead of loading them (see `install_prefetched_accounts`). Of the
/// early run's `inputs` (sorted), those that are account keys (the first
/// `account_keys_len` of `lock_set`) whose version did not change (`changed`,
/// as for [`commit_decision`]), except programs (`program_inputs`), whose
/// program cache state may change without the account changing.
///
/// Sound for the same reason as a commit by version, per account: called while
/// the task holds all its locks, an account key whose version did not change
/// since the early run read it has the state the early run loaded, and no
/// other task can change it before the real execution is done.
pub(crate) fn prefetch_set(
    lock_set: &[Pubkey],
    changed: &[bool],
    account_keys_len: usize,
    inputs: &LoadedInputs,
) -> PrefetchedAccounts {
    if lock_set.len() != changed.len() || account_keys_len > lock_set.len() {
        return Vec::new();
    }
    let programs = program_inputs(inputs);
    let unchanged_key = |address: &Pubkey| {
        lock_set[..account_keys_len]
            .iter()
            .zip(&changed[..account_keys_len])
            .any(|(key, changed)| key == address && !changed)
    };
    inputs
        .iter()
        .filter(|(address, _)| unchanged_key(address) && !programs.contains(address))
        .cloned()
        .collect()
}

/// The comparison events for one early result: the main one (`valid_*`,
/// `stale_*` or `committed_unprocessed`), then the input comparison's, then the
/// timing one; see `agave_shadow_replay_total`.
/// - `valid`: no account it locks changed version;
/// - `matched`: whether its effects equal the committed ones (`None`: nothing
///   was committed);
/// - `same_inputs`: whether both executions loaded the same accounts (`None`:
///   not captured);
/// - `ready_before_unblock`: whether it was ready before the scheduler
///   released the transaction to the handlers.
pub(crate) fn comparison_events(
    valid: bool,
    matched: Option<bool>,
    same_inputs: Option<bool>,
    ready_before_unblock: bool,
) -> [Option<Event>; 3] {
    let Some(matched) = matched else {
        return [Some(Event::CommittedUnprocessed), None, None];
    };
    let main = match (valid, matched) {
        (true, true) => Event::ValidMatch,
        (true, false) => Event::ValidMismatch,
        (false, true) => Event::StaleMatch,
        (false, false) => Event::StaleMismatch,
    };
    let inputs = match (same_inputs, valid, matched) {
        (None, _, _) => Some(Event::InputsUnavailable),
        (Some(false), true, _) => Some(Event::ValidInputsDiffer),
        (Some(true), false, true) => Some(Event::StaleSameInputsMatch),
        (Some(true), false, false) => Some(Event::StaleSameInputsMismatch),
        (Some(true), true, _) | (Some(false), false, _) => None,
    };
    let timing = match (ready_before_unblock && matched, valid, same_inputs) {
        (true, true, _) => Some(Event::ValidMatchBeforeUnblock),
        (true, false, Some(true)) => Some(Event::SameInputsMatchBeforeUnblock),
        _ => None,
    };
    [Some(main), inputs, timing]
}

/// Whether an early result could have been used: it matched and is valid by
/// version, or by value (same inputs).
fn is_usable(valid: bool, matched: Option<bool>, same_inputs: Option<bool>) -> bool {
    matched == Some(true) && (valid || same_inputs == Some(true))
}

/// Preload (`AGAVE_REPLAY_PRELOAD=1`, with the replay pipeline): a blocked
/// task's account keys loaded early, without executing it (see
/// `preload_account_keys`), so its real execution can take those proven
/// unchanged by version ([`prefetch_set`], the same rule as the prefetch from an
/// early result) even when no early result is ready: an ineligible task (e.g.
/// a compute-unit limit above the cap), a refused one, or one whose early
/// execution is still running. The versions are read BEFORE the loads (see the
/// module doc).
#[derive(Debug)]
pub(crate) struct Preload {
    /// The account keys, then the implicit read locks.
    lock_set: Vec<Pubkey>,
    /// How many of `lock_set` are account keys.
    account_keys_len: usize,
    /// Versions of `lock_set`, read before loading anything.
    versions: Vec<u64>,
    /// Sorted by address (see `preload_account_keys`).
    accounts: LoadedInputs,
    /// The bank they were loaded from.
    bank_id: BankId,
}

/// A preload copies at most this many bytes of account data (plus the one
/// account that crosses it).
pub(crate) const PRELOAD_MAX_DATA_BYTES: usize = 1 << 20;
/// Preloads of one session copy at most about this many bytes of account data in
/// total; later tasks of the session are not preloaded (`preload_skipped`).
pub(crate) const SESSION_PRELOAD_MAX_DATA_BYTES: u64 = 64 << 20;

#[derive(Debug)]
enum Entry {
    /// The early execution (and its preload, if any) is running; holds the
    /// preload once it is stored.
    Pending(Option<Box<Preload>>),
    Done(Box<SpeculativeResult>),
    /// No early result (ineligible, refused, ...), but a preload.
    Preloaded(Box<Preload>),
    /// No early result and no preload (metrics only: tells a task the
    /// speculation thread gave up on from one it never took).
    NoResult,
    /// The real execution started; a late early execution is discarded.
    Executed,
}

/// What a real execution takes from the table.
#[derive(Debug)]
enum Taken {
    Result(Box<SpeculativeResult>),
    /// `early_running`: the speculation thread was still working on the task
    /// (its early execution running, or about to finish without one); any
    /// early result is discarded.
    Preload {
        preload: Box<Preload>,
        early_running: bool,
    },
    /// The speculation thread was still working on the task, with no preload
    /// stored; any early result is discarded. Used like `Nothing`.
    Running,
    /// The speculation thread finished without an early result or a preload.
    /// Used like `Nothing`.
    NoResult,
    /// No speculation thread had taken the task (or it was never offered).
    Nothing,
}

/// State shared by a scheduler's threads for the current session.
pub(crate) struct Speculation {
    versions: Arc<AccountVersions>,
    table: Mutex<HashMap<TaskKey, Entry>>,
    /// When the scheduler released each task that was offered for an early
    /// execution; taken by the handler that executes it. Cleared every session.
    unblocked: Mutex<HashMap<TaskKey, Instant>>,
    cancelled: AtomicBool,
    /// Preload: account data bytes preloaded this session (see
    /// `SESSION_PRELOAD_MAX_DATA_BYTES`). Reset every session.
    preloaded_bytes: AtomicU64,
    counts: [AtomicU64; EVENT_COUNT],
    /// Blocked tasks by [`BlockedOutcome`], as in
    /// `agave_shadow_replay_blocked_outcome_total`.
    outcome_counts: [AtomicU64; BLOCKED_OUTCOME_COUNT],
    /// Replay pipeline: prefetched accounts by outcome, as in
    /// `agave_replay_prefetch_accounts_total` (hit, verified, mismatch).
    prefetch_counts: [AtomicU64; 3],
    /// Preload reuse: accounts early executions took from their own preload, by
    /// outcome (hit, verified, mismatch; see `PrefetchCounts`).
    reuse_counts: [AtomicU64; 3],
    /// Tests: the early execution of this task panics.
    #[cfg(test)]
    panic_on_task: Mutex<Option<OrderedTaskId>>,
}

impl fmt::Debug for Speculation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Speculation")
            .field("cancelled", &self.cancelled)
            .finish_non_exhaustive()
    }
}

impl Speculation {
    fn new(versions: Arc<AccountVersions>) -> Self {
        Self {
            versions,
            table: Mutex::default(),
            unblocked: Mutex::default(),
            cancelled: AtomicBool::new(false),
            preloaded_bytes: AtomicU64::new(0),
            counts: std::array::from_fn(|_| AtomicU64::new(0)),
            outcome_counts: std::array::from_fn(|_| AtomicU64::new(0)),
            prefetch_counts: std::array::from_fn(|_| AtomicU64::new(0)),
            reuse_counts: std::array::from_fn(|_| AtomicU64::new(0)),
            #[cfg(test)]
            panic_on_task: Mutex::default(),
        }
    }

    /// Preload reuse: counts how one early execution used its preloaded
    /// accounts. `preload_reused` only if one was actually served (not in verify
    /// mode, where accounts-db's state is used); verify mismatches as
    /// `preload_reuse_mismatch`.
    fn record_reuse(&self, counts: PrefetchCounts) {
        for (total, count) in
            self.reuse_counts
                .iter()
                .zip([counts.hits, counts.verified, counts.mismatches])
        {
            total.fetch_add(count, Ordering::Relaxed);
        }
        if counts.hits > 0 {
            self.record(Event::PreloadReused);
        }
        if counts.mismatches > 0 {
            self.record_n(Event::PreloadReuseMismatch, counts.mismatches);
        }
    }

    /// Preload reuse: this scheduler's reused accounts by outcome so far.
    #[cfg(test)]
    pub(crate) fn reuse_counts(&self) -> PrefetchCounts {
        let [hits, verified, mismatches] = self
            .reuse_counts
            .each_ref()
            .map(|count| count.load(Ordering::Relaxed));
        PrefetchCounts {
            hits,
            verified,
            mismatches,
        }
    }

    /// Replay pipeline: this scheduler's prefetched accounts by outcome so far.
    #[cfg(test)]
    pub(crate) fn prefetch_counts(&self) -> PrefetchCounts {
        let [hits, verified, mismatches] = self
            .prefetch_counts
            .each_ref()
            .map(|count| count.load(Ordering::Relaxed));
        PrefetchCounts {
            hits,
            verified,
            mismatches,
        }
    }

    /// Tests: makes the early execution of `task_id` panic.
    #[cfg(test)]
    pub(crate) fn panic_on_task(&self, task_id: OrderedTaskId) {
        *self
            .panic_on_task
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(task_id);
    }

    #[cfg(test)]
    fn panic_if_requested(&self, task_id: OrderedTaskId) {
        let requested = *self
            .panic_on_task
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if requested == Some(task_id) {
            panic!("shadow replay test: the early execution of task {task_id} panics");
        }
    }

    fn table(&self) -> MutexGuard<'_, HashMap<TaskKey, Entry>> {
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn unblocked(&self) -> MutexGuard<'_, HashMap<TaskKey, Instant>> {
        self.unblocked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn record(&self, event: Event) {
        self.record_n(event, 1);
    }

    fn record_n(&self, event: Event, n: u64) {
        if let Some(count) = self.counts.get(event as usize) {
            count.fetch_add(n, Ordering::Relaxed);
        }
        match event {
            Event::QueueFull => SHADOW_REPLAY_QUEUE_FULL.inc_by(n),
            Event::CompareDropped => SHADOW_REPLAY_COMPARE_DROPPED.inc_by(n),
            event => SHADOW_REPLAY_TOTAL
                .with_label_values(&[event.label()])
                .inc_by(n),
        }
    }

    /// Counts one blocked task's [`BlockedOutcome`].
    fn record_outcome(&self, outcome: BlockedOutcome) {
        let index = outcome as usize;
        if let Some(count) = self.outcome_counts.get(index) {
            count.fetch_add(1, Ordering::Relaxed);
        }
        if let Some(counter) = SHADOW_REPLAY_BLOCKED_OUTCOME_CHILDREN.get(index) {
            counter.inc();
        }
    }

    /// Blocked tasks counted with `outcome` by this scheduler (tests).
    #[cfg(test)]
    pub(crate) fn outcome_count(&self, outcome: BlockedOutcome) -> u64 {
        self.outcome_counts
            .get(outcome as usize)
            .map_or(0, |count| count.load(Ordering::Relaxed))
    }

    /// The current version of `address` (tests).
    #[cfg(test)]
    pub(crate) fn version_of(&self, address: &Pubkey) -> u64 {
        self.versions.load(address)
    }

    /// Events recorded by this scheduler's speculation (tests).
    #[cfg(test)]
    pub(crate) fn count(&self, event: Event) -> u64 {
        self.counts
            .get(event as usize)
            .map_or(0, |count| count.load(Ordering::Relaxed))
    }

    /// Speculation thread: claims `key` for an early execution. False if the
    /// real execution already started.
    fn begin(&self, key: TaskKey) -> bool {
        let mut table = self.table();
        match table.get(&key) {
            None => {
                table.insert(key, Entry::Pending(None));
                true
            }
            Some(Entry::Executed) => {
                table.remove(&key);
                false
            }
            Some(Entry::Pending(_) | Entry::Done(_) | Entry::Preloaded(_) | Entry::NoResult) => {
                false
            }
        }
    }

    /// Speculation thread: stores the preload of a task it claimed with
    /// [`Self::begin`]. Gives the preload back if the real execution already
    /// started (the entry is no longer `Pending(None)`), for the caller to drop
    /// outside the table lock.
    fn set_preload(&self, key: TaskKey, preload: Box<Preload>) -> Result<(), Box<Preload>> {
        let mut table = self.table();
        match table.get_mut(&key) {
            Some(Entry::Pending(slot @ None)) => {
                *slot = Some(preload);
                Ok(())
            }
            _ => Err(preload),
        }
    }

    /// Speculation thread: stores the early result or, with `None`, gives up,
    /// keeping the preload if any (`Preloaded`, else `NoResult`). True if the early result was
    /// stored, i.e. the real execution has not started. What it replaces is
    /// dropped after the table lock is released.
    fn finish(&self, key: TaskKey, result: Option<Box<SpeculativeResult>>) -> bool {
        // Dropped after the lock is released.
        let mut displaced_preload = None;
        let mut displaced_entry = None;
        let mut unstored_result = None;
        let stored = {
            let mut table = self.table();
            match (table.remove(&key), result) {
                (Some(Entry::Pending(preload)), Some(result)) => {
                    table.insert(key, Entry::Done(result));
                    displaced_preload = preload;
                    true
                }
                (Some(Entry::Pending(Some(preload))), None) => {
                    table.insert(key, Entry::Preloaded(preload));
                    false
                }
                (Some(Entry::Pending(None)), None) => {
                    table.insert(key, Entry::NoResult);
                    false
                }
                (removed, result) => {
                    displaced_entry = removed;
                    unstored_result = result;
                    false
                }
            }
        };
        drop((displaced_preload, displaced_entry, unstored_result));
        stored
    }

    /// Handler thread, before the real execution: takes the early result if it
    /// is done, else the preload if there is one, and makes any later early
    /// result be discarded.
    fn take_for_execution(&self, key: TaskKey) -> Taken {
        let mut table = self.table();
        match table.insert(key, Entry::Executed) {
            Some(Entry::Done(result)) => {
                table.remove(&key);
                Taken::Result(result)
            }
            Some(Entry::Preloaded(preload)) => {
                table.remove(&key);
                Taken::Preload {
                    preload,
                    early_running: false,
                }
            }
            Some(Entry::NoResult) => {
                table.remove(&key);
                Taken::NoResult
            }
            // `Executed` stays: the running early execution is discarded when it finishes.
            Some(Entry::Pending(Some(preload))) => Taken::Preload {
                preload,
                early_running: true,
            },
            Some(Entry::Pending(None)) => Taken::Running,
            // `Executed` stays: a speculation thread that takes the request later skips it.
            None | Some(Entry::Executed) => Taken::Nothing,
        }
    }
}

/// A request for an early execution.
pub(crate) struct SpeculationRequest {
    task: Task,
    bank: Arc<Bank>,
    /// When the scheduler offered it (metrics: `agave_shadow_replay_queue_wait_us`).
    offered_at: Instant,
}

/// An early result taken by the handler executing its transaction for real.
pub(crate) struct Speculated {
    result: Box<SpeculativeResult>,
    /// No account it locks changed version.
    valid: bool,
    /// When the scheduler released the transaction to the handlers.
    unblocked_at: Option<Instant>,
    /// When the real execution started.
    real_start: Instant,
    /// Commit mode: the output to commit instead of executing, and how it was
    /// proven committable.
    commit: Option<(LoadAndExecuteTransactionsOutput, CommitBy)>,
    /// How the result was proven committable, kept after `commit` is taken.
    commit_by: Option<CommitBy>,
    /// Replay pipeline: the accounts the real execution may take from the
    /// early run (see [`prefetch_set`]); `None` if not enabled or committed.
    prefetch: Option<PrefetchedAccounts>,
}

impl Speculated {
    /// The output to commit instead of executing, if proven committable.
    pub(crate) fn take_commit_output(&mut self) -> Option<LoadAndExecuteTransactionsOutput> {
        self.commit.take().map(|(output, _)| output)
    }

    /// Replay pipeline: the accounts the real execution may take from the
    /// early run, if any.
    pub(crate) fn take_prefetch(&mut self) -> Option<PrefetchedAccounts> {
        self.prefetch.take()
    }
}

/// What a handler takes before a real execution (see
/// [`HandlerSpeculation::before_execution`]): the early result, if one is done,
/// else the accounts the real execution may take from the task's preload.
#[derive(Default)]
pub(crate) struct BeforeExecution {
    pub(crate) speculated: Option<Speculated>,
    /// Preload: proven-unchanged accounts, sorted; only without `speculated`.
    pub(crate) preload: Option<PrefetchedAccounts>,
}

/// An early result and the matching real one, to compare off the handlers.
pub(crate) struct CompareJob {
    task: Task,
    speculated: Speculated,
    committed: Option<TransactionEffects>,
    /// The accounts the real execution loaded, `None` if not captured.
    real_inputs: Option<LoadedInputs>,
}

/// Creates the speculation parts of one scheduler: the shared state (kept by
/// the thread manager), the scheduler thread's part, the handlers' part and the
/// speculation threads' part (cloned for each thread).
pub(crate) fn new_speculation(
    versions: Arc<AccountVersions>,
    bank: &Arc<Bank>,
    max_idle_sleep: Duration,
    // Transactions with a higher compute-unit limit are not executed early.
    max_compute_unit_limit: u32,
    // Commit mode: what replay records.
    commit: Option<Recording>,
    // Replay pipeline: whether real executions take prefetched accounts.
    prefetch: bool,
    // Preload (`AGAVE_REPLAY_PRELOAD`): only effective with `prefetch`.
    preload: bool,
    // Preload reuse (`AGAVE_REPLAY_PRELOAD_REUSE`): early executions take accounts from their own
    // preload; only effective with `preload` and `prefetch`.
    preload_reuse: bool,
    // `AGAVE_REPLAY_PIPELINE_VERIFY`: reused accounts are still loaded from accounts-db, which is
    // used, and compared.
    verify: bool,
) -> (
    Arc<Speculation>,
    SchedulerSpeculation,
    HandlerSpeculation,
    Speculator,
) {
    let shared = Arc::new(Speculation::new(versions));
    let (request_sender, request_receiver) = crossbeam_channel::bounded(SPECULATION_QUEUE_CAPACITY);
    let (compare_sender, compare_receiver) = crossbeam_channel::bounded(COMPARE_QUEUE_CAPACITY);
    let (ack_sender, ack_receiver) = crossbeam_channel::unbounded();
    (
        shared.clone(),
        SchedulerSpeculation {
            shared: shared.clone(),
            requests: request_sender,
            queued: request_receiver.clone(),
            acks: ack_receiver,
            bank: Arc::downgrade(bank),
            outstanding: 0,
            offered: HashSet::new(),
        },
        HandlerSpeculation {
            shared: shared.clone(),
            compares: compare_sender,
            commit: commit.is_some(),
            prefetch,
        },
        Speculator {
            shared,
            requests: request_receiver,
            compares: compare_receiver,
            acks: ack_sender,
            max_idle_sleep: max_idle_sleep.max(MIN_IDLE_SLEEP),
            max_compute_unit_limit,
            commit,
            preload: preload && prefetch,
            preload_reuse: preload_reuse && preload && prefetch,
            verify,
        },
    )
}

/// The scheduler thread's part. Only a weak reference to the session's bank is
/// kept between offers. The scheduler thread does drop strong references (a
/// request whose `try_send` failed, and requests drained at block end), but
/// never the last one: the replay stage and the handlers' `SchedulingContext`
/// hold the bank for the whole session (and `BankWithScheduler` on abort), so
/// a bank is never freed on the scheduler thread.
///
/// Because this part holds a clone of the request receiver, `try_send` keeps
/// succeeding even if the speculation threads are gone; such requests (at most
/// `SPECULATION_QUEUE_CAPACITY`) are drained and counted as cancelled at block
/// end.
pub(crate) struct SchedulerSpeculation {
    shared: Arc<Speculation>,
    requests: Sender<SpeculationRequest>,
    /// The request queue, to drain what the speculation threads have not taken
    /// at block end.
    queued: Receiver<SpeculationRequest>,
    acks: Receiver<()>,
    bank: Weak<Bank>,
    outstanding: usize,
    /// Tasks offered this session and not released yet (scheduler thread only).
    offered: HashSet<TaskKey>,
}

impl SchedulerSpeculation {
    /// Hands a task that was buffered on arrival to the speculation threads,
    /// without blocking.
    pub(crate) fn offer(&mut self, task: Task) {
        let Some(bank) = self.bank.upgrade() else {
            return;
        };
        let key = task_key(&task);
        if self
            .requests
            .try_send(SpeculationRequest {
                task,
                bank,
                offered_at: Instant::now(),
            })
            .is_ok()
        {
            self.outstanding = self.outstanding.saturating_add(1);
            self.offered.insert(key);
        } else {
            self.shared.record(Event::QueueFull);
        }
    }

    /// The scheduler released `task` to the handlers: its last blocker has
    /// committed. Records when, for the tasks offered for an early execution
    /// only (metrics: `*_before_unblock`, see `comparison_events`).
    pub(crate) fn on_unblocked(&mut self, task: &Task) {
        let key = task_key(task);
        if self.offered.remove(&key) {
            self.shared.unblocked().insert(key, Instant::now());
        }
    }

    /// A new session started on `bank`.
    pub(crate) fn set_bank(&mut self, bank: &Arc<Bank>) {
        self.bank = Arc::downgrade(bank);
    }

    /// Makes sure no early execution of this session is running or queued and
    /// no speculation thread holds a reference to its bank. Must be called
    /// before the session's result is sent, once all of the session's tasks
    /// are done: requests not started yet are then useless, so they are
    /// drained here (counted as offered and cancelled), and only those being
    /// executed (at most one per speculation thread) are waited for.
    pub(crate) fn wait_for_outstanding(&mut self) {
        self.shared.cancelled.store(true, Ordering::Relaxed);
        // All of the session's tasks are done; none will be released any more.
        self.offered.clear();
        if self.outstanding == 0 {
            return;
        }
        let start = Instant::now();
        let mut drained = 0u64;
        while let Ok(request) = self.queued.try_recv() {
            sleepless_testing::at(CheckPoint::SpeculationDrained(request.task.task_id()));
            drop(request);
            drained = drained.saturating_add(1);
            self.outstanding = self.outstanding.saturating_sub(1);
        }
        if drained > 0 {
            self.shared.record_n(Event::Offered, drained);
            self.shared.record_n(Event::Cancelled, drained);
        }
        while self.outstanding > 0 {
            if self.acks.recv().is_err() {
                // All speculation threads are gone; nothing can be running.
                break;
            }
            self.outstanding = self.outstanding.saturating_sub(1);
        }
        self.outstanding = 0;
        SHADOW_REPLAY_SESSION_END_WAIT_US.observe(start.elapsed().as_micros() as f64);
    }

    /// After the session's result was sent: forgets the session's results.
    pub(crate) fn reset_for_next_session(&self) {
        // Dropped after the lock is released (preloads can be large).
        let table = mem::take(&mut *self.shared.table());
        drop(table);
        self.shared.unblocked().clear();
        self.shared.preloaded_bytes.store(0, Ordering::Relaxed);
        self.shared.cancelled.store(false, Ordering::Relaxed);
    }
}

/// The handler threads' part.
#[derive(Clone)]
pub(crate) struct HandlerSpeculation {
    shared: Arc<Speculation>,
    compares: Sender<CompareJob>,
    /// Commit mode.
    commit: bool,
    /// Replay pipeline: prefetch for real executions.
    prefetch: bool,
}

impl HandlerSpeculation {
    /// Once per handler thread.
    pub(crate) fn enable_capture(&self) {
        enable_committed_effects_capture();
        // Registered here, before any task, not on a task's path.
        LazyLock::force(&SHADOW_REPLAY_BLOCKED_OUTCOME_CHILDREN);
    }

    /// Replay pipeline: counts how one real execution used its prefetch.
    /// Called after the task is handed back.
    pub(crate) fn record_prefetch(&self, counts: PrefetchCounts) {
        let counts = [
            ("hit", counts.hits),
            ("verified", counts.verified),
            ("mismatch", counts.mismatches),
        ];
        for (total, (outcome, count)) in self.shared.prefetch_counts.iter().zip(counts) {
            if count > 0 {
                total.fetch_add(count, Ordering::Relaxed);
                REPLAY_PREFETCH_ACCOUNTS_TOTAL
                    .with_label_values(&[outcome])
                    .inc_by(count);
            }
        }
    }

    /// Before the real execution of `task` on `bank`. Returns its early
    /// result, if any, with whether it is still valid (no account it locks
    /// changed version) and, in commit mode, the output to commit instead of
    /// executing if proven committable (see [`commit_decision`]). Must be
    /// called while the task holds its locks, right before it executes. Only
    /// tasks dispatched as blocked can have been executed early.
    pub(crate) fn before_execution(
        &self,
        task: &Task,
        blocked: bool,
        bank: &Bank,
    ) -> BeforeExecution {
        // Discard anything a commit outside the handler loop left behind.
        drop(take_committed_effects());
        // Stop an input capture left running (e.g. by a panic).
        drop(take_loaded_inputs());
        // Full effects (account clones) only for a task that will be compared;
        // set for every task, so no previous setting carries over.
        set_committed_effects_wanted(false);
        if !blocked {
            return BeforeExecution::default();
        }
        let key = task_key(task);
        let mut result = match self.shared.take_for_execution(key) {
            Taken::Result(result) => result,
            Taken::Preload {
                preload,
                early_running,
            } => {
                self.shared.record_outcome(if early_running {
                    BlockedOutcome::Running
                } else {
                    BlockedOutcome::NoResult
                });
                self.shared.unblocked().remove(&key);
                return BeforeExecution {
                    speculated: None,
                    preload: self.preload_prefetch(&preload, early_running, bank),
                };
            }
            Taken::Running => {
                self.shared.record_outcome(BlockedOutcome::Running);
                return BeforeExecution::default();
            }
            Taken::NoResult => {
                self.shared.record_outcome(BlockedOutcome::NoResult);
                return BeforeExecution::default();
            }
            Taken::Nothing => {
                self.shared.record_outcome(BlockedOutcome::NotStarted);
                return BeforeExecution::default();
            }
        };
        let changed = self
            .shared
            .versions
            .changed(&result.lock_set, &result.versions);
        let valid = !changed.iter().any(|changed| *changed);
        let unblocked_at = self.shared.unblocked().remove(&key);
        // Metrics only: whether the by-value check ran and found a changed input.
        let mut values_changed = false;
        let commit = self
            .commit
            .then(|| Self::committable(&mut result, &changed, bank, &mut values_changed))
            .flatten();
        self.shared
            .record_outcome(result_outcome(commit.is_some(), valid, values_changed));
        let commit_by = commit.as_ref().map(|(_, by)| *by);
        let mut prefetch = None;
        if commit.is_none() {
            set_committed_effects_wanted(true);
            // Capture the real execution's inputs, to compare them with the early one's.
            start_loaded_inputs_capture();
            if self.prefetch && result.bank_id == bank.bank_id() {
                prefetch = result
                    .inputs
                    .as_ref()
                    .map(|inputs| {
                        prefetch_set(&result.lock_set, &changed, result.account_keys_len, inputs)
                    })
                    .filter(|prefetch| !prefetch.is_empty());
            }
        }
        BeforeExecution {
            speculated: Some(Speculated {
                result,
                valid,
                unblocked_at,
                real_start: Instant::now(),
                commit,
                commit_by,
                prefetch,
            }),
            preload: None,
        }
    }

    /// Preload: the accounts the real execution may take from `preload`, by the
    /// same rule as the prefetch from an early result ([`prefetch_set`]): account
    /// keys unchanged by version, not programs, loaded from this bank. Called
    /// while the task holds all its locks. `None` if nothing qualifies.
    fn preload_prefetch(
        &self,
        preload: &Preload,
        early_running: bool,
        bank: &Bank,
    ) -> Option<PrefetchedAccounts> {
        if !self.prefetch || preload.bank_id != bank.bank_id() {
            return None;
        }
        let changed = self
            .shared
            .versions
            .changed(&preload.lock_set, &preload.versions);
        let prefetch = prefetch_set(
            &preload.lock_set,
            &changed,
            preload.account_keys_len,
            &preload.accounts,
        );
        if prefetch.is_empty() {
            return None;
        }
        self.shared.record(if early_running {
            Event::PreloadUsedWhilePending
        } else {
            Event::PreloadUsedNoEarlyResult
        });
        Some(prefetch)
    }

    /// Preload: counts the accounts of a preloaded prefetch that verify mode
    /// found different from accounts-db. Called after the task is handed back.
    pub(crate) fn record_preload_mismatches(&self, mismatches: u64) {
        if mismatches > 0 {
            self.shared.record_n(Event::PreloadMismatch, mismatches);
        }
    }

    /// Commit mode: takes the output out of `result` if it may be committed.
    /// Sets `values_changed` (metrics only) if the by-value input check ran and
    /// found an input whose contents changed; it does not affect the decision.
    /// No prefetch is installed here (`PrefetchGuard` removes it after each
    /// execution), so that check compares with accounts-db.
    fn committable(
        result: &mut SpeculativeResult,
        changed: &[bool],
        bank: &Bank,
        values_changed: &mut bool,
    ) -> Option<(LoadAndExecuteTransactionsOutput, CommitBy)> {
        let (_, bank_id) = result.output.as_ref()?;
        if *bank_id != bank.bank_id() {
            return None;
        }
        let inputs = result.inputs.as_ref().filter(|inputs| !inputs.is_empty());
        let programs = inputs.map(program_inputs).unwrap_or_default();
        let by = commit_decision(
            &result.lock_set,
            changed,
            result.account_keys_len,
            &programs,
            || inputs.map(upgradeable_program_data).unwrap_or_default(),
            // Only the inputs not proven unchanged by version are re-read; the guard that inputs
            // were captured (non-empty) stays on the original inputs above.
            || {
                inputs.is_some_and(|inputs| {
                    let unchanged = loaded_inputs_unchanged(
                        bank,
                        &by_value_inputs(&result.lock_set, changed, inputs),
                    );
                    *values_changed = !unchanged;
                    unchanged
                })
            },
        )?;
        result.output.take().map(|(output, _)| (output, by))
    }

    /// After the real execution, or the commit of the early result, and
    /// BEFORE the task is reported finished: bumps the versions of what the
    /// commit may have changed. `committed_early`: `Some(true)` if the early
    /// result was committed, `Some(false)` if that was attempted but the bank
    /// asked for a normal execution. Returns the comparison to submit (after
    /// the task is reported finished).
    pub(crate) fn after_execution(
        &self,
        task: &Task,
        speculated: Option<Speculated>,
        committed_early: Option<bool>,
    ) -> Option<CompareJob> {
        let committed = take_committed_effects();
        // Always taken, so the capture stops.
        let real_inputs = take_loaded_inputs();
        for transaction in &committed {
            self.shared.versions.bump(&transaction.version_bumps);
        }
        let speculated = speculated?;
        match (committed_early, speculated.commit_by) {
            // Nothing to compare with: there was no real execution.
            (Some(true), Some(CommitBy::Version)) => {
                self.shared.record(Event::CommittedByVersion);
                return None;
            }
            (Some(true), Some(CommitBy::Value)) => {
                self.shared.record(Event::CommittedByValue);
                return None;
            }
            // Executed normally, but without capturing what to compare.
            (Some(_), _) => {
                self.shared.record(Event::CommitFallback);
                return None;
            }
            (None, _) => {}
        }
        Some(CompareJob {
            task: task.clone(),
            speculated,
            committed: committed
                .into_iter()
                .next()
                .and_then(|transaction| transaction.effects),
            real_inputs,
        })
    }

    /// Non-blocking.
    pub(crate) fn submit(&self, job: CompareJob) {
        if self.compares.try_send(job).is_err() {
            self.shared.record(Event::CompareDropped);
        }
    }
}

/// Acknowledges a request when dropped, including while a panic unwinds: with
/// several speculation threads, a thread that panicked without acknowledging
/// would make the end of the block wait forever (the other threads keep the
/// acknowledgement channel open).
struct AckOnDrop<'a>(&'a Sender<()>);

impl Drop for AckOnDrop<'_> {
    fn drop(&mut self) {
        // The scheduler thread may be gone (abort); nothing to do then.
        let _ = self.0.send(());
    }
}

/// A speculation thread's part; each speculation thread of a scheduler runs a
/// clone.
#[derive(Clone)]
pub(crate) struct Speculator {
    shared: Arc<Speculation>,
    requests: Receiver<SpeculationRequest>,
    compares: Receiver<CompareJob>,
    acks: Sender<()>,
    /// Upper bound of the idle sleep, at least `MIN_IDLE_SLEEP`.
    max_idle_sleep: Duration,
    /// Transactions with a higher compute-unit limit are not executed early.
    max_compute_unit_limit: u32,
    /// Commit mode: record as replay does, and keep the whole output.
    commit: Option<Recording>,
    /// Preload each claimed task's accounts before its early execution (see
    /// [`Preload`]).
    preload: bool,
    /// The early execution takes, from its preload, the accounts proven unchanged
    /// (see `do_speculate`). Only with `preload`.
    preload_reuse: bool,
    /// Verify mode for reused accounts (see `install_prefetched_accounts`).
    verify: bool,
}

impl Speculator {
    /// A speculation thread's loop. Requests go before comparisons, so the
    /// end of a block never waits behind comparisons. Exits once the scheduler
    /// thread and all handler threads are gone.
    pub(crate) fn run(self) {
        // Registered here, before any request.
        LazyLock::force(&SHADOW_REPLAY_QUEUE_WAIT_US);
        LazyLock::force(&SHADOW_REPLAY_PART_DURATION_CHILDREN);
        let (mut requests_open, mut compares_open) = (true, true);
        let mut idle_sleep = MIN_IDLE_SLEEP;
        while requests_open || compares_open {
            let mut worked = false;
            if requests_open {
                match self.requests.try_recv() {
                    Ok(request) => {
                        let task_id = request.task.task_id();
                        // Dropped after `speculate` dropped the request (and its bank), also
                        // if it panics.
                        let ack = AckOnDrop(&self.acks);
                        self.speculate(request);
                        drop(ack);
                        sleepless_testing::at(CheckPoint::SpeculationAcked(task_id));
                        worked = true;
                    }
                    Err(TryRecvError::Empty) => {}
                    Err(TryRecvError::Disconnected) => requests_open = false,
                }
            }
            if !worked && compares_open {
                match self.compares.try_recv() {
                    Ok(job) => {
                        self.compare(job);
                        worked = true;
                    }
                    Err(TryRecvError::Empty) => {}
                    Err(TryRecvError::Disconnected) => compares_open = false,
                }
            }
            if worked {
                idle_sleep = MIN_IDLE_SLEEP;
            } else if requests_open || compares_open {
                sleep(idle_sleep);
                idle_sleep = idle_sleep.saturating_mul(2).min(self.max_idle_sleep);
            }
        }
    }

    /// Consumes the request, so its bank reference is dropped before the
    /// acknowledgement is sent.
    fn speculate(
        &self,
        SpeculationRequest {
            task,
            bank,
            offered_at,
        }: SpeculationRequest,
    ) {
        SHADOW_REPLAY_QUEUE_WAIT_US.observe(offered_at.elapsed().as_micros() as f64);
        let task_id = task.task_id();
        sleepless_testing::at(CheckPoint::SpeculationStarted(task_id));
        self.shared.record(Event::Offered);
        #[cfg(test)]
        self.shared.panic_if_requested(task_id);
        let event = self.do_speculate(&task, &bank);
        self.shared.record(event);
        drop((task, bank));
        sleepless_testing::at(CheckPoint::Speculated(task_id));
    }

    fn do_speculate(&self, task: &Task, bank: &Bank) -> Event {
        if self.shared.cancelled.load(Ordering::Relaxed) {
            return Event::Cancelled;
        }
        let key = task_key(task);
        if !self.shared.begin(key) {
            return Event::TooLate;
        }
        // Metrics only: observed when dropped, at the end, after any `finish`.
        let mut parts = PartsSample::default();
        // `prepare`: the lock set and version read, then the batch (both with preload on and off).
        let mut prepare = Duration::ZERO;
        let transaction = task.transaction();
        // Preload: versions read BEFORE the preload's loads, and reused by the early execution
        // below (still before its own loads). Sound, but older than reading them right before
        // the early execution, so with preload on more early results are judged stale.
        let mut preloaded = None;
        // Preload reuse: the preloaded accounts, if stored and reuse is on.
        let mut reusable = None;
        if self.preload {
            let read_start = Instant::now();
            let (lock_set, account_keys_len) = lock_set(transaction);
            let versions = self.shared.versions.read(&lock_set);
            prepare = read_start.elapsed();
            let preload_start = Instant::now();
            match self.preload(
                task,
                transaction,
                bank,
                &lock_set,
                account_keys_len,
                &versions,
            ) {
                PreloadStep::Taken => {
                    // The real execution took the entry; `finish` removes its `Executed` marker.
                    self.shared.finish(key, None);
                    self.shared.record(Event::TooLateAfterStart);
                    return Event::TooLate;
                }
                // Only a preload that was stored is timed (the others load nothing or stop early).
                PreloadStep::Stored(accounts) => {
                    parts.set(PART_PRELOAD, preload_start.elapsed());
                    reusable = accounts;
                }
                PreloadStep::NotStored => {}
            }
            if self.shared.cancelled.load(Ordering::Relaxed) {
                self.shared.finish(key, None);
                return Event::Cancelled;
            }
            preloaded = Some((lock_set, account_keys_len, versions));
        }
        if !is_speculation_candidate(bank, transaction, self.max_compute_unit_limit) {
            // Metrics only: the compute-unit cap is the only reason.
            if is_speculation_candidate(bank, transaction, u32::MAX) {
                self.shared.record(Event::IneligibleCuLimit);
            }
            self.shared.finish(key, None);
            return Event::Ineligible;
        }

        // Read the versions BEFORE anything is loaded (see the module doc).
        let read_start = Instant::now();
        let (lock_set, account_keys_len, versions) = preloaded.unwrap_or_else(|| {
            let (lock_set, account_keys_len) = lock_set(transaction);
            let versions = self.shared.versions.read(&lock_set);
            (lock_set, account_keys_len, versions)
        });
        prepare = prepare.saturating_add(read_start.elapsed());

        sleepless_testing::at(CheckPoint::BeforeEarlyExecution(task.task_id()));
        let batch_start = Instant::now();
        // Preload reuse, decided as late as possible: the preloaded accounts `prefetch_set` allows
        // (account keys, no programs, version unchanged since `versions` were read). The result
        // keeps `versions`, read BEFORE the preload's loads, and they must never be refreshed here:
        // that is what makes committing a result computed from these values sound. A commit by
        // version then proves no commit touched them since; otherwise a commit by value re-reads
        // the bank (see the module doc). The capture records exactly the state each load used, a
        // reused one included, also a fee payer the load filter rejected (see
        // `Bank::get_account_shared_data_if`): never a fresh read, which a commit could have
        // changed since.
        let reuse = reusable
            .map(|accounts| {
                let changed = self.shared.versions.changed(&lock_set, &versions);
                prefetch_set(&lock_set, &changed, account_keys_len, &accounts)
            })
            .filter(|accounts| !accounts.is_empty());
        // Tests only (empty functions otherwise), passed whether or not anything is reused: lets a
        // test land a conflicting commit between the reuse decision and the early execution's
        // loads.
        sleepless_testing::at(CheckPoint::ReuseDecided(task.task_id()));
        sleepless_testing::at(CheckPoint::BeforeEarlyExecutionLoads(task.task_id()));
        let batch = bank.prepare_unlocked_batch_from_single_tx(transaction);
        let recording = self.commit.unwrap_or_default();
        parts.set(PART_PREPARE, prepare.saturating_add(batch_start.elapsed()));
        // Kept for `agave_shadow_replay_part_duration_us`; never merged into replay's timings.
        let mut timings = ExecuteTimings::default();
        // Installed around the early execution only; uninstalled when finished (or dropped, also
        // on panic).
        let reuse_guard = reuse
            .map(|accounts| install_prefetched_accounts(bank.bank_id(), accounts, self.verify));
        let start = Instant::now();
        start_loaded_inputs_capture();
        let output = bank.speculatively_load_and_execute_transactions(
            &batch,
            ExecutionRecordingConfig::new_single_setting(recording.record),
            recording.log_messages_bytes_limit,
            &mut timings,
        );
        // Taken right away, so the capture stops whatever the outcome.
        let inputs = take_loaded_inputs();
        if let Some(guard) = reuse_guard {
            self.shared.record_reuse(guard.finish());
        }
        let total = start.elapsed();
        SHADOW_REPLAY_DURATION_US.observe(total.as_micros() as f64);
        let finish_start = Instant::now();
        drop(batch);

        let Some(output) = output else {
            self.shared.finish(key, None);
            return Event::Refused;
        };
        let effects = match output.processing_results.first() {
            Some(Err(TransactionError::ProgramCacheHitMaxLimit)) => {
                self.shared.finish(key, None);
                return Event::CacheMiss;
            }
            Some(result) => transaction_effects(transaction, result),
            None => None,
        };
        let Some(effects) = effects else {
            self.shared.finish(key, None);
            return Event::NotProcessed;
        };
        let result = Box::new(SpeculativeResult {
            lock_set,
            account_keys_len,
            versions,
            effects,
            inputs,
            bank_id: bank.bank_id(),
            finished_at: Instant::now(),
            output: self.commit.map(|_| (output, bank.bank_id())),
        });
        let stored = self.shared.finish(key, Some(result));
        // Only early executions that produced a result: `cache_miss`/`not_processed` stop early.
        parts.set_execution(early_execution_parts(total, &timings));
        parts.set(PART_FINISH, finish_start.elapsed());
        if stored {
            Event::Speculated
        } else {
            self.shared.record(Event::TooLateAfterStart);
            Event::TooLate
        }
    }

    /// Preloads `task`'s account keys, if it is a candidate (no vote, no loader key, a known
    /// compute budget) and this session's preload budget is not spent, and stores them in its
    /// entry (claimed with `begin`). `lock_set`/`versions` must have been read before.
    /// [`PreloadStep::Taken`] if the real execution took the entry meanwhile.
    fn preload(
        &self,
        task: &Task,
        transaction: &impl TransactionWithMeta,
        bank: &Bank,
        lock_set: &[Pubkey],
        account_keys_len: usize,
        versions: &[u64],
    ) -> PreloadStep {
        if !is_speculation_candidate(bank, transaction, u32::MAX) {
            return PreloadStep::NotStored;
        }
        if self.shared.preloaded_bytes.load(Ordering::Relaxed) >= SESSION_PRELOAD_MAX_DATA_BYTES {
            self.shared.record(Event::PreloadSkipped);
            return PreloadStep::NotStored;
        }
        let Some((accounts, data_bytes)) =
            preload_account_keys(bank, transaction, PRELOAD_MAX_DATA_BYTES, || {
                self.shared.cancelled.load(Ordering::Relaxed)
            })
        else {
            return PreloadStep::NotStored;
        };
        self.shared.preloaded_bytes.fetch_add(
            u64::try_from(data_bytes).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
        // Preload reuse: a copy for the early execution (Arc-shared account data).
        let reusable = self.preload_reuse.then(|| accounts.clone());
        let preload = Box::new(Preload {
            lock_set: lock_set.to_vec(),
            account_keys_len,
            versions: versions.to_vec(),
            accounts,
            bank_id: bank.bank_id(),
        });
        match self.shared.set_preload(task_key(task), preload) {
            Ok(()) => {
                self.shared.record(Event::Preloaded);
                sleepless_testing::at(CheckPoint::Preloaded(task.task_id()));
                PreloadStep::Stored(reusable)
            }
            // Dropped here, outside the table lock.
            Err(_preload) => PreloadStep::Taken,
        }
    }

    fn compare(&self, job: CompareJob) {
        let CompareJob {
            task,
            speculated:
                Speculated {
                    result,
                    valid,
                    unblocked_at,
                    real_start,
                    ..
                },
            committed,
            real_inputs,
        } = job;
        let matched = committed.map(|committed| result.effects == committed);
        let same_inputs = match (&result.inputs, &real_inputs) {
            (Some(early), Some(real)) if !early.is_empty() && !real.is_empty() => {
                Some(early == real)
            }
            _ => None,
        };
        let ready_before_unblock =
            unblocked_at.is_some_and(|unblocked_at| result.finished_at <= unblocked_at);
        let events = comparison_events(valid, matched, same_inputs, ready_before_unblock);
        if events[0] == Some(Event::ValidMismatch)
            && MISMATCH_LOGS.fetch_add(1, Ordering::Relaxed) < MAX_MISMATCH_LOGS
        {
            warn!(
                "shadow replay: an early execution judged valid differs from the committed one; \
                 signature: {}",
                signature_of(task.transaction())
            );
        }
        if is_usable(valid, matched, same_inputs) {
            SHADOW_REPLAY_READY_LEAD_US.observe(
                real_start
                    .saturating_duration_since(result.finished_at)
                    .as_micros() as f64,
            );
        }
        for event in events.into_iter().flatten() {
            self.shared.record(event);
        }
    }
}

#[cfg(test)]
mod tests {
    use {super::*, std::assert_matches};

    #[test]
    fn test_account_versions() {
        let versions = AccountVersions::new(4);
        let (a, b) = (Pubkey::new_unique(), Pubkey::new_unique());
        let read = versions.read(&[a, b]);
        assert!(versions.unchanged(&[a, b], &read));
        versions.bump(&[a]);
        assert!(!versions.unchanged(&[a, b], &read));
        assert!(!versions.unchanged(&[a], &read[..1]));
        // Mismatched lengths are never valid.
        assert!(!versions.unchanged(&[a, b], &read[..1]));
        let read = versions.read(&[a, b]);
        assert!(versions.unchanged(&[a, b], &read));
        assert!(format!("{versions:?}").contains("16"));
    }

    #[test]
    fn test_account_versions_spread_sequential_addresses() {
        // `Pubkey::new_unique()` addresses differ only in a few bytes; they must still land in
        // different slots (a shared slot makes unrelated accounts look modified).
        let versions = AccountVersions::new(10);
        let addresses: Vec<_> = (0..64).map(|_| Pubkey::new_unique()).collect();
        let slots: std::collections::HashSet<_> = addresses
            .iter()
            .map(|address| versions.version(address).unwrap() as *const AtomicU64)
            .collect();
        assert!(slots.len() > 56, "{} distinct slots", slots.len());
    }

    fn dummy_task(task_id: OrderedTaskId) -> Task {
        use {
            solana_keypair::Keypair,
            solana_runtime_transaction::runtime_transaction::ReplayTransaction,
            solana_unified_scheduler_logic::{Capability, SchedulingStateMachine, UsageQueue},
        };
        let transaction = ReplayTransaction::from(solana_system_transaction::transfer(
            &Keypair::new(),
            &Pubkey::new_unique(),
            1,
            solana_hash::Hash::default(),
        ));
        SchedulingStateMachine::create_task(transaction, task_id, &mut |_| {
            UsageQueue::new(&Capability::FifoQueueing)
        })
    }

    // `FeeDetails` is not a dependency of this crate, so it can't be named here.
    #[allow(clippy::default_trait_access)]
    fn dummy_result() -> Box<SpeculativeResult> {
        Box::new(SpeculativeResult {
            lock_set: vec![],
            account_keys_len: 0,
            versions: vec![],
            effects: TransactionEffects {
                stored: vec![],
                status: Ok(()),
                executed_units: 0,
                fee_details: Default::default(),
                loaded_accounts_data_size: 0,
            },
            inputs: None,
            bank_id: BankId::new(0),
            finished_at: Instant::now(),
            output: None,
        })
    }

    #[test]
    fn test_commit_requested() {
        assert!(commit_requested(Some("1")));
        for value in [None, Some("0"), Some(""), Some("true"), Some(" 1")] {
            assert!(!commit_requested(value), "{value:?}");
        }
    }

    #[test]
    fn test_prefetch_set() {
        let genesis_config =
            solana_runtime::genesis_utils::create_genesis_config(1_000_000_000).genesis_config;
        let bank = Bank::new_for_tests(&genesis_config);
        let payer = *genesis_config
            .accounts
            .iter()
            .find(|(_, account)| !account.executable && account.lamports > 0)
            .unwrap()
            .0;
        // Executable: a program input.
        let program: Pubkey = "11111111111111111111111111111111".parse().unwrap();
        let [other, dead, programdata] = [0; 3].map(|_| Pubkey::new_unique());
        let mut inputs: LoadedInputs = vec![
            (payer, bank.get_account(&payer)),
            (other, bank.get_account(&payer)),
            (program, bank.get_account(&program)),
            (dead, None),
        ];
        inputs.sort_by_key(|(address, _)| *address);
        assert_eq!(program_inputs(&inputs), vec![program]);
        // Account keys, then one implicit read lock.
        let lock_set = [payer, other, program, dead, programdata];
        let prefetched = |changed: [bool; 5], account_keys_len: usize| {
            let set = prefetch_set(&lock_set, &changed, account_keys_len, &inputs);
            // Entries as loaded, in input (address) order.
            assert!(set.iter().all(|entry| inputs.contains(entry)));
            assert!(set.is_sorted_by_key(|(address, _)| *address));
            let mut addresses: Vec<_> = set.into_iter().map(|(address, _)| address).collect();
            addresses.sort();
            addresses
        };
        let sorted = |mut addresses: Vec<Pubkey>| {
            addresses.sort();
            addresses
        };
        // Nothing changed: every input but the program, accounts that didn't exist too.
        assert_eq!(prefetched([false; 5], 4), sorted(vec![payer, other, dead]));
        // A changed account key is loaded again; the implicit lock doesn't matter here.
        assert_eq!(
            prefetched([true, false, false, false, true], 4),
            sorted(vec![other, dead])
        );
        // Only account keys.
        assert_eq!(prefetched([false; 5], 2), sorted(vec![payer, other]));
        // Mismatched lengths: nothing.
        assert!(prefetch_set(&lock_set, &[false; 4], 4, &inputs).is_empty());
        assert!(prefetch_set(&lock_set, &[false; 5], 6, &inputs).is_empty());
    }

    #[test]
    fn test_commit_decision() {
        let [payer, other, program, programdata] = [0; 4].map(|_| Pubkey::new_unique());
        // Account keys, then one implicit read lock.
        let lock_set = [payer, other, program, programdata];
        // Every program input is in the lock set: the program data mapping is never needed.
        let unused = || -> Vec<(Pubkey, Pubkey)> { panic!("program data mapping not needed") };
        let decide = |changed: [bool; 4], programs: &[Pubkey], same_values: bool| {
            commit_decision(&lock_set, &changed, 3, programs, unused, || same_values)
        };
        // Nothing changed: by version, whatever the values.
        assert_eq!(
            decide([false; 4], &[program], false),
            Some(CommitBy::Version)
        );
        // A non-program account changed version: by value only.
        assert_eq!(
            decide([true, false, false, false], &[program], true),
            Some(CommitBy::Value)
        );
        assert_eq!(decide([true, false, false, false], &[program], false), None);
        // A program changed version (e.g. upgraded): never, even with the same values.
        assert_eq!(decide([false, false, true, false], &[program], true), None);
        // An implicit read lock (program data) changed: never.
        assert_eq!(decide([false, false, false, true], &[program], true), None);
        // Inconsistent lengths: never.
        assert_eq!(
            commit_decision(&lock_set, &[false; 3], 3, &[], unused, || true),
            None
        );
    }

    #[test]
    fn test_by_value_inputs() {
        let [payer, other, program, implicit, programdata, twice] =
            [0; 6].map(|_| Pubkey::new_unique());
        // The filter only looks at addresses; one kept input carries a real account, to check
        // that values are passed through as captured.
        let genesis_config =
            solana_runtime::genesis_utils::create_genesis_config(1_000_000_000).genesis_config;
        let bank = Bank::new_for_tests(&genesis_config);
        let mint = *genesis_config
            .accounts
            .iter()
            .find(|(_, account)| !account.executable && account.lamports > 0)
            .unwrap()
            .0;
        let payer_account = bank.get_account(&mint);
        assert!(payer_account.is_some());
        let mut inputs: LoadedInputs = [payer, other, program, implicit, programdata, twice]
            .map(|address| (address, None))
            .to_vec();
        inputs[0].1 = payer_account.clone();
        inputs.sort_by_key(|(address, _)| *address);
        // Account keys, then implicit read locks; `twice` appears twice with mixed flags.
        let lock_set = [payer, other, program, twice, implicit, twice];
        let changed = [true, false, false, false, false, true];
        let kept: Vec<Pubkey> = by_value_inputs(&lock_set, &changed, &inputs)
            .into_iter()
            .map(|(address, _)| address)
            .collect();
        let mut expected = vec![
            // (b) changed by version.
            payer,
            // (a) outside the lock set (program data under the size floor).
            programdata,
            // (d) one of its occurrences changed.
            twice,
        ];
        expected.sort();
        // (c) unchanged account keys (`other`, `program`) and implicit read locks are skipped.
        assert_eq!(kept, expected);
        // Values are kept as captured.
        let kept_inputs = by_value_inputs(&lock_set, &changed, &inputs);
        assert!(kept_inputs.iter().all(|kept| inputs.contains(kept)));
        assert_eq!(
            kept_inputs
                .iter()
                .find(|(address, _)| *address == payer)
                .map(|(_, account)| account.clone()),
            Some(payer_account)
        );
        // Nothing changed: nothing to re-read except inputs outside the lock set.
        assert_eq!(
            by_value_inputs(&lock_set, &[false; 6], &inputs)
                .into_iter()
                .map(|(address, _)| address)
                .collect::<Vec<_>>(),
            vec![programdata]
        );
        // Mismatched lengths: `zip` stops early, so nothing beyond `changed` is ever proven.
        assert!(
            by_value_inputs(&lock_set, &[false; 2], &inputs)
                .iter()
                .any(|(address, _)| *address == program)
        );
    }

    /// Program data outside the lock set (no implicit read locks under
    /// `loaderv3_programdata_size_floor`): covered by its program's version, plus the values.
    #[test]
    fn test_commit_decision_program_data_outside_lock_set() {
        let [payer, other, program, programdata, implicit_only] =
            [0; 5].map(|_| Pubkey::new_unique());
        // Account keys only.
        let lock_set = [payer, other, program];
        let mapping = vec![(programdata, program)];
        let decide = |changed: [bool; 3],
                      programs: &[Pubkey],
                      program_data: Vec<(Pubkey, Pubkey)>,
                      same_values: bool| {
            commit_decision(
                &lock_set,
                &changed,
                3,
                programs,
                || program_data,
                || same_values,
            )
        };
        let programs = [program, programdata];
        // A non-program account changed; the program, which the program data belongs to, didn't:
        // by value, if the values (program data included) are the same.
        assert_eq!(
            decide([true, false, false], &programs, mapping.clone(), true),
            Some(CommitBy::Value)
        );
        assert_eq!(
            decide([true, false, false], &programs, mapping.clone(), false),
            None
        );
        // The program changed version (e.g. upgraded): never. Also when the program data is the
        // only program input, so that the program data rule itself must refuse it.
        assert_eq!(
            decide([true, false, true], &programs, mapping.clone(), true),
            None
        );
        assert_eq!(
            decide([true, false, true], &[programdata], mapping.clone(), true),
            None
        );
        assert_eq!(
            decide([true, false, false], &[programdata], mapping.clone(), true),
            Some(CommitBy::Value)
        );
        // Program data with no known program: never.
        assert_eq!(decide([true, false, false], &programs, vec![], true), None);
        assert_eq!(
            decide(
                [true, false, false],
                &programs,
                vec![(Pubkey::new_unique(), program)],
                true
            ),
            None
        );
        // Its program isn't an account key: never, even if it is in the lock set as an implicit
        // read lock.
        assert_eq!(
            decide(
                [true, false, false],
                &programs,
                vec![(programdata, Pubkey::new_unique())],
                true
            ),
            None
        );
        let with_implicit = [payer, other, program, implicit_only];
        assert_eq!(
            commit_decision(
                &with_implicit,
                &[true, false, false, false],
                3,
                &[implicit_only, programdata],
                || vec![(programdata, implicit_only)],
                || true,
            ),
            None
        );
        // Any other program input outside the lock set: never.
        assert_eq!(
            decide(
                [true, false, false],
                &[program, programdata, Pubkey::new_unique()],
                mapping.clone(),
                true
            ),
            None
        );
        // Nothing changed: by version, without the mapping.
        assert_eq!(
            commit_decision(
                &lock_set,
                &[false; 3],
                3,
                &programs,
                || -> Vec<(Pubkey, Pubkey)> { panic!("program data mapping not needed") },
                || false,
            ),
            Some(CommitBy::Version)
        );
    }

    #[test]
    fn test_comparison_events() {
        use Event::*;
        // Nothing committed: only that.
        for valid in [true, false] {
            assert_eq!(
                comparison_events(valid, None, Some(true), true),
                [Some(CommittedUnprocessed), None, None]
            );
        }
        // Valid by version.
        assert_eq!(
            comparison_events(true, Some(true), Some(true), true),
            [Some(ValidMatch), None, Some(ValidMatchBeforeUnblock)]
        );
        assert_eq!(
            comparison_events(true, Some(true), Some(true), false),
            [Some(ValidMatch), None, None]
        );
        assert_eq!(
            comparison_events(true, Some(true), Some(false), true),
            [
                Some(ValidMatch),
                Some(ValidInputsDiffer),
                Some(ValidMatchBeforeUnblock)
            ]
        );
        assert_eq!(
            comparison_events(true, Some(false), Some(true), true),
            [Some(ValidMismatch), None, None]
        );
        assert_eq!(
            comparison_events(true, Some(true), None, false),
            [Some(ValidMatch), Some(InputsUnavailable), None]
        );
        // Stale by version, same inputs: valid by value.
        assert_eq!(
            comparison_events(false, Some(true), Some(true), true),
            [
                Some(StaleMatch),
                Some(StaleSameInputsMatch),
                Some(SameInputsMatchBeforeUnblock)
            ]
        );
        assert_eq!(
            comparison_events(false, Some(true), Some(true), false),
            [Some(StaleMatch), Some(StaleSameInputsMatch), None]
        );
        assert_eq!(
            comparison_events(false, Some(false), Some(true), true),
            [Some(StaleMismatch), Some(StaleSameInputsMismatch), None]
        );
        // Stale with different inputs: nothing extra, also when it happened to match.
        assert_eq!(
            comparison_events(false, Some(true), Some(false), true),
            [Some(StaleMatch), None, None]
        );
        assert_eq!(
            comparison_events(false, Some(false), Some(false), true),
            [Some(StaleMismatch), None, None]
        );
        assert_eq!(
            comparison_events(false, Some(true), None, true),
            [Some(StaleMatch), Some(InputsUnavailable), None]
        );

        assert!(is_usable(true, Some(true), None));
        assert!(is_usable(false, Some(true), Some(true)));
        assert!(!is_usable(false, Some(true), Some(false)));
        assert!(!is_usable(true, Some(false), Some(true)));
        assert!(!is_usable(true, None, Some(true)));
    }

    #[test]
    fn test_max_compute_unit_limit() {
        let default = MAX_SPECULATIVE_COMPUTE_UNIT_LIMIT;
        let ceiling = MAX_SPECULATIVE_COMPUTE_UNIT_LIMIT_CEILING;
        // Unset or not a whole number: the default.
        for value in [None, Some(""), Some("lots"), Some("-5"), Some("1.5e6")] {
            assert_eq!(max_compute_unit_limit(value), default, "{value:?}");
        }
        assert_eq!(max_compute_unit_limit(Some(" 1000000 ")), 1_000_000);
        assert_eq!(max_compute_unit_limit(Some("1400000")), ceiling);
        assert_eq!(max_compute_unit_limit(Some("0")), 1);
        // Above the protocol maximum, also beyond u32: no cap, not the default.
        assert_eq!(max_compute_unit_limit(Some("1400001")), ceiling);
        assert_eq!(max_compute_unit_limit(Some("5000000000")), ceiling);
        // Beyond u64: not a number, the default.
        assert_eq!(
            max_compute_unit_limit(Some("99999999999999999999")),
            default
        );
    }

    #[test]
    fn test_early_execution_parts() {
        let mut timings = ExecuteTimings::default();
        timings.metrics[ExecuteTimingType::CheckUs] += 3;
        timings.metrics[ExecuteTimingType::ValidateFeesUs] += 5;
        timings.metrics[ExecuteTimingType::LoadUs] += 20;
        timings.metrics[ExecuteTimingType::ExecuteUs] += 150;
        timings.metrics[ExecuteTimingType::FilterExecutableUs] += 1;
        timings.metrics[ExecuteTimingType::ProgramCacheUs] += 4;
        timings.execute_accessories.process_message_us += 130;
        timings.details.execute_us += 90;
        timings.details.serialize_us += 12;
        timings.details.create_vm_us += 7;
        timings.metrics[ExecuteTimingType::CollectBalancesUs] += 2;
        // Not a part of an early execution: never reported.
        timings.metrics[ExecuteTimingType::StoreUs] += 99;
        let parts = early_execution_parts(Duration::from_micros(208), &timings);
        let untimed = 208 - (3 + 5 + 20 + 150 + 2);
        assert_eq!(parts, [208, 3, 5, 20, 150, 5, 130, 90, 12, 7, 2, untimed]);
        // The labels the values are observed under.
        assert_eq!(
            SHADOW_REPLAY_PARTS[..EXECUTION_PARTS],
            [
                "total",
                "check",
                "validate_fees",
                "load",
                "execute",
                "program_cache",
                "process_message",
                "vm_execute_inner",
                "vm_serialize",
                "vm_create",
                "balances",
                "untimed"
            ]
        );
        assert_eq!(
            [
                SHADOW_REPLAY_PARTS[PART_FINISH],
                SHADOW_REPLAY_PARTS[PART_PREPARE],
                SHADOW_REPLAY_PARTS[PART_PRELOAD]
            ],
            ["finish", "prepare", "preload"]
        );
        // Timers that add up to more than the wall time (each truncates to whole us): `untimed`
        // saturates at 0, it never underflows.
        let parts = early_execution_parts(Duration::from_micros(100), &timings);
        assert_eq!(parts[0], 100);
        assert_eq!(parts[EXECUTION_PARTS - 1], 0);

        // A sample observes what was set when dropped (other tests may observe concurrently, so
        // only an increase is checked).
        let count = |part: usize| SHADOW_REPLAY_PART_DURATION_CHILDREN[part].get_sample_count();
        let preload_before = count(PART_PRELOAD);
        let mut sample = PartsSample::default();
        sample.set(PART_PRELOAD, Duration::from_micros(40));
        drop(sample);
        assert!(count(PART_PRELOAD) > preload_before);
    }

    #[test]
    fn test_max_idle_sleep() {
        assert_eq!(max_idle_sleep(None), DEFAULT_MAX_IDLE_SLEEP);
        assert_eq!(max_idle_sleep(Some("soon")), DEFAULT_MAX_IDLE_SLEEP);
        assert_eq!(max_idle_sleep(Some("-5")), DEFAULT_MAX_IDLE_SLEEP);
        assert_eq!(max_idle_sleep(Some(" 200 ")), Duration::from_micros(200));
        assert_eq!(max_idle_sleep(Some("0")), MIN_IDLE_SLEEP);
        assert_eq!(max_idle_sleep(Some("1000000")), MAX_IDLE_SLEEP_LIMIT);
    }

    #[test]
    fn test_table_early_result_taken_by_real_execution() {
        let speculation = Speculation::new(Arc::new(AccountVersions::new(4)));
        let key = task_key(&dummy_task(0));
        assert!(speculation.begin(key));
        assert!(speculation.finish(key, Some(dummy_result())));
        assert_matches!(speculation.take_for_execution(key), Taken::Result(_));
        // Taken once only.
        assert_matches!(speculation.take_for_execution(key), Taken::Nothing);
    }

    #[test]
    fn test_table_real_execution_first() {
        let speculation = Speculation::new(Arc::new(AccountVersions::new(4)));
        // Real execution before the early one starts: the early one is skipped.
        let key = task_key(&dummy_task(0));
        assert_matches!(speculation.take_for_execution(key), Taken::Nothing);
        assert!(!speculation.begin(key));
        // Real execution while the early one runs: its result is discarded.
        let key = task_key(&dummy_task(1));
        assert!(speculation.begin(key));
        assert_matches!(speculation.take_for_execution(key), Taken::Running);
        assert!(!speculation.finish(key, Some(dummy_result())));
        assert!(speculation.table().is_empty());
    }

    #[test]
    fn test_table_no_result() {
        let speculation = Speculation::new(Arc::new(AccountVersions::new(4)));
        let key = task_key(&dummy_task(0));
        // Given up without a preload (e.g. ineligible): kept as `NoResult`, never claimed again.
        assert!(speculation.begin(key));
        assert!(!speculation.finish(key, None));
        assert!(!speculation.begin(key));
        assert_matches!(speculation.take_for_execution(key), Taken::NoResult);
        // Taken once only, and nothing is left behind once the late request (if any) is gone.
        assert_matches!(speculation.take_for_execution(key), Taken::Nothing);
        assert!(!speculation.begin(key));
        assert!(speculation.table().is_empty());
    }

    #[test]
    fn test_result_outcome() {
        use BlockedOutcome::*;
        // Committable wins, whatever else.
        for (valid, values_changed) in [(true, false), (false, true), (false, false)] {
            assert_eq!(result_outcome(true, valid, values_changed), CommitReady);
        }
        assert_eq!(result_outcome(false, true, false), ValidNotCommitted);
        assert_eq!(result_outcome(false, false, true), StaleValues);
        assert_eq!(result_outcome(false, false, false), StaleOther);
        // Every variant indexes its own label.
        let labels = [
            (CommitReady, "commit_ready"),
            (StaleValues, "stale_values"),
            (StaleOther, "stale_other"),
            (ValidNotCommitted, "valid_not_committed"),
            (Running, "running"),
            (NoResult, "no_result"),
            (NotStarted, "not_started"),
        ];
        assert_eq!(labels.len(), BLOCKED_OUTCOME_COUNT);
        for (outcome, label) in labels {
            assert_eq!(SHADOW_REPLAY_BLOCKED_OUTCOMES[outcome as usize], label);
        }
    }

    /// Every blocked task is counted with exactly one outcome; tasks not
    /// dispatched as blocked are not counted. Per-scheduler counts, so parallel
    /// tests don't interfere.
    #[test]
    fn test_before_execution_outcomes() {
        use BlockedOutcome::*;
        let genesis_config =
            solana_runtime::genesis_utils::create_genesis_config(1_000_000_000).genesis_config;
        let bank = Arc::new(Bank::new_for_tests(&genesis_config));
        let (shared, _scheduler, handler, _speculator) = new_speculation(
            Arc::new(AccountVersions::new(4)),
            &bank,
            DEFAULT_MAX_IDLE_SLEEP,
            MAX_SPECULATIVE_COMPUTE_UNIT_LIMIT,
            None,
            false,
            false,
            false,
            false,
        );
        let tasks: Vec<_> = (0..7).map(dummy_task).collect();
        let keys: Vec<_> = tasks.iter().map(task_key).collect();
        // 0: never taken by a speculation thread.
        // 1: taken, still running.
        assert!(shared.begin(keys[1]));
        // 2: given up, no preload.
        assert!(shared.begin(keys[2]));
        assert!(!shared.finish(keys[2], None));
        // 3: given up, with a preload.
        assert!(shared.begin(keys[3]));
        assert!(shared.set_preload(keys[3], dummy_preload()).is_ok());
        assert!(!shared.finish(keys[3], None));
        // 4: preloaded, early execution still running.
        assert!(shared.begin(keys[4]));
        assert!(shared.set_preload(keys[4], dummy_preload()).is_ok());
        // 5: an early result unchanged by version, commit mode off.
        assert!(shared.begin(keys[5]));
        assert!(shared.finish(keys[5], Some(dummy_result())));
        // 6: an early result, but the task was not dispatched as blocked: not counted.
        assert!(shared.begin(keys[6]));
        assert!(shared.finish(keys[6], Some(dummy_result())));

        // What the execution gets is the same as before these outcomes were counted: only task
        // 5's early result; prefetch is off, so no preload.
        for (index, task) in tasks[..6].iter().enumerate() {
            let taken = handler.before_execution(task, true, &bank);
            assert_eq!(taken.speculated.is_some(), index == 5, "task {index}");
            assert!(taken.preload.is_none(), "task {index}");
        }
        let not_blocked = handler.before_execution(&tasks[6], false, &bank);
        assert!(not_blocked.speculated.is_none());
        // A task not dispatched as blocked leaves its entry alone.
        assert_matches!(shared.table().get(&keys[6]), Some(Entry::Done(_)));

        let expected = [
            (CommitReady, 0),
            (StaleValues, 0),
            (StaleOther, 0),
            (ValidNotCommitted, 1),
            (Running, 2),
            (NoResult, 2),
            (NotStarted, 1),
        ];
        assert_eq!(expected.len(), BLOCKED_OUTCOME_COUNT);
        for (outcome, count) in expected {
            assert_eq!(shared.outcome_count(outcome), count, "{outcome:?}");
        }
        let total: u64 = expected
            .iter()
            .map(|(outcome, _)| shared.outcome_count(*outcome))
            .sum();
        assert_eq!(total, 6);
    }

    #[test]
    fn test_table_same_task_id_different_task() {
        let speculation = Speculation::new(Arc::new(AccountVersions::new(4)));
        let (task, other) = (dummy_task(7), dummy_task(7));
        assert!(speculation.begin(task_key(&task)));
        assert!(speculation.finish(task_key(&task), Some(dummy_result())));
        assert_matches!(
            speculation.take_for_execution(task_key(&other)),
            Taken::Nothing
        );
        assert_matches!(
            speculation.take_for_execution(task_key(&task)),
            Taken::Result(_)
        );
    }

    fn dummy_preload() -> Box<Preload> {
        Box::new(Preload {
            lock_set: vec![],
            account_keys_len: 0,
            versions: vec![],
            accounts: vec![],
            bank_id: BankId::new(0),
        })
    }

    #[test]
    fn test_table_preload() {
        let speculation = Speculation::new(Arc::new(AccountVersions::new(4)));
        let tasks: Vec<_> = (0..4).map(dummy_task).collect();
        let keys: Vec<_> = tasks.iter().map(task_key).collect();

        // An early result supersedes the preload.
        assert!(speculation.begin(keys[0]));
        assert!(speculation.set_preload(keys[0], dummy_preload()).is_ok());
        assert!(speculation.finish(keys[0], Some(dummy_result())));
        assert_matches!(speculation.take_for_execution(keys[0]), Taken::Result(_));

        // No early result (e.g. ineligible): the preload is kept, then taken.
        assert!(speculation.begin(keys[1]));
        assert!(speculation.set_preload(keys[1], dummy_preload()).is_ok());
        assert!(!speculation.finish(keys[1], None));
        assert_matches!(
            speculation.take_for_execution(keys[1]),
            Taken::Preload {
                early_running: false,
                ..
            }
        );

        // Taken while the early execution runs: the late result is discarded (`too_late`).
        assert!(speculation.begin(keys[2]));
        assert!(speculation.set_preload(keys[2], dummy_preload()).is_ok());
        assert_matches!(
            speculation.take_for_execution(keys[2]),
            Taken::Preload {
                early_running: true,
                ..
            }
        );
        assert!(!speculation.finish(keys[2], Some(dummy_result())));

        // Taken during the preload: the preload is given back, never stored over `Executed`.
        assert!(speculation.begin(keys[3]));
        assert_matches!(speculation.take_for_execution(keys[3]), Taken::Running);
        assert!(speculation.set_preload(keys[3], dummy_preload()).is_err());
        assert!(!speculation.finish(keys[3], None));

        // Nothing is left behind.
        assert!(speculation.table().is_empty());
        // A second preload of the same task is refused.
        assert!(speculation.begin(keys[0]));
        assert!(speculation.set_preload(keys[0], dummy_preload()).is_ok());
        assert!(speculation.set_preload(keys[0], dummy_preload()).is_err());
    }

    #[test]
    fn test_preload_account_keys() {
        use solana_runtime_transaction::runtime_transaction::ReplayTransaction;
        let genesis = solana_runtime::genesis_utils::create_genesis_config(1_000_000_000);
        let bank = Bank::new_for_tests(&genesis.genesis_config);
        let mint = genesis.mint_keypair;
        let missing = Pubkey::new_unique();
        let transaction = ReplayTransaction::from(solana_system_transaction::transfer(
            &mint,
            &missing,
            1,
            genesis.genesis_config.hash(),
        ));

        let (accounts, data_bytes) =
            preload_account_keys(&bank, &transaction, PRELOAD_MAX_DATA_BYTES, || false).unwrap();
        // Sorted, deduplicated, the missing account kept as `None`, the program id skipped.
        assert!(accounts.is_sorted_by_key(|(address, _)| *address));
        let mint_address = transaction.static_account_keys()[0];
        let mut expected = vec![
            (mint_address, bank.get_account(&mint_address)),
            (missing, None),
        ];
        expected.sort_by_key(|(address, _)| *address);
        assert_eq!(accounts, expected);
        assert_eq!(data_bytes, 0);

        // Cancelled: nothing.
        assert!(
            preload_account_keys(&bank, &transaction, PRELOAD_MAX_DATA_BYTES, || true).is_none()
        );
    }
    #[test]
    fn test_speculation_threads() {
        assert_eq!(speculation_threads(None), DEFAULT_SPECULATION_THREADS);
        assert_eq!(speculation_threads(Some("")), DEFAULT_SPECULATION_THREADS);
        assert_eq!(
            speculation_threads(Some("four")),
            DEFAULT_SPECULATION_THREADS
        );
        assert_eq!(speculation_threads(Some("-1")), DEFAULT_SPECULATION_THREADS);
        assert_eq!(speculation_threads(Some(" 2 ")), 2);
        // 0 does not turn shadow replay off (that is AGAVE_SHADOW_REPLAY): one thread.
        assert_eq!(speculation_threads(Some("0")), 1);
        assert_eq!(speculation_threads(Some("1000")), MAX_SPECULATION_THREADS);
    }

    #[test]
    fn test_ack_on_drop_acks_while_panicking() {
        let (sender, receiver) = crossbeam_channel::unbounded();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ack = AckOnDrop(&sender);
            panic!("shadow replay test: panic while holding an ack");
        }));
        assert!(result.is_err());
        assert_eq!(receiver.try_recv(), Ok(()));
        assert!(receiver.try_recv().is_err());
    }

    // The block-end wait (`wait_for_outstanding`) is tested end to end in
    // `tests::test_shadow_replay_block_waits_for_early_execution` and
    // `tests::test_shadow_replay_block_waits_for_all_early_executions`, and a
    // panicking speculation thread in `tests::test_shadow_replay_speculation_panic` (lib.rs).
}
