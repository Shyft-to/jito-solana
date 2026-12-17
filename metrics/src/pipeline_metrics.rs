//! Prometheus metric definitions for the shred-receive -> replay -> Geyser
//! notification pipeline. See `docs/perf/shred-to-geyser-prometheus-plan.md`
//! in the repo root for the design this implements.
//!
//! All durations are in **microseconds** (deliberate deviation from
//! Prometheus's usual base-unit-in-seconds convention).

use {
    crate::prometheus_metrics::{
        register_gauge_vec, register_histogram, register_histogram_vec, register_int_counter,
    },
    prometheus::{GaugeVec, Histogram, HistogramVec, IntCounter},
    std::sync::LazyLock,
};

/// Busy-duration of each shred-path operation, labeled by `stage`:
/// `receive`, `deserialize`, `dedup`, `filter`, `sign`, `retransmit`,
/// `verified_recv_wait` (time `window_service::run_insert` spends blocked in
/// `recv_timeout` waiting for the sigverify->window-service channel, plus
/// draining whatever had queued -- mostly reflects genuine idle wait unless
/// the channel has backlog, in which case pair it with
/// `VERIFIED_SHREDS_QUEUE_LENGTH`).
pub static SHRED_STAGE_DURATION_US: LazyLock<HistogramVec> = LazyLock::new(|| {
    register_histogram_vec(
        "agave_shred_stage_duration_us",
        "Duration of shred pipeline stages, in microseconds",
        &["stage"],
    )
});

/// Depth of the fetch/verified channels feeding the shred pipeline, labeled
/// by `channel`.
pub static SHRED_FETCH_QUEUE_LENGTH: LazyLock<GaugeVec> = LazyLock::new(|| {
    register_gauge_vec(
        "agave_shred_fetch_queue_length",
        "Depth of shred pipeline channels",
        &["channel"],
    )
});

pub static SHRED_PACKETS_DROPPED_TOTAL: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter(
        "agave_shred_packets_dropped_total",
        "Shred packets dropped before reaching sigverify",
    )
});

/// Time from a slot's first shred fetched to its LAST shred fetched (the
/// shred carrying the `LAST_SHRED_IN_SLOT` flag) -- i.e. how long it takes
/// this validator to receive all of a slot's shreds, start to finish. One
/// observation per slot. Added per explicit request, alongside
/// `path="tx_pipeline"` on `agave_end_to_end_duration_us`, to separate "how
/// spread out is shred arrival for a slot" from "how fast is the pipeline
/// once a shred has arrived."
pub static SHRED_ARRIVAL_SPREAD_US: LazyLock<Histogram> = LazyLock::new(|| {
    register_histogram(
        "agave_shred_arrival_spread_us",
        "Time from first to last shred fetched for a slot, in microseconds",
    )
});

/// Depth of the `verified_sender`/`verified_receiver` channel between
/// sigverify and `window_service::run_insert`, sampled once per `run_insert`
/// call right after `recv_timeout` succeeds (before the channel is drained
/// via `try_iter`, so it reflects genuine backlog rather than the emptiness
/// left behind by that same drain). Unbounded channel, added while chasing
/// an unaccounted gap between measured shred-path stages and the `deshred`
/// end-to-end p99 (see docs/perf/shred-to-geyser-prometheus-plan.md, "Phase 3
/// hypothesis 3").
pub static VERIFIED_SHREDS_QUEUE_LENGTH: LazyLock<prometheus::Gauge> = LazyLock::new(|| {
    crate::prometheus_metrics::register_gauge(
        "agave_verified_shreds_queue_length",
        "Depth of the verified-shreds channel between sigverify and window_service",
    )
});

/// Busy-duration of CompletedDataSetsService-specific work, labeled by
/// `stage`: `rocksdb_reread` (re-reading and re-deserializing shred entries
/// already held in memory by the window-service insert, per completed data
/// set) and `batch_total` (the whole drain-and-notify batch, reusing the
/// pre-existing `batch_measure` this service already computed for its legacy
/// datapoint).
pub static DESHRED_STAGE_DURATION_US: LazyLock<HistogramVec> = LazyLock::new(|| {
    register_histogram_vec(
        "agave_deshred_stage_duration_us",
        "Duration of CompletedDataSetsService-specific stages, in microseconds",
        &["stage"],
    )
});

/// Depth of the `CompletedDataSetsService` channel, sampled each time its
/// receiver thread loops. Added alongside `DESHRED_STAGE_DURATION_US` while
/// investigating an unaccounted ~17-25ms gap between the sum of measured
/// shred-path stages and the `deshred` end-to-end p99 -- if this stays near 0
/// while `rocksdb_reread`/`batch_total` are small too, the gap is neither a
/// queueing backlog nor blockstore re-read cost.
pub static COMPLETED_DATA_SETS_QUEUE_LENGTH: LazyLock<prometheus::Gauge> = LazyLock::new(|| {
    crate::prometheus_metrics::register_gauge(
        "agave_completed_data_sets_queue_length",
        "Depth of the CompletedDataSetsService channel",
    )
});

/// Depth of the (currently unbounded) `TransactionStatusService` channel,
/// sampled each time its receiver thread loops. A growing value here means
/// notify_transaction is falling behind commit, which shows up as inflated
/// `agave_replay_stage_duration_us{stage="tx_status_queue_wait"}` and
/// `agave_end_to_end_duration_us{path="executed_tx"}` values without any of
/// the execute/commit stages themselves being slow.
pub static TX_STATUS_QUEUE_LENGTH: LazyLock<prometheus::Gauge> = LazyLock::new(|| {
    crate::prometheus_metrics::register_gauge(
        "agave_tx_status_queue_length",
        "Depth of the TransactionStatusService channel",
    )
});

/// Busy-duration of the blockstore shred-store operation, labeled by
/// `phase`: `total`, `insert_shreds`, `write_batch`, `recovery`,
/// `insert_lock`, `commit_working_sets`, `index_meta`. `index_meta` is the
/// index-meta lookup time (`BlockstoreInsertionMetrics::index_meta_time_us`,
/// `get_index_meta_entry`), from both the insert and the erasure-recovery
/// paths; it overlaps `insert_shreds`/`recovery` rather than adding to them.
/// It is mostly RocksDB reads, but working-set hits are timed too, and each
/// lookup is truncated to whole microseconds, so it reads somewhat low.
pub static BLOCKSTORE_STORE_DURATION_US: LazyLock<HistogramVec> = LazyLock::new(|| {
    register_histogram_vec(
        "agave_blockstore_store_duration_us",
        "Duration of blockstore shred-store phases, in microseconds",
        &["phase"],
    )
});

/// Shreds handled by `window_service`'s blockstore insert calls, labeled by
/// `kind`:
/// - `received`: shreds passed to `attempt_shred_insertion`
///   (`BlockstoreInsertionMetrics::num_shreds`), i.e. after `run_insert`'s
///   deserialization dropped any that failed to parse.
/// - `inserted`: shreds actually inserted (`num_inserted`: accepted data and
///   coding shreds, in both the Original and Alternate columns; not
///   erasure-recovered ones).
///
/// Not updated when the insert call returns an error (same as the
/// `agave_blockstore_store_duration_us` phases), so both slightly undercount.
///
/// With `agave_blockstore_store_duration_us{phase="insert_shreds"}`, gives the
/// per-shred insert cost (`insert_shreds` sum / `received`) and shreds per
/// insert call (`received` / store count).
pub static BLOCKSTORE_INSERT_SHREDS_TOTAL: LazyLock<prometheus::IntCounterVec> =
    LazyLock::new(|| {
        crate::prometheus_metrics::register_int_counter_vec(
            "agave_blockstore_insert_shreds_total",
            "Shreds received by / inserted into the blockstore in window_service insert calls",
            &["kind"],
        )
    });

/// Busy-duration of each replay-path operation, labeled by `stage`:
/// `read_blockstore`, `collect_entries`, `execute`, `commit`.
pub static REPLAY_STAGE_DURATION_US: LazyLock<HistogramVec> = LazyLock::new(|| {
    register_histogram_vec(
        "agave_replay_stage_duration_us",
        "Duration of replay pipeline stages, in microseconds",
        &["stage"],
    )
});

/// Fine-grained breakdown of the `execute` stage above, labeled by `phase`:
/// `check`, `validate_fees`, `load`, `execute`, `store`, `program_cache`,
/// `filter_executable`, `collect_balances`, `collect_logs`,
/// `update_stakes_cache`, `update_executors`, `check_block_limits`. These
/// reuse Solana's own pre-existing `ExecuteTimings` cumulative counters
/// (snapshotted before/after each `execute` call and observed as a delta)
/// rather than adding new manual timers.
pub static EXECUTE_PHASE_DURATION_US: LazyLock<HistogramVec> = LazyLock::new(|| {
    register_histogram_vec(
        "agave_execute_phase_duration_us",
        "Fine-grained breakdown of the execute stage, in microseconds, from ExecuteTimings",
        &["phase"],
    )
});

/// Deeper breakdown of program execution specifically (a subset of `execute`
/// above), labeled by `phase`: `serialize`, `create_vm`, `execute_inner`,
/// `deserialize`, `get_or_create_executor`,
/// `create_executor_register_syscalls`, `create_executor_load_elf`,
/// `create_executor_verify_code`, `create_executor_jit_compile`. Also reuses
/// Solana's own `ExecuteDetailsTimings` cumulative counters.
///
/// Two more phases come from the VM memory pool's per-thread counters
/// (`solana_program_runtime::mem_pool::VmMemoryResetMetrics`):
/// `vm_stack_reset` and `vm_heap_reset`, the time spent returning each VM
/// execution's stack (the whole stack is zeroed) and heap (its mapped part)
/// to the pool. Both run inside the `execute_inner` span, so they are part of
/// it. `execute_inner` is truncated to whole microseconds per VM call while
/// these are summed in nanoseconds and divided once, so for batches of many
/// tiny CPI calls they can come close to, or slightly exceed, `execute_inner`.
pub static EXECUTE_DETAIL_DURATION_US: LazyLock<HistogramVec> = LazyLock::new(|| {
    register_histogram_vec(
        "agave_execute_detail_duration_us",
        "Deeper breakdown of program execution, in microseconds, from ExecuteDetailsTimings and \
         the VM memory pool",
        &["phase"],
    )
});

/// VM executions, CPI callees included, counted as stacks returned to (and
/// zeroed by) the VM memory pool while the bank's load-execute-commit path
/// (`Bank::load_execute_and_commit_transactions*`, which replay uses) executed
/// a batch. VM executions on other paths are not counted: the banking stage
/// (this node's own leader slots, which call `load_and_execute_transactions`
/// directly) and transaction simulation. The same applies to the
/// `vm_stack_reset`/`vm_heap_reset` phases. Divided by notified transactions
/// it approximates VM executions per transaction (a batch that fails block
/// verification after executing is counted but never notified; rare).
pub static EXECUTE_VM_CALLS_TOTAL: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter(
        "agave_execute_vm_calls_total",
        "VM executions (incl. CPI callees) during load-execute-commit batches",
    )
});

/// Per-transaction replay cost as seen by a unified-scheduler handler thread,
/// split by how the transaction reached the handler. Observed once per task by
/// the handler after it has sent the task back to the scheduler thread.
///
/// `queue`:
/// - `blocked`: the task came on the main runnable channel, i.e. it was
///   dispatched by `SchedulingStateMachine::schedule_next_unblocked_task` after
///   waiting for a conflicting earlier transaction (read-write or write-write
///   on some account) to finish. These are the non-first transactions of
///   conflict chains.
/// - `idle`: the task came on the aux channel: all its accounts were lockable
///   when it arrived (its conflicts, if any, had already finished). This
///   includes the first transaction of each conflict chain.
///
/// The former (since removed)
/// `agave_scheduler_queue_wait_duration_us{task="blocked"|"unblocked"}` used
/// the same split (`unblocked` there is `idle` here). Its numbers are not
/// directly comparable: it measured queue wait, not the handler's work, and
/// only for transactions the pipeline-latency tracker followed, while this
/// records every replayed transaction.
///
/// Most replayed transactions are votes, which run a builtin program, so all
/// their `vm_*` parts are 0. If the vote share differs between the queues,
/// compare `vm_*` across queues only after normalizing (e.g. per VM run with
/// `agave_execute_vm_calls_total`, or per non-zero sample).
///
/// `path`, how the handler ran the task:
/// - `executed`: normal execution, nothing served by the replay pipeline's
///   prefetch (verify-mode runs, which still read every account from
///   accounts-db, count here).
/// - `prefetched`: normal execution with at least one account served by the
///   prefetch overlay (`agave_replay_prefetch_accounts_total{outcome="hit"}`).
/// - `committed_early`: shadow-replay commit mode committed the task's proven
///   early result instead of executing it, so `load`, `execute`,
///   `validate_fees` and the `vm_*` parts are 0 and `handle` is the commit.
///   `check` is 0 too: the commit re-runs the age/duplicate/nonce check
///   without timing it, so that cost is in `untimed`. A commit that falls
///   back to a normal execution is `executed`, and its failed attempt (batch
///   preparation and the check) is also in that sample's `untimed`.
/// - `preloaded` (`AGAVE_REPLAY_PRELOAD=1`): normal execution with at least
///   one account served from the task's preload (no early result was ready).
///
/// Only blocked tasks are speculated or preloaded, so `idle` only has
/// `executed` samples. All queue x path x part children are registered up
/// front, so the impossible combinations export as all-zero series.
///
/// `part`, each from the task's own `ExecuteTimings` (every task starts from
/// fresh timings) except `handle`, `untimed` and `decide`:
/// - `handle`: wall time of the handler's work on the task: prepare the
///   batch, load/execute, commit, block cost check, vote send, priority-fee
///   cache update and the transaction-status batch. The handler's share of one
///   hop on a conflict chain (the rest is scheduler/channel hand-off).
/// - `check`: `CheckUs`, age (blockhash queue), duplicate (status cache),
///   compute-budget and nonce checks before loading.
/// - `validate_fees`: `ValidateFeesUs`, fee payer and nonce validation,
///   including their accounts-db loads (not part of `load`).
/// - `load`: `ExecuteTimingType::LoadUs`, loading the other accounts.
/// - `execute`: `ExecuteTimingType::ExecuteUs` (SVM execution of the loaded
///   transaction, including program-cache work and the post-execution checks).
/// - `program_cache`: `FilterExecutableUs` + `ProgramCacheUs`, the
///   program-cache part of `execute`.
/// - `process_message`: `execute_accessories.process_message_us`, the
///   instruction-processing part of `execute` (all instructions: builtins, VM
///   runs and CPIs). Not in Prometheus otherwise; only the legacy
///   `execute_accessories_process_message_us` datapoint reports it.
/// - `vm_execute_inner`, `vm_serialize`, `vm_create`: `details.execute_us`,
///   `details.serialize_us`, `details.create_vm_us`.
/// - `balances`: `CollectBalancesUs`, pre/post balance collection (only with a
///   transaction-status sender, e.g. RPC or Geyser).
/// - `store`: `StoreUs`, collecting and storing the accounts at commit.
/// - `commit_other`: `UpdateStakesCacheUs` + `UpdateTransactionStatuses` +
///   `CollectLogsUs`, the rest of the commit.
/// - `costs`: `CheckBlockLimitsUs`, the transaction cost calculation for the
///   block cost check.
/// - `untimed`: `handle` minus `check`, `validate_fees`, `load`, `execute`,
///   `balances`, `store`, `commit_other` and `costs` (saturating at 0): batch
///   preparation, environment setup, the execution gate, the commit-result
///   bookkeeping and, without the replay pipeline, the status/vote sends.
/// - `decide`: wall time of shadow replay's per-task decision before the
///   handler runs (taking the early result, the commit-by-value input check,
///   which reads accounts-db, and building the prefetch). Outside `handle`,
///   but on the conflict-chain critical path; 0 without shadow replay. The
///   conflict analyzer's wait (`agave_replay_conflict_wait_duration_us`) ends
///   after it, so it is already inside that wait: do not add both.
///
/// `load`, `execute` and the `vm_*` parts are the same per-transaction values
/// as `agave_execute_phase_duration_us` / `agave_execute_detail_duration_us`
/// (a replay batch is one transaction under the unified scheduler); they are
/// repeated here only to get the `queue`/`path` split.
///
/// Caveats: `check`, `validate_fees`, `load`, `execute`, `balances`, `store`,
/// `commit_other`, `costs` and `untimed` are additive and sum to `handle`
/// (`untimed` reads up to ~11us high per sample, because each of the ~11
/// underlying timer readings is truncated to whole microseconds; with the
/// 10us smallest bucket, compare means). This holds for replay, which never
/// limits program loading nor runs all-or-nothing batches; on those SVM
/// early returns `load`/`execute` are not recorded and `program_cache` can
/// exceed `execute`. The others are nested: `program_cache`
/// and `process_message` are inside `execute`, the `vm_*` parts inside
/// `process_message`, and `decide` is outside `handle`. `execute` >=
/// `process_message` holds exactly per sample (the
/// `process_message` timer runs inside the `execute` one; `execute` also
/// covers program-cache work, building and dropping the invoke context, and
/// the post-execution checks). Comparisons with the `vm_*` parts are only
/// approximate: `vm_execute_inner` is self-time per VM run (nested VM runs'
/// own execution is subtracted) but still includes the run's own stack/heap
/// zeroing (`vm_stack_reset`/`vm_heap_reset` in
/// `agave_execute_detail_duration_us`), CPI syscall overhead, the whole run of
/// any builtin program invoked through CPI (only nested VM time is
/// subtracted), and each VM callee's serialize/create_vm/deserialize, so callee
/// serialize/create_vm are counted both there and in `vm_serialize`/`vm_create`.
/// Every value is truncated to whole microseconds per call (per VM run for the
/// `vm_*` parts), and the smallest bucket is 10us, so most small parts land in
/// the first bucket: compare means (`_sum`/`_count`), not percentiles.
pub static REPLAY_TASK_DURATION_US: LazyLock<HistogramVec> = LazyLock::new(|| {
    register_histogram_vec(
        "agave_replay_task_duration_us",
        "Per-transaction replay cost on unified-scheduler handlers, by dispatch queue, path and \
         part, in microseconds",
        &["queue", "path", "part"],
    )
});

/// `queue` label values of `REPLAY_TASK_DURATION_US`, in the index order of
/// `REPLAY_TASK_DURATION_CHILDREN`.
pub const REPLAY_TASK_QUEUES: [&str; 2] = ["blocked", "idle"];

/// `path` label values of `REPLAY_TASK_DURATION_US`, in the index order of
/// `REPLAY_TASK_DURATION_CHILDREN`.
pub const REPLAY_TASK_PATHS: [&str; 4] = ["executed", "prefetched", "committed_early", "preloaded"];

/// `part` label values of `REPLAY_TASK_DURATION_US`, in the index order of
/// `REPLAY_TASK_DURATION_CHILDREN`.
pub const REPLAY_TASK_PARTS: [&str; 16] = [
    "handle",
    "load",
    "execute",
    "process_message",
    "vm_execute_inner",
    "vm_serialize",
    "vm_create",
    "check",
    "validate_fees",
    "program_cache",
    "balances",
    "store",
    "commit_other",
    "costs",
    "untimed",
    "decide",
];

/// `REPLAY_TASK_DURATION_US` children resolved once, indexed
/// `[queue][path][part]` as in `REPLAY_TASK_QUEUES` / `REPLAY_TASK_PATHS` /
/// `REPLAY_TASK_PARTS`, so the per-transaction path observes without label
/// hashing or registry locks.
pub static REPLAY_TASK_DURATION_CHILDREN: LazyLock<
    [[[Histogram; REPLAY_TASK_PARTS.len()]; REPLAY_TASK_PATHS.len()]; REPLAY_TASK_QUEUES.len()],
> = LazyLock::new(|| {
    REPLAY_TASK_QUEUES.map(|queue| {
        REPLAY_TASK_PATHS.map(|path| {
            REPLAY_TASK_PARTS
                .map(|part| REPLAY_TASK_DURATION_US.with_label_values(&[queue, path, part]))
        })
    })
});

/// Per replayed transaction: time from the replay thread handing it to the
/// unified scheduler (`schedule_execution`) to a handler thread starting it,
/// labeled by `kind`, which says whether that wait was caused by a real data
/// dependency. Computed off the hot path by the pool's conflict analyzer
/// thread (`unified-scheduler-pool/src/conflict_analyzer.rs`), which rebuilds
/// each transaction's lock conflicts from arrival and finish events.
///
/// `kind`:
/// - `idle`: dispatched on the aux channel (all its accounts were lockable on
///   arrival). Its wait is pure scheduling: channel hand-off plus waiting for
///   a free handler thread. Use it as the baseline.
/// - `blocked_true`: dispatched after a conflict, and at least one earlier
///   transaction that was in flight when it arrived and write-locked an
///   account it uses stored that account at commit. A real dependency.
/// - `blocked_false_unmodified`: it waited for earlier in-flight write-lockers
///   of its accounts, but none of them stored the shared account (write-locked
///   but left untouched). Relative to those transactions, executing it earlier
///   against the then-current state would have given the same result; its
///   commit must still stay in block order.
/// - `blocked_false_readers`: it only waited for earlier read-lockers of an
///   account it writes (write-after-read). No data dependency, but executing
///   it earlier is only safe if its commit is still deferred until those
///   readers finish.
/// - `blocked_unattributed`: the scheduler dispatched it as blocked, but the
///   analyzer either saw no in-flight conflicting predecessor or had not yet
///   seen an earlier writer's finish (event-ordering races, see below), or lost
///   the predecessor's state to a `reset`.
///
/// `blocked_false_*` sum / all `blocked_*` sum is the share of conflict wait
/// that optimistic execution (with commits kept in block order) could remove,
/// compared against the `idle` mean.
///
/// Definitions and caveats:
/// - "stored" is the commit's store set (`collect_accounts_to_store`): for a
///   successful transaction the writable accounts the VM touched, for a
///   failed one its rollback accounts (fee payer, nonce). Touched but
///   unchanged counts as stored, and a write-write conflict counts as a
///   dependency even if the later transaction never reads the account; both
///   push the false share down.
/// - The wait includes the scheduler hand-off and any time waiting for a free
///   handler thread (the runnable channels are unbounded), not only the lock
///   wait; under handler saturation both `idle` and `blocked_*` grow.
/// - Arrival and finish events come from different threads, so in a window of
///   a few microseconds a predecessor can be counted as in flight after the
///   scheduler already released it, or the reverse. When an earlier writer's
///   finish is not seen yet, the transaction is counted `blocked_unattributed`;
///   later writers never affect an earlier transaction's kind. The scheduler
///   thread handles new tasks before finished idle tasks, so the second
///   transaction of a chain whose head was dispatched idle can be blocked on a
///   head the analyzer already saw finish: also `blocked_unattributed`. So the
///   false share lies between `blocked_false_*` / `blocked_*` and
///   (`blocked_false_*` + `blocked_unattributed`) / `blocked_*`. Compare
///   `_count` per blocked/idle with
///   `agave_replay_task_duration_us{part="handle"}`.
pub static REPLAY_CONFLICT_WAIT_DURATION_US: LazyLock<HistogramVec> = LazyLock::new(|| {
    register_histogram_vec(
        "agave_replay_conflict_wait_duration_us",
        "Replayed transaction wait from scheduling to execution start, by conflict kind, in \
         microseconds",
        &["kind"],
    )
});

/// Health of the conflict analyzer behind
/// `agave_replay_conflict_wait_duration_us`, labeled by `event`:
/// - `dropped`: an event was dropped because the analyzer's bounded channel
///   was full; the analyzer then resets its state (see `reset`).
/// - `reset`: the analyzer cleared all in-flight state after dropped events.
/// - `unknown_finish`: a finish without a seen arrival (e.g. after a reset).
/// - `duplicate_arrival`: an arrival for a task already in flight (ignored).
/// - `evicted_pending`: unresolved transactions discarded when an old bank's
///   state was evicted (abandoned, dead or aborted banks, or arrivals whose
///   send to the scheduler failed).
///
/// Non-zero `dropped`/`reset` means the wait histogram undercounts and
/// misclassifies (transactions whose predecessors were forgotten land in
/// `blocked_unattributed`).
pub static REPLAY_CONFLICT_ANALYZER_EVENTS_TOTAL: LazyLock<prometheus::IntCounterVec> =
    LazyLock::new(|| {
        crate::prometheus_metrics::register_int_counter_vec(
            "agave_replay_conflict_analyzer_events_total",
            "Replay conflict analyzer health events",
            &["event"],
        )
    });

/// `REPLAY_CONFLICT_ANALYZER_EVENTS_TOTAL{event="dropped"}`, resolved once so
/// hot threads can count drops without label hashing or registry locks.
pub static REPLAY_CONFLICT_ANALYZER_DROPPED: LazyLock<IntCounter> =
    LazyLock::new(|| REPLAY_CONFLICT_ANALYZER_EVENTS_TOTAL.with_label_values(&["dropped"]));

/// 1 when shadow replay (`AGAVE_SHADOW_REPLAY=1`) was enabled for the unified
/// scheduler pool at startup, else 0.
pub static SHADOW_REPLAY_ENABLED: LazyLock<prometheus::Gauge> = LazyLock::new(|| {
    crate::prometheus_metrics::register_gauge(
        "agave_shadow_replay_enabled",
        "Whether shadow (speculative) replay is enabled on this node",
    )
});

/// Shadow replay (`AGAVE_SHADOW_REPLAY=1`): transactions blocked on arrival
/// behind a conflicting one are also executed early on a separate thread,
/// never committed, and compared with the real execution. Labeled by `event`.
///
/// Speculation, one of these per request handed to the speculation thread:
/// - `queue_full`: not handed over, the speculation queue was full (counted
///   instead of `offered`);
/// - `offered`: handed to the speculation thread;
/// - `cancelled`: skipped because its block was already ending;
/// - `too_late`: the real execution started before the speculation could
///   start or finish; the result is discarded;
/// - `too_late_after_start`: counted in addition to `too_late` when the
///   speculation had already started (preloading or executing) when the real
///   execution took the task; `too_late` minus this is the requests a
///   speculation thread had not taken yet;
/// - `ineligible`: vote transaction, a loader among its accounts, or a
///   compute-unit limit above the cap (see `is_speculation_candidate`);
/// - `ineligible_cu_limit`: counted in addition to `ineligible` when the
///   compute-unit limit cap (`AGAVE_SHADOW_REPLAY_MAX_CU_LIMIT`, default 400k,
///   up to 1.4M = no cap) is the only reason. A transaction without a
///   compute-budget instruction gets 200k per instruction, so this also counts
///   multi-instruction transactions, not only explicitly heavy ones;
/// - `refused`: the bank no longer admitted execution (being retired);
/// - `cache_miss`: a program it needs was not in the program cache (early
///   executions never load programs);
/// - `not_processed`: the early execution did not process it (e.g. the
///   duplicate or blockhash checks failed);
/// - `speculated`: executed early; its result waits for the real execution.
///
/// Comparison, one per `speculated` transaction whose real execution
/// committed:
/// - `valid_match` / `valid_mismatch`: none of the accounts it locks changed
///   version between the early and the real execution. `valid_match` is a
///   transaction whose early result could have been committed; any
///   `valid_mismatch` means the validity rule is wrong and must stay 0;
/// - `stale_match` / `stale_mismatch`: an account it locks was changed in
///   between (a true conflict), so the early result would have been discarded.
///   `stale_match` shows how conservative the rule is;
/// - `committed_unprocessed`: the real execution committed nothing to compare
///   with (the block failed);
/// - `compare_dropped`: the comparison queue was full; not compared.
///
/// Input comparison, counted in addition to the above: both executions record
/// the accounts they loaded, as loaded (before the transaction changed them):
/// - `valid_inputs_differ`: valid, yet the inputs differ. Must stay 0; anything
///   else means the version rule misses a change;
/// - `stale_same_inputs_match` / `stale_same_inputs_mismatch`: stale, yet the
///   inputs are identical (an account was rewritten with the same contents, or
///   a failed transaction's write locks were counted as changes). A
///   validation by value would have accepted these; `..._mismatch` is a
///   difference from an input the capture does not cover and must stay near 0;
/// - `inputs_unavailable`: an execution's inputs were not captured; not
///   compared by value.
///
/// Timing, counted in addition, for usable results (`valid_match` and
/// `stale_same_inputs_match`):
/// - `valid_match_before_unblock` / `same_inputs_match_before_unblock`: the
///   early result was ready before the scheduler released the transaction to
///   the handlers. That is shortly after its last blocker committed, and the
///   comparison is against that release, not the commit itself.
///
/// Commit mode (`AGAVE_SHADOW_REPLAY_COMMIT=1`), instead of a comparison:
/// - `committed_by_version` / `committed_by_value`: the early result was
///   committed instead of executing the transaction, proven to have the real
///   execution's inputs by version, or by value (programs by version only);
/// - `commit_fallback`: proven committable, but the bank asked for a normal
///   execution at commit (e.g. the duplicate re-check failed); executed
///   normally and not compared.
///
/// Preload (`AGAVE_REPLAY_PRELOAD=1`, with the replay pipeline): a speculation
/// thread loads a claimed task's account keys before its early execution, so
/// the real execution can take those unchanged by version when no early result
/// is ready:
/// - `preloaded`: a preload was stored;
/// - `preload_skipped`: not preloaded, the session's preload byte budget was spent;
/// - `preload_used_no_early_result` / `preload_used_while_pending`: a real
///   execution took accounts from the preload, with no early result (e.g.
///   ineligible) / while the speculation thread was still working on the task
///   (usually its early execution running; any early result is discarded);
/// - `preload_mismatch`: verify mode, accounts from a preload that differed from
///   accounts-db (also counted in `agave_replay_prefetch_accounts_total`). Must
///   stay 0;
/// - `preload_reused` (`AGAVE_REPLAY_PRELOAD_REUSE=1`): an early execution took
///   accounts from its own preload instead of loading them (not in verify mode);
/// - `preload_reuse_mismatch`: verify mode, accounts an early execution took from
///   its preload that differed from accounts-db. The early execution holds no
///   locks, so a commit counts here without being an error: one whose write
///   lands after the preload's loads and whose version bump lands after the
///   early execution's version re-check, or one landing between that re-check
///   and the load. A rate, not a must-be-zero check.
///
/// With preload on, the early execution reuses the versions read before the
/// preload (older than without it), so `stale_*` may rise and `valid_*` /
/// `committed_by_version` fall slightly; compare preload on/off on the
/// `preload_*` events and replay latency, not on those.
pub static SHADOW_REPLAY_TOTAL: LazyLock<prometheus::IntCounterVec> = LazyLock::new(|| {
    crate::prometheus_metrics::register_int_counter_vec(
        "agave_shadow_replay_total",
        "Shadow (speculative) replay events",
        &["event"],
    )
});

/// `SHADOW_REPLAY_TOTAL{event="queue_full"}`, resolved once for the scheduler
/// thread.
pub static SHADOW_REPLAY_QUEUE_FULL: LazyLock<IntCounter> =
    LazyLock::new(|| SHADOW_REPLAY_TOTAL.with_label_values(&["queue_full"]));

/// `SHADOW_REPLAY_TOTAL{event="compare_dropped"}`, resolved once for the
/// handler threads.
pub static SHADOW_REPLAY_COMPARE_DROPPED: LazyLock<IntCounter> =
    LazyLock::new(|| SHADOW_REPLAY_TOTAL.with_label_values(&["compare_dropped"]));

/// Shadow replay: wall time of each early execution (check, load, execute; no
/// commit), in microseconds. Compare with
/// `agave_replay_task_duration_us{part="handle"}`.
pub static SHADOW_REPLAY_DURATION_US: LazyLock<Histogram> = LazyLock::new(|| {
    register_histogram(
        "agave_shadow_replay_duration_us",
        "Wall time of each shadow (speculative) execution, in microseconds",
    )
});

/// Shadow replay: time a block's end waited for its outstanding early
/// executions to be acknowledged, in microseconds; observed only for blocks
/// that had some. This is the replay latency shadow replay adds per block.
pub static SHADOW_REPLAY_SESSION_END_WAIT_US: LazyLock<Histogram> = LazyLock::new(|| {
    register_histogram(
        "agave_shadow_replay_session_end_wait_us",
        "Time a block's end waited for outstanding shadow executions, in microseconds",
    )
});

/// Shadow replay: for each usable early result (see `SHADOW_REPLAY_TOTAL`),
/// how long it was ready before its real execution started, in microseconds.
/// Includes the time the transaction waited for its blockers and, once
/// released, for a handler thread.
pub static SHADOW_REPLAY_READY_LEAD_US: LazyLock<Histogram> = LazyLock::new(|| {
    register_histogram(
        "agave_shadow_replay_ready_lead_us",
        "How long a usable shadow result was ready before the real execution, in microseconds",
    )
});

/// Shadow replay: per task dispatched as blocked (the tasks offered for an
/// early execution), where its early execution stood when its real execution
/// started, labeled by `outcome`. Counted once per blocked task, in
/// `HandlerSpeculation::before_execution`, so the outcomes sum to the blocked
/// tasks handled with shadow replay on:
/// - `commit_ready`: the early result was proven committable (commit mode);
/// - `stale_values`: commit mode only. The early result was taken, and the
///   by-value check ran and found an input whose contents changed since the
///   early execution loaded it: a real data dependency on an earlier
///   transaction of the block (e.g. a swap on the same pool). What chaining
///   early executions on each other's results would target;
/// - `stale_other`: the early result was taken and is stale by version, but is
///   not `stale_values`. Without commit mode every stale result lands here; in
///   commit mode a changed program or implicit read lock, program data not
///   covered by its program, inputs not captured, or another bank;
/// - `valid_not_committed`: unchanged by version but not committed (commit
///   mode off, no output kept, or another bank);
/// - `running`: the speculation thread was still working on the task
///   (preloading, or its early execution running or about to finish); any
///   early result is discarded. `running` >= `too_late_after_start`: it also
///   counts a speculation about to give up without a result (then counted
///   `ineligible`, `refused`, ...) and one whose thread panicked;
/// - `no_result`: the speculation thread finished without an early result
///   (`ineligible`, `refused`, `cache_miss`, `not_processed`);
/// - `not_started`: no speculation thread had taken the request yet (counted
///   `too_late` if one takes it before the block ends, else `cancelled`), or
///   the task was never offered (`queue_full`, or the bank already gone).
///
/// Compare with `agave_replay_task_duration_us{queue="blocked"}` per `path`.
pub static SHADOW_REPLAY_BLOCKED_OUTCOME_TOTAL: LazyLock<prometheus::IntCounterVec> =
    LazyLock::new(|| {
        crate::prometheus_metrics::register_int_counter_vec(
            "agave_shadow_replay_blocked_outcome_total",
            "Blocked replayed transactions by where their shadow execution stood at the real \
             execution",
            &["outcome"],
        )
    });

/// `outcome` label values of `SHADOW_REPLAY_BLOCKED_OUTCOME_TOTAL`, in the
/// index order of `SHADOW_REPLAY_BLOCKED_OUTCOME_CHILDREN`.
pub const SHADOW_REPLAY_BLOCKED_OUTCOMES: [&str; 7] = [
    "commit_ready",
    "stale_values",
    "stale_other",
    "valid_not_committed",
    "running",
    "no_result",
    "not_started",
];

/// `SHADOW_REPLAY_BLOCKED_OUTCOME_TOTAL` children resolved once, indexed as
/// `SHADOW_REPLAY_BLOCKED_OUTCOMES`, so handler threads count without label
/// hashing or registry locks.
pub static SHADOW_REPLAY_BLOCKED_OUTCOME_CHILDREN: LazyLock<
    [IntCounter; SHADOW_REPLAY_BLOCKED_OUTCOMES.len()],
> = LazyLock::new(|| {
    SHADOW_REPLAY_BLOCKED_OUTCOMES
        .map(|outcome| SHADOW_REPLAY_BLOCKED_OUTCOME_TOTAL.with_label_values(&[outcome]))
});

/// Shadow replay: how long each request waited in the speculation queue, from
/// the scheduler offering it to a speculation thread taking it, in
/// microseconds. Includes the time every speculation thread was busy with
/// earlier requests or comparisons, and an idle thread's sleep (up to
/// `AGAVE_SHADOW_REPLAY_MAX_IDLE_SLEEP_US`, default 100us). Requests drained
/// at block end are not observed.
pub static SHADOW_REPLAY_QUEUE_WAIT_US: LazyLock<Histogram> = LazyLock::new(|| {
    register_histogram(
        "agave_shadow_replay_queue_wait_us",
        "Time a shadow replay request waited for a speculation thread, in microseconds",
    )
});

/// Shadow replay: where an early execution's time goes, per speculation request,
/// in microseconds, labeled by `part`. Observed at the end of the request, after
/// its result is stored (never delaying it; before the request's
/// acknowledgement, so a block end waiting for it waits a few hundred ns more).
/// A transaction committed from its early result reports no execution parts
/// (check, validate_fees, load, execute) to `agave_replay_task_duration_us`
/// (as before); its commit parts are reported there under
/// `path="committed_early"`. Parts, with their own populations:
/// - execution parts (`total` through `untimed`): only for early executions
///   that produced a result (`speculated`, or `too_late` after finishing);
///   `cache_miss`/`not_processed` runs stop early and would bias them, and
///   `refused` ones never ran. So `part="total"` covers a subset of
///   `agave_shadow_replay_duration_us`: take their shares from `total`;
///   - `total`: wall time of `Bank::speculatively_load_and_execute_transactions`
///     plus the loaded-inputs capture (the `agave_shadow_replay_duration_us`
///     span);
///   - `check`, `validate_fees`, `load`, `execute`, `program_cache`,
///     `process_message`, `vm_execute_inner`, `vm_serialize`, `vm_create`,
///     `balances`: the same `ExecuteTimings` values as the parts of
///     `agave_replay_task_duration_us` (`program_cache` and `process_message`
///     are inside `execute`, the `vm_*` parts inside `process_message`;
///     `balances` is non-zero only when recording, i.e. commit mode with a
///     status sender);
///   - `untimed`: `total` minus `check`, `validate_fees`, `load`, `execute` and
///     `balances` (saturating at 0), as replay's `untimed`. It includes, e.g.,
///     the bank's execution gate, the last blockhash, building the SVM
///     environment and cloning the builtin program cache, creating the account
///     loader, the sysvar cache and epoch stake reads, merging the timings, and
///     starting and taking the input capture. Each timer truncates to whole
///     microseconds, so compare means, not percentiles;
/// - `finish`: observed with the execution parts. From the end of `total` until
///   the table store returns: dropping the batch, computing the effects,
///   building the result and storing it (on `too_late`, dropping the unstored
///   result instead, which can hold the whole output in commit mode);
/// - `prepare`: per early execution that reached the execution step (also
///   refused, cache_miss, not_processed): the lock set and account-version read
///   plus building the batch, the same steps with preload on and off;
/// - `preload`: per preload stored (`agave_shadow_replay_total{event="preloaded"}`,
///   `AGAVE_REPLAY_PRELOAD`): the preload's wall time (checks, account loads,
///   the store), before the early execution. Preloads skipped or not stored are
///   not observed.
pub static SHADOW_REPLAY_PART_DURATION_US: LazyLock<HistogramVec> = LazyLock::new(|| {
    register_histogram_vec(
        "agave_shadow_replay_part_duration_us",
        "Shadow replay early execution time by part, in microseconds",
        &["part"],
    )
});

/// `part` label values of `SHADOW_REPLAY_PART_DURATION_US`, in the index order of
/// `SHADOW_REPLAY_PART_DURATION_CHILDREN`.
pub const SHADOW_REPLAY_PARTS: [&str; 15] = [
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
    "untimed",
    "finish",
    "prepare",
    "preload",
];

/// `SHADOW_REPLAY_PART_DURATION_US` children resolved once, indexed as
/// `SHADOW_REPLAY_PARTS`.
pub static SHADOW_REPLAY_PART_DURATION_CHILDREN: LazyLock<[Histogram; SHADOW_REPLAY_PARTS.len()]> =
    LazyLock::new(|| {
        SHADOW_REPLAY_PARTS.map(|part| SHADOW_REPLAY_PART_DURATION_US.with_label_values(&[part]))
    });

/// 1 when the replay pipeline changes (`AGAVE_REPLAY_PIPELINE=1`) were enabled
/// for the unified scheduler pool at startup, else 0:
/// - deferred finish: a transaction's vote forwarding, priority-fee cache
///   update and transaction-status batch run after its account locks are
///   handed back (the block cost-limit check still runs before). Status and
///   Geyser notifications of conflicting transactions can then arrive out of
///   block order; all of a block's still arrive before its bank is frozen;
/// - prefetch (with shadow replay on): a transaction executed early whose early
///   result is not committed loads, from that early run, the accounts proven
///   unchanged since (by version; programs never), instead of from accounts-db.
///
/// With it on, `agave_replay_task_duration_us{part="handle"}` no longer
/// includes the deferred work: add `agave_replay_deferred_finish_us` to compare
/// with flag-off numbers. Shadow replay's input comparison
/// (`valid_inputs_differ`, `stale_same_inputs_*`) is biased for prefetched
/// accounts (both executions see the same values by construction) unless
/// `AGAVE_REPLAY_PIPELINE_VERIFY=1`.
pub static REPLAY_PIPELINE_ENABLED: LazyLock<prometheus::Gauge> = LazyLock::new(|| {
    crate::prometheus_metrics::register_gauge(
        "agave_replay_pipeline_enabled",
        "Whether the replay pipeline changes (deferred finish, prefetch) are enabled",
    )
});

/// Replay pipeline (`AGAVE_REPLAY_PIPELINE=1`): wall time of each transaction's
/// deferred finish (vote forwarding, priority-fee cache update and
/// transaction-status batch), run by its handler after handing the task back,
/// in microseconds.
pub static REPLAY_DEFERRED_FINISH_US: LazyLock<Histogram> = LazyLock::new(|| {
    register_histogram(
        "agave_replay_deferred_finish_us",
        "Wall time of a replayed transaction's deferred finish, in microseconds",
    )
});

/// Replay pipeline: time a block's end waited for deferred finishes still
/// running, in microseconds; observed only for blocks that had to wait.
pub static REPLAY_DEFERRED_FINISH_WAIT_US: LazyLock<Histogram> = LazyLock::new(|| {
    register_histogram(
        "agave_replay_deferred_finish_wait_us",
        "Time a block's end waited for deferred finishes, in microseconds",
    )
});

/// Replay pipeline: accounts a real execution loaded from its early run's
/// prefetched inputs, labeled by `outcome`:
/// - `hit`: served from the prefetch (accounts-db not read);
/// - `verified` / `mismatch` (`AGAVE_REPLAY_PIPELINE_VERIFY=1` only, instead
///   of `hit`): also loaded from accounts-db, which is what is used, and equal
///   / different. Any `mismatch` means the prefetch rule is wrong: it must
///   stay 0.
pub static REPLAY_PREFETCH_ACCOUNTS_TOTAL: LazyLock<prometheus::IntCounterVec> =
    LazyLock::new(|| {
        crate::prometheus_metrics::register_int_counter_vec(
            "agave_replay_prefetch_accounts_total",
            "Accounts loaded from an early run's prefetched inputs, by outcome",
            &["outcome"],
        )
    });

/// Time spent inside a Geyser plugin notify callback, labeled by
/// `notifier`: `account_update`, `slot_status`, `deshred_transaction`,
/// `transaction`.
pub static GEYSER_NOTIFY_DURATION_US: LazyLock<HistogramVec> = LazyLock::new(|| {
    register_histogram_vec(
        "agave_geyser_notify_duration_us",
        "Duration of Geyser plugin notify callbacks, in microseconds",
        &["notifier"],
    )
});

/// Count of `mark_notified` calls that found (or didn't find) a matching
/// `mark_started` entry, labeled by `outcome`: `tracked` or `untracked`. Added
/// as a direct sanity check on the `deshred` end-to-end tracker itself, after
/// ruling out every other candidate hop for an unaccounted latency gap --
/// `mark_started` is keyed by a shred's own `fec_set_index`, `mark_notified`
/// by a completed data set's *starting shred index*, which are assumed equal
/// but aren't guaranteed to be in every case (out-of-order arrival, repair,
/// partial fills). A high `untracked` rate means the `deshred` metric is
/// sampling an unrepresentative subset of data sets, not measuring what it
/// claims to.
pub static DESHRED_TRACKING_TOTAL: LazyLock<prometheus::IntCounterVec> = LazyLock::new(|| {
    crate::prometheus_metrics::register_int_counter_vec(
        "agave_deshred_tracking_total",
        "Whether mark_notified found a matching mark_started entry",
        &["outcome"],
    )
});

/// Slot lifecycle latency, labeled by `stage`. Every stage here is measured
/// directly as an `Instant`-to-`Instant` (or `Instant`-to-`now`) delta for a
/// single tracked slot -- none of them are inferred by subtracting two
/// independently-computed percentiles of other stages. (An earlier version
/// of this comment inferred `created_bank_to_frozen` that way and drew a
/// wrong conclusion from it; see `SlotConfirmationLatencyTracker::mark_frozen`'s
/// doc comment for what went wrong and why percentile subtraction across
/// different histograms is invalid in general.)
///
/// - `first_shred_to_created_bank`: "replay wake-up latency" -- how long
///   between this validator first fetching a shred for the slot and replay
///   actually creating a bank for it. ~15ms p90 on 2026-10-15, ~42ms on
///   2026-11-02. Split (summing to it, same slot) into:
///   - `first_shred_to_parent_frozen`: waiting for the parent bank to freeze
///     (0 when it froze before this slot's first shred);
///   - `parent_frozen_to_created_bank`: replay loop wake-up plus discovering
///     the child through the blockstore.
///
///   Both are observed only when the parent's freeze was recorded on the
///   replay thread, so their `_count` can be below this one's.
/// - `created_bank_to_frozen`: replay's own execution time for the whole
///   slot, from bank creation to freeze (all transactions executed and
///   committed). The one stage that directly answers "is replay itself
///   slow" without composing it from anything else.
/// - `first_shred_to_frozen`: first shred fetched -> bank freeze, i.e.
///   `first_shred_to_created_bank` + `created_bank_to_frozen` for the same
///   slot (also measured directly, not summed from the other two). No
///   transaction's `executed_tx` observation can exceed roughly this value
///   for its own slot (plus the already-measured small tx-status
///   queue/notify overhead) -- compare the two directly to see whether
///   `executed_tx`'s tail is explained by slow replay or something else.
/// - `created_bank_to_confirmed`: "time taken for votes to confirm a slot",
///   measured from when this validator first created a bank for the slot.
/// - `frozen_to_confirmed`: "time difference of bank freeze -- transaction
///   processing finished -- to slot marked confirmed". Confirmation is
///   driven by `OptimisticallyConfirmedBankTracker` aggregating cluster
///   votes, a subsystem that runs independently of transaction execution.
///   Do NOT assume this stage alone tells you "how much of the total is
///   voting vs. replay" -- compare it against the directly-measured
///   `created_bank_to_frozen` instead of subtracting percentiles.
///
/// See `metrics/src/pipeline_latency.rs::SlotConfirmationLatencyTracker` and
/// `ExecutedTxLatencyTracker::mark_bank_created` for exactly where each
/// timestamp is taken.
pub static SLOT_CONFIRMATION_DURATION_US: LazyLock<HistogramVec> = LazyLock::new(|| {
    register_histogram_vec(
        "agave_slot_confirmation_duration_us",
        "Slot confirmation latency (vote-driven), in microseconds",
        &["stage"],
    )
});

/// Top-line end-to-end latency, labeled by `path`:
/// - `deshred`: first shred received for a data set -> deshred transaction
///   notified.
/// - `executed_tx`: first shred received for a SLOT -> each transaction
///   notified for that slot. This conflates true pipeline speed with how
///   late in the slot a transaction happens to land (a transaction near the
///   end of a large/slow-replaying slot will show a large value here even
///   if its own shred was processed quickly) -- kept because it's still
///   useful for understanding slot-replay-time-weighted, end-user-facing
///   latency, but do not read it as "how fast is the pipeline."
/// - `tx_pipeline`: TRUE per-transaction pipeline latency -- from the first
///   shred of the DATA SET containing that specific transaction being
///   fetched, to that transaction being sent over the Geyser channel. This
///   is the one to use for understanding and optimizing actual pipeline
///   speed, independent of slot position. See
///   `pipeline_latency::TxPipelineLatencyTracker` for how it's computed.
pub static END_TO_END_DURATION_US: LazyLock<HistogramVec> = LazyLock::new(|| {
    register_histogram_vec(
        "agave_end_to_end_duration_us",
        "End-to-end shred-to-geyser latency, in microseconds",
        &["path"],
    )
});

/// Decomposes `agave_end_to_end_duration_us{path="tx_pipeline"}` into
/// consecutive, non-overlapping segments, labeled by `segment`. They are
/// observed per transaction from the SAME start instant and chained
/// timestamps, so for any transaction the five segment values sum exactly to
/// that transaction's `tx_pipeline` value (up to per-segment microsecond
/// truncation). Because of that, compare MEANS, not percentiles, when
/// checking that they add up: `rate(..._sum)/rate(..._count)` per segment
/// should sum to the same expression on `path="tx_pipeline"` (percentiles
/// of the parts do not sum to the percentile of the whole). Segments:
/// - `fetch_to_data_set_ready`: data set's first shred fetched -> data set
///   decoded and sent to ReplayStage (rest of the data set's shreds arriving,
///   sigverify, window insert up to the pre-write hook).
/// - `data_set_ready_to_replay_pickup`: sent -> `confirm_slot` consumed it
///   (replay loop wake-up, waiting for the bank to exist and the previous
///   data set to be processed).
/// - `replay_pickup_to_committed`: consumed -> the transaction's batch was
///   committed and queued for tx-status (scheduler dispatch, execution,
///   commit).
/// - `commit_to_status_dequeued`: tx-status channel wait.
/// - `status_dequeued_to_notified`: tx-status service work before this
///   transaction's Geyser notification returned.
///
/// Only transactions for which the data-set-ready and tx-status checkpoints
/// were recorded are observed here (live-replay path, data set starting on a
/// tracked FEC boundary, replayed with their whole data set);
/// `path="tx_pipeline"` itself also covers the rest, so `_count` of the
/// segments can be lower than the total's `_count`. Transactions replayed
/// early (partial data-set replay) are observed in
/// `EARLY_TX_PIPELINE_SEGMENT_DURATION_US` instead, never here.
pub static TX_PIPELINE_SEGMENT_DURATION_US: LazyLock<HistogramVec> = LazyLock::new(|| {
    register_histogram_vec(
        "agave_tx_pipeline_segment_duration_us",
        "Segments of the per-transaction tx_pipeline latency, in microseconds",
        &["segment"],
    )
});

/// The same per-transaction segments as `TX_PIPELINE_SEGMENT_DURATION_US`,
/// for transactions replayed early (partial data-set replay,
/// `AGAVE_PARTIAL_DATA_SET_REPLAY=1`): their entries were sent to replay in a
/// chunk before the data set completed. The difference is the `ready` point:
/// - `fetch_to_data_set_ready`: data set's first shred fetched -> window_service
///   sent the early chunk holding this transaction to ReplayStage;
/// - `data_set_ready_to_replay_pickup`: that chunk sent -> `confirm_slot`
///   replayed it.
///
/// All later segments are as in `TX_PIPELINE_SEGMENT_DURATION_US`, and the
/// segments still sum to the transaction's `tx_pipeline` value. Same coverage
/// rule as the whole path: only transactions whose data set starts on a
/// tracked FEC boundary have a start, so early transactions in a data set
/// starting mid-FEC-set get no segments. The two histograms' counts add up to
/// the transactions with a full breakdown; combine their `_sum`/`_count` for
/// the mean over all transactions.
pub static EARLY_TX_PIPELINE_SEGMENT_DURATION_US: LazyLock<HistogramVec> = LazyLock::new(|| {
    register_histogram_vec(
        "agave_tx_pipeline_early_segment_duration_us",
        "Segments of the per-transaction tx_pipeline latency for transactions replayed early \
         (partial data-set replay), in microseconds",
        &["segment"],
    )
});

/// Splits the `fetch_to_data_set_ready` span per DATA SET (one observation
/// per data set handed to replay, not per transaction), labeled by `phase`
/// and `origin`. For a data set the two phases sum to its
/// `fetch_to_data_set_ready` span (up to microsecond truncation).
///
/// Phases:
/// - `first_fetch_to_completing_recv`: the first packet fetched for the data
///   set's first FEC set (data OR coding, recorded in the fetch stage after
///   the repair-nonce check and the shred filter but before sigverify, so
///   possibly a packet later dropped by sigverify or the blockstore) ->
///   `window_service` dequeued the shred batch whose insert completed the
///   data set. Mostly the rest of the data set's shreds (or enough coding
///   shreds) arriving, plus that last batch's sigverify transit; the dequeue
///   instant is taken when the first message of the batch arrives, so shreds
///   drained with it in the same call are slightly later.
/// - `completing_recv_to_ready`: that dequeue -> the decoded data set was
///   sent to ReplayStage: draining the rest of the verified-shreds queue,
///   deserialization, the blockstore insert (insert-lock wait, insertion,
///   erasure recovery) up to the pre-write hook, and the decode and send of
///   this and any data set the same call completed before it.
///
/// If the same data set completes twice within the trackers' 64-slot window
/// (e.g. a duplicate slot dumped and repaired), it is counted and observed
/// again against its first start, so that sample does not match
/// `fetch_to_data_set_ready` (which keeps its first ready instant).
///
/// Origin of the data set's data shreds (the "worst" one wins):
/// - `turbine`: every data shred was received through turbine;
/// - `repair`: at least one was received through repair, none recovered;
/// - `recovered`: at least one was rebuilt by erasure recovery.
///
/// A received data shred that blockstore rejected and erasure recovery then
/// rebuilt in the same insert call is labeled as received; this is rare.
pub static DATA_SET_COMPLETION_DURATION_US: LazyLock<HistogramVec> = LazyLock::new(|| {
    register_histogram_vec(
        "agave_data_set_completion_duration_us",
        "Per data set split of fetch_to_data_set_ready by phase and shred origin, in \
         microseconds",
        &["phase", "origin"],
    )
});

/// Data sets decoded and handed to ReplayStage on the live-replay path,
/// labeled by `origin` (see `DATA_SET_COMPLETION_DURATION_US`). Counted even
/// when no fetch-stage start was recorded for the data set, so its rate can
/// be above the histogram's. Data sets that could not be assembled from
/// memory (the `ReplayFromBlockstore` fallback, which logs a warning) are not
/// counted.
pub static DATA_SET_COMPLETIONS_TOTAL: LazyLock<prometheus::IntCounterVec> = LazyLock::new(|| {
    crate::prometheus_metrics::register_int_counter_vec(
        "agave_data_set_completions_total",
        "Live-replay data sets handed to replay, by origin of their data shreds",
        &["origin"],
    )
});

/// Erasure-recovered data shreds, and what became of the turbine copy of each,
/// counted in `window_service` (added 2026-12-10 to tell late data shreds from
/// lost ones). Labeled by `event`:
/// - `recovered`: a data shred accepted into the blockstore as rebuilt by
///   erasure recovery (one per shred, not per data set);
/// - `arrived_later`: a data shred received over turbine (not repair) for a
///   `(slot, index)` this node had already rebuilt by recovery, with the same
///   Merkle root as the rebuilt one: the shred was late, not lost;
/// - `arrived_conflicting`: as `arrived_later`, but with a different Merkle
///   root (another version of the slot, e.g. the slot was cleared and
///   received again, or a leader sent two versions); not a late copy.
///
/// Each recovered shred's later arrival is counted at most once (the first
/// copy seen). Lost (never received while cached) ~= `recovered` -
/// `arrived_later`; if an insert call fails after recovery, its `recovered`
/// shreds are not counted (rare), which can bias this slightly low. Only
/// arrivals while the slot is still in `window_service`'s 64-slot payload
/// cache are seen, so very late shreds count as lost. The batch's shreds are
/// checked before its insert, so a shred received in the same batch as the
/// coding shreds that recovered it counts as received, not recovered.
pub static RECOVERED_DATA_SHREDS_TOTAL: LazyLock<prometheus::IntCounterVec> = LazyLock::new(|| {
    crate::prometheus_metrics::register_int_counter_vec(
        "agave_recovered_data_shreds_total",
        "Erasure-recovered data shreds and later turbine arrivals of the same shreds",
        &["event"],
    )
});

/// For each `agave_recovered_data_shreds_total{event="arrived_later"}`: time
/// from the recovered shred being accepted (`window_service`'s pre-write hook)
/// to the turbine copy's batch being dequeued by `window_service`, in
/// microseconds. How late the late data shreds are.
pub static RECOVERED_DATA_SHRED_LATE_US: LazyLock<Histogram> = LazyLock::new(|| {
    register_histogram(
        "agave_recovered_data_shred_late_us",
        "Time from a data shred's erasure recovery to its turbine copy arriving, in microseconds",
    )
});

/// Shreds dequeued by `window_service` (after sigverify and deserialization),
/// labeled by `source` (`turbine`: Original block location, not repair;
/// `repair`: repair responses) and `type` (`data`, `code`). Turbine sends a
/// FEC set's data and coding shreds in about equal numbers, so the turbine
/// data:code ratio shows whether data shreds go missing more than coding ones.
/// Shreds for an Alternate block location (repair of another version) are
/// counted as `repair`.
pub static WINDOW_SHREDS_RECEIVED_TOTAL: LazyLock<prometheus::IntCounterVec> =
    LazyLock::new(|| {
        crate::prometheus_metrics::register_int_counter_vec(
            "agave_window_shreds_received_total",
            "Shreds received by window_service, by source and type",
            &["source", "type"],
        )
    });

/// 1 when spin-before-park (`AGAVE_REPLAY_SPIN=1`, "S2") was enabled for the
/// unified scheduler pool at startup, else 0.
pub static REPLAY_SPIN_ENABLED: LazyLock<prometheus::Gauge> = LazyLock::new(|| {
    crate::prometheus_metrics::register_gauge(
        "agave_replay_spin_enabled",
        "Whether unified scheduler threads spin before parking",
    )
});

/// `thread` label values of the replay spin metrics, in the index order of
/// their children.
pub const REPLAY_SPIN_THREADS: [&str; 2] = ["scheduler", "handler"];

/// Spin-before-park (`AGAVE_REPLAY_SPIN=1`): waits of the unified scheduler's
/// scheduler thread and spinning handler threads whose first poll found
/// nothing, labeled by `thread` and `outcome`:
/// - `hit`: an input arrived while spinning (no park);
/// - `expired`: the spin budget ran out; the thread went on to the normal wait
///   (`WakeEvent::recv_with`: a short backoff, then a futex park).
///
/// Counted in thread-local counters, published on each `expired` and every
/// 1024 `hit`s, so recent hits can lag.
pub static REPLAY_SPIN_TOTAL: LazyLock<prometheus::IntCounterVec> = LazyLock::new(|| {
    crate::prometheus_metrics::register_int_counter_vec(
        "agave_replay_spin_total",
        "Unified scheduler spin-before-park outcomes, by thread kind",
        &["thread", "outcome"],
    )
});

/// `REPLAY_SPIN_TOTAL` children resolved once, `[thread][hit, expired]`.
pub static REPLAY_SPIN_CHILDREN: LazyLock<[[IntCounter; 2]; 2]> = LazyLock::new(|| {
    REPLAY_SPIN_THREADS.map(|thread| {
        ["hit", "expired"].map(|outcome| REPLAY_SPIN_TOTAL.with_label_values(&[thread, outcome]))
    })
});

/// Spin-before-park: microseconds spent spinning (the CPU cost), by `thread`.
/// Published with `REPLAY_SPIN_TOTAL`.
pub static REPLAY_SPIN_US_TOTAL: LazyLock<prometheus::IntCounterVec> = LazyLock::new(|| {
    crate::prometheus_metrics::register_int_counter_vec(
        "agave_replay_spin_us_total",
        "Microseconds unified scheduler threads spent spinning before parking",
        &["thread"],
    )
});

/// `REPLAY_SPIN_US_TOTAL` children resolved once, indexed as
/// `REPLAY_SPIN_THREADS`.
pub static REPLAY_SPIN_US_CHILDREN: LazyLock<[IntCounter; 2]> = LazyLock::new(|| {
    REPLAY_SPIN_THREADS.map(|thread| REPLAY_SPIN_US_TOTAL.with_label_values(&[thread]))
});

/// Fine-grained breakdown of the `collect_entries` stage above (observed
/// p90 ~1ms), labeled by `phase`. Unlike `EXECUTE_PHASE_DURATION_US`, these
/// are NOT derived from a pre-existing cumulative counters struct --
/// `collect_entries` had no such struct granular enough -- so each phase is
/// its own direct `Instant`-to-`Instant` timer at the call site:
///
/// - `tx_pipeline_mark`: recording each transaction's pipeline-start
///   timestamp for `agave_end_to_end_duration_us{path="tx_pipeline"}`.
/// - `on_entry_batch`: `BlockComponentProcessor::on_entry_batch`.
/// - `entry_bookkeeping`: building per-entry tx-starting-indexes and, if a
///   plugin is registered, sending `EntryNotification::Entry`.
/// - `verify_ticks`: synchronous PoH tick-count/hash-chain shape check
///   (not the full PoH verify itself -- see `spawn_poh_verification`).
/// - `spawn_poh_verification` / `spawn_signature_verification`: cost of
///   building the job and handing it to `ReplayVerificationWorkerPool` --
///   dispatch overhead only, NOT the actual verification time (that runs
///   asynchronously on worker threads and is folded into
///   `ConfirmationTiming::{poh,transaction}_verify_elapsed`, still reported
///   only through the legacy datapoint path as of this writing). Since
///   2026-11-03 both spawns run AFTER `process_entries`, so they are no longer
///   on the path to dispatching the data set's transactions;
///   `spawn_poh_verification` is the sum of the verification-data prep (still
///   done before `validate_and_hash_transactions`, which consumes the
///   entries) and the spawn itself.
/// - `validate_and_hash_transactions`: synchronous message-hash validation
///   (`TransactionVerificationMode::HashOnly`) on the calling thread.
/// - `process_entries`: handing entries to the bank/scheduler for
///   execution -- reuses the same timer already kept in
///   `ConfirmationTiming::replay_elapsed`, just also observed here. The
///   single biggest expected contributor.
/// - `collect_verification_results`: non-blocking drain of already-finished
///   async verification results (`try_recv`); expected to stay near zero --
///   a nonzero value here would mean something upstream changed this from
///   non-blocking to blocking.
/// - `wait_for_completed_scheduler` / `on_marker`: the `BlockMarker` arm's
///   own costs, included because they run inside the same timed region as
///   `REPLAY_STAGE_DURATION_US{stage="collect_entries"}`.
pub static COLLECT_ENTRIES_PHASE_DURATION_US: LazyLock<HistogramVec> = LazyLock::new(|| {
    register_histogram_vec(
        "agave_collect_entries_phase_duration_us",
        "Fine-grained breakdown of the collect_entries replay stage, in microseconds",
        &["phase"],
    )
});

/// Breakdown of `BlockComponentProcessor::on_footer` (the replayed block
/// footer: the bulk of `COLLECT_ENTRIES_PHASE_DURATION_US{phase="on_marker"}`,
/// ~13ms per slot on 2026-11-03), labeled by `phase`. Replay path only, except
/// `update_bank_vote_states`/`update_bank_store` (see below); the leader's own
/// footer (`block_creation_loop`) is otherwise not observed here.
///
/// - `clock_bounds`: `enforce_nanosecond_clock_bounds`.
/// - `reward_cert_verify`: `ValidatedRewardCert::try_new` (skip/notar reward
///   certificate BLS verification), measured inside its own branch; only
///   observed when the footer carries a reward cert.
/// - `final_cert_verify`: `ValidatedBlockFinalizationCert::try_from_footer`
///   (finalization certificate BLS verification), measured inside its own
///   branch; only observed when the footer carries a finalization cert.
/// - `verify_certs_wall`: wall time of the certificate-verification section.
///   With a finalization cert the two checks above run concurrently
///   (`rayon::join`); without one, only the reward-cert check runs, inline.
///   Compare with the branch timings to see what the overlap saves, or
///   whether pool queueing costs more.
/// - `update_bank`: `update_bank_with_footer_fields` (clock update, vote
///   reward calculation and vote state updates, expected bank hash).
/// - `update_bank_vote_states` and `update_bank_store`: the two parts of
///   `calc_vote_rewards_update_vote_states` inside `update_bank`, observed
///   only when the footer carries a reward or finalization cert and the step
///   succeeds. `update_bank_vote_states` covers reward/final-cert state setup
///   (`RewardState::try_new` reads the epoch-inflation account;
///   `bank.vote_accounts()` clones an `Arc`) and the per-validator loop
///   (bincode-deserialize each vote account, update votes/root/credits,
///   serialize into a new account). `update_bank_store` is
///   `bank.store_accounts` for those accounts (per-account stakes-cache
///   update, previous-version loads for the accounts lattice hash, write
///   cache). Per footer, `update_bank` minus these two is the clock update,
///   setting the expected bank hash, and the cert-slot lookups and map
///   allocation in `allocate_updated_accounts`. Their means are not directly
///   subtractable from `update_bank`'s mean: `update_bank` is sampled on every
///   replayed footer, these two only on footers with a cert (plus leader
///   footers), so compare sample counts first. Unlike the other phases, these two are also
///   observed for the leader's own footer (`block_creation_loop` calls
///   `update_bank_with_footer_fields` directly), which has no `update_bank` or
///   `total` sample; that never happens on an unstaked node.
/// - `total`: the whole `on_footer` call, including early error returns.
pub static BLOCK_FOOTER_PHASE_DURATION_US: LazyLock<HistogramVec> = LazyLock::new(|| {
    register_histogram_vec(
        "agave_block_footer_phase_duration_us",
        "Breakdown of replayed block footer processing, in microseconds",
        &["phase"],
    )
});

/// Vote accounts written by footer processing
/// (`calc_vote_rewards_update_vote_states`), incremented by the number of
/// accounts passed to `bank.store_accounts`. Divide its rate by the
/// `update_bank_store` sample rate for accounts per footer.
pub static BLOCK_FOOTER_VOTE_ACCOUNTS_UPDATED_TOTAL: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter(
        "agave_block_footer_vote_accounts_updated_total",
        "Vote accounts updated by block footer processing",
    )
});

/// Supersedes the old `agave_decoded_entries_cache_total` (that cache/metric
/// were deleted along with the cache-with-RocksDB-fallback design -- see
/// `ledger::live_replay_entries` module docs for why that design never
/// actually decoupled replay from the blockstore write). Labeled by
/// `outcome`: `ready` means `confirm_slot`'s live-replay branch found at
/// least one newly-completed component queued for it on this poll;
/// `not_ready` means nothing new was queued yet (polled too early, not an
/// error). There is no "miss falls back to RocksDB" case anymore -- a
/// `not_ready` really does mean replay found nothing to do this call.
pub static LIVE_REPLAY_ENTRIES_TOTAL: LazyLock<prometheus::IntCounterVec> = LazyLock::new(|| {
    crate::prometheus_metrics::register_int_counter_vec(
        "agave_live_replay_entries_total",
        "Whether confirm_slot's live-replay branch found newly-completed entries queued",
        &["outcome"],
    )
});

/// Partial data-set replay (`AGAVE_PARTIAL_DATA_SET_REPLAY=1`): entries of a
/// data set replayed before all its shreds arrived. Labeled by `event`:
/// - window_service: `chunk_sent` / `entries_sent` (partial chunks and the
///   entries in them sent to replay), `decoder_stopped` (a data set's decoder
///   will send nothing more: it reached the data set's last entry or a tick
///   (normal), or hit a block marker, a shred that doesn't chain, invalid
///   data, or too much unparsed data; the rest of the data set replays with
///   the completed data set), and
///   `slot_disabled_after_purge` (a slot was cleared and re-received, so
///   partial replay is off for it).
/// - live replay queue: `chunk_stale` (a chunk that does not continue the
///   queued one, or belongs to an older version of the slot; ignored).
/// - replay: `entries_replayed` / `txs_replayed` (entries and transactions
///   executed early), `entries_skipped` (entries of a completed data set not
///   executed again because they ran early), `completion_mismatch` (the
///   completed data set did not start with exactly the entries that ran
///   early; the slot is marked dead -- must stay 0), and `tick_deferred` (a
///   chunk held a tick; the rest of that data set replays whole).
pub static PARTIAL_DATA_SET_TOTAL: LazyLock<prometheus::IntCounterVec> = LazyLock::new(|| {
    crate::prometheus_metrics::register_int_counter_vec(
        "agave_partial_data_set_total",
        "Partial data-set replay events",
        &["event"],
    )
});

/// Per data set that had entries sent early: time from its first partial
/// chunk being sent to the completed data set being sent to replay, i.e. how
/// much earlier replay could start on it.
pub static PARTIAL_DATA_SET_LEAD_US: LazyLock<Histogram> = LazyLock::new(|| {
    register_histogram(
        "agave_partial_data_set_lead_us",
        "Time from a data set's first partial chunk to its completion, in microseconds",
    )
});

/// 1 when `AGAVE_PARTIAL_DATA_SET_REPLAY=1` was set at startup, else 0.
pub static PARTIAL_DATA_SET_REPLAY_ENABLED: LazyLock<prometheus::Gauge> = LazyLock::new(|| {
    crate::prometheus_metrics::register_gauge(
        "agave_partial_data_set_replay_enabled",
        "Whether partial data-set replay is enabled on this node",
    )
});

/// Times replay had to wait for verification results before it could queue
/// more PoH/signature verification jobs (the result channel was full). Partial
/// data-set replay makes more, smaller verification batches per slot; watch
/// this for added replay-thread stalls.
pub static REPLAY_VERIFICATION_QUEUE_FULL_TOTAL: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter(
        "agave_replay_verification_queue_full_total",
        "Replay waits for verification results because the result channel was full",
    )
});

/// Global program (JIT) cache events, from the cache's own `ProgramCacheStats`
/// counters, which are taken and reset at each bank creation and added here.
/// Labeled by `event`:
/// - `hit` / `miss`: a transaction batch found / did not find a program it
///   needs in the cache (a miss loads, verifies and JIT-compiles it on the
///   handler thread);
/// - `eviction`: a compiled program was unloaded to make room;
/// - `reload`: an unloaded (evicted) program was loaded again, i.e. a
///   recompile caused by eviction;
/// - `insertion`: a program was loaded or un/re/deployed into a new slot;
/// - `lost_insertion`: loaded but no longer visible on its own fork;
/// - `replacement`: an unexpected replacement of a cached entry (should stay 0);
/// - `one_hit_wonder`: an evicted program had been used only once;
/// - `prune_stale` / `prune_orphan` / `prune_environment`: entries removed at
///   rooting (stale tombstones or unloaded entries, orphan forks, or the
///   previous epoch's runtime environment);
/// - `empty_entry`: a program address left with no entries was removed.
pub static PROGRAM_CACHE_EVENTS_TOTAL: LazyLock<prometheus::IntCounterVec> = LazyLock::new(|| {
    crate::prometheus_metrics::register_int_counter_vec(
        "agave_program_cache_events_total",
        "Global program cache events (hits, misses, evictions, reloads, prunes)",
        &["event"],
    )
});

/// Compiled (`Loaded`) entries in the global program cache, sampled at the
/// most recent eviction pass (the cache's `water_level`, taken before that
/// pass unloads anything). Updated only when a pass ran since the previous
/// bank creation, so treat it as a sample, not live occupancy. Compare with
/// `MAX_LOADED_ENTRY_COUNT` (passes shrink to 90% of it).
pub static PROGRAM_CACHE_LOADED_ENTRIES: LazyLock<prometheus::Gauge> = LazyLock::new(|| {
    crate::prometheus_metrics::register_gauge(
        "agave_program_cache_loaded_entries",
        "Compiled entries in the global program cache at its latest eviction pass",
    )
});

/// Resident set size of the validator process, in bytes, sampled about every
/// 64 slots at bank creation (Linux only: `/proc/self/statm` resident pages
/// times the page size). Added to watch the memory effect of the program
/// cache capacity.
pub static PROCESS_RESIDENT_MEMORY_BYTES: LazyLock<prometheus::Gauge> = LazyLock::new(|| {
    crate::prometheus_metrics::register_gauge(
        "agave_process_resident_memory_bytes",
        "Resident set size of the validator process, in bytes",
    )
});

#[cfg(test)]
mod tests {
    use super::*;

    /// Registering a duplicate name or using the wrong label count panics; do
    /// it here rather than on first use in the validator.
    #[test]
    fn pipeline_metrics_partial_replay_statics_register() {
        PARTIAL_DATA_SET_TOTAL.with_label_values(&["chunk_sent"]);
        PARTIAL_DATA_SET_LEAD_US.observe(0.0);
        PARTIAL_DATA_SET_REPLAY_ENABLED.get();
        EXECUTE_VM_CALLS_TOTAL.get();
        EXECUTE_DETAIL_DURATION_US.with_label_values(&["vm_stack_reset"]);
        EXECUTE_DETAIL_DURATION_US.with_label_values(&["vm_heap_reset"]);
        REPLAY_CONFLICT_WAIT_DURATION_US.with_label_values(&["blocked_true"]);
        REPLAY_CONFLICT_ANALYZER_EVENTS_TOTAL.with_label_values(&["reset"]);
        REPLAY_CONFLICT_ANALYZER_DROPPED.get();
        SHADOW_REPLAY_ENABLED.get();
        SHADOW_REPLAY_TOTAL.with_label_values(&["valid_match"]);
        SHADOW_REPLAY_QUEUE_FULL.get();
        SHADOW_REPLAY_COMPARE_DROPPED.get();
        SHADOW_REPLAY_DURATION_US.observe(0.0);
        SHADOW_REPLAY_SESSION_END_WAIT_US.observe(0.0);
        SHADOW_REPLAY_READY_LEAD_US.observe(0.0);
        SHADOW_REPLAY_TOTAL.with_label_values(&["stale_same_inputs_match"]);
        SHADOW_REPLAY_QUEUE_WAIT_US.observe(0.0);
        // Distinct labels: two parts sharing one would share one series.
        let distinct: std::collections::HashSet<_> = SHADOW_REPLAY_PARTS.iter().collect();
        assert_eq!(distinct.len(), SHADOW_REPLAY_PARTS.len());
        for (part, child) in SHADOW_REPLAY_PARTS
            .iter()
            .zip(SHADOW_REPLAY_PART_DURATION_CHILDREN.iter())
        {
            child.observe(0.0);
            assert_eq!(
                SHADOW_REPLAY_PART_DURATION_US
                    .with_label_values(&[part])
                    .get_sample_count(),
                child.get_sample_count()
            );
        }
        for (outcome, child) in SHADOW_REPLAY_BLOCKED_OUTCOMES
            .iter()
            .zip(SHADOW_REPLAY_BLOCKED_OUTCOME_CHILDREN.iter())
        {
            child.inc_by(0);
            assert_eq!(
                SHADOW_REPLAY_BLOCKED_OUTCOME_TOTAL
                    .with_label_values(&[outcome])
                    .get(),
                child.get()
            );
        }
        REPLAY_PIPELINE_ENABLED.get();
        REPLAY_DEFERRED_FINISH_US.observe(0.0);
        REPLAY_DEFERRED_FINISH_WAIT_US.observe(0.0);
        REPLAY_PREFETCH_ACCOUNTS_TOTAL.with_label_values(&["hit"]);
        RECOVERED_DATA_SHREDS_TOTAL.with_label_values(&["arrived_later"]);
        RECOVERED_DATA_SHRED_LATE_US.observe(0.0);
        WINDOW_SHREDS_RECEIVED_TOTAL.with_label_values(&["turbine", "data"]);
        REPLAY_SPIN_ENABLED.get();
        for (thread, children) in REPLAY_SPIN_THREADS.iter().zip(REPLAY_SPIN_CHILDREN.iter()) {
            for (outcome, child) in ["hit", "expired"].iter().zip(children.iter()) {
                child.inc_by(0);
                assert_eq!(
                    REPLAY_SPIN_TOTAL
                        .with_label_values(&[thread, outcome])
                        .get(),
                    child.get()
                );
            }
        }
        for child in REPLAY_SPIN_US_CHILDREN.iter() {
            child.inc_by(0);
        }

        // Resolves all queue x path x part children of the replay task histogram.
        for (queue, by_path) in REPLAY_TASK_QUEUES
            .iter()
            .zip(REPLAY_TASK_DURATION_CHILDREN.iter())
        {
            for (path, children) in REPLAY_TASK_PATHS.iter().zip(by_path.iter()) {
                for (part, child) in REPLAY_TASK_PARTS.iter().zip(children.iter()) {
                    child.observe(0.0);
                    assert_eq!(
                        REPLAY_TASK_DURATION_US
                            .with_label_values(&[queue, path, part])
                            .get_sample_count(),
                        child.get_sample_count()
                    );
                }
            }
        }
    }
}
