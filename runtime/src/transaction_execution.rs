use {
    crate::{
        account_saver::collect_accounts_to_store,
        bank::{Bank, BankId, LoadAndExecuteTransactionsOutput, TransactionBalancesSet},
        bank_utils,
        dependency_tracker::DependencyTracker,
        prioritization_fee_cache::PrioritizationFeeCache,
        transaction_balances::compile_collected_balances,
        transaction_batch::TransactionBatch,
        vote_sender_types::{ReplayVoteSendType, ReplayVoteSender},
    },
    log::{trace, warn},
    solana_account::{AccountSharedData, ReadableAccount as _, state_traits::StateMutWincode as _},
    solana_clock::Slot,
    solana_cost_model::{
        cost_model::CostModel,
        cost_tracker::CostTracker,
        transaction_cost::{TrackedCost, TransactionCost},
    },
    solana_fee_structure::FeeDetails,
    solana_loader_v3_interface::state::UpgradeableLoaderState,
    solana_measure::measure::Measure,
    solana_pubkey::Pubkey,
    solana_runtime_transaction::transaction_with_meta::{TransactionWithMeta, writable_accounts},
    solana_sdk_ids::{bpf_loader, bpf_loader_deprecated, bpf_loader_upgradeable, loader_v4},
    solana_signature::Signature,
    solana_svm::{
        transaction_balances::BalanceCollector,
        transaction_commit_result::{
            TransactionCommitResult, TransactionCommitResultExtensions as _,
        },
        transaction_processing_result::{
            ProcessedTransaction, TransactionProcessingResult,
            TransactionProcessingResultExtensions as _,
        },
        transaction_processor::ExecutionRecordingConfig,
    },
    solana_svm_timings::{ExecuteTimingType, ExecuteTimings},
    solana_svm_transaction::svm_message::SVMMessage,
    solana_transaction::{sanitized::SanitizedTransaction, versioned::VersionedTransaction},
    solana_transaction_error::TransactionResult,
    solana_transaction_status::token_balances::TransactionTokenBalancesSet,
    std::{
        borrow::Cow,
        cell::{Cell, RefCell},
        sync::Arc,
        time::Instant,
    },
    thiserror::Error,
};

type WorkSequence = u64;

thread_local! {
    /// Addresses stored by the most recent `Bank::commit_transactions` call on
    /// this thread, or `None` while capture is disabled (the default). Only the
    /// unified scheduler's handler threads enable it; they execute one
    /// transaction per batch, so the list is that transaction's store set.
    static COMMITTED_ACCOUNTS: RefCell<Option<Vec<Pubkey>>> = const { RefCell::new(None) };
}

/// Starts capturing, on the current thread, the addresses each commit stores
/// (see `take_committed_accounts`). Metrics only: used by the unified
/// scheduler's conflict analyzer to tell which accounts a transaction actually
/// modified.
pub fn enable_committed_accounts_capture() {
    COMMITTED_ACCOUNTS.with_borrow_mut(|captured| {
        captured.get_or_insert_with(Vec::new);
    });
}

/// Takes the addresses stored by the most recent commit on this thread,
/// leaving the capture empty. Empty if capture is disabled, if nothing was
/// committed since the last take, or if the commit stored nothing.
pub fn take_committed_accounts() -> Vec<Pubkey> {
    COMMITTED_ACCOUNTS
        .with_borrow_mut(|captured| captured.as_mut().map(std::mem::take).unwrap_or_default())
}

/// Called by `Bank::commit_transactions` with the addresses it stores. Replaces
/// the previous capture; a no-op unless capture is enabled on this thread.
pub(crate) fn record_committed_accounts<'a>(addresses: impl IntoIterator<Item = &'a Pubkey>) {
    COMMITTED_ACCOUNTS.with_borrow_mut(|captured| {
        if let Some(captured) = captured {
            captured.clear();
            captured.extend(addresses.into_iter().copied());
        }
    });
}

/// The accounts one execution loaded, as they were before it changed anything:
/// address and state (`None`: the account did not exist). Sorted by address;
/// the first load of each address is kept.
///
/// Covers every account the SVM loads from the bank (see `record_loaded_input`):
/// the fee payer, a durable nonce, every account key, and the program data of
/// every upgradeable program among the account keys (see
/// `upgradeable_program_data`). Not covered: the instructions sysvar (built
/// from the message), the program cache, and sysvars read by programs
/// (constant for a bank).
pub type LoadedInputs = Vec<(Pubkey, Option<AccountSharedData>)>;

thread_local! {
    /// Accounts loaded by executions on this thread since
    /// `start_loaded_inputs_capture`, or `None` while capture is off (the
    /// default).
    static LOADED_INPUTS: RefCell<Option<LoadedInputs>> = const { RefCell::new(None) };
}

/// Starts capturing, on the current thread, the accounts executions load (see
/// `take_loaded_inputs`), discarding anything captured before. Used by shadow
/// replay to compare the inputs of an early and a real execution.
pub fn start_loaded_inputs_capture() {
    LOADED_INPUTS.set(Some(Vec::new()));
}

/// Stops capturing on the current thread and returns what was loaded since
/// `start_loaded_inputs_capture`, or `None` if capture was not started.
pub fn take_loaded_inputs() -> Option<LoadedInputs> {
    LOADED_INPUTS.take().map(|mut inputs| {
        // Stable, so the first load of each address stays first.
        inputs.sort_by_key(|(address, _)| *address);
        inputs.dedup_by_key(|(address, _)| *address);
        inputs
    })
}

/// Whether `start_loaded_inputs_capture` was called on this thread and the
/// capture not taken yet.
pub(crate) fn loaded_inputs_capture_active() -> bool {
    LOADED_INPUTS.with_borrow(Option::is_some)
}

/// Called by `Bank`'s account-load callbacks (`get_account_shared_data` and
/// `get_account_shared_data_if`), i.e. whenever the SVM loads an account from
/// the bank, before the transaction changes it, with the one state that load
/// saw (a prefetched one included); `None` for an account that does not exist.
/// For a filtered load (the fee payer) it is the state the filter was applied
/// to, even if the filter rejected it. A no-op unless capture was started on
/// this thread.
pub(crate) fn record_loaded_input(
    address: &Pubkey,
    account: impl FnOnce() -> Option<AccountSharedData>,
) {
    LOADED_INPUTS.with_borrow_mut(|captured| {
        if let Some(captured) = captured {
            captured.push((*address, account()));
        }
    });
}

/// What committing one transaction does to the bank: the accounts it stores and
/// the result recorded for it.
///
/// Used to compare a speculative (early) execution with the one replay
/// actually commits. Equal effects alone do not make two executions
/// interchangeable for commit: commit also applies the transaction's
/// accounts-data-size delta, which depends on the sizes the execution read and
/// is not part of this struct. A speculative result is only valid if, in
/// addition, none of the accounts it read was bumped (see `version_bump_set`)
/// since it read them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransactionEffects {
    /// Accounts the commit stores, in commit order.
    pub stored: Vec<(Pubkey, AccountSharedData)>,
    pub status: TransactionResult<()>,
    pub executed_units: u64,
    pub fee_details: FeeDetails,
    pub loaded_accounts_data_size: u32,
}

/// The effects committing `processing_result` for `tx` would have, or `None`
/// if the transaction was not processed (nothing would be committed; this
/// includes a speculative execution aborted with
/// `TransactionError::ProgramCacheHitMaxLimit`).
///
/// `stored` is computed with `collect_accounts_to_store`, the same function
/// `Bank::commit_transactions` uses.
pub fn transaction_effects(
    tx: &impl SVMMessage,
    processing_result: &TransactionProcessingResult,
) -> Option<TransactionEffects> {
    let processed_tx = processing_result.processed_transaction()?;
    let (stored, _) = collect_accounts_to_store(
        std::slice::from_ref(tx),
        &None::<Vec<&SanitizedTransaction>>,
        std::slice::from_ref(processing_result),
    );
    Some(TransactionEffects {
        stored: stored
            .into_iter()
            .map(|(address, account)| (*address, account.clone()))
            .collect(),
        status: processed_tx.status(),
        executed_units: processed_tx.executed_units(),
        fee_details: processed_tx.fee_details(),
        loaded_accounts_data_size: processed_tx.loaded_accounts_data_size(),
    })
}

/// Loaders whose write-locked accounts may change program state (the program
/// cache) without the account itself being stored, e.g. a program upgrade,
/// close or extend.
fn is_loader(owner: &Pubkey) -> bool {
    bpf_loader_upgradeable::check_id(owner)
        || loader_v4::check_id(owner)
        || bpf_loader::check_id(owner)
        || bpf_loader_deprecated::check_id(owner)
}

/// The accounts whose version must be bumped once `processing_result` for
/// `tx` is committed: any speculative execution of a later transaction that
/// read one of them before the bump is stale. Sorted and deduplicated.
///
/// Invariant relied on by shadow replay's commit mode: every change to a
/// program's state in the program cache (deploy, upgrade, extend, close,
/// migration) is committed by a transaction whose `programs_modified_by_tx`
/// contains the program's address, so the program's version is bumped even
/// when the program account itself is not stored. Loader changes must keep
/// this true.
///
/// Deliberately conservative:
/// - not processed: nothing is committed, so nothing;
/// - executed successfully: every stored account, the fee payer, every
///   program the transaction modified, every write-locked account that is
///   owned by a loader or executable after execution, and every write-locked
///   account if the transaction modified any program (deploy, upgrade, close,
///   extend, ...);
/// - anything else (failed execution, fees-only, no-op): every write-locked
///   account.
///
/// Only accounts are covered. A validator of speculative results must also
/// treat as read the program data accounts of the upgradeable programs among
/// the account keys (loaded implicitly, without being account keys, and
/// outside the lock set when replay loads no implicit read locks). Shadow
/// replay accepts one only if its program is an account key unchanged by
/// version (see `upgradeable_program_data`); a commit by value also requires
/// its contents unchanged. Between the early execution and the real one, the
/// program's version covers every change to its code (the invariant above).
/// From the commit decision to the commit, the transaction read-locks the
/// program, and a second loader invariant keeps the program data from
/// changing in a way that matters: every LoaderV3 instruction that changes a
/// program's code or its program data's length requires the program account
/// to be writable (today: deploy, Upgrade, Close and ExtendProgram).
/// SetAuthority and lamport credits change neither, so neither execution nor
/// the charged loaded size. A new loader instruction (e.g. a migration) must
/// keep this true too. A validator must not rely on this for status cache
/// (`AlreadyProcessed`) checks.
pub fn version_bump_set(
    tx: &impl SVMMessage,
    processing_result: &TransactionProcessingResult,
) -> Vec<Pubkey> {
    let Some(processed_tx) = processing_result.processed_transaction() else {
        return Vec::new();
    };
    let all_writable = || writable_accounts(tx).copied();
    let mut bumps: Vec<Pubkey> = match processed_tx {
        ProcessedTransaction::Executed(executed_tx)
            if executed_tx.execution_details.status.is_ok() =>
        {
            if executed_tx.programs_modified_by_tx.is_empty() {
                let (stored, _) = collect_accounts_to_store(
                    std::slice::from_ref(tx),
                    &None::<Vec<&SanitizedTransaction>>,
                    std::slice::from_ref(processing_result),
                );
                let loader_or_executable = executed_tx
                    .loaded_transaction
                    .accounts
                    .iter()
                    .enumerate()
                    .filter(|(index, (_, account))| {
                        tx.is_writable(*index)
                            && (is_loader(account.owner()) || account.executable())
                    })
                    .map(|(_, (address, _))| *address);
                stored
                    .into_iter()
                    .map(|(address, _)| *address)
                    .chain(std::iter::once(*tx.fee_payer()))
                    .chain(loader_or_executable)
                    .collect()
            } else {
                all_writable()
                    .chain(executed_tx.programs_modified_by_tx.keys().copied())
                    .collect()
            }
        }
        ProcessedTransaction::Executed(_)
        | ProcessedTransaction::FeesOnly(_)
        | ProcessedTransaction::NoOp(_) => all_writable().collect(),
    };
    bumps.sort_unstable();
    bumps.dedup();
    bumps
}

/// Whether `tx` may be executed speculatively (early, never committed) on
/// `bank`, i.e. whether it is cheap and simple enough to be worth it and safe
/// to run while holding the bank's execution gate. False for:
/// - simple vote transactions (rarely conflicting, not worth the work);
/// - any transaction with a loader program among its account keys: invoking a
///   loader, directly or through CPI, can verify and compile an ELF (deploy,
///   upgrade, extend) and changes the program cache;
/// - transactions whose compute budget cannot be determined or whose
///   compute-unit limit exceeds `max_compute_unit_limit`, which bounds how long
///   one speculative execution can take.
pub fn is_speculation_candidate(
    bank: &Bank,
    tx: &impl TransactionWithMeta,
    max_compute_unit_limit: u32,
) -> bool {
    if tx.is_simple_vote_transaction() || tx.account_keys().iter().any(is_loader) {
        return false;
    }
    tx.transaction_configuration(&bank.feature_set)
        .is_ok_and(|configuration| configuration.compute_unit_limit <= max_compute_unit_limit)
}

/// What one transaction's commit did, as captured by
/// `enable_committed_effects_capture`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommittedTransactionEffects {
    /// `None` if the transaction was not processed, or if full effects were
    /// not wanted on this thread (see `set_committed_effects_wanted`).
    pub effects: Option<TransactionEffects>,
    /// See `version_bump_set`.
    pub version_bumps: Vec<Pubkey>,
}

thread_local! {
    /// Per-transaction effects of the most recent `Bank::commit_transactions`
    /// call on this thread, or `None` while capture is disabled (the default).
    static COMMITTED_EFFECTS: RefCell<Option<Vec<CommittedTransactionEffects>>> =
        const { RefCell::new(None) };
    /// Whether captured commits on this thread include full `effects` (account
    /// clones), or only `version_bumps`. Default: true.
    static COMMITTED_EFFECTS_WANTED: Cell<bool> = const { Cell::new(true) };
}

/// Sets whether the next commits on this thread capture full `effects` (true,
/// the default) or only `version_bumps` (false; `effects` is then `None`).
/// Building full effects clones every stored account, so callers that only
/// sometimes compare effects turn it off for the other commits.
pub fn set_committed_effects_wanted(wanted: bool) {
    COMMITTED_EFFECTS_WANTED.set(wanted);
}

/// Starts capturing, on the current thread, the effects of each commit (see
/// `take_committed_effects`). Independent of
/// `enable_committed_accounts_capture`.
pub fn enable_committed_effects_capture() {
    COMMITTED_EFFECTS.with_borrow_mut(|captured| {
        captured.get_or_insert_with(Vec::new);
    });
}

/// Takes the per-transaction effects of the most recent commit on this
/// thread, leaving the capture empty. Empty if capture is disabled or if
/// nothing was committed since the last take.
pub fn take_committed_effects() -> Vec<CommittedTransactionEffects> {
    COMMITTED_EFFECTS
        .with_borrow_mut(|captured| captured.as_mut().map(std::mem::take).unwrap_or_default())
}

/// Called by `Bank::commit_transactions`. Replaces the previous capture; a
/// no-op unless capture is enabled on this thread. Full `effects` are only
/// built if wanted (see `set_committed_effects_wanted`); `version_bumps`
/// always are.
pub(crate) fn record_committed_effects(
    txs: &[impl SVMMessage],
    processing_results: &[TransactionProcessingResult],
) {
    COMMITTED_EFFECTS.with_borrow_mut(|captured| {
        if let Some(captured) = captured {
            let wanted = COMMITTED_EFFECTS_WANTED.get();
            captured.clear();
            captured.extend(
                txs.iter()
                    .zip(processing_results)
                    .map(|(tx, processing_result)| CommittedTransactionEffects {
                        effects: wanted
                            .then(|| transaction_effects(tx, processing_result))
                            .flatten(),
                        version_bumps: version_bump_set(tx, processing_result),
                    }),
            );
        }
    });
}

#[derive(Debug)]
pub struct TransactionStatusBatch {
    pub slot: Slot,
    pub bank_id: BankId,
    pub transactions: Vec<SanitizedTransaction>,
    pub commit_results: Vec<TransactionCommitResult>,
    pub balances: TransactionBalancesSet,
    pub token_balances: TransactionTokenBalancesSet,
    pub costs: Vec<Option<u64>>,
    pub transaction_indexes: Vec<usize>,
    /// When this batch was handed to the (unbounded) transaction-status channel.
    /// Used to measure how long it sits queued before `TransactionStatusService`
    /// dequeues and notifies it -- a delay this instrumentation would otherwise
    /// miss entirely, since `execute`/`commit` are already fast and separately
    /// measured.
    pub enqueued_at: std::time::Instant,
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum TransactionStatusMessage {
    Batch((TransactionStatusBatch, Option<WorkSequence>)),
    Freeze(Arc<Bank>),
    Rooted {
        slot: Slot,
        bank_id: BankId,
    },
    PurgeTransactionHistory {
        slot: Slot,
        source: TransactionHistoryPurgeSource,
        purge_input: TransactionHistoryPurgeInput,
        requested_at: Instant,
        done_sender: Option<crossbeam_channel::Sender<()>>,
    },
}

/// Data used to reconstruct the transaction-history keys removed by a purge.
#[derive(Debug)]
pub enum TransactionHistoryPurgeInput {
    ReplayStage,
    SwitchBank,
    Leader(Arc<Vec<VersionedTransaction>>),
}

/// The validator path that requested transaction-history cleanup for a slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransactionHistoryPurgeSource {
    LeaderWindow,
    SoftDeadSlot,
    UpdateParentSignal,
    ReplayStart,
    AbandonedBank,
    SwitchBank,
    StartupReplay,
}

impl TransactionHistoryPurgeSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LeaderWindow => "leader_window",
            Self::SoftDeadSlot => "soft_dead_slot",
            Self::UpdateParentSignal => "update_parent_signal",
            Self::ReplayStart => "replay_start",
            Self::AbandonedBank => "abandoned_bank",
            Self::SwitchBank => "switch_bank",
            Self::StartupReplay => "startup_replay",
        }
    }
}

pub struct TransactionBatchWithIndexes<'a, 'b, Tx: TransactionWithMeta> {
    pub batch: TransactionBatch<'a, 'b, Tx>,
    pub transaction_indexes: Vec<usize>,
}

pub fn execute_batch<'a>(
    batch: &'a TransactionBatchWithIndexes<impl TransactionWithMeta>,
    bank: &'a Arc<Bank>,
    transaction_status_sender: Option<&'a TransactionStatusSender>,
    replay_vote_sender: Option<&'a ReplayVoteSender>,
    replay_vote_send_type: ReplayVoteSendType,
    timings: &'a mut ExecuteTimings,
    log_messages_bytes_limit: Option<usize>,
    prioritization_fee_cache: Option<&'a PrioritizationFeeCache>,
) -> TransactionResult<Vec<TransactionCost>> {
    let (finish, tx_costs) = execute_batch_deferring_finish(
        batch,
        bank,
        transaction_status_sender.is_some(),
        timings,
        log_messages_bytes_limit,
    )?;
    finish.send(
        batch.batch.sanitized_transactions(),
        bank,
        transaction_status_sender,
        replay_vote_sender,
        replay_vote_send_type,
        prioritization_fee_cache,
    );
    Ok(tx_costs)
}

/// `execute_batch` up to and including the transaction cost computation
/// (everything that changes the bank or can fail), returning the rest to be
/// done later with `CommittedBatchFinish::send`, and the costs.
/// `record_transaction_status` must be whether a `TransactionStatusSender`
/// will be passed to `send`.
pub fn execute_batch_deferring_finish<'a>(
    batch: &'a TransactionBatchWithIndexes<impl TransactionWithMeta>,
    bank: &Arc<Bank>,
    record_transaction_status: bool,
    timings: &mut ExecuteTimings,
    log_messages_bytes_limit: Option<usize>,
) -> TransactionResult<(CommittedBatchFinish<'a>, Vec<TransactionCost>)> {
    let TransactionBatchWithIndexes {
        batch,
        transaction_indexes,
    } = batch;

    let transaction_indexes = Cow::from(transaction_indexes);

    let pre_commit_callback = |processing_results: &_| -> TransactionResult<()> {
        // We're entering into one of the block-verification methods.
        get_first_error(batch, processing_results)
    };

    let (commit_results, balance_collector) = batch
        .bank()
        .load_execute_and_commit_transactions_with_pre_commit_callback(
            batch,
            ExecutionRecordingConfig::new_single_setting(record_transaction_status),
            timings,
            log_messages_bytes_limit,
            pre_commit_callback,
        )?;

    check_committed_batch(
        batch,
        bank,
        transaction_indexes,
        commit_results,
        balance_collector,
        timings,
    )
}

/// Like `execute_batch`, but commits `output`, the output of
/// `Bank::speculatively_load_and_execute_transactions` for this batch, instead
/// of executing it (see `Bank::commit_speculatively_executed_transactions`).
///
/// The caller must have proven that executing the batch now would produce
/// exactly `output`, and must have produced it with replay's recording config
/// (`ExecutionRecordingConfig::new_single_setting(transaction_status_sender.is_some())`)
/// and log limit. Returns `None`, having committed nothing, if the bank asks
/// for a normal execution instead: then call `execute_batch`.
#[allow(clippy::too_many_arguments)]
pub fn execute_batch_with_speculative_output<'a>(
    batch: &'a TransactionBatchWithIndexes<impl TransactionWithMeta>,
    bank: &'a Arc<Bank>,
    transaction_status_sender: Option<&'a TransactionStatusSender>,
    replay_vote_sender: Option<&'a ReplayVoteSender>,
    replay_vote_send_type: ReplayVoteSendType,
    timings: &'a mut ExecuteTimings,
    prioritization_fee_cache: Option<&'a PrioritizationFeeCache>,
    output: LoadAndExecuteTransactionsOutput,
) -> Option<TransactionResult<Vec<TransactionCost>>> {
    let committed =
        execute_batch_with_speculative_output_deferring_finish(batch, bank, timings, output)?;
    Some(committed.map(|(finish, tx_costs)| {
        finish.send(
            batch.batch.sanitized_transactions(),
            bank,
            transaction_status_sender,
            replay_vote_sender,
            replay_vote_send_type,
            prioritization_fee_cache,
        );
        tx_costs
    }))
}

/// `execute_batch_with_speculative_output` up to and including the
/// transaction cost computation, as `execute_batch_deferring_finish` is to
/// `execute_batch`.
pub fn execute_batch_with_speculative_output_deferring_finish<'a>(
    batch: &'a TransactionBatchWithIndexes<impl TransactionWithMeta>,
    bank: &Arc<Bank>,
    timings: &mut ExecuteTimings,
    output: LoadAndExecuteTransactionsOutput,
) -> Option<TransactionResult<(CommittedBatchFinish<'a>, Vec<TransactionCost>)>> {
    let TransactionBatchWithIndexes {
        batch,
        transaction_indexes,
    } = batch;
    let transaction_indexes = Cow::from(transaction_indexes);
    let pre_commit_callback = |processing_results: &_| -> TransactionResult<()> {
        // Same as `execute_batch`.
        get_first_error(batch, processing_results)
    };
    let committed = batch.bank().commit_speculatively_executed_transactions(
        batch,
        output,
        timings,
        pre_commit_callback,
    )?;
    Some(committed.and_then(|(commit_results, balance_collector)| {
        check_committed_batch(
            batch,
            bank,
            transaction_indexes,
            commit_results,
            balance_collector,
            timings,
        )
    }))
}

/// Whether every account in `inputs` still has the captured state, as loaded
/// by the same function SVM loads accounts with.
pub fn loaded_inputs_unchanged(bank: &Bank, inputs: &LoadedInputs) -> bool {
    // With a prefetch installed, loads could return the prefetched (compared) state itself.
    if PREFETCH.with_borrow(Option::is_some) {
        return false;
    }
    inputs
        .iter()
        .all(|(address, captured)| bank.get_account(address) == *captured)
}

/// The addresses in `inputs` whose program cache state may change without
/// their own contents changing: executable accounts and accounts owned by a
/// loader (e.g. an upgrade rewrites the program data, not the program
/// account). A speculative result may only be committed if these are
/// unchanged by version (see `version_bump_set`), never merely by value; a
/// program data account outside the lock set is covered by its program's
/// version instead (see `upgradeable_program_data`).
pub fn program_inputs(inputs: &LoadedInputs) -> Vec<Pubkey> {
    inputs
        .iter()
        .filter(|(_, account)| {
            account
                .as_ref()
                .is_some_and(|account| account.executable() || is_loader(account.owner()))
        })
        .map(|(address, _)| *address)
        .collect()
}

/// For every upgradeable (LoaderV3) program account in `inputs`, its program
/// data address, read from the program account's state as loaded:
/// `(program data, program)`.
///
/// The SVM loads the program data of every LoaderV3 program among a
/// transaction's account keys through the same load callbacks that capture
/// inputs, so it is captured too. Under `loaderv3_programdata_size_floor`
/// replay loads no implicit read locks, so it is outside the transaction's
/// lock set. Shadow replay covers such a program data account by its program's
/// version (see `version_bump_set`), and a commit by value also compares its
/// contents. Accounts that aren't LoaderV3 `Program` accounts, or don't decode
/// as one, map to nothing.
pub fn upgradeable_program_data(inputs: &LoadedInputs) -> Vec<(Pubkey, Pubkey)> {
    inputs
        .iter()
        .filter_map(|(address, account)| {
            let account = account.as_ref()?;
            if !bpf_loader_upgradeable::check_id(account.owner()) {
                return None;
            }
            match account.state() {
                Ok(UpgradeableLoaderState::Program {
                    programdata_address,
                }) => Some((programdata_address, *address)),
                _ => None,
            }
        })
        .collect()
}

/// The part of `execute_batch` after the commit that can fail: computing the
/// transaction costs (the block cost-limit check itself is done by the caller,
/// see `check_block_cost_limits`). Shared with
/// `execute_batch_with_speculative_output`.
fn check_committed_batch<'a>(
    batch: &TransactionBatch<impl TransactionWithMeta>,
    bank: &Bank,
    transaction_indexes: Cow<'a, [usize]>,
    commit_results: Vec<TransactionCommitResult>,
    balance_collector: Option<BalanceCollector>,
    timings: &mut ExecuteTimings,
) -> TransactionResult<(CommittedBatchFinish<'a>, Vec<TransactionCost>)> {
    let mut check_block_costs_elapsed = Measure::start("check_block_costs");

    let tx_costs = get_transaction_costs(bank, &commit_results, batch.sanitized_transactions())?;

    check_block_costs_elapsed.stop();
    timings.saturating_add_in_place(
        ExecuteTimingType::CheckBlockLimitsUs,
        check_block_costs_elapsed.as_us(),
    );

    let finish = CommittedBatchFinish {
        commit_results,
        balance_collector,
        tx_costs: tx_costs.iter().map(|tx_cost| Some(tx_cost.sum())).collect(),
        transaction_indexes,
    };
    Ok((finish, tx_costs))
}

/// What remains of `execute_batch` once its batch is committed and its costs
/// computed: forwarding votes, updating the priority-fee cache and sending the
/// transaction-status batch (see `send`). None of it can fail or changes the
/// bank.
pub struct CommittedBatchFinish<'a> {
    commit_results: Vec<TransactionCommitResult>,
    balance_collector: Option<BalanceCollector>,
    /// Each transaction's cost.
    tx_costs: Vec<Option<u64>>,
    transaction_indexes: Cow<'a, [usize]>,
}

impl CommittedBatchFinish<'_> {
    /// Owns everything, so it can outlive its batch.
    pub fn into_owned(self) -> CommittedBatchFinish<'static> {
        let Self {
            commit_results,
            balance_collector,
            tx_costs,
            transaction_indexes,
        } = self;
        CommittedBatchFinish {
            commit_results,
            balance_collector,
            tx_costs,
            transaction_indexes: Cow::Owned(transaction_indexes.into_owned()),
        }
    }

    /// Finishes the batch of `transactions` (the batch's sanitized
    /// transactions) committed on `bank`. Pass the transaction status sender
    /// only if `record_transaction_status` was true.
    pub fn send(
        self,
        transactions: &[impl TransactionWithMeta],
        bank: &Arc<Bank>,
        transaction_status_sender: Option<&TransactionStatusSender>,
        replay_vote_sender: Option<&ReplayVoteSender>,
        replay_vote_send_type: ReplayVoteSendType,
        prioritization_fee_cache: Option<&PrioritizationFeeCache>,
    ) {
        let Self {
            commit_results,
            balance_collector,
            tx_costs,
            transaction_indexes,
        } = self;

        bank_utils::find_and_send_votes(
            transactions,
            &commit_results,
            replay_vote_sender,
            replay_vote_send_type,
        );

        if let Some(prioritization_fee_cache) = prioritization_fee_cache {
            let fee_paying_transactions = commit_results
                .iter()
                .zip(transactions)
                .filter_map(|(commit_result, tx)| commit_result.was_fee_paying().then_some(tx));
            prioritization_fee_cache.update(bank, fee_paying_transactions);
        }
        if let Some(transaction_status_sender) = transaction_status_sender {
            let transactions: Vec<SanitizedTransaction> = transactions
                .iter()
                .map(|tx| tx.as_sanitized_transaction().into_owned())
                .collect();

            // There are two cases where balance_collector could be None:
            // * Balance recording is disabled. If that were the case, there would
            //   be no TransactionStatusSender, and we would not be in this branch.
            // * The batch was aborted in its entirety in SVM. In that case, nothing
            //   would have been committed.
            // Therefore this should always be true.
            debug_assert!(balance_collector.is_some());

            let (balances, token_balances) =
                compile_collected_balances(balance_collector.unwrap_or_default());

            transaction_status_sender.send_transaction_status_batch(
                bank.slot(),
                bank.bank_id(),
                transactions,
                commit_results,
                balances,
                token_balances,
                tx_costs,
                transaction_indexes.into_owned(),
            );
        }
    }
}

/// Accounts a real execution may take from its early run instead of loading
/// them from accounts-db (see `install_prefetched_accounts`). Same shape as
/// `LoadedInputs`: sorted by address, `None` for an account that did not exist.
pub type PrefetchedAccounts = LoadedInputs;

/// Unified scheduler preload (`AGAVE_REPLAY_PRELOAD`): `tx`'s account keys as
/// `bank` has them now, without executing it, for a later real execution to
/// take through `install_prefetched_accounts`. Returns the accounts in the
/// shape of `LoadedInputs` (sorted and deduplicated by address, `None` for an
/// account that does not exist) and their total data bytes, or `None` if the
/// bank's execution gate refused (the bank is being quiesced) or `cancelled`
/// became true.
///
/// - The program ids of `tx`'s instructions are skipped: programs are never
///   taken from a prefetch (see `program_inputs`).
/// - Loading stops once the total data bytes exceed `max_data_bytes`, so a
///   preload copies at most that plus one account.
/// - The loads don't populate the accounts read cache: a preload must not
///   evict hot entries for accounts a real execution may never load.
///
/// The loads return what `Bank`'s `AccountLoadCallback` (the SVM's loads)
/// returns, minus the read-cache side effect. The CALLER must read the versions
/// it proves the accounts unchanged with BEFORE calling this, and must only
/// install the accounts it proved unchanged.
pub fn preload_account_keys(
    bank: &Bank,
    tx: &impl TransactionWithMeta,
    max_data_bytes: usize,
    cancelled: impl Fn() -> bool,
) -> Option<(LoadedInputs, usize)> {
    // Held during the loads, like an early execution: a bank being quiesced is not loaded from.
    let _gate = bank.try_enter_transaction_execution()?;
    let program_ids: Vec<Pubkey> = tx
        .program_instructions_iter()
        .map(|(program_id, _)| *program_id)
        .collect();
    let mut accounts = LoadedInputs::with_capacity(tx.account_keys().len());
    let mut data_bytes = 0usize;
    for address in tx.account_keys().iter() {
        if cancelled() {
            return None;
        }
        if program_ids.contains(address) {
            continue;
        }
        let account = bank.get_account_do_not_populate_read_cache(address);
        data_bytes = data_bytes.saturating_add(account.as_ref().map_or(0, |a| a.data().len()));
        accounts.push((*address, account));
        if data_bytes > max_data_bytes {
            break;
        }
    }
    accounts.sort_by_key(|(address, _)| *address);
    accounts.dedup_by_key(|(address, _)| *address);
    Some((accounts, data_bytes))
}

/// How the accounts of an installed prefetch were used.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PrefetchCounts {
    /// Served from the prefetch.
    pub hits: u64,
    /// Verify mode: also loaded from accounts-db, and equal.
    pub verified: u64,
    /// Verify mode: also loaded from accounts-db, and different (the
    /// accounts-db state was used).
    pub mismatches: u64,
}

struct Prefetch {
    /// The bank the accounts were proven for; other banks never see them.
    bank_id: BankId,
    accounts: PrefetchedAccounts,
    verify: bool,
    counts: PrefetchCounts,
}

thread_local! {
    /// The prefetch installed on this thread, if any.
    static PREFETCH: RefCell<Option<Prefetch>> = const { RefCell::new(None) };
}

/// Makes `TransactionProcessingCallback::get_account_shared_data` of the bank
/// `bank_id` return `accounts` (sorted by address) on this thread instead of
/// loading them, until the returned guard is dropped or finished. With
/// `verify`, every such load still reads accounts-db and returns that state,
/// and only counts whether the prefetched one equals it.
///
/// The CALLER must have proven that each of `accounts` has exactly that state
/// in the bank for as long as the guard lives (the unified scheduler does it
/// with shadow replay's account versions while the transaction holds its
/// locks), and must not install it around anything but that transaction's
/// execution. One exception: shadow replay's lock-free early executions
/// install it with accounts whose versions were unchanged when it was
/// installed, which is sound only because their results carry the versions
/// read before those accounts were loaded and are committed only if those
/// prove (or a re-read of the bank shows) the values unchanged; the latter
/// relies on the captured inputs being exactly the states the execution used,
/// prefetched ones included (see `record_loaded_input`).
pub fn install_prefetched_accounts(
    bank_id: BankId,
    accounts: PrefetchedAccounts,
    verify: bool,
) -> PrefetchGuard {
    debug_assert!(accounts.is_sorted_by_key(|(address, _)| *address));
    PREFETCH.set(Some(Prefetch {
        bank_id,
        accounts,
        verify,
        counts: PrefetchCounts::default(),
    }));
    PrefetchGuard(())
}

/// Uninstalls the prefetch when dropped (also on panic).
#[must_use]
pub struct PrefetchGuard(());

impl PrefetchGuard {
    /// Uninstalls the prefetch and returns how it was used.
    pub fn finish(self) -> PrefetchCounts {
        PREFETCH
            .take()
            .map(|prefetch| prefetch.counts)
            .unwrap_or_default()
    }
}

impl Drop for PrefetchGuard {
    fn drop(&mut self) {
        drop(PREFETCH.take());
    }
}

/// Loads `address` from the bank `bank_id`: from the prefetch installed on this
/// thread for that bank if it holds the address (see
/// `install_prefetched_accounts`), else with `load`.
pub(crate) fn load_account_with_prefetch(
    bank_id: BankId,
    address: &Pubkey,
    load: impl FnOnce() -> Option<AccountSharedData>,
) -> Option<AccountSharedData> {
    load_account_with_prefetch_if(bank_id, address, |_| true, load)
}

/// `load_account_with_prefetch` for a load that returns `None` for an account
/// `filter` rejects: `load` must apply the same filter.
pub(crate) fn load_account_with_prefetch_if(
    bank_id: BankId,
    address: &Pubkey,
    filter: impl Fn(&AccountSharedData) -> bool,
    load: impl FnOnce() -> Option<AccountSharedData>,
) -> Option<AccountSharedData> {
    let prefetched = PREFETCH.with_borrow(|prefetch| {
        let prefetch = prefetch
            .as_ref()
            .filter(|prefetch| prefetch.bank_id == bank_id)?;
        let index = prefetch
            .accounts
            .binary_search_by_key(address, |(address, _)| *address)
            .ok()?;
        let prefetched = prefetch.accounts[index].1.clone().filter(&filter);
        Some((prefetched, prefetch.verify))
    });
    let Some((prefetched, verify)) = prefetched else {
        return load();
    };
    let (account, verified) = if verify {
        let loaded = load();
        let verified = loaded == prefetched;
        (loaded, Some(verified))
    } else {
        (prefetched, None)
    };
    PREFETCH.with_borrow_mut(|prefetch| {
        if let Some(prefetch) = prefetch {
            let counts = &mut prefetch.counts;
            let count = match verified {
                None => &mut counts.hits,
                Some(true) => &mut counts.verified,
                Some(false) => &mut counts.mismatches,
            };
            *count = count.saturating_add(1);
        }
    });
    account
}

pub fn check_block_cost_limits(
    cost_tracker: &mut CostTracker,
    transaction: &impl TransactionWithMeta,
    tracked_cost: TrackedCost,
) -> TransactionResult<()> {
    cost_tracker.try_add_cost(tracked_cost, writable_accounts(transaction))?;
    Ok(())
}

// Get actual transaction execution costs from transaction commit results
fn get_transaction_costs<Tx: TransactionWithMeta>(
    bank: &Bank,
    commit_results: &[TransactionCommitResult],
    sanitized_transactions: &[Tx],
) -> TransactionResult<Vec<TransactionCost>> {
    assert_eq!(sanitized_transactions.len(), commit_results.len());

    let mut tx_costs = Vec::with_capacity(commit_results.len());
    for (commit_result, tx) in commit_results.iter().zip(sanitized_transactions) {
        let committed_tx = commit_result.as_ref().map_err(Clone::clone)?;
        tx_costs.push(CostModel::calculate_cost_for_executed_transaction(
            tx,
            committed_tx.executed_units,
            committed_tx.loaded_account_stats.loaded_accounts_data_size,
            &bank.feature_set,
        ));
    }
    Ok(tx_costs)
}

fn get_first_error<T, Tx: TransactionWithMeta>(
    batch: &TransactionBatch<Tx>,
    commit_results: &[TransactionResult<T>],
) -> TransactionResult<()> {
    do_get_first_error(batch, commit_results)
        .map(|(error, _signature)| error)
        .unwrap_or(Ok(()))
}

// Includes transaction signature for unit-testing
fn do_get_first_error<T, Tx: TransactionWithMeta>(
    batch: &TransactionBatch<Tx>,
    results: &[TransactionResult<T>],
) -> Option<(TransactionResult<()>, Signature)> {
    let mut first_err = None;
    for (result, transaction) in results.iter().zip(batch.sanitized_transactions()) {
        if let Err(err) = result {
            if first_err.is_none() {
                first_err = Some((Err(err.clone()), *transaction.signature()));
            }
            warn!("Unexpected validator error: {err:?}, transaction: {transaction:?}");
            datapoint_error!(
                "validator_process_entry_error",
                (
                    "error",
                    format!("error: {err:?}, transaction: {transaction:?}"),
                    String
                )
            );
        }
    }
    first_err
}

#[derive(Debug, Error)]
pub enum TransactionStatusSenderError {
    #[error("transaction status service disconnected")]
    Disconnected,
}

#[derive(Clone, Debug)]
pub struct TransactionStatusSender {
    pub sender: crossbeam_channel::Sender<TransactionStatusMessage>,
    pub dependency_tracker: Option<Arc<DependencyTracker>>,
}

impl TransactionStatusSender {
    pub fn send_transaction_status_batch(
        &self,
        slot: Slot,
        bank_id: BankId,
        transactions: Vec<SanitizedTransaction>,
        commit_results: Vec<TransactionCommitResult>,
        balances: TransactionBalancesSet,
        token_balances: TransactionTokenBalancesSet,
        costs: Vec<Option<u64>>,
        transaction_indexes: Vec<usize>,
    ) {
        let work_sequence = self
            .dependency_tracker
            .as_ref()
            .map(|dependency_tracker| dependency_tracker.declare_work());

        if let Err(e) = self.sender.send(TransactionStatusMessage::Batch((
            TransactionStatusBatch {
                slot,
                bank_id,
                transactions,
                commit_results,
                balances,
                token_balances,
                costs,
                transaction_indexes,
                enqueued_at: std::time::Instant::now(),
            },
            work_sequence,
        ))) {
            trace!("Slot {slot} transaction_status send batch failed: {e:?}");
        }
    }

    pub fn send_transaction_status_freeze_message(&self, bank: &Arc<Bank>) {
        if let Err(e) = self
            .sender
            .send(TransactionStatusMessage::Freeze(bank.clone()))
        {
            let slot = bank.slot();
            warn!("Slot {slot} transaction_status send freeze message failed: {e:?}");
        }
    }

    pub fn send_transaction_status_rooted_message(&self, bank: &Arc<Bank>) {
        if let Err(e) = self.sender.send(TransactionStatusMessage::Rooted {
            slot: bank.slot(),
            bank_id: bank.bank_id(),
        }) {
            let slot = bank.slot();
            warn!("Slot {slot} transaction_status send rooted message failed: {e:?}");
        }
    }

    /// Requests removal of transaction history for `slot`, optionally waiting
    /// until TransactionStatusService has finished processing the request.
    pub fn send_purge_transaction_history_for_slot(
        &self,
        slot: Slot,
        source: TransactionHistoryPurgeSource,
        purge_input: TransactionHistoryPurgeInput,
        wait_until_finished: bool,
    ) -> Result<(), TransactionStatusSenderError> {
        let (done_sender, done_receiver) = if wait_until_finished {
            let (done_sender, done_receiver) = crossbeam_channel::bounded(1);
            (Some(done_sender), Some(done_receiver))
        } else {
            (None, None)
        };
        self.sender
            .send(TransactionStatusMessage::PurgeTransactionHistory {
                slot,
                source,
                purge_input,
                requested_at: Instant::now(),
                done_sender,
            })
            .map_err(|_| TransactionStatusSenderError::Disconnected)?;
        if let Some(done_receiver) = done_receiver {
            done_receiver
                .recv()
                .map_err(|_| TransactionStatusSenderError::Disconnected)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::{
            genesis_utils::{
                GenesisConfigInfo, ValidatorVoteKeypairs, create_genesis_config,
                create_genesis_config_with_leader, create_genesis_config_with_tower_vote_accounts,
            },
            transaction_batch::OwnedOrBorrowed,
            vote_sender_types::ReplayVoteMessage,
        },
        crossbeam_channel::bounded,
        solana_account::{Account, AccountSharedData},
        solana_compute_budget::compute_budget_limits::MAX_LOADED_ACCOUNTS_DATA_SIZE_BYTES,
        solana_compute_budget_interface::ComputeBudgetInstruction,
        solana_cost_model::{
            block_cost_limits::{INSTRUCTION_DATA_BYTES_COST, SIGNATURE_COST, WRITE_LOCK_UNITS},
            cost_tracker::CostTrackerLimits,
        },
        solana_hash::Hash,
        solana_instruction::{AccountMeta, Instruction},
        solana_keypair::Keypair,
        solana_leader_schedule::SlotLeader,
        solana_message::SimpleAddressLoader,
        solana_native_token::LAMPORTS_PER_SOL,
        solana_pubkey::Pubkey,
        solana_rent::Rent,
        solana_runtime_transaction::runtime_transaction::RuntimeTransaction,
        solana_signer::Signer as _,
        solana_system_interface::instruction as system_instruction,
        solana_system_transaction as system_transaction,
        solana_transaction::{
            Transaction, sanitized::MessageHash, versioned::VersionedTransaction,
        },
        solana_transaction_error::TransactionError,
        solana_vote::vote_transaction,
        solana_vote_program::vote_state::TowerSync,
        std::{
            assert_matches,
            collections::HashSet,
            slice,
            time::{Duration, Instant},
        },
        test_case::test_matrix,
    };

    #[test]
    fn test_check_block_cost_limit() {
        let dummy_leader_pubkey = solana_pubkey::new_rand();
        let GenesisConfigInfo {
            genesis_config,
            mint_keypair,
            ..
        } = create_genesis_config_with_leader(500, &dummy_leader_pubkey, 100);
        let bank = Bank::new_for_tests(&genesis_config);

        let tx =
            RuntimeTransaction::from_transaction_for_tests(solana_system_transaction::transfer(
                &mint_keypair,
                &Pubkey::new_unique(),
                1,
                genesis_config.hash(),
            ));
        let mut tx_cost = CostModel::calculate_cost(&tx, &bank.feature_set);
        let actual_execution_cu = 1;
        let actual_loaded_accounts_data_size = 64 * 1024;
        tx_cost.programs_execution_cost = actual_execution_cu;
        tx_cost.loaded_accounts_data_size_cost =
            CostModel::calculate_loaded_accounts_data_size_cost(
                actual_loaded_accounts_data_size,
                &bank.feature_set,
            );
        // set block-limit to be able to just have one transaction
        let block_limit = tx_cost.sum();
        bank.write_cost_tracker()
            .unwrap()
            .set_limits(CostTrackerLimits::new(u64::MAX, block_limit, u64::MAX));

        let tracked_cost = tx_cost.tracked_cost();
        let mut cost_tracker = bank.write_cost_tracker().unwrap();
        // The transaction will fit when added the first time
        assert!(check_block_cost_limits(&mut cost_tracker, &tx, tracked_cost).is_ok());
        // But adding a second time will exceed the block limit
        assert_eq!(
            Err(TransactionError::WouldExceedMaxBlockCostLimit),
            check_block_cost_limits(&mut cost_tracker, &tx, tracked_cost)
        );
    }

    #[test]
    fn test_get_first_error() {
        let GenesisConfigInfo {
            genesis_config,
            mint_keypair,
            ..
        } = create_genesis_config(1_000_000_000);
        let (bank, _bank_forks) = Bank::new_with_bank_forks_for_tests(&genesis_config);

        let present_account_key = Keypair::new();
        let present_account = AccountSharedData::new_with_data(1, vec![0; 10], &Pubkey::default());
        bank.store_account(&present_account_key.pubkey(), &present_account);

        // Create array of two transactions which throw different errors
        let already_processed_tx = solana_system_transaction::transfer(
            &mint_keypair,
            &solana_pubkey::new_rand(),
            42,
            bank.last_blockhash(),
        );
        let _ = bank.load_execute_and_commit_transactions(
            &bank.prepare_batch_for_tests(vec![already_processed_tx.clone()]),
            ExecutionRecordingConfig::new_single_setting(false),
            &mut ExecuteTimings::default(),
            None,
        );
        let already_processed_sig = already_processed_tx.signatures[0];
        let invalid_blockhash_tx = solana_system_transaction::transfer(
            &mint_keypair,
            &solana_pubkey::new_rand(),
            42,
            Hash::default(),
        );
        let txs = vec![already_processed_tx, invalid_blockhash_tx];
        let batch = bank.prepare_batch_for_tests(txs);
        let (commit_results, _) = bank.load_execute_and_commit_transactions(
            &batch,
            ExecutionRecordingConfig::new_single_setting(false),
            &mut ExecuteTimings::default(),
            None,
        );
        let (err, signature) = do_get_first_error(&batch, &commit_results).unwrap();
        assert_eq!(err.unwrap_err(), TransactionError::AlreadyProcessed);
        assert_eq!(signature, already_processed_sig);
    }

    enum TxResult {
        ExecutedWithSuccess,
        ExecutedWithFailure,
        NotExecuted,
    }

    #[test_matrix(
        [TxResult::ExecutedWithSuccess, TxResult::ExecutedWithFailure, TxResult::NotExecuted]
    )]
    fn test_execute_batch_cancels_commit_on_processing_error(tx_result: TxResult) {
        agave_logger::setup();
        let dummy_leader_pubkey = solana_pubkey::new_rand();
        let GenesisConfigInfo {
            genesis_config,
            mint_keypair,
            ..
        } = create_genesis_config_with_leader(500, &dummy_leader_pubkey, 100);
        let bank = Bank::new_for_tests(&genesis_config);
        let (bank, _bank_forks) = bank.wrap_with_bank_forks_for_tests();
        let bank = Arc::new(bank);
        let pubkey = solana_pubkey::new_rand();
        let (tx, expected_tx_result) = match tx_result {
            TxResult::ExecutedWithSuccess => (
                RuntimeTransaction::from_transaction_for_tests(
                    solana_system_transaction::transfer(
                        &mint_keypair,
                        &pubkey,
                        1,
                        genesis_config.hash(),
                    ),
                ),
                Ok(()),
            ),
            TxResult::ExecutedWithFailure => (
                RuntimeTransaction::from_transaction_for_tests(
                    solana_system_transaction::transfer(
                        &mint_keypair,
                        &pubkey,
                        100000000,
                        genesis_config.hash(),
                    ),
                ),
                Ok(()),
            ),
            TxResult::NotExecuted => (
                RuntimeTransaction::from_transaction_for_tests(
                    solana_system_transaction::transfer(&mint_keypair, &pubkey, 1, Hash::default()),
                ),
                Err(TransactionError::BlockhashNotFound),
            ),
        };
        let mut batch = TransactionBatch::new(
            vec![Ok(()); 1],
            &bank,
            OwnedOrBorrowed::Borrowed(slice::from_ref(&tx)),
        );
        batch.set_needs_unlock(false);
        let batch = TransactionBatchWithIndexes {
            batch,
            transaction_indexes: vec![],
        };
        let mut timing = ExecuteTimings::default();
        let (sender, receiver) = bounded(1024);

        assert_eq!(bank.transaction_count(), 0);
        assert_eq!(bank.transaction_error_count(), 0);

        let result = execute_batch(
            &batch,
            &bank,
            Some(&TransactionStatusSender {
                sender,
                dependency_tracker: None,
            }),
            None,
            ReplayVoteSendType::VerifiedExecuted,
            &mut timing,
            None,
            None,
        );

        if expected_tx_result.is_ok() {
            let tx_costs = result.unwrap();
            assert_eq!(bank.transaction_count(), 1);
            if matches!(tx_result, TxResult::ExecutedWithFailure) {
                assert_eq!(bank.transaction_error_count(), 1);
            } else {
                assert_eq!(bank.transaction_error_count(), 0);
            }
            assert_matches!(
                receiver.try_recv(),
                Ok(TransactionStatusMessage::Batch((TransactionStatusBatch{transaction_indexes, costs, ..}, _sequence)))
                    if transaction_indexes.is_empty() && costs == vec![Some(tx_costs[0].sum())]
            );
        } else {
            assert_eq!(result.err(), expected_tx_result.err());
            // The pre-commit callback surfaced the processing error and
            // cancelled the commit
            assert_eq!(bank.transaction_count(), 0);
            assert_matches!(receiver.try_recv(), Err(_));
        }
    }

    #[test]
    fn test_committed_accounts_capture_disabled_is_noop() {
        let address = Pubkey::new_unique();
        record_committed_accounts([&address]);
        assert!(take_committed_accounts().is_empty());
    }

    #[test]
    fn test_committed_accounts_capture_take_and_replace() {
        enable_committed_accounts_capture();
        let (a, b, c) = (
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
        );
        record_committed_accounts([&a, &b]);
        // A later commit replaces, not appends.
        record_committed_accounts([&c]);
        assert_eq!(take_committed_accounts(), vec![c]);
        assert!(take_committed_accounts().is_empty());
        record_committed_accounts([&a, &b]);
        assert_eq!(take_committed_accounts(), vec![a, b]);
    }

    #[test_matrix([true, false])]
    fn test_committed_accounts_capture_execute_batch(succeed: bool) {
        let dummy_leader_pubkey = solana_pubkey::new_rand();
        let GenesisConfigInfo {
            genesis_config,
            mint_keypair,
            ..
        } = create_genesis_config_with_leader(500, &dummy_leader_pubkey, 100);
        let bank = Bank::new_for_tests(&genesis_config);
        let (bank, _bank_forks) = bank.wrap_with_bank_forks_for_tests();
        let bank = Arc::new(bank);
        let recipient = solana_pubkey::new_rand();
        let lamports = if succeed { 1 } else { 100_000_000 };
        let tx =
            RuntimeTransaction::from_transaction_for_tests(solana_system_transaction::transfer(
                &mint_keypair,
                &recipient,
                lamports,
                genesis_config.hash(),
            ));
        let mut batch = TransactionBatch::new(
            vec![Ok(()); 1],
            &bank,
            OwnedOrBorrowed::Borrowed(slice::from_ref(&tx)),
        );
        batch.set_needs_unlock(false);
        let batch = TransactionBatchWithIndexes {
            batch,
            transaction_indexes: vec![],
        };

        enable_committed_accounts_capture();
        let result = execute_batch(
            &batch,
            &bank,
            None,
            None,
            ReplayVoteSendType::VerifiedExecuted,
            &mut ExecuteTimings::default(),
            None,
            None,
        );
        assert!(result.is_ok());

        let mut captured = take_committed_accounts();
        captured.sort();
        let mut expected = if succeed {
            // Payer (fee and transfer) and recipient.
            vec![mint_keypair.pubkey(), recipient]
        } else {
            // Failed execution: only the fee payer's rollback account.
            vec![mint_keypair.pubkey()]
        };
        expected.sort();
        assert_eq!(captured, expected);
    }

    fn unlocked_batch<'a>(
        bank: &'a Bank,
        tx: &'a RuntimeTransaction<SanitizedTransaction>,
    ) -> TransactionBatch<'a, 'a, RuntimeTransaction<SanitizedTransaction>> {
        let mut batch = TransactionBatch::new(
            vec![Ok(()); 1],
            bank,
            OwnedOrBorrowed::Borrowed(slice::from_ref(tx)),
        );
        batch.set_needs_unlock(false);
        batch
    }

    fn speculate(
        bank: &Bank,
        tx: &RuntimeTransaction<SanitizedTransaction>,
    ) -> crate::bank::LoadAndExecuteTransactionsOutput {
        bank.speculatively_load_and_execute_transactions(
            &unlocked_batch(bank, tx),
            ExecutionRecordingConfig::new_single_setting(false),
            None,
            &mut ExecuteTimings::default(),
        )
        .unwrap()
    }

    /// Commits `tx` the way replay does and returns the captured effects.
    fn commit_and_capture(
        bank: &Arc<Bank>,
        tx: &RuntimeTransaction<SanitizedTransaction>,
    ) -> Vec<CommittedTransactionEffects> {
        enable_committed_effects_capture();
        let batch = TransactionBatchWithIndexes {
            batch: unlocked_batch(bank, tx),
            transaction_indexes: vec![],
        };
        let result = execute_batch(
            &batch,
            bank,
            None,
            None,
            ReplayVoteSendType::VerifiedExecuted,
            &mut ExecuteTimings::default(),
            None,
            None,
        );
        assert!(result.is_ok());
        take_committed_effects()
    }

    #[test_matrix([true, false])]
    fn test_speculative_execution_matches_commit(succeed: bool) {
        let GenesisConfigInfo {
            genesis_config,
            mint_keypair,
            ..
        } = create_genesis_config(10 * LAMPORTS_PER_SOL);
        let (bank, _bank_forks) = Bank::new_with_bank_forks_for_tests(&genesis_config);
        let recipient = Pubkey::new_unique();
        let lamports = if succeed {
            LAMPORTS_PER_SOL
        } else {
            100 * LAMPORTS_PER_SOL
        };
        let transfer = system_transaction::transfer(
            &mint_keypair,
            &recipient,
            lamports,
            bank.last_blockhash(),
        );
        let signature = transfer.signatures[0];
        let tx = RuntimeTransaction::from_transaction_for_tests(transfer);
        let mint_balance = bank.get_balance(&mint_keypair.pubkey());

        let output = speculate(&bank, &tx);
        assert_eq!(output.processing_results.len(), 1);
        let speculative = transaction_effects(&tx, &output.processing_results[0]).unwrap();
        assert_eq!(speculative.status.is_ok(), succeed);
        let speculative_bumps = version_bump_set(&tx, &output.processing_results[0]);
        drop(output);

        // Nothing was committed.
        assert_eq!(bank.get_balance(&mint_keypair.pubkey()), mint_balance);
        assert_eq!(bank.get_balance(&recipient), 0);
        assert_eq!(bank.transaction_count(), 0);
        assert_eq!(bank.get_signature_status(&signature), None);

        // Committing the same transaction has exactly the speculative effects.
        let committed = commit_and_capture(&bank, &tx);
        assert_eq!(
            committed,
            vec![CommittedTransactionEffects {
                effects: Some(speculative),
                version_bumps: speculative_bumps.clone(),
            }]
        );
        assert_eq!(bank.transaction_count(), 1);
        let mut expected_bumps = vec![mint_keypair.pubkey(), recipient];
        expected_bumps.sort();
        assert_eq!(speculative_bumps, expected_bumps);
        assert!(take_committed_effects().is_empty());
    }

    #[test]
    fn test_speculative_execution_refused_on_quiesced_bank() {
        let GenesisConfigInfo {
            genesis_config,
            mint_keypair,
            ..
        } = create_genesis_config(10 * LAMPORTS_PER_SOL);
        let (bank, _bank_forks) = Bank::new_with_bank_forks_for_tests(&genesis_config);
        let tx = RuntimeTransaction::from_transaction_for_tests(system_transaction::transfer(
            &mint_keypair,
            &Pubkey::new_unique(),
            LAMPORTS_PER_SOL,
            bank.last_blockhash(),
        ));
        bank.quiesce_transaction_execution();
        assert!(
            bank.speculatively_load_and_execute_transactions(
                &unlocked_batch(&bank, &tx),
                ExecutionRecordingConfig::new_single_setting(false),
                None,
                &mut ExecuteTimings::default(),
            )
            .is_none()
        );
    }

    #[test]
    fn test_committed_effects_capture_disabled_is_noop() {
        let GenesisConfigInfo {
            genesis_config,
            mint_keypair,
            ..
        } = create_genesis_config(10 * LAMPORTS_PER_SOL);
        let (bank, _bank_forks) = Bank::new_with_bank_forks_for_tests(&genesis_config);
        let tx = RuntimeTransaction::from_transaction_for_tests(system_transaction::transfer(
            &mint_keypair,
            &Pubkey::new_unique(),
            LAMPORTS_PER_SOL,
            bank.last_blockhash(),
        ));
        let output = speculate(&bank, &tx);
        record_committed_effects(slice::from_ref(&tx), &output.processing_results);
        assert!(take_committed_effects().is_empty());
    }

    #[test]
    fn test_committed_effects_not_wanted() {
        let GenesisConfigInfo {
            genesis_config,
            mint_keypair,
            ..
        } = create_genesis_config(10 * LAMPORTS_PER_SOL);
        let (bank, _bank_forks) = Bank::new_with_bank_forks_for_tests(&genesis_config);
        let transfer = |recipient: &Pubkey| {
            RuntimeTransaction::from_transaction_for_tests(system_transaction::transfer(
                &mint_keypair,
                recipient,
                LAMPORTS_PER_SOL,
                bank.last_blockhash(),
            ))
        };
        let sorted = |mut keys: Vec<Pubkey>| {
            keys.sort();
            keys
        };

        // Not wanted: no effects, but the version bumps are still captured.
        let recipient = Pubkey::new_unique();
        set_committed_effects_wanted(false);
        let committed = commit_and_capture(&bank, &transfer(&recipient));
        assert_eq!(
            committed,
            vec![CommittedTransactionEffects {
                effects: None,
                version_bumps: sorted(vec![mint_keypair.pubkey(), recipient]),
            }]
        );

        // Wanted again: full effects.
        set_committed_effects_wanted(true);
        let committed = commit_and_capture(&bank, &transfer(&Pubkey::new_unique()));
        assert!(
            committed[0]
                .effects
                .as_ref()
                .is_some_and(|effects| effects.status.is_ok())
        );
    }

    #[test]
    fn test_loaded_inputs_capture() {
        let GenesisConfigInfo {
            genesis_config,
            mint_keypair,
            ..
        } = create_genesis_config(10 * LAMPORTS_PER_SOL);
        let (bank, _bank_forks) = Bank::new_with_bank_forks_for_tests(&genesis_config);
        let recipient = Pubkey::new_unique();
        let tx = RuntimeTransaction::from_transaction_for_tests(system_transaction::transfer(
            &mint_keypair,
            &recipient,
            LAMPORTS_PER_SOL,
            bank.last_blockhash(),
        ));
        let mint_balance = bank.get_balance(&mint_keypair.pubkey());

        // Off by default.
        drop(speculate(&bank, &tx));
        assert_eq!(take_loaded_inputs(), None);

        start_loaded_inputs_capture();
        drop(speculate(&bank, &tx));
        let speculative = take_loaded_inputs().unwrap();
        // Taking stops the capture.
        drop(speculate(&bank, &tx));
        assert_eq!(take_loaded_inputs(), None);

        let mut expected_addresses = vec![
            mint_keypair.pubkey(),
            recipient,
            solana_sdk_ids::system_program::id(),
        ];
        expected_addresses.sort();
        assert_eq!(
            speculative
                .iter()
                .map(|(address, _)| *address)
                .collect::<Vec<_>>(),
            expected_addresses
        );
        let state = |address: Pubkey| {
            speculative
                .iter()
                .find(|(loaded, _)| *loaded == address)
                .and_then(|(_, account)| account.clone())
        };
        assert_eq!(state(recipient), None);
        // As loaded, before the fee was charged.
        assert_eq!(
            state(mint_keypair.pubkey()).map(|account| account.lamports()),
            Some(mint_balance)
        );

        // The real execution of the same transaction on the same state loads the same inputs.
        start_loaded_inputs_capture();
        commit_and_capture(&bank, &tx);
        assert_eq!(take_loaded_inputs(), Some(speculative.clone()));
        assert_eq!(bank.transaction_count(), 1);
        // The commit changed the mint's balance: no longer the captured inputs.
        assert!(!loaded_inputs_unchanged(&bank, &speculative));
    }

    /// Replays `tx` on a fresh bank, by executing it or (`commit_speculative`) by
    /// committing its speculative output, with a transaction status sender.
    /// Returns the frozen bank's hash and everything sent for it but the enqueue time.
    fn replay_with_status(
        genesis_config: &solana_genesis_config::GenesisConfig,
        tx: impl Fn(&Bank) -> Transaction,
        commit_speculative: bool,
    ) -> (solana_hash::Hash, u64, String) {
        let (bank, _bank_forks) = Bank::new_with_bank_forks_for_tests(genesis_config);
        let tx = RuntimeTransaction::from_transaction_for_tests(tx(&bank));
        let (sender, receiver) = crossbeam_channel::unbounded();
        let status_sender = TransactionStatusSender {
            sender,
            dependency_tracker: None,
        };
        let batch = TransactionBatchWithIndexes {
            batch: unlocked_batch(&bank, &tx),
            transaction_indexes: vec![7],
        };
        let result = if commit_speculative {
            let output = bank
                .speculatively_load_and_execute_transactions(
                    &unlocked_batch(&bank, &tx),
                    ExecutionRecordingConfig::new_single_setting(true),
                    None,
                    &mut ExecuteTimings::default(),
                )
                .unwrap();
            execute_batch_with_speculative_output(
                &batch,
                &bank,
                Some(&status_sender),
                None,
                ReplayVoteSendType::VerifiedExecuted,
                &mut ExecuteTimings::default(),
                None,
                output,
            )
            .unwrap()
        } else {
            execute_batch(
                &batch,
                &bank,
                Some(&status_sender),
                None,
                ReplayVoteSendType::VerifiedExecuted,
                &mut ExecuteTimings::default(),
                None,
                None,
            )
        };
        assert!(result.is_ok());
        let TransactionStatusMessage::Batch((status, _)) = receiver.try_recv().unwrap() else {
            panic!("expected a status batch");
        };
        let status = format!(
            "{:?} {:?} {:?} {:?} {:?} {:?} {:?} {:?}",
            status.slot,
            status.transactions,
            status.commit_results,
            status.balances,
            status.token_balances,
            status.costs,
            status.transaction_indexes,
            status.bank_id,
        );
        bank.freeze();
        (bank.hash(), bank.transaction_count(), status)
    }

    #[test_matrix([true, false])]
    fn test_commit_speculative_output_matches_execution(succeed: bool) {
        let GenesisConfigInfo {
            genesis_config,
            mint_keypair,
            ..
        } = create_genesis_config(10 * LAMPORTS_PER_SOL);
        let recipient = Pubkey::new_unique();
        let lamports = if succeed {
            LAMPORTS_PER_SOL
        } else {
            100 * LAMPORTS_PER_SOL
        };
        let tx = |bank: &Bank| {
            system_transaction::transfer(&mint_keypair, &recipient, lamports, bank.last_blockhash())
        };
        let executed = replay_with_status(&genesis_config, tx, false);
        let committed = replay_with_status(&genesis_config, tx, true);
        // Same bank hash, transaction count and status batch (logs, balances, costs, ...).
        assert_eq!(committed, executed);
        assert_eq!(executed.1, 1);
    }

    #[test]
    fn test_commit_speculative_output_rechecks() {
        let GenesisConfigInfo {
            genesis_config,
            mint_keypair,
            ..
        } = create_genesis_config(10 * LAMPORTS_PER_SOL);
        let (bank, _bank_forks) = Bank::new_with_bank_forks_for_tests(&genesis_config);
        let tx = RuntimeTransaction::from_transaction_for_tests(system_transaction::transfer(
            &mint_keypair,
            &Pubkey::new_unique(),
            LAMPORTS_PER_SOL,
            bank.last_blockhash(),
        ));
        let commit = |output| {
            execute_batch_with_speculative_output(
                &TransactionBatchWithIndexes {
                    batch: unlocked_batch(&bank, &tx),
                    transaction_indexes: vec![],
                },
                &bank,
                None,
                None,
                ReplayVoteSendType::VerifiedExecuted,
                &mut ExecuteTimings::default(),
                None,
                output,
            )
        };
        let first = speculate(&bank, &tx);
        let second = speculate(&bank, &tx);
        assert_matches!(commit(first), Some(Ok(_)));
        assert_eq!(bank.transaction_count(), 1);
        // A duplicate: the status cache check fails again at commit, so nothing is committed
        // and the caller must execute normally (which reports AlreadyProcessed).
        assert!(commit(second).is_none());
        assert_eq!(bank.transaction_count(), 1);
    }

    #[test]
    fn test_commit_speculative_nonce_transaction() {
        let GenesisConfigInfo {
            genesis_config,
            mint_keypair,
            ..
        } = create_genesis_config(100 * LAMPORTS_PER_SOL);
        let nonce_keypair = Keypair::new();
        let recipients = [Pubkey::new_unique(), Pubkey::new_unique()];
        // A bank one slot after a nonce account (authority: the mint) was created, and the
        // nonce value transactions must use.
        let setup = || {
            let (root, bank_forks) = Bank::new_with_bank_forks_for_tests(&genesis_config);
            let create = Transaction::new_signed_with_payer(
                &system_instruction::create_nonce_account(
                    &mint_keypair.pubkey(),
                    &nonce_keypair.pubkey(),
                    &mint_keypair.pubkey(),
                    LAMPORTS_PER_SOL,
                ),
                Some(&mint_keypair.pubkey()),
                &[&mint_keypair, &nonce_keypair],
                root.last_blockhash(),
            );
            assert_eq!(root.process_transaction(&create), Ok(()));
            let nonce_hash =
                *solana_nonce::state::DurableNonce::from_blockhash(&root.last_blockhash())
                    .as_hash();
            // The nonce can only be advanced once the blockhash moved on. Fixed tick hashes (not
            // `fill_bank_with_ticks_for_tests`, which uses unique ones) keep every setup's bank
            // hash identical, so frozen hashes can be compared across setups.
            while !root.is_complete() {
                root.register_tick_for_test(&Hash::new_from_array([1; 32]));
            }
            let bank =
                Bank::new_from_parent_with_bank_forks(&bank_forks, root, SlotLeader::default(), 1);
            let nonce_account = bank.get_account(&nonce_keypair.pubkey()).unwrap();
            assert!(
                solana_nonce_account::verify_nonce_account(&nonce_account, &nonce_hash).is_some()
            );
            (bank, bank_forks, nonce_hash)
        };
        let nonced = |recipient: &Pubkey, nonce_hash: Hash| {
            RuntimeTransaction::from_transaction_for_tests(system_transaction::nonced_transfer(
                &mint_keypair,
                recipient,
                LAMPORTS_PER_SOL,
                &nonce_keypair.pubkey(),
                &mint_keypair,
                nonce_hash,
            ))
        };
        let commit = |bank: &Arc<Bank>, tx: &RuntimeTransaction<SanitizedTransaction>, output| {
            execute_batch_with_speculative_output(
                &TransactionBatchWithIndexes {
                    batch: unlocked_batch(bank, tx),
                    transaction_indexes: vec![],
                },
                bank,
                None,
                None,
                ReplayVoteSendType::VerifiedExecuted,
                &mut ExecuteTimings::default(),
                None,
                output,
            )
        };

        // Committing the early output of a nonced transfer equals executing it.
        let frozen_hash = |commit_speculative: bool| {
            let (bank, _bank_forks, nonce_hash) = setup();
            let tx = nonced(&recipients[0], nonce_hash);
            if commit_speculative {
                let output = speculate(&bank, &tx);
                assert_matches!(commit(&bank, &tx, output), Some(Ok(_)));
            } else {
                assert_eq!(commit_and_capture(&bank, &tx).len(), 1);
            }
            assert_eq!(bank.get_balance(&recipients[0]), LAMPORTS_PER_SOL);
            bank.freeze();
            bank.hash()
        };
        // Guard: the setup is deterministic, so two normal executions agree.
        assert_eq!(frozen_hash(false), frozen_hash(false));
        assert_eq!(frozen_hash(true), frozen_hash(false));

        // Another transaction advanced the nonce after the early execution: the inputs changed,
        // and the bank's re-check refuses the commit too.
        let (bank, _bank_forks, nonce_hash) = setup();
        let tx = nonced(&recipients[0], nonce_hash);
        start_loaded_inputs_capture();
        let output = speculate(&bank, &tx);
        let inputs = take_loaded_inputs().unwrap();
        assert_eq!(output.processing_results[0].flattened_result(), Ok(()));
        let advancing = nonced(&recipients[1], nonce_hash);
        let committed = commit_and_capture(&bank, &advancing);
        assert_eq!(committed[0].effects.as_ref().unwrap().status, Ok(()));
        assert!(!loaded_inputs_unchanged(&bank, &inputs));
        assert!(commit(&bank, &tx, output).is_none());
        assert_eq!(bank.get_balance(&recipients[0]), 0);
    }

    /// The hazard the program rule guards against: an upgrade changes what a program does
    /// without changing the program account. The program's version (bumped by the upgrade)
    /// tells; so does the captured program data.
    #[test_matrix([true, false])]
    fn test_program_upgrade_keeps_inputs_but_bumps_program(programdata_size_floor: bool) {
        let GenesisConfigInfo {
            mut genesis_config,
            mint_keypair,
            ..
        } = create_genesis_config(10 * LAMPORTS_PER_SOL);
        for feature_id in [
            agave_feature_set::disable_sbpf_v0_execution::id(),
            agave_feature_set::reenable_sbpf_v0_execution::id(),
            agave_feature_set::disable_sbpf_v0_v1_v2_deployment::id(),
        ] {
            genesis_config.accounts.remove(&feature_id);
        }
        if !programdata_size_floor {
            genesis_config
                .accounts
                .remove(&agave_feature_set::loaderv3_programdata_size_floor::id());
        }
        let (root_bank, bank_forks) = Bank::new_with_bank_forks_for_tests(&genesis_config);
        let elf = include_bytes!("../../programs/bpf_loader/test_elfs/out/noop_aligned.so");
        let authority = Keypair::new();
        let program_id = crate::loader_utils::create_program_with_elf(
            &root_bank,
            &bpf_loader_upgradeable::id(),
            &authority.pubkey(),
            elf,
        );
        root_bank.fill_bank_with_ticks_for_tests();
        let bank =
            Bank::new_from_parent_with_bank_forks(&bank_forks, root_bank, SlotLeader::default(), 1);
        assert_eq!(
            bank.feature_set.snapshot().loaderv3_programdata_size_floor,
            programdata_size_floor
        );
        // Its own fee payer, so the upgrade (paid by the mint) touches none of its accounts.
        let invoker = Keypair::new();
        bank.transfer(LAMPORTS_PER_SOL, &mint_keypair, &invoker.pubkey())
            .unwrap();
        let invoke = |data: u8| {
            RuntimeTransaction::from_transaction_for_tests(Transaction::new_signed_with_payer(
                &[Instruction::new_with_bytes(program_id, &[data], vec![])],
                Some(&invoker.pubkey()),
                &[&invoker],
                bank.last_blockhash(),
            ))
        };
        // Get the program into the program cache.
        assert_eq!(commit_and_capture(&bank, &invoke(0)).len(), 1);

        // Executed early, before the upgrade.
        let tx = invoke(1);
        start_loaded_inputs_capture();
        let output = speculate(&bank, &tx);
        let inputs = take_loaded_inputs().unwrap();
        let speculative = transaction_effects(&tx, &output.processing_results[0]).unwrap();
        assert_eq!(speculative.status, Ok(()));
        assert!(program_inputs(&inputs).contains(&program_id));

        let buffer = crate::loader_utils::create_buffer_with_elf(&bank, &authority.pubkey(), elf);
        let upgrade =
            RuntimeTransaction::from_transaction_for_tests(Transaction::new_signed_with_payer(
                &[solana_loader_v3_interface::instruction::upgrade(
                    &program_id,
                    &buffer,
                    &authority.pubkey(),
                    &mint_keypair.pubkey(),
                )],
                Some(&mint_keypair.pubkey()),
                &[&mint_keypair, &authority],
                bank.last_blockhash(),
            ));
        let committed = commit_and_capture(&bank, &upgrade);
        assert_eq!(committed[0].effects.as_ref().unwrap().status, Ok(()));
        // The upgrade bumps the program's version...
        assert!(committed[0].version_bumps.contains(&program_id));
        // ...and, since v4.5 (where loads are captured through the load callbacks, which the
        // program loader also uses for the deployment slot), the captured inputs include the
        // program data, so they no longer match by value either. Without it, they would.
        let programdata = solana_loader_v3_interface::get_program_data_address(&program_id);
        assert!(inputs.iter().any(|(address, _)| *address == programdata));
        assert!(!loaded_inputs_unchanged(&bank, &inputs));
        let without_programdata: LoadedInputs = inputs
            .iter()
            .filter(|(address, _)| *address != programdata)
            .cloned()
            .collect();
        assert!(loaded_inputs_unchanged(&bank, &without_programdata));
        // ...while a real execution now differs from the early one.
        let executed = commit_and_capture(&bank, &tx);
        assert_ne!(executed[0].effects.as_ref(), Some(&speculative));
    }

    /// Only upgradeable program accounts map, to the program data address in their state; and
    /// with `loaderv3_programdata_size_floor` active, an early run captures the program data of
    /// the program it invokes, while replay leaves it outside the transaction's lock set.
    #[test]
    fn test_upgradeable_program_data() {
        use solana_runtime_transaction::transaction_meta::TransactionMeta as _;

        let GenesisConfigInfo {
            mut genesis_config,
            mint_keypair,
            ..
        } = create_genesis_config(10 * LAMPORTS_PER_SOL);
        for feature_id in [
            agave_feature_set::disable_sbpf_v0_execution::id(),
            agave_feature_set::reenable_sbpf_v0_execution::id(),
            agave_feature_set::disable_sbpf_v0_v1_v2_deployment::id(),
        ] {
            genesis_config.accounts.remove(&feature_id);
        }
        let (root_bank, bank_forks) = Bank::new_with_bank_forks_for_tests(&genesis_config);
        let elf = include_bytes!("../../programs/bpf_loader/test_elfs/out/noop_aligned.so");
        let authority = Keypair::new();
        let program_id = crate::loader_utils::create_program_with_elf(
            &root_bank,
            &bpf_loader_upgradeable::id(),
            &authority.pubkey(),
            elf,
        );
        root_bank.fill_bank_with_ticks_for_tests();
        let bank =
            Bank::new_from_parent_with_bank_forks(&bank_forks, root_bank, SlotLeader::default(), 1);
        assert!(bank.feature_set.snapshot().loaderv3_programdata_size_floor);
        let programdata = solana_loader_v3_interface::get_program_data_address(&program_id);
        let buffer = crate::loader_utils::create_buffer_with_elf(&bank, &authority.pubkey(), elf);

        // Each kind of account as captured: only the program maps.
        let undecodable = AccountSharedData::from(Account {
            lamports: 1,
            data: vec![9; 40],
            owner: bpf_loader_upgradeable::id(),
            executable: false,
            rent_epoch: 0,
        });
        let system_program = solana_sdk_ids::system_program::id();
        let mut inputs: LoadedInputs = vec![
            (program_id, bank.get_account(&program_id)),
            (programdata, bank.get_account(&programdata)),
            (buffer, bank.get_account(&buffer)),
            (
                mint_keypair.pubkey(),
                bank.get_account(&mint_keypair.pubkey()),
            ),
            (system_program, bank.get_account(&system_program)),
            (Pubkey::new_unique(), None),
            (Pubkey::new_unique(), Some(undecodable)),
        ];
        inputs.sort_by_key(|(address, _)| *address);
        assert!(bank.get_account(&program_id).is_some());
        assert!(bank.get_account(&programdata).is_some());
        assert_eq!(
            upgradeable_program_data(&inputs),
            vec![(programdata, program_id)]
        );

        let invoker = Keypair::new();
        bank.transfer(LAMPORTS_PER_SOL, &mint_keypair, &invoker.pubkey())
            .unwrap();
        let invoke = |data: u8| {
            Transaction::new_signed_with_payer(
                &[Instruction::new_with_bytes(program_id, &[data], vec![])],
                Some(&invoker.pubkey()),
                &[&invoker],
                bank.last_blockhash(),
            )
        };
        // Get the program into the program cache.
        let warmup = RuntimeTransaction::from_transaction_for_tests(invoke(0));
        assert_eq!(commit_and_capture(&bank, &warmup).len(), 1);
        // As replay builds it, the invoke has no implicit read locks: the program data is in
        // neither its account keys nor its lock set.
        let replayed = bank.replay_transaction_for_tests(invoke(1)).unwrap();
        assert!(replayed.implicit_read_locks().is_empty());
        assert!(replayed.account_keys().iter().any(|key| *key == program_id));
        let keys: Vec<Pubkey> = replayed.account_keys().iter().copied().collect();
        assert!(!keys.contains(&programdata));
        // Its early run captures the program data, and the mapping ties it to the program key.
        let early = RuntimeTransaction::from_transaction_for_tests(invoke(1));
        start_loaded_inputs_capture();
        let output = speculate(&bank, &early);
        assert_eq!(output.processing_results[0].flattened_result(), Ok(()));
        let captured = take_loaded_inputs().unwrap();
        assert!(
            captured
                .iter()
                .any(|(address, account)| *address == programdata && account.is_some())
        );
        assert!(program_inputs(&captured).contains(&programdata));
        assert!(upgradeable_program_data(&captured).contains(&(programdata, program_id)));
    }

    #[test]
    fn test_version_bump_set_rules() {
        let GenesisConfigInfo {
            genesis_config,
            mint_keypair,
            ..
        } = create_genesis_config(10 * LAMPORTS_PER_SOL);
        let (bank, _bank_forks) = Bank::new_with_bank_forks_for_tests(&genesis_config);
        let payer = mint_keypair.pubkey();
        // Write-locked by the transfers below but never modified by them.
        let loader_owned = Pubkey::new_unique();
        bank.store_account(
            &loader_owned,
            &AccountSharedData::new(LAMPORTS_PER_SOL, 0, &bpf_loader_upgradeable::id()),
        );
        let untouched = Pubkey::new_unique();
        bank.store_account(
            &untouched,
            &AccountSharedData::new(LAMPORTS_PER_SOL, 0, &solana_sdk_ids::system_program::id()),
        );
        let recipient = Pubkey::new_unique();
        let transfer_with_extra_writable_accounts = |lamports: u64| {
            let mut instruction = system_instruction::transfer(&payer, &recipient, lamports);
            instruction.accounts.extend([
                AccountMeta::new(loader_owned, false),
                AccountMeta::new(untouched, false),
            ]);
            RuntimeTransaction::from_transaction_for_tests(Transaction::new_signed_with_payer(
                &[instruction],
                Some(&payer),
                &[&mint_keypair],
                bank.last_blockhash(),
            ))
        };
        let sorted = |mut keys: Vec<Pubkey>| {
            keys.sort();
            keys
        };

        // Successful: stored accounts, the fee payer and the write-locked
        // loader-owned account, but not the untouched system account.
        let tx = transfer_with_extra_writable_accounts(LAMPORTS_PER_SOL);
        let output = speculate(&bank, &tx);
        let result = &output.processing_results[0];
        assert_eq!(result.flattened_result(), Ok(()));
        let stored: Vec<_> = transaction_effects(&tx, result)
            .unwrap()
            .stored
            .into_iter()
            .map(|(address, _)| address)
            .collect();
        assert_eq!(sorted(stored), sorted(vec![payer, recipient]));
        assert_eq!(
            version_bump_set(&tx, result),
            sorted(vec![payer, recipient, loader_owned])
        );

        // Failed execution: every write-locked account.
        let tx = transfer_with_extra_writable_accounts(100 * LAMPORTS_PER_SOL);
        let output = speculate(&bank, &tx);
        let result = &output.processing_results[0];
        assert_matches!(result, Ok(ProcessedTransaction::Executed(_)));
        assert!(result.flattened_result().is_err());
        assert_eq!(
            version_bump_set(&tx, result),
            sorted(vec![payer, recipient, loader_owned, untouched])
        );

        // Fees only (the invoked program does not exist): every write-locked
        // account, although only the fee payer is stored.
        let tx =
            RuntimeTransaction::from_transaction_for_tests(Transaction::new_signed_with_payer(
                &[Instruction::new_with_bytes(
                    Pubkey::new_unique(),
                    &[],
                    vec![AccountMeta::new(untouched, false)],
                )],
                Some(&payer),
                &[&mint_keypair],
                bank.last_blockhash(),
            ));
        let output = speculate(&bank, &tx);
        let result = &output.processing_results[0];
        assert_matches!(result, Ok(ProcessedTransaction::FeesOnly(_)));
        let effects = transaction_effects(&tx, result).unwrap();
        assert_eq!(
            effects
                .stored
                .iter()
                .map(|(address, _)| *address)
                .collect::<Vec<_>>(),
            vec![payer]
        );
        assert_eq!(
            version_bump_set(&tx, result),
            sorted(vec![payer, untouched])
        );

        // Not processed: nothing would be committed, so nothing to bump.
        let tx = RuntimeTransaction::from_transaction_for_tests(system_transaction::transfer(
            &mint_keypair,
            &recipient,
            1,
            Hash::default(),
        ));
        let output = speculate(&bank, &tx);
        let result = &output.processing_results[0];
        assert_eq!(
            result.as_ref().err(),
            Some(&TransactionError::BlockhashNotFound)
        );
        assert_eq!(transaction_effects(&tx, result), None);
        assert!(version_bump_set(&tx, result).is_empty());

        // None of the speculative executions changed the bank.
        assert_eq!(bank.transaction_count(), 0);
        assert_eq!(bank.get_balance(&recipient), 0);
    }

    #[test]
    fn test_version_bump_set_noop() {
        let GenesisConfigInfo { genesis_config, .. } = create_genesis_config(10 * LAMPORTS_PER_SOL);
        let (bank, _bank_forks) = Bank::new_with_bank_forks_for_tests(&genesis_config);
        // SIMD-0290: an unfunded fee payer makes the transaction a no-op.
        let unfunded = Keypair::new();
        let recipient = Pubkey::new_unique();
        let tx = RuntimeTransaction::from_transaction_for_tests(system_transaction::transfer(
            &unfunded,
            &recipient,
            1,
            bank.last_blockhash(),
        ));
        let output = speculate(&bank, &tx);
        let result = &output.processing_results[0];
        assert_matches!(result, Ok(ProcessedTransaction::NoOp(_)));
        let effects = transaction_effects(&tx, result).unwrap();
        assert!(effects.stored.is_empty());
        // Since v4.5, an unfunded fee payer fails with `InvalidAccountForFee`.
        assert_eq!(effects.status, Err(TransactionError::InvalidAccountForFee));
        let mut expected = vec![unfunded.pubkey(), recipient];
        expected.sort();
        assert_eq!(version_bump_set(&tx, result), expected);
    }

    #[test]
    fn test_speculative_batch_matches_commit() {
        let GenesisConfigInfo {
            genesis_config,
            mint_keypair,
            ..
        } = create_genesis_config(10 * LAMPORTS_PER_SOL);
        let (bank, _bank_forks) = Bank::new_with_bank_forks_for_tests(&genesis_config);
        // The second transaction spends what the first one transfers.
        let middle = Keypair::new();
        let recipient = Pubkey::new_unique();
        let txs = [
            system_transaction::transfer(
                &mint_keypair,
                &middle.pubkey(),
                LAMPORTS_PER_SOL,
                bank.last_blockhash(),
            ),
            system_transaction::transfer(
                &middle,
                &recipient,
                LAMPORTS_PER_SOL / 2,
                bank.last_blockhash(),
            ),
        ]
        .map(RuntimeTransaction::from_transaction_for_tests);
        let mut batch =
            TransactionBatch::new(vec![Ok(()); 2], &bank, OwnedOrBorrowed::Borrowed(&txs));
        batch.set_needs_unlock(false);

        let output = bank
            .speculatively_load_and_execute_transactions(
                &batch,
                ExecutionRecordingConfig::new_single_setting(false),
                None,
                &mut ExecuteTimings::default(),
            )
            .unwrap();
        let speculative: Vec<_> = txs
            .iter()
            .zip(&output.processing_results)
            .map(|(tx, result)| CommittedTransactionEffects {
                effects: transaction_effects(tx, result),
                version_bumps: version_bump_set(tx, result),
            })
            .collect();
        drop(output);
        assert!(speculative.iter().all(|committed| {
            committed
                .effects
                .as_ref()
                .is_some_and(|effects| effects.status.is_ok())
        }));
        assert_eq!(bank.get_balance(&recipient), 0);

        enable_committed_effects_capture();
        let batch = TransactionBatchWithIndexes {
            batch,
            transaction_indexes: vec![],
        };
        let result = execute_batch(
            &batch,
            &bank,
            None,
            None,
            ReplayVoteSendType::VerifiedExecuted,
            &mut ExecuteTimings::default(),
            None,
            None,
        );
        assert!(result.is_ok());
        assert_eq!(take_committed_effects(), speculative);
        assert_eq!(bank.get_balance(&recipient), LAMPORTS_PER_SOL / 2);
    }

    #[test]
    fn test_version_bump_set_program_upgrade() {
        let GenesisConfigInfo {
            mut genesis_config,
            mint_keypair,
            ..
        } = create_genesis_config(10 * LAMPORTS_PER_SOL);
        // The test program is SBPFv0, and the upgrade deploys it again.
        for feature_id in [
            agave_feature_set::disable_sbpf_v0_execution::id(),
            agave_feature_set::reenable_sbpf_v0_execution::id(),
            agave_feature_set::disable_sbpf_v0_v1_v2_deployment::id(),
        ] {
            genesis_config.accounts.remove(&feature_id);
        }
        let (root_bank, bank_forks) = Bank::new_with_bank_forks_for_tests(&genesis_config);
        let elf = include_bytes!("../../programs/bpf_loader/test_elfs/out/noop_aligned.so");
        let authority = Keypair::new();
        let program_id = crate::loader_utils::create_program_with_elf(
            &root_bank,
            &bpf_loader_upgradeable::id(),
            &authority.pubkey(),
            elf,
        );
        root_bank.fill_bank_with_ticks_for_tests();
        let bank =
            Bank::new_from_parent_with_bank_forks(&bank_forks, root_bank, SlotLeader::default(), 1);
        // Get the program into the program cache, so the speculative
        // execution below is not aborted for a cache miss.
        assert_eq!(
            bank.process_transaction(&Transaction::new_signed_with_payer(
                &[Instruction::new_with_bytes(program_id, &[], vec![])],
                Some(&mint_keypair.pubkey()),
                &[&mint_keypair],
                bank.last_blockhash(),
            )),
            Ok(())
        );

        let buffer = crate::loader_utils::create_buffer_with_elf(&bank, &authority.pubkey(), elf);
        let tx =
            RuntimeTransaction::from_transaction_for_tests(Transaction::new_signed_with_payer(
                &[solana_loader_v3_interface::instruction::upgrade(
                    &program_id,
                    &buffer,
                    &authority.pubkey(),
                    &mint_keypair.pubkey(),
                )],
                Some(&mint_keypair.pubkey()),
                &[&mint_keypair, &authority],
                bank.last_blockhash(),
            ));
        let output = speculate(&bank, &tx);
        let result = &output.processing_results[0];
        assert_eq!(result.flattened_result(), Ok(()));
        let executed_tx = result.as_ref().unwrap().executed_transaction().unwrap();
        assert!(
            executed_tx
                .programs_modified_by_tx
                .contains_key(&program_id)
        );

        // A program was modified: every write-locked account and the program.
        let mut expected: Vec<Pubkey> = writable_accounts(&tx)
            .copied()
            .chain(std::iter::once(program_id))
            .collect();
        expected.sort();
        expected.dedup();
        assert_eq!(version_bump_set(&tx, result), expected);
        let speculative = transaction_effects(&tx, result).unwrap();
        drop(output);

        assert_eq!(
            commit_and_capture(&bank, &tx),
            vec![CommittedTransactionEffects {
                effects: Some(speculative),
                version_bumps: expected,
            }]
        );
    }

    #[test]
    fn test_speculative_execution_never_loads_programs() {
        let GenesisConfigInfo {
            mut genesis_config,
            mint_keypair,
            ..
        } = create_genesis_config(10 * LAMPORTS_PER_SOL);
        // The test program is SBPFv0.
        genesis_config
            .accounts
            .remove(&agave_feature_set::disable_sbpf_v0_execution::id());
        genesis_config
            .accounts
            .remove(&agave_feature_set::reenable_sbpf_v0_execution::id());
        let (root_bank, bank_forks) = Bank::new_with_bank_forks_for_tests(&genesis_config);
        let elf = include_bytes!("../../programs/bpf_loader/test_elfs/out/noop_aligned.so");
        let program_id = Pubkey::new_unique();
        root_bank.store_account(
            &program_id,
            &AccountSharedData::from(Account {
                lamports: Rent::default().minimum_balance(elf.len()),
                data: elf.to_vec(),
                owner: bpf_loader::id(),
                executable: true,
                rent_epoch: 0,
            }),
        );
        // Advance a slot so the program is effective.
        root_bank.fill_bank_with_ticks_for_tests();
        let bank =
            Bank::new_from_parent_with_bank_forks(&bank_forks, root_bank, SlotLeader::default(), 1);
        let invoke = |data: u8| {
            Transaction::new_signed_with_payer(
                &[Instruction::new_with_bytes(program_id, &[data], vec![])],
                Some(&mint_keypair.pubkey()),
                &[&mint_keypair],
                bank.last_blockhash(),
            )
        };
        let cached_versions = || {
            bank.get_transaction_processor()
                .global_program_cache
                .read()
                .unwrap()
                .get_slot_versions_for_tests(&program_id)
                .len()
        };

        // Not cached yet: the speculative execution is aborted as a whole
        // instead of loading the program, and the cache is left untouched.
        assert_eq!(cached_versions(), 0);
        let tx = RuntimeTransaction::from_transaction_for_tests(invoke(0));
        let output = speculate(&bank, &tx);
        assert_eq!(
            output
                .processing_results
                .iter()
                .map(|result| result.as_ref().err().cloned())
                .collect::<Vec<_>>(),
            vec![Some(TransactionError::ProgramCacheHitMaxLimit)]
        );
        assert!(output.balance_collector.is_none());
        assert_eq!(
            transaction_effects(&tx, &output.processing_results[0]),
            None
        );
        assert!(version_bump_set(&tx, &output.processing_results[0]).is_empty());
        assert_eq!(cached_versions(), 0);
        assert_eq!(bank.transaction_count(), 0);

        // A normal execution loads it.
        assert_eq!(bank.process_transaction(&invoke(0)), Ok(()));
        assert_eq!(cached_versions(), 1);

        // Now cached: the speculative execution runs it, and committing has
        // the same effects.
        let tx = RuntimeTransaction::from_transaction_for_tests(invoke(1));
        let output = speculate(&bank, &tx);
        let speculative = transaction_effects(&tx, &output.processing_results[0]).unwrap();
        assert_eq!(speculative.status, Ok(()));
        let committed = commit_and_capture(&bank, &tx);
        assert_eq!(committed.len(), 1);
        assert_eq!(committed[0].effects.as_ref(), Some(&speculative));
    }

    /// `RuntimeTransaction::from_transaction_for_tests`, but detecting simple
    /// votes (which that no longer does since v4.5).
    fn runtime_tx_detecting_votes(tx: Transaction) -> RuntimeTransaction<SanitizedTransaction> {
        let mut tx = RuntimeTransaction::try_create(
            VersionedTransaction::from(tx),
            MessageHash::Compute,
            None,
            SimpleAddressLoader::Disabled,
            &HashSet::new(),
        )
        .unwrap();
        tx.load_implicit_read_locks();
        tx
    }

    #[test]
    fn test_is_speculation_candidate() {
        let GenesisConfigInfo {
            genesis_config,
            mint_keypair,
            ..
        } = create_genesis_config(10 * LAMPORTS_PER_SOL);
        let (bank, _bank_forks) = Bank::new_with_bank_forks_for_tests(&genesis_config);
        let payer = mint_keypair.pubkey();
        let signed = |instructions: &[Instruction]| {
            RuntimeTransaction::from_transaction_for_tests(Transaction::new_signed_with_payer(
                instructions,
                Some(&payer),
                &[&mint_keypair],
                bank.last_blockhash(),
            ))
        };
        let transfer = system_instruction::transfer(&payer, &Pubkey::new_unique(), 1);

        // A plain transfer with the default budget is a candidate.
        assert!(is_speculation_candidate(
            &bank,
            &signed(slice::from_ref(&transfer)),
            400_000
        ));

        // Compute-unit limit above the cap.
        let budget = |units| {
            solana_compute_budget_interface::ComputeBudgetInstruction::set_compute_unit_limit(units)
        };
        let tx = signed(&[budget(400_001), transfer.clone()]);
        assert!(!is_speculation_candidate(&bank, &tx, 400_000));
        assert!(is_speculation_candidate(&bank, &tx, 400_001));

        // A loader among the account keys, even only as an instruction account
        // (as when a program reaches it through CPI).
        for loader in [
            bpf_loader_upgradeable::id(),
            loader_v4::id(),
            bpf_loader::id(),
            bpf_loader_deprecated::id(),
        ] {
            let mut instruction = transfer.clone();
            instruction
                .accounts
                .push(AccountMeta::new_readonly(loader, false));
            assert!(
                !is_speculation_candidate(&bank, &signed(&[instruction]), 400_000),
                "{loader}"
            );
        }

        // Simple vote transactions.
        let node = Keypair::new();
        let vote = Keypair::new();
        let vote_tx =
            runtime_tx_detecting_votes(solana_vote::vote_transaction::new_vote_transaction(
                vec![0],
                Hash::default(),
                bank.last_blockhash(),
                &node,
                &vote,
                &vote,
                None,
            ));
        assert!(vote_tx.is_simple_vote_transaction());
        assert!(!is_speculation_candidate(&bank, &vote_tx, 400_000));
    }

    #[test]
    fn test_check_noop_cost_units_and_replay() {
        let GenesisConfigInfo { genesis_config, .. } = create_genesis_config(10_000);
        let (bank, _bank_forks) = Bank::new_with_bank_forks_for_tests(&genesis_config);

        let tx = system_transaction::transfer(
            &Keypair::new(),
            &Pubkey::new_unique(),
            1,
            bank.last_blockhash(),
        );

        // one signature, two locks, instruction data
        let sig = SIGNATURE_COST;
        let locks = 2 * WRITE_LOCK_UNITS;
        let data = tx.message.instructions[0].data.len() as u64 / INSTRUCTION_DATA_BYTES_COST;

        let batch = bank.prepare_batch_for_tests(vec![tx.clone()]);

        // 3k compute for calling a builtin
        let compute =
            CostModel::calculate_cost(&batch.sanitized_transactions()[0], &bank.feature_set)
                .programs_execution_cost();

        // 64mb default loaded transaction data size limit
        let size = CostModel::calculate_loaded_accounts_data_size_cost(
            MAX_LOADED_ACCOUNTS_DATA_SIZE_BYTES.get(),
            &bank.feature_set,
        );

        let (commit_results, _) = bank.load_execute_and_commit_transactions(
            &batch,
            ExecutionRecordingConfig::new_single_setting(false),
            &mut ExecuteTimings::default(),
            None,
        );

        let committed = commit_results[0].as_ref().unwrap();
        assert_eq!(
            committed.status,
            Err(TransactionError::InvalidAccountForFee)
        );
        assert_eq!(committed.executed_units, compute);

        let tx_costs =
            get_transaction_costs(&bank, &commit_results, batch.sanitized_transactions()).unwrap();

        let noop_cost = tx_costs[0].sum();
        assert_eq!(noop_cost, sig + locks + data + compute + size);

        check_block_cost_limits(
            &mut bank.write_cost_tracker().unwrap(),
            &batch.sanitized_transactions()[0],
            tx_costs[0].tracked_cost(),
        )
        .unwrap();
        assert_eq!(bank.read_cost_tracker().unwrap().block_cost(), noop_cost);

        drop(batch);

        let (commit_results, _) = bank.load_execute_and_commit_transactions(
            &bank.prepare_batch_for_tests(vec![tx]),
            ExecutionRecordingConfig::new_single_setting(false),
            &mut ExecuteTimings::default(),
            None,
        );

        // no-ops are added to StatusCache and cannot be re-executed
        assert_eq!(
            commit_results,
            vec![Err(TransactionError::AlreadyProcessed)]
        );
    }

    /// `execute_batch` as of v4.5.0 (889c59a6ad), before this fork split it into
    /// `execute_batch_deferring_finish` and `CommittedBatchFinish::send`. Kept
    /// verbatim (only renamed) as an independent reference for that split; the
    /// helpers it calls are unchanged since v4.5.0.
    #[allow(clippy::too_many_arguments)]
    fn execute_batch_v4_5_0<'a>(
        batch: &'a TransactionBatchWithIndexes<impl TransactionWithMeta>,
        bank: &'a Arc<Bank>,
        transaction_status_sender: Option<&'a TransactionStatusSender>,
        replay_vote_sender: Option<&'a ReplayVoteSender>,
        replay_vote_send_type: ReplayVoteSendType,
        timings: &'a mut ExecuteTimings,
        log_messages_bytes_limit: Option<usize>,
        prioritization_fee_cache: Option<&'a PrioritizationFeeCache>,
    ) -> TransactionResult<Vec<TransactionCost>> {
        let TransactionBatchWithIndexes {
            batch,
            transaction_indexes,
        } = batch;

        let transaction_indexes = Cow::from(transaction_indexes);

        let pre_commit_callback = |processing_results: &_| -> TransactionResult<()> {
            // We're entering into one of the block-verification methods.
            get_first_error(batch, processing_results)
        };

        let (commit_results, balance_collector) = batch
            .bank()
            .load_execute_and_commit_transactions_with_pre_commit_callback(
                batch,
                ExecutionRecordingConfig::new_single_setting(transaction_status_sender.is_some()),
                timings,
                log_messages_bytes_limit,
                pre_commit_callback,
            )?;

        let mut check_block_costs_elapsed = Measure::start("check_block_costs");

        let tx_costs =
            get_transaction_costs(bank, &commit_results, batch.sanitized_transactions())?;

        check_block_costs_elapsed.stop();
        timings.saturating_add_in_place(
            ExecuteTimingType::CheckBlockLimitsUs,
            check_block_costs_elapsed.as_us(),
        );

        bank_utils::find_and_send_votes(
            batch.sanitized_transactions(),
            &commit_results,
            replay_vote_sender,
            replay_vote_send_type,
        );

        if let Some(prioritization_fee_cache) = prioritization_fee_cache {
            let fee_paying_transactions = commit_results
                .iter()
                .zip(batch.sanitized_transactions())
                .filter_map(|(commit_result, tx)| commit_result.was_fee_paying().then_some(tx));
            prioritization_fee_cache.update(bank, fee_paying_transactions);
        }
        if let Some(transaction_status_sender) = transaction_status_sender {
            let transactions: Vec<SanitizedTransaction> = batch
                .sanitized_transactions()
                .iter()
                .map(|tx| tx.as_sanitized_transaction().into_owned())
                .collect();

            // There are two cases where balance_collector could be None:
            // * Balance recording is disabled. If that were the case, there would
            //   be no TransactionStatusSender, and we would not be in this branch.
            // * The batch was aborted in its entirety in SVM. In that case, nothing
            //   would have been committed.
            // Therefore this should always be true.
            debug_assert!(balance_collector.is_some());

            let (balances, token_balances) =
                compile_collected_balances(balance_collector.unwrap_or_default());

            let tx_cost_sums = tx_costs.iter().map(|tx_cost| Some(tx_cost.sum())).collect();

            transaction_status_sender.send_transaction_status_batch(
                bank.slot(),
                bank.bank_id(),
                transactions,
                commit_results,
                balances,
                token_balances,
                tx_cost_sums,
                transaction_indexes.into_owned(),
            );
        }

        Ok(tx_costs)
    }

    #[derive(Debug, Clone, Copy)]
    enum ExecuteBatchPath {
        /// `execute_batch_deferring_finish`, then `CommittedBatchFinish::send`.
        Deferred,
        /// `execute_batch`.
        Current,
        /// `execute_batch_v4_5_0`.
        Reference,
    }

    /// Deferring the finish and sending it later does what `execute_batch` did
    /// before the split (v4.5.0): same bank hash, status batch, forwarded votes
    /// and priority-fee cache update; nothing is sent before `send`.
    #[test_matrix([true, false])]
    fn test_execute_batch_deferring_finish(succeed: bool) {
        let validator_keypairs = ValidatorVoteKeypairs::new_rand();
        let vote_pubkey = validator_keypairs.vote_keypair.pubkey();
        let GenesisConfigInfo {
            genesis_config,
            mint_keypair,
            ..
        } = create_genesis_config_with_tower_vote_accounts(
            10 * LAMPORTS_PER_SOL,
            slice::from_ref(&validator_keypairs),
            vec![LAMPORTS_PER_SOL],
        );
        let recipient = Pubkey::new_unique();
        let compute_unit_price = 1_000;
        let lamports = if succeed {
            LAMPORTS_PER_SOL
        } else {
            100 * LAMPORTS_PER_SOL
        };
        let run = |path: ExecuteBatchPath| {
            // A vote for slot 0 replayed in slot 1, and a prioritized transfer. The voter leads
            // slot 1: freezing it pays the priority fee to the leader's vote account.
            let (bank0, bank_forks) = Bank::new_with_bank_forks_for_tests(&genesis_config);
            bank0.freeze();
            let bank = Bank::new_from_parent_with_bank_forks(
                &bank_forks,
                bank0.clone(),
                SlotLeader {
                    id: validator_keypairs.node_keypair.pubkey(),
                    vote_address: vote_pubkey,
                },
                1,
            );
            let vote = vote_transaction::new_tower_sync_transaction(
                TowerSync::new_from_slots(vec![0], bank0.hash(), None),
                bank.last_blockhash(),
                &validator_keypairs.node_keypair,
                &validator_keypairs.vote_keypair,
                &validator_keypairs.vote_keypair,
                None,
            );
            let transfer = Transaction::new_signed_with_payer(
                &[
                    ComputeBudgetInstruction::set_compute_unit_price(compute_unit_price),
                    system_instruction::transfer(&mint_keypair.pubkey(), &recipient, lamports),
                ],
                Some(&mint_keypair.pubkey()),
                &[&mint_keypair],
                bank.last_blockhash(),
            );
            let txs = [vote, transfer].map(runtime_tx_detecting_votes);
            let mut batch = TransactionBatch::new(
                vec![Ok(()); txs.len()],
                &bank,
                OwnedOrBorrowed::Borrowed(&txs),
            );
            batch.set_needs_unlock(false);
            let batch = TransactionBatchWithIndexes {
                batch,
                transaction_indexes: vec![7, 8],
            };
            let (sender, status_receiver) = crossbeam_channel::unbounded();
            let status_sender = TransactionStatusSender {
                sender,
                dependency_tracker: None,
            };
            let (vote_sender, vote_receiver) = crossbeam_channel::unbounded();
            let fee_cache = PrioritizationFeeCache::default();
            // As the unified scheduler sends them.
            let vote_send_type = ReplayVoteSendType::Executed {
                replay_bank_id: bank.bank_id(),
                replay_slot: bank.slot(),
            };
            let mut timings = ExecuteTimings::default();
            let result = match path {
                ExecuteBatchPath::Deferred => {
                    let finish =
                        execute_batch_deferring_finish(&batch, &bank, true, &mut timings, None)
                            .unwrap()
                            .0
                            .into_owned();
                    // Committed, nothing sent yet.
                    assert_eq!(bank.transaction_count(), 2);
                    assert!(status_receiver.try_recv().is_err());
                    assert!(vote_receiver.try_recv().is_err());
                    drop(batch);
                    finish.send(
                        txs.as_slice(),
                        &bank,
                        Some(&status_sender),
                        Some(&vote_sender),
                        vote_send_type,
                        Some(&fee_cache),
                    );
                    Ok(vec![])
                }
                ExecuteBatchPath::Current => execute_batch(
                    &batch,
                    &bank,
                    Some(&status_sender),
                    Some(&vote_sender),
                    vote_send_type,
                    &mut timings,
                    None,
                    Some(&fee_cache),
                ),
                ExecuteBatchPath::Reference => execute_batch_v4_5_0(
                    &batch,
                    &bank,
                    Some(&status_sender),
                    Some(&vote_sender),
                    vote_send_type,
                    &mut timings,
                    None,
                    Some(&fee_cache),
                ),
            };
            // The deferred path returns its costs from `execute_batch_deferring_finish`.
            assert!(result.is_ok());
            let TransactionStatusMessage::Batch((status, _)) = status_receiver.try_recv().unwrap()
            else {
                panic!("expected a status batch");
            };
            assert!(status_receiver.try_recv().is_err());
            let status = format!(
                "{:?} {:?} {:?} {:?} {:?} {:?} {:?} {:?}",
                status.slot,
                status.transactions,
                status.commit_results,
                status.balances,
                status.token_balances,
                status.costs,
                status.transaction_indexes,
                status.bank_id,
            );
            let votes: Vec<ReplayVoteMessage> = vote_receiver.try_iter().collect();
            // The cache applies updates on its own thread, in order: finalizing the slot after
            // the update and waiting for it makes the update visible.
            fee_cache.finalize_priority_fee(bank.slot(), bank.bank_id());
            let deadline = Instant::now() + Duration::from_secs(10);
            while fee_cache.available_block_count() == 0 {
                assert!(
                    Instant::now() < deadline,
                    "slot never finalized in the fee cache: no update for this bank was sent"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
            let fees = fee_cache.get_prioritization_fees(&[recipient]);
            bank.freeze();
            (bank.hash(), status, votes, fees)
        };
        let expected = run(ExecuteBatchPath::Reference);
        // Checked on their own too, so the paths can't all agree on sending nothing.
        assert_eq!(expected.2.len(), 1, "the vote is forwarded");
        assert_matches!(
            &expected.2[0],
            ReplayVoteMessage::Executed { parsed_vote: (voter, ..), .. } if *voter == vote_pubkey
        );
        assert_eq!(expected.3, vec![(1, compute_unit_price)]);
        assert_eq!(run(ExecuteBatchPath::Current), expected);
        assert_eq!(run(ExecuteBatchPath::Deferred), expected);
    }

    #[test]
    fn test_prefetched_accounts() {
        use solana_svm_callback::AccountLoadCallback;

        let GenesisConfigInfo { genesis_config, .. } = create_genesis_config(10 * LAMPORTS_PER_SOL);
        let (bank, _bank_forks) = Bank::new_with_bank_forks_for_tests(&genesis_config);
        let load = |address: &Pubkey| bank.get_account_shared_data(address);
        let stored = Pubkey::new_unique();
        bank.store_account(
            &stored,
            &AccountSharedData::new(LAMPORTS_PER_SOL, 0, &Pubkey::default()),
        );
        let in_db = load(&stored);
        assert!(in_db.is_some());
        let planted = Some(AccountSharedData::new(
            2 * LAMPORTS_PER_SOL,
            0,
            &Pubkey::default(),
        ));
        let missing = Pubkey::new_unique();
        let mut prefetched = vec![(stored, planted.clone()), (missing, None)];
        prefetched.sort_by_key(|(address, _)| *address);
        let other = Pubkey::new_unique();
        bank.store_account(
            &other,
            &AccountSharedData::new(LAMPORTS_PER_SOL, 0, &Pubkey::default()),
        );
        let other_in_db = load(&other);

        // Served as given: the caller's proof is what makes it right.
        let guard = install_prefetched_accounts(bank.bank_id(), prefetched.clone(), false);
        assert_eq!(load(&stored), planted);
        assert_eq!(load(&missing), None);
        // Not prefetched: from accounts-db, not counted.
        assert_eq!(load(&other), other_in_db);
        // Commit by value never compares against a prefetch.
        assert!(!loaded_inputs_unchanged(
            &bank,
            &vec![(other, other_in_db.clone())]
        ));
        assert_eq!(
            guard.finish(),
            PrefetchCounts {
                hits: 2,
                verified: 0,
                mismatches: 0
            }
        );
        assert_eq!(load(&stored), in_db);
        assert!(loaded_inputs_unchanged(&bank, &vec![(other, other_in_db)]));

        // Only for the bank it was installed for.
        let guard = install_prefetched_accounts(
            BankId::new(u64::from(bank.bank_id()) + 1),
            prefetched.clone(),
            false,
        );
        assert_eq!(load(&stored), in_db);
        assert_eq!(guard.finish(), PrefetchCounts::default());

        // Verify mode: accounts-db's state is used, and differences counted.
        let guard = install_prefetched_accounts(bank.bank_id(), prefetched, true);
        assert_eq!(load(&stored), in_db);
        assert_eq!(load(&missing), None);
        assert_eq!(
            guard.finish(),
            PrefetchCounts {
                hits: 0,
                verified: 1,
                mismatches: 1
            }
        );

        // An account with data and a rent epoch other than u64::MAX: served exactly as
        // prefetched, and verify mode tells a difference in the data alone or in the rent epoch
        // alone.
        let with_data = Pubkey::new_unique();
        bank.store_account(
            &with_data,
            &AccountSharedData::from(Account {
                lamports: Rent::default().minimum_balance(100),
                data: vec![7; 100],
                owner: Pubkey::new_unique(),
                executable: false,
                rent_epoch: 5,
            }),
        );
        let with_data_in_db = load(&with_data).unwrap();
        assert_eq!(with_data_in_db.data(), &[7; 100]);
        assert_eq!(with_data_in_db.rent_epoch(), 5);
        let guard = install_prefetched_accounts(
            bank.bank_id(),
            vec![(with_data, Some(with_data_in_db.clone()))],
            false,
        );
        assert_eq!(load(&with_data), Some(with_data_in_db.clone()));
        assert_eq!(guard.finish().hits, 1);
        let mut other_data = Account::from(with_data_in_db.clone());
        other_data.data[0] = 8;
        let mut other_rent_epoch = Account::from(with_data_in_db.clone());
        other_rent_epoch.rent_epoch = 6;
        for differing in [other_data, other_rent_epoch] {
            let guard = install_prefetched_accounts(
                bank.bank_id(),
                vec![(with_data, Some(AccountSharedData::from(differing)))],
                true,
            );
            assert_eq!(load(&with_data), Some(with_data_in_db.clone()));
            assert_eq!(
                guard.finish(),
                PrefetchCounts {
                    hits: 0,
                    verified: 0,
                    mismatches: 1
                }
            );
        }

        // A panic while installed (a handler panicking mid-execution) uninstalls too: the guard
        // is dropped on unwind.
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard =
                install_prefetched_accounts(bank.bank_id(), vec![(stored, planted.clone())], false);
            assert_eq!(load(&stored), planted);
            panic!("handler panic for tests");
        }));
        // This panic, not a failed assertion above.
        assert_eq!(
            unwound.unwrap_err().downcast_ref::<&str>(),
            Some(&"handler panic for tests")
        );
        assert_eq!(load(&stored), in_db);

        // Dropping the guard uninstalls too.
        {
            let _guard =
                install_prefetched_accounts(bank.bank_id(), vec![(stored, planted)], false);
        }
        assert_eq!(load(&stored), in_db);
    }

    /// A filtered load (the fee payer's) records exactly the state its filter was applied to,
    /// from one read: never a second, fresh read. Otherwise an early execution that saw its fee
    /// payer missing (e.g. taken from a preload made before a funding commit) could capture the
    /// funded state, and commit by value would then accept a result the bank would not produce.
    #[test]
    fn test_filtered_load_records_what_the_filter_saw() {
        use solana_svm_callback::TransactionProcessingCallback;

        let GenesisConfigInfo {
            genesis_config,
            mint_keypair,
            ..
        } = create_genesis_config(10 * LAMPORTS_PER_SOL);
        let (bank, _bank_forks) = Bank::new_with_bank_forks_for_tests(&genesis_config);
        let payer = Keypair::new();
        bank.transfer(LAMPORTS_PER_SOL, &mint_keypair, &payer.pubkey())
            .unwrap();
        let funded = bank.get_account(&payer.pubkey());
        assert!(funded.is_some());
        let accept = |_: u64, _: &Pubkey, _: usize| true;
        let reject = |_: u64, _: &Pubkey, _: usize| false;
        let load = |filter: &dyn Fn(u64, &Pubkey, usize) -> bool| {
            bank.get_account_shared_data_if(&payer.pubkey(), filter)
        };
        let captured = |inputs: Option<LoadedInputs>| inputs.unwrap();

        // Capture off: the filtered load as before.
        assert_eq!(load(&accept), funded);
        assert_eq!(load(&reject), None);
        assert_eq!(take_loaded_inputs(), None);

        // Capture on, no prefetch: the accounts-db state, also when the filter rejects it.
        for (filter, returned) in [
            (
                &accept as &dyn Fn(u64, &Pubkey, usize) -> bool,
                funded.clone(),
            ),
            (&reject, None),
        ] {
            start_loaded_inputs_capture();
            assert_eq!(load(filter), returned);
            assert_eq!(
                captured(take_loaded_inputs()),
                vec![(payer.pubkey(), funded.clone())]
            );
        }

        // Capture on, prefetched as missing while accounts-db has it funded: the load saw `None`,
        // so `None` is recorded (before the fix, the funded accounts-db state was).
        let guard =
            install_prefetched_accounts(bank.bank_id(), vec![(payer.pubkey(), None)], false);
        start_loaded_inputs_capture();
        assert_eq!(load(&accept), None);
        assert_eq!(captured(take_loaded_inputs()), vec![(payer.pubkey(), None)]);
        assert_eq!(guard.finish().hits, 1);

        // The same in verify mode: accounts-db's (funded) state is what the load saw, returned and
        // recorded, and the prefetched one counted as a mismatch.
        let guard = install_prefetched_accounts(bank.bank_id(), vec![(payer.pubkey(), None)], true);
        start_loaded_inputs_capture();
        assert_eq!(load(&accept), funded);
        assert_eq!(
            captured(take_loaded_inputs()),
            vec![(payer.pubkey(), funded.clone())]
        );
        assert_eq!(
            guard.finish(),
            PrefetchCounts {
                hits: 0,
                verified: 0,
                mismatches: 1
            }
        );

        // A zero-lamport account: missing for the filtered load and for the unfiltered one, with
        // capture off and on (the filter is never applied to it), and recorded as missing.
        let drained = Pubkey::new_unique();
        bank.store_account(
            &drained,
            &AccountSharedData::new(0, 0, &solana_sdk_ids::system_program::id()),
        );
        assert_eq!(bank.get_account_shared_data_if(&drained, accept), None);
        start_loaded_inputs_capture();
        assert_eq!(bank.get_account_shared_data_if(&drained, accept), None);
        assert_eq!(captured(take_loaded_inputs()), vec![(drained, None)]);

        // Capture on, a prefetched state the filter rejects: that state is recorded.
        let planted = Some(AccountSharedData::new(
            2 * LAMPORTS_PER_SOL,
            0,
            &Pubkey::default(),
        ));
        let guard = install_prefetched_accounts(
            bank.bank_id(),
            vec![(payer.pubkey(), planted.clone())],
            false,
        );
        start_loaded_inputs_capture();
        assert_eq!(load(&reject), None);
        assert_eq!(
            captured(take_loaded_inputs()),
            vec![(payer.pubkey(), planted)]
        );
        assert_eq!(guard.finish().hits, 1);

        // End to end, through the SVM's fee payer load: a transfer paid by the funded account,
        // executed early with its fee payer prefetched as missing, captures the fee payer as
        // missing, so commit by value refuses it against the bank's (funded) state.
        let tx = RuntimeTransaction::from_transaction_for_tests(system_transaction::transfer(
            &payer,
            &Pubkey::new_unique(),
            LAMPORTS_PER_SOL / 2,
            bank.last_blockhash(),
        ));
        let guard =
            install_prefetched_accounts(bank.bank_id(), vec![(payer.pubkey(), None)], false);
        start_loaded_inputs_capture();
        let output = speculate(&bank, &tx);
        let inputs = captured(take_loaded_inputs());
        // The execution used the missing fee payer: a SIMD-0290 no-op.
        assert_matches!(
            output.processing_results[0],
            Ok(ProcessedTransaction::NoOp(_))
        );
        assert!(guard.finish().hits >= 1);
        let fee_payer = inputs
            .iter()
            .find(|(address, _)| *address == payer.pubkey())
            .map(|(_, account)| account.clone());
        assert_eq!(fee_payer, Some(None));
        // The guard is finished: `loaded_inputs_unchanged` compares against accounts-db.
        assert!(!loaded_inputs_unchanged(&bank, &inputs));
    }

    /// Replay pipeline prefetch as the unified scheduler does it, with accounts the other
    /// prefetch tests don't have: a durable nonce transaction that also writes to an account
    /// with data and a rent epoch other than u64::MAX (which loading it writable rewrites to
    /// u64::MAX). The real execution takes what the early run loaded (account keys, not
    /// programs, as `prefetch_set` takes them when no version changed) and must commit what
    /// loading from accounts-db commits. The scheduler's version check (that the accounts are
    /// unchanged) is not needed here: nothing runs in between.
    #[test_matrix([false, true])]
    fn test_prefetch_from_early_run_matches_execution(verify: bool) {
        let GenesisConfigInfo {
            genesis_config,
            mint_keypair,
            ..
        } = create_genesis_config(100 * LAMPORTS_PER_SOL);
        let nonce_keypair = Keypair::new();
        let recipient = Pubkey::new_unique();
        let with_data = Pubkey::new_unique();
        let with_data_account = AccountSharedData::from(Account {
            lamports: Rent::default().minimum_balance(100),
            data: vec![7; 100],
            owner: Pubkey::new_unique(),
            executable: false,
            rent_epoch: 5,
        });
        // As in `test_commit_speculative_nonce_transaction`: a bank one slot after a nonce
        // account (authority: the mint) was created, with fixed tick hashes so frozen hashes
        // can be compared across setups.
        let setup = || {
            let (root, bank_forks) = Bank::new_with_bank_forks_for_tests(&genesis_config);
            let create = Transaction::new_signed_with_payer(
                &system_instruction::create_nonce_account(
                    &mint_keypair.pubkey(),
                    &nonce_keypair.pubkey(),
                    &mint_keypair.pubkey(),
                    LAMPORTS_PER_SOL,
                ),
                Some(&mint_keypair.pubkey()),
                &[&mint_keypair, &nonce_keypair],
                root.last_blockhash(),
            );
            assert_eq!(root.process_transaction(&create), Ok(()));
            let nonce_hash =
                *solana_nonce::state::DurableNonce::from_blockhash(&root.last_blockhash())
                    .as_hash();
            while !root.is_complete() {
                root.register_tick_for_test(&Hash::new_from_array([1; 32]));
            }
            let bank =
                Bank::new_from_parent_with_bank_forks(&bank_forks, root, SlotLeader::default(), 1);
            bank.store_account(&with_data, &with_data_account);
            let nonced = Transaction::new_signed_with_payer(
                &[
                    system_instruction::advance_nonce_account(
                        &nonce_keypair.pubkey(),
                        &mint_keypair.pubkey(),
                    ),
                    system_instruction::transfer(
                        &mint_keypair.pubkey(),
                        &recipient,
                        LAMPORTS_PER_SOL,
                    ),
                    // Changed, so stored (with its rent epoch rewritten).
                    system_instruction::transfer(&mint_keypair.pubkey(), &with_data, 1),
                ],
                Some(&mint_keypair.pubkey()),
                &[&mint_keypair],
                nonce_hash,
            );
            let tx = RuntimeTransaction::from_transaction_for_tests(nonced);
            (bank, bank_forks, tx)
        };
        // Returns the frozen bank hash, the committed effects (the stored accounts with their
        // rent epochs, which the bank hash does not cover), the account with data as stored,
        // and the prefetch counts.
        let run = |prefetch: bool| {
            let (bank, _bank_forks, tx) = setup();
            let (effects, counts) = if prefetch {
                start_loaded_inputs_capture();
                let output = speculate(&bank, &tx);
                assert_eq!(output.processing_results[0].flattened_result(), Ok(()));
                let inputs = take_loaded_inputs().unwrap();
                let programs = program_inputs(&inputs);
                let accounts: PrefetchedAccounts = inputs
                    .into_iter()
                    .filter(|(address, _)| {
                        tx.account_keys().iter().any(|key| key == address)
                            && !programs.contains(address)
                    })
                    .collect();
                // The payer (and nonce authority), the nonce account, the missing recipient,
                // the account with data, and the recent blockhashes sysvar advancing the nonce
                // reads; not the system program.
                assert_eq!(accounts.len(), 5);
                let guard = install_prefetched_accounts(bank.bank_id(), accounts, verify);
                let effects = commit_and_capture(&bank, &tx);
                (effects, Some(guard.finish()))
            } else {
                (commit_and_capture(&bank, &tx), None)
            };
            assert_eq!(effects.len(), 1);
            assert_eq!(effects[0].effects.as_ref().unwrap().status, Ok(()));
            assert_eq!(bank.get_balance(&recipient), LAMPORTS_PER_SOL);
            let with_data_stored = bank.get_account(&with_data).unwrap();
            bank.freeze();
            (bank.hash(), effects, with_data_stored, counts)
        };
        let (expected_hash, expected_effects, expected_with_data, _) = run(false);
        // The case this test is for: the account with data was stored with its rent epoch
        // rewritten.
        assert_eq!(expected_with_data.rent_epoch(), u64::MAX);
        assert!(
            expected_effects[0]
                .effects
                .as_ref()
                .unwrap()
                .stored
                .iter()
                .any(|(address, account)| *address == with_data && account.rent_epoch() == u64::MAX)
        );
        // Guard: the setup is deterministic, so two normal executions agree.
        assert_eq!(run(false).0, expected_hash);
        let (hash, effects, with_data_stored, counts) = run(true);
        assert_eq!(hash, expected_hash);
        assert_eq!(effects, expected_effects);
        assert_eq!(with_data_stored, expected_with_data);
        // Five loads were served from the prefetch, one per prefetched account.
        let served = 5;
        let counts = counts.unwrap();
        if verify {
            assert_eq!(
                counts,
                PrefetchCounts {
                    hits: 0,
                    verified: served,
                    mismatches: 0
                }
            );
        } else {
            assert_eq!(
                counts,
                PrefetchCounts {
                    hits: served,
                    verified: 0,
                    mismatches: 0
                }
            );
        }
    }
}
