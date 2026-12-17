//! Metrics only: classifies each replayed transaction's scheduling wait as caused by a real data
//! dependency or by a "false" lock conflict, for `agave_replay_conflict_wait_duration_us`.
//!
//! The analyzer runs on its own thread, off the replay hot path. It rebuilds lock conflicts from
//! two events per transaction instead of instrumenting `SchedulingStateMachine`:
//!
//! - arrival, sent by the replay thread in `schedule_execution` before the task reaches the
//!   scheduler thread: the task's lock set (taken from the `Task` on the analyzer thread) and the
//!   arrival instant;
//! - finish, sent by the handler thread after it hands the executed task back: whether the task
//!   was dispatched as blocked or idle, when execution started, and the addresses its commit
//!   stored.
//!
//! Every write-locking arrival on an account gets that account's next writer index. Replay's
//! usage queues are FIFO, so an account's writers run in index order. On arrival, a transaction
//! records, per account it locks, the range of earlier writer indexes still in flight. At its own
//! finish (before its own effects are applied) it is classified against only those ranges:
//! a real dependency if any writer in a range stored the account. Later writers can therefore
//! never affect an earlier transaction's classification, even when finish events arrive out of
//! order. Each event costs O(locked accounts x log(in-flight writers per account)). See
//! `REPLAY_CONFLICT_WAIT_DURATION_US` for the kinds and caveats.

use {
    crossbeam_channel::{Receiver, Sender, TryRecvError, TrySendError},
    log::warn,
    solana_clock::BankId,
    solana_metrics::pipeline_metrics::{
        REPLAY_CONFLICT_ANALYZER_DROPPED, REPLAY_CONFLICT_ANALYZER_EVENTS_TOTAL,
        REPLAY_CONFLICT_WAIT_DURATION_US,
    },
    solana_pubkey::Pubkey,
    solana_runtime::installed_scheduler_pool::SchedulerId,
    solana_runtime_transaction::transaction_with_meta::TransactionWithMeta,
    solana_unified_scheduler_logic::{OrderedTaskId, Task},
    std::{
        collections::{BTreeSet, HashMap, VecDeque},
        sync::{
            Arc, LazyLock,
            atomic::{AtomicBool, AtomicU64, Ordering},
        },
        thread,
        time::{Duration, Instant},
    },
};

/// Events kept in flight between the hot paths and the analyzer thread. A full channel drops
/// events (counted) rather than blocking replay.
const CHANNEL_CAPACITY: usize = 65_536;
/// Per-bank state is kept for this many most recent sessions; older ones (abandoned or dead
/// banks) are evicted and their unresolved transactions counted as `evicted_pending`.
const MAX_SESSIONS: usize = 16;
/// The analyzer polls instead of parking in `recv()`, so senders never pay a receiver wake-up.
/// It sleeps this long after draining the channel while events keep coming...
const MIN_POLL_SLEEP: Duration = Duration::from_millis(1);
/// ...doubling up to this while it stays idle (e.g. pools that are never dropped in tests).
const MAX_POLL_SLEEP: Duration = Duration::from_millis(50);
/// Results are published at least every this many events, even if the channel never empties.
const MAX_BATCH_EVENTS: usize = 4_096;

/// One scheduler's work on one bank.
pub(crate) type SessionKey = (SchedulerId, BankId);

/// Identifies a task while it is alive: the address of its `Arc` allocation plus its index in
/// the block. Both together cannot repeat within one session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct TaskKey {
    address: usize,
    task_id: OrderedTaskId,
}

impl TaskKey {
    pub(crate) fn of(task: &Task) -> Self {
        Self {
            address: Arc::as_ptr(task) as usize,
            task_id: task.task_id(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum ConflictKind {
    Idle,
    BlockedTrue,
    BlockedFalseUnmodified,
    BlockedFalseReaders,
    BlockedUnattributed,
}

impl ConflictKind {
    const ALL: [Self; 5] = [
        Self::Idle,
        Self::BlockedTrue,
        Self::BlockedFalseUnmodified,
        Self::BlockedFalseReaders,
        Self::BlockedUnattributed,
    ];

    fn index(self) -> usize {
        match self {
            Self::Idle => 0,
            Self::BlockedTrue => 1,
            Self::BlockedFalseUnmodified => 2,
            Self::BlockedFalseReaders => 3,
            Self::BlockedUnattributed => 4,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::BlockedTrue => "blocked_true",
            Self::BlockedFalseUnmodified => "blocked_false_unmodified",
            Self::BlockedFalseReaders => "blocked_false_readers",
            Self::BlockedUnattributed => "blocked_unattributed",
        }
    }
}

/// A transaction's lock set as the scheduler builds it (`create_task`): every account key with
/// its writability, plus the implicit read locks.
fn lock_set(transaction: &impl TransactionWithMeta) -> Vec<(Pubkey, bool)> {
    let account_keys = transaction.account_keys();
    let mut locks: Vec<(Pubkey, bool)> = account_keys
        .iter()
        .enumerate()
        .map(|(index, address)| (*address, transaction.is_writable(index)))
        .collect();
    locks.extend(
        transaction
            .implicit_read_locks()
            .iter()
            .map(|address| (*address, false)),
    );
    locks
}

/// Data reported when a handler finishes a task.
#[derive(Debug)]
pub(crate) struct FinishedTask {
    pub(crate) session: SessionKey,
    pub(crate) key: TaskKey,
    pub(crate) blocked: bool,
    pub(crate) started_at: Instant,
    pub(crate) stored: Vec<Pubkey>,
}

enum Event {
    Arrival {
        session: SessionKey,
        key: TaskKey,
        task: Task,
        arrived_at: Instant,
    },
    Finish(FinishedTask),
    #[cfg(test)]
    Flush(Sender<()>),
}

impl std::fmt::Debug for Event {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("conflict_analyzer::Event")
    }
}

/// Handle to the analyzer thread, owned by the scheduler pool. Cheap to clone. Never blocks or
/// panics on the hot paths: events are dropped (and counted) when the thread is gone or behind.
#[derive(Clone, Debug)]
pub(crate) struct ConflictAnalyzer {
    sender: Option<Sender<Event>>,
    lost_events: Arc<AtomicBool>,
    /// Classified transactions per kind for this analyzer only (the Prometheus histogram is
    /// process-wide). Read by tests.
    #[cfg_attr(not(test), allow(dead_code))]
    counts: Arc<[AtomicU64; 5]>,
}

impl ConflictAnalyzer {
    /// Spawns the analyzer thread. If spawning fails, returns a disabled analyzer (metrics
    /// only; replay is unaffected).
    pub(crate) fn spawn() -> Self {
        // Register the drop counter here, not on the first drop on a hot thread.
        LazyLock::force(&REPLAY_CONFLICT_ANALYZER_DROPPED);
        let (sender, receiver) = crossbeam_channel::bounded(CHANNEL_CAPACITY);
        let lost_events = Arc::new(AtomicBool::new(false));
        let counts: Arc<[AtomicU64; 5]> = Arc::new(Default::default());
        let spawned = thread::Builder::new()
            .name("solScConflict".to_owned())
            .spawn({
                let lost_events = lost_events.clone();
                let counts = counts.clone();
                move || run(receiver, lost_events, counts)
            });
        match spawned {
            Ok(_join_handle) => Self {
                sender: Some(sender),
                lost_events,
                counts,
            },
            Err(error) => {
                warn!("failed to spawn the replay conflict analyzer thread: {error}");
                Self {
                    sender: None,
                    lost_events,
                    counts,
                }
            }
        }
    }

    pub(crate) fn is_enabled(&self) -> bool {
        self.sender.is_some()
    }

    fn send(&self, event: Event) {
        let Some(sender) = &self.sender else {
            return;
        };
        match sender.try_send(event) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => {
                self.lost_events.store(true, Ordering::Relaxed);
                REPLAY_CONFLICT_ANALYZER_DROPPED.inc();
            }
            // The analyzer thread is gone: metrics stop, replay is unaffected.
            Err(TrySendError::Disconnected(_)) => {}
        }
    }

    /// Called by the replay thread before the task is sent to the scheduler thread.
    pub(crate) fn record_arrival(&self, session: SessionKey, task: &Task) {
        if self.is_enabled() {
            self.send(Event::Arrival {
                session,
                key: TaskKey::of(task),
                task: task.clone(),
                arrived_at: Instant::now(),
            });
        }
    }

    /// Called by a handler thread after it sent the executed task back.
    pub(crate) fn record_finish(&self, finished: FinishedTask) {
        self.send(Event::Finish(finished));
    }

    /// Waits until the analyzer processed every event sent before this call.
    #[cfg(test)]
    pub(crate) fn flush(&self) {
        let (sender, receiver) = crossbeam_channel::bounded(1);
        self.send(Event::Flush(sender));
        receiver.recv().unwrap();
    }

    /// Number of transactions this analyzer classified as `kind`.
    #[cfg(test)]
    pub(crate) fn count(&self, kind: ConflictKind) -> u64 {
        self.counts[kind.index()].load(Ordering::Relaxed)
    }
}

fn run(receiver: Receiver<Event>, lost_events: Arc<AtomicBool>, counts: Arc<[AtomicU64; 5]>) {
    let mut state = ConflictAnalyzerState::default();
    let wait_histograms = ConflictKind::ALL
        .map(|kind| REPLAY_CONFLICT_WAIT_DURATION_US.with_label_values(&[kind.label()]));
    let mut resolved: Vec<(ConflictKind, f64)> = Vec::new();
    let publish = |resolved: &mut Vec<(ConflictKind, f64)>, state: &mut ConflictAnalyzerState| {
        for (kind, wait_us) in resolved.drain(..) {
            wait_histograms[kind.index()].observe(wait_us);
            counts[kind.index()].fetch_add(1, Ordering::Relaxed);
        }
        let health = state.take_health();
        for (event, count) in [
            ("unknown_finish", health.unknown_finish),
            ("duplicate_arrival", health.duplicate_arrival),
            ("evicted_pending", health.evicted_pending),
        ] {
            if count > 0 {
                REPLAY_CONFLICT_ANALYZER_EVENTS_TOTAL
                    .with_label_values(&[event])
                    .inc_by(count);
            }
        }
    };
    let mut sleep = MIN_POLL_SLEEP;
    loop {
        let mut processed = 0usize;
        let drained = loop {
            if processed >= MAX_BATCH_EVENTS {
                break false;
            }
            let event = match receiver.try_recv() {
                Ok(event) => event,
                Err(TryRecvError::Empty) => break true,
                Err(TryRecvError::Disconnected) => return,
            };
            processed = processed.saturating_add(1);
            match event {
                Event::Arrival {
                    session,
                    key,
                    task,
                    arrived_at,
                } => {
                    let locks = lock_set(task.transaction());
                    drop(task);
                    state.on_arrival(session, key, locks, arrived_at);
                }
                Event::Finish(finished) => {
                    if let Some(result) = state.on_finish(finished) {
                        resolved.push(result);
                    }
                }
                #[cfg(test)]
                Event::Flush(sender) => {
                    // Everything sent before the flush is processed: publish it first.
                    publish(&mut resolved, &mut state);
                    let _ = sender.send(());
                }
            }
        };
        publish(&mut resolved, &mut state);
        // Reset only once the channel is empty: every event sent before a drop has then been
        // processed, so none of them lands on the fresh state.
        if drained && lost_events.swap(false, Ordering::Relaxed) {
            // Some finish may be missing; in-flight state can no longer be trusted.
            state.reset();
            REPLAY_CONFLICT_ANALYZER_EVENTS_TOTAL
                .with_label_values(&["reset"])
                .inc();
        }
        if !drained {
            continue;
        }
        sleep = if processed > 0 {
            MIN_POLL_SLEEP
        } else {
            sleep.saturating_mul(2).min(MAX_POLL_SLEEP)
        };
        thread::sleep(sleep);
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Health {
    unknown_finish: u64,
    duplicate_arrival: u64,
    evicted_pending: u64,
}

/// Per account, while it has unfinished lockers.
#[derive(Debug, Default)]
struct AccountState {
    /// Index the next write-locking arrival gets.
    next_writer_index: u64,
    /// Writer indexes whose finish has not been seen yet.
    unfinished_writers: BTreeSet<u64>,
    /// Highest writer index whose finish has been seen. Writers run in index order (FIFO
    /// queues), so every lower index has really finished too, even if its event is late.
    max_finished_writer: Option<u64>,
    /// Writer indexes whose commit stored this account. Kept while the account has unfinished
    /// lockers; for a transaction whose finish never arrives (aborted session, lost event) this
    /// grows with later writers until the session is evicted or reset.
    stored_writers: BTreeSet<u64>,
    unfinished_readers: u32,
}

impl AccountState {
    fn has_unfinished_lockers(&self) -> bool {
        !self.unfinished_writers.is_empty() || self.unfinished_readers > 0
    }
}

/// One locked account of a pending task.
#[derive(Debug)]
struct LockSnapshot {
    address: Pubkey,
    /// This task's own writer index on the account, if it write-locks it.
    own_writer_index: Option<u64>,
    /// Earlier writer indexes in flight when this task arrived: [lo, hi).
    lo: u64,
    hi: u64,
}

#[derive(Debug)]
struct PendingTask {
    arrived_at: Instant,
    locks: Vec<LockSnapshot>,
    /// Some earlier writer of a locked account was in flight on arrival.
    had_candidates: bool,
    /// It write-locks an account that unfinished earlier tasks read-locked.
    reader_blocked: bool,
}

#[derive(Debug, Default)]
struct Session {
    tasks: HashMap<TaskKey, PendingTask>,
    accounts: HashMap<Pubkey, AccountState>,
}

#[derive(Debug, Default)]
struct ConflictAnalyzerState {
    /// Oldest first.
    sessions: VecDeque<(SessionKey, Session)>,
    health: Health,
}

impl ConflictAnalyzerState {
    fn reset(&mut self) {
        self.sessions.clear();
    }

    fn take_health(&mut self) -> Health {
        std::mem::take(&mut self.health)
    }

    fn session_mut(&mut self, key: SessionKey) -> &mut Session {
        let position = match self.sessions.iter().position(|(k, _)| *k == key) {
            Some(position) => position,
            None => {
                if self.sessions.len() >= MAX_SESSIONS
                    && let Some((_, evicted)) = self.sessions.pop_front()
                {
                    self.health.evicted_pending = self
                        .health
                        .evicted_pending
                        .saturating_add(evicted.tasks.len() as u64);
                }
                self.sessions.push_back((key, Session::default()));
                self.sessions.len().saturating_sub(1)
            }
        };
        &mut self.sessions[position].1
    }

    fn on_arrival(
        &mut self,
        session: SessionKey,
        key: TaskKey,
        locks: Vec<(Pubkey, bool)>,
        arrived_at: Instant,
    ) {
        let session = self.session_mut(session);
        if session.tasks.contains_key(&key) {
            self.health.duplicate_arrival = self.health.duplicate_arrival.saturating_add(1);
            return;
        }

        // Phase 1: snapshot every account's in-flight writers before registering any of this
        // task's own locks, so the task never sees itself.
        let mut had_candidates = false;
        let mut reader_blocked = false;
        let mut snapshots: Vec<LockSnapshot> = locks
            .iter()
            .map(|(address, writable)| {
                let (lo, hi) = match session.accounts.get(address) {
                    Some(account) => {
                        if *writable && account.unfinished_readers > 0 {
                            reader_blocked = true;
                        }
                        let hi = account.next_writer_index;
                        let first_unfinished =
                            account.unfinished_writers.first().copied().unwrap_or(hi);
                        // Writers at or below the highest seen finish really finished before
                        // this arrival (FIFO), even if their own finish events are late.
                        let after_seen_finish = account
                            .max_finished_writer
                            .map_or(0, |index| index.saturating_add(1));
                        let lo = first_unfinished.max(after_seen_finish).min(hi);
                        (lo, hi)
                    }
                    None => (0, 0),
                };
                if lo < hi {
                    had_candidates = true;
                }
                LockSnapshot {
                    address: *address,
                    own_writer_index: None,
                    lo,
                    hi,
                }
            })
            .collect();

        // Phase 2: register this task's locks.
        for (snapshot, (address, writable)) in snapshots.iter_mut().zip(&locks) {
            let account = session.accounts.entry(*address).or_default();
            if *writable {
                let index = account.next_writer_index;
                account.next_writer_index = index.saturating_add(1);
                account.unfinished_writers.insert(index);
                snapshot.own_writer_index = Some(index);
            } else {
                account.unfinished_readers = account.unfinished_readers.saturating_add(1);
            }
        }

        session.tasks.insert(
            key,
            PendingTask {
                arrived_at,
                locks: snapshots,
                had_candidates,
                reader_blocked,
            },
        );
    }

    /// Classifies a finished task against its arrival snapshot, then applies its effects.
    /// Returns (kind, wait in us), or `None` for a finish without a seen arrival.
    fn on_finish(&mut self, finished: FinishedTask) -> Option<(ConflictKind, f64)> {
        let FinishedTask {
            session,
            key,
            blocked,
            started_at,
            stored,
        } = finished;
        let Some(position) = self.sessions.iter().position(|(k, _)| *k == session) else {
            self.health.unknown_finish = self.health.unknown_finish.saturating_add(1);
            return None;
        };
        let session = &mut self.sessions[position].1;
        let Some(task) = session.tasks.remove(&key) else {
            self.health.unknown_finish = self.health.unknown_finish.saturating_add(1);
            return None;
        };

        // Classify before applying this task's own effects. Only earlier writers' indexes
        // [lo, hi) are consulted, so later writers (whose events may arrive first) never count.
        let mut earlier_unseen = false;
        let mut earlier_stored = false;
        for lock in &task.locks {
            if lock.lo >= lock.hi {
                continue;
            }
            if let Some(account) = session.accounts.get(&lock.address) {
                if account
                    .unfinished_writers
                    .range(lock.lo..lock.hi)
                    .next()
                    .is_some()
                {
                    earlier_unseen = true;
                }
                if account
                    .stored_writers
                    .range(lock.lo..lock.hi)
                    .next()
                    .is_some()
                {
                    earlier_stored = true;
                }
            }
        }
        let kind = if !blocked {
            ConflictKind::Idle
        } else if earlier_unseen {
            ConflictKind::BlockedUnattributed
        } else if earlier_stored {
            ConflictKind::BlockedTrue
        } else if task.had_candidates {
            ConflictKind::BlockedFalseUnmodified
        } else if task.reader_blocked {
            ConflictKind::BlockedFalseReaders
        } else {
            ConflictKind::BlockedUnattributed
        };

        // Apply this task's effects.
        for lock in &task.locks {
            let Some(account) = session.accounts.get_mut(&lock.address) else {
                continue;
            };
            match lock.own_writer_index {
                Some(index) => {
                    account.unfinished_writers.remove(&index);
                    account.max_finished_writer = Some(
                        account
                            .max_finished_writer
                            .map_or(index, |max| max.max(index)),
                    );
                    if stored.contains(&lock.address) {
                        account.stored_writers.insert(index);
                    }
                }
                None => {
                    account.unfinished_readers = account.unfinished_readers.saturating_sub(1);
                }
            }
            if !account.has_unfinished_lockers() {
                session.accounts.remove(&lock.address);
            }
        }

        let wait_us = started_at
            .saturating_duration_since(task.arrived_at)
            .as_micros() as f64;
        Some((kind, wait_us))
    }
}

#[cfg(test)]
mod tests {
    use {super::*, std::time::Duration};

    const SESSION: SessionKey = (7, 42);

    fn key(task_id: OrderedTaskId) -> TaskKey {
        TaskKey {
            address: 0x1000_usize.wrapping_add(task_id as usize),
            task_id,
        }
    }

    fn finish_in(
        state: &mut ConflictAnalyzerState,
        session: SessionKey,
        task_id: OrderedTaskId,
        blocked: bool,
        started_at: Instant,
        stored: &[Pubkey],
    ) -> Option<(ConflictKind, f64)> {
        state.on_finish(FinishedTask {
            session,
            key: key(task_id),
            blocked,
            started_at,
            stored: stored.to_vec(),
        })
    }

    fn finish(
        state: &mut ConflictAnalyzerState,
        task_id: OrderedTaskId,
        blocked: bool,
        started_at: Instant,
        stored: &[Pubkey],
    ) -> Option<(ConflictKind, f64)> {
        finish_in(state, SESSION, task_id, blocked, started_at, stored)
    }

    fn kind_of(result: Option<(ConflictKind, f64)>) -> ConflictKind {
        result.unwrap().0
    }

    #[test]
    fn test_conflict_idle() {
        let mut state = ConflictAnalyzerState::default();
        let t0 = Instant::now();
        let a = Pubkey::new_unique();
        state.on_arrival(SESSION, key(0), vec![(a, true)], t0);
        let resolved = finish(&mut state, 0, false, t0 + Duration::from_micros(25), &[a]);
        assert_eq!(resolved, Some((ConflictKind::Idle, 25.0)));
        assert!(state.sessions[0].1.tasks.is_empty());
        assert!(state.sessions[0].1.accounts.is_empty());
    }

    #[test]
    fn test_conflict_idle_even_if_earlier_writer_stored() {
        let mut state = ConflictAnalyzerState::default();
        let t0 = Instant::now();
        let a = Pubkey::new_unique();
        state.on_arrival(SESSION, key(0), vec![(a, true)], t0);
        state.on_arrival(SESSION, key(1), vec![(a, true)], t0);
        assert_eq!(
            kind_of(finish(&mut state, 0, false, t0, &[a])),
            ConflictKind::Idle
        );
        // Dispatched on the aux channel: idle, whatever its snapshot says.
        assert_eq!(
            kind_of(finish(&mut state, 1, false, t0, &[a])),
            ConflictKind::Idle
        );
    }

    #[test]
    fn test_conflict_true_dependency() {
        let mut state = ConflictAnalyzerState::default();
        let t0 = Instant::now();
        let (pool, user) = (Pubkey::new_unique(), Pubkey::new_unique());
        state.on_arrival(SESSION, key(0), vec![(pool, true)], t0);
        state.on_arrival(SESSION, key(1), vec![(pool, false), (user, true)], t0);
        // The predecessor stored the shared account.
        assert_eq!(
            finish(&mut state, 0, false, t0, &[pool]),
            Some((ConflictKind::Idle, 0.0))
        );
        let resolved = finish(
            &mut state,
            1,
            true,
            t0 + Duration::from_micros(300),
            &[user],
        );
        assert_eq!(resolved, Some((ConflictKind::BlockedTrue, 300.0)));
        assert!(state.sessions[0].1.accounts.is_empty());
    }

    #[test]
    fn test_conflict_false_unmodified() {
        let mut state = ConflictAnalyzerState::default();
        let t0 = Instant::now();
        let (shared, other) = (Pubkey::new_unique(), Pubkey::new_unique());
        state.on_arrival(SESSION, key(0), vec![(shared, true), (other, true)], t0);
        state.on_arrival(SESSION, key(1), vec![(shared, true)], t0);
        // The predecessor write-locked `shared` but stored only `other`.
        finish(&mut state, 0, false, t0, &[other]);
        assert_eq!(
            kind_of(finish(&mut state, 1, true, t0, &[shared])),
            ConflictKind::BlockedFalseUnmodified
        );
    }

    #[test]
    fn test_conflict_false_readers() {
        let mut state = ConflictAnalyzerState::default();
        let t0 = Instant::now();
        let shared = Pubkey::new_unique();
        state.on_arrival(SESSION, key(0), vec![(shared, false)], t0);
        state.on_arrival(SESSION, key(1), vec![(shared, true)], t0);
        finish(&mut state, 0, false, t0, &[]);
        assert_eq!(
            kind_of(finish(&mut state, 1, true, t0, &[shared])),
            ConflictKind::BlockedFalseReaders
        );
    }

    #[test]
    fn test_conflict_unattributed_without_predecessor() {
        let mut state = ConflictAnalyzerState::default();
        let t0 = Instant::now();
        state.on_arrival(SESSION, key(0), vec![(Pubkey::new_unique(), true)], t0);
        assert_eq!(
            kind_of(finish(&mut state, 0, true, t0, &[])),
            ConflictKind::BlockedUnattributed
        );
    }

    #[test]
    fn test_conflict_unattributed_when_predecessor_finish_unseen() {
        let mut state = ConflictAnalyzerState::default();
        let t0 = Instant::now();
        let a = Pubkey::new_unique();
        state.on_arrival(SESSION, key(0), vec![(a, true)], t0);
        state.on_arrival(SESSION, key(1), vec![(a, true)], t0);
        // Task 1's finish is seen before its predecessor's (event race).
        assert_eq!(
            kind_of(finish(&mut state, 1, true, t0, &[a])),
            ConflictKind::BlockedUnattributed
        );
        assert_eq!(
            kind_of(finish(&mut state, 0, false, t0, &[a])),
            ConflictKind::Idle
        );
        assert!(state.sessions[0].1.accounts.is_empty());
    }

    #[test]
    fn test_conflict_later_writer_store_does_not_count_for_earlier_writer() {
        let mut state = ConflictAnalyzerState::default();
        let t0 = Instant::now();
        let a = Pubkey::new_unique();
        for task_id in 0..3 {
            state.on_arrival(SESSION, key(task_id), vec![(a, true)], t0);
        }
        assert_eq!(
            kind_of(finish(&mut state, 0, false, t0, &[])),
            ConflictKind::Idle
        );
        // W2's finish (storing A) is seen before W1's.
        assert_eq!(
            kind_of(finish(&mut state, 2, true, t0, &[a])),
            ConflictKind::BlockedUnattributed
        );
        // W1 waited only for W0, which stored nothing.
        assert_eq!(
            kind_of(finish(&mut state, 1, true, t0, &[])),
            ConflictKind::BlockedFalseUnmodified
        );
    }

    #[test]
    fn test_conflict_later_writer_store_does_not_count_for_earlier_reader() {
        let mut state = ConflictAnalyzerState::default();
        let t0 = Instant::now();
        let (a, b) = (Pubkey::new_unique(), Pubkey::new_unique());
        // W0 writes B (stores nothing), R1 reads A and writes B, W2 writes A.
        state.on_arrival(SESSION, key(0), vec![(b, true)], t0);
        state.on_arrival(SESSION, key(1), vec![(a, false), (b, true)], t0);
        state.on_arrival(SESSION, key(2), vec![(a, true)], t0);
        assert_eq!(
            kind_of(finish(&mut state, 0, false, t0, &[])),
            ConflictKind::Idle
        );
        // W2's finish (storing A) is seen before R1's.
        assert_eq!(
            kind_of(finish(&mut state, 2, true, t0, &[a])),
            ConflictKind::BlockedFalseReaders
        );
        assert_eq!(
            kind_of(finish(&mut state, 1, true, t0, &[])),
            ConflictKind::BlockedFalseUnmodified
        );
    }

    #[test]
    fn test_conflict_writer_finished_before_arrival_is_not_a_predecessor() {
        let mut state = ConflictAnalyzerState::default();
        let t0 = Instant::now();
        let a = Pubkey::new_unique();
        state.on_arrival(SESSION, key(0), vec![(a, true)], t0);
        state.on_arrival(SESSION, key(1), vec![(a, true)], t0);
        // W1's finish (storing A) is seen before W0's; with FIFO queues W0 had finished too.
        finish(&mut state, 1, true, t0, &[a]);
        // T arrives after both really finished.
        state.on_arrival(SESSION, key(2), vec![(a, true)], t0);
        finish(&mut state, 0, false, t0, &[a]);
        // No in-flight predecessor on A at T's arrival: not blocked_true.
        assert_eq!(
            kind_of(finish(&mut state, 2, true, t0, &[a])),
            ConflictKind::BlockedUnattributed
        );
        assert!(state.sessions[0].1.accounts.is_empty());
    }

    #[test]
    fn test_conflict_any_stored_candidate_is_true() {
        let mut state = ConflictAnalyzerState::default();
        let t0 = Instant::now();
        let (x, y) = (Pubkey::new_unique(), Pubkey::new_unique());
        state.on_arrival(SESSION, key(0), vec![(x, true)], t0);
        state.on_arrival(SESSION, key(1), vec![(y, true)], t0);
        state.on_arrival(SESSION, key(2), vec![(x, false), (y, false)], t0);
        // Candidate 0 did not modify x; candidate 1 modified y.
        finish(&mut state, 0, false, t0, &[]);
        finish(&mut state, 1, false, t0, &[y]);
        assert_eq!(
            kind_of(finish(&mut state, 2, true, t0, &[])),
            ConflictKind::BlockedTrue
        );
    }

    #[test]
    fn test_conflict_write_and_read_lock_on_same_account() {
        let mut state = ConflictAnalyzerState::default();
        let t0 = Instant::now();
        let a = Pubkey::new_unique();
        // The task must never see itself as a predecessor.
        state.on_arrival(SESSION, key(0), vec![(a, true), (a, false)], t0);
        assert_eq!(
            kind_of(finish(&mut state, 0, true, t0, &[a])),
            ConflictKind::BlockedUnattributed
        );
        assert!(state.sessions[0].1.accounts.is_empty());
    }

    #[test]
    fn test_conflict_sessions_are_separate() {
        let mut state = ConflictAnalyzerState::default();
        let t0 = Instant::now();
        let a = Pubkey::new_unique();
        let other_session = (8, 42);
        state.on_arrival(SESSION, key(0), vec![(a, true)], t0);
        state.on_arrival(other_session, key(1), vec![(a, true)], t0);
        // Same account in another session is not a predecessor.
        assert_eq!(
            kind_of(finish_in(&mut state, other_session, 1, true, t0, &[a])),
            ConflictKind::BlockedUnattributed
        );
        assert_eq!(
            kind_of(finish(&mut state, 0, false, t0, &[a])),
            ConflictKind::Idle
        );
    }

    #[test]
    fn test_conflict_health_unknown_duplicate_evicted_reset() {
        let mut state = ConflictAnalyzerState::default();
        let t0 = Instant::now();
        assert_eq!(finish(&mut state, 9, true, t0, &[]), None);
        state.on_arrival(SESSION, key(0), vec![], t0);
        state.on_arrival(SESSION, key(0), vec![], t0);
        for bank_id in 0..MAX_SESSIONS as u64 {
            state.on_arrival((1, bank_id), key(0), vec![], t0);
        }
        assert_eq!(state.sessions.len(), MAX_SESSIONS);
        assert_eq!(
            state.take_health(),
            Health {
                unknown_finish: 1,
                duplicate_arrival: 1,
                evicted_pending: 1,
            }
        );
        // After a reset, in-flight tasks are forgotten.
        state.reset();
        assert!(state.sessions.is_empty());
        assert_eq!(finish_in(&mut state, (1, 0), 0, true, t0, &[]), None);
        assert_eq!(state.take_health().unknown_finish, 1);
    }
}
