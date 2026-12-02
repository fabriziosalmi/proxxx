// TUI module — Terminal setup, event loop, render dispatch
// The Controller in our Actor model: receives events, updates state, triggers render.
// 3 actors: UI (crossterm), API Worker (tokio), Controller (this loop).

// `event` is `pub` so integration tests in `tests/console_test.rs`
// can import `map_key` and pin the keymap → action contract.
pub mod event;
// `fleet` is `pub` so the snapshot test harness in `tests/tui_snapshot.rs`
// can drive `fleet::view::draw` against a hand-built `FleetState`, and so
// `main.rs` can launch `fleet::run_fleet`. Read-only multi-cluster view.
pub mod fleet;
mod ssh_handler;
mod terminal_guard;
pub mod theme;
// `views` + `widgets` are `pub` for the TUI snapshot test harness in
// `tests/tui_snapshot.rs`. They are NOT part of the proxxx public
// API and may change shape without a major version bump — the only
// stable contract here is the `(Frame, Rect, &AppState)` signature.
pub mod views;
pub mod widgets;

use terminal_guard::TerminalGuard;

use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use crossterm::{
    execute,
    terminal::{enable_raw_mode, EnterAlternateScreen},
};
use ratatui::Frame;
use tokio::sync::mpsc;
use tracing::{error, info, warn};

use crate::api::types::{Guest, Node, StoragePool};
use crate::api::{ProxmoxGateway, PxClient};
use crate::app::{self, Action, AppState, SideEffect, View};
use crate::config;

// ── Data messages from the API worker back to the controller ──
pub enum DataMsg {
    Nodes(Vec<Node>),
    /// One fetch cycle's guests. `failed_nodes` answered with an error;
    /// their guests are not in `guests` (#378).
    Guests {
        guests: Vec<Guest>,
        failed_nodes: Vec<String>,
    },
    /// One fetch cycle's storage. `partial` = at least one node's storage
    /// fetch failed, so the list misses that node's pools.
    Storage {
        storage: Vec<StoragePool>,
        partial: bool,
    },
    ClusterTasks(Vec<crate::api::types::TaskInfo>),
    /// live cluster-quorum status. `false` means proxxx is
    /// talking to a node that has lost quorum and any data we render
    /// from this point may be stale.
    ClusterQuorate(bool),
    Error(String),
    /// The cluster refresh cycle took longer than its target interval,
    /// so what is on screen is at least this old (#277). Surfaced so the
    /// operator sees staleness rather than inferring it from numbers
    /// that stopped moving.
    RefreshLagging(Duration),
    HitlRequested(String, String),               // txn_id, description
    HitlApproved(String, bool, Box<SideEffect>), // txn_id, approved, action
    TaskStarted(String),                         // upid
    TaskLogUpdated {
        upid: String,
        lines: Vec<crate::api::types::TaskLogLine>,
    },
    GuestTaskFinished(u32),
    QueueOpStatusChanged(String, crate::app::queue::OpStatus),
    ConfigGrepResults {
        query: String,
        matches: Vec<crate::app::GrepMatch>,
    },
    /// SSH PTY open task finished. `error` is None on success.
    SshSessionOpenResult {
        vmid: u32,
        error: Option<String>,
    },
    /// Bug #2 enhancement: a graceful shutdown didn't reach `stopped`
    /// state within the polling window. The polling task lives in the
    /// API worker pool — never on the render thread — so this message
    /// arrives asynchronously and unblocks the user with a Confirm modal.
    ShutdownTimeout {
        vmid: u32,
        elapsed_secs: u64,
    },
    /// Per-poll status update from the shutdown poller. Forwarded into
    /// `Action::GuestStatusPolled` so the reducer can surface a live
    /// countdown.
    GuestStatusPolled {
        vmid: u32,
        status: String,
        elapsed_secs: u64,
    },
    /// Feature #7: snapshot list fetched. Reducer assembles the tree.
    SnapshotsLoaded {
        vmid: u32,
        snaps: Vec<crate::api::types::Snapshot>,
    },
    /// Feature #4: hardware inventory + guest configs fetched.
    HwData {
        node: String,
        pci: Vec<crate::api::types::PciDevice>,
        usb: Vec<crate::api::types::UsbDevice>,
        configs: std::collections::HashMap<u32, std::collections::HashMap<String, String>>,
    },
    /// Feature #5: HA console aggregated data fetched.
    HaData {
        groups: Vec<crate::api::types::HaGroup>,
        resources: Vec<crate::api::types::HaResource>,
        manager: crate::api::types::HaManagerStatus,
        cluster: Vec<crate::api::types::ClusterStatusEntry>,
        repl_status: Vec<crate::api::types::ReplicationStatus>,
    },
    /// One or more nodes returned errors (403 / network) while fetching
    /// guests. Carrying the per-node errors separately from `DataMsg::Error`
    /// so the TUI can render a targeted hint in the guest list instead of
    /// a generic dismissible banner.
    GuestsFetchErrors(Vec<String>),
}

/// Coordinator for in-flight HITL approval requests.
///
/// Solves two problems at once:
/// 1. Routing: when the Telegram callback arrives with `txn_id`, we
///    need to deliver `approved: bool` to the specific spawned task
///    that's awaiting it. Map `txn_id → oneshot::Sender<bool>`.
/// 2. Concurrency: only ONE long-poll on the bot at a time
///    (Telegram returns 409 Conflict if you call `getUpdates`
///    concurrently from the same bot). The coordinator owns the
///    single poller.
///
/// Pre-fix the TUI used a sleep+auto-approve simulation — the
/// reviewer caught it and we replaced it with this real path.
struct PendingTuiEntry {
    sender: tokio::sync::oneshot::Sender<bool>,
    require: u8,
    expires_at: std::time::Instant,
    approvers: std::collections::HashSet<i64>,
}

/// Outcome of applying one callback decision to [`HitlCoordinator`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TuiCoordOutcome {
    /// Entry was missing or its TTL (`expires_at`) had already elapsed.
    ExpiredOrUnknown,
    /// Entry was resolved as denied.
    Denied,
    /// Vote recorded on a pending entry, waiting for more distinct approvers.
    AwaitingApprovals {
        have: usize,
        need: usize,
        duplicate: bool,
    },
    /// Quorum met and entry resolved as approved.
    Approved,
}

pub struct HitlCoordinator {
    pending: tokio::sync::Mutex<std::collections::HashMap<String, PendingTuiEntry>>,
}

impl Default for HitlCoordinator {
    fn default() -> Self {
        Self::new()
    }
}

impl HitlCoordinator {
    #[must_use]
    pub fn new() -> Self {
        Self {
            pending: tokio::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }

    /// Register a single-approver (`require = 1`) pending approval with the
    /// default 120-second HITL TTL (`DEFAULT_HITL_TTL_SECS`).
    pub async fn register(&self, txn_id: String) -> tokio::sync::oneshot::Receiver<bool> {
        self.register_with_quorum(txn_id, 1).await
    }

    /// Register a pending approval requiring `require` distinct approvers with
    /// the default 120-second HITL TTL (`DEFAULT_HITL_TTL_SECS`).
    pub async fn register_with_quorum(
        &self,
        txn_id: String,
        require: u8,
    ) -> tokio::sync::oneshot::Receiver<bool> {
        let ttl = Duration::from_secs(
            u64::try_from(crate::hitl::pending::DEFAULT_HITL_TTL_SECS).unwrap_or(120),
        );
        self.register_with_quorum_and_ttl(txn_id, require, ttl)
            .await
    }

    /// Register a pending approval with an explicit quorum and TTL duration.
    pub async fn register_with_quorum_and_ttl(
        &self,
        txn_id: String,
        require: u8,
        ttl: Duration,
    ) -> tokio::sync::oneshot::Receiver<bool> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let entry = PendingTuiEntry {
            sender: tx,
            require: require.max(1),
            expires_at: std::time::Instant::now() + ttl,
            approvers: std::collections::HashSet::new(),
        };
        self.pending.lock().await.insert(txn_id, entry);
        rx
    }

    /// Drop a pending registration (used on Telegram-send failure or timeout).
    pub async fn unregister(&self, txn_id: &str) {
        self.pending.lock().await.remove(txn_id);
    }

    /// Whether `txn_id` is currently waiting in `pending` and has not expired.
    pub async fn is_pending(&self, txn_id: &str) -> bool {
        let now = std::time::Instant::now();
        let mut guard = self.pending.lock().await;
        if let Some(entry) = guard.get(txn_id) {
            if now < entry.expires_at {
                return true;
            }
            guard.remove(txn_id);
        }
        false
    }

    /// Resolve a pending approval directly (bypassing quorum counting).
    /// Returns `true` if a non-expired pending entry existed and was removed.
    pub async fn resolve(&self, txn_id: &str, approved: bool) -> bool {
        let now = std::time::Instant::now();
        let entry = self.pending.lock().await.remove(txn_id);
        if let Some(e) = entry {
            if now < e.expires_at {
                let _ = e.sender.send(approved);
                return true;
            }
        }
        false
    }

    /// Apply a verified callback decision (`Approve` or `Deny`) to `txn_id`,
    /// enforcing the entry's TTL and `require` quorum.
    pub async fn apply_callback(
        &self,
        txn_id: &str,
        decision: crate::hitl::daemon::CallbackDecision,
        approver_id: i64,
    ) -> TuiCoordOutcome {
        let now = std::time::Instant::now();
        let mut guard = self.pending.lock().await;
        let Some(entry) = guard.get_mut(txn_id) else {
            return TuiCoordOutcome::ExpiredOrUnknown;
        };
        if now >= entry.expires_at {
            guard.remove(txn_id);
            return TuiCoordOutcome::ExpiredOrUnknown;
        }
        if decision == crate::hitl::daemon::CallbackDecision::Deny {
            let removed = guard.remove(txn_id);
            drop(guard);
            if let Some(e) = removed {
                let _ = e.sender.send(false);
            }
            return TuiCoordOutcome::Denied;
        }
        let fresh = entry.approvers.insert(approver_id);
        let have = entry.approvers.len();
        let need = entry.require.max(1) as usize;
        if have >= need {
            let removed = guard.remove(txn_id);
            drop(guard);
            if let Some(e) = removed {
                let _ = e.sender.send(true);
            }
            TuiCoordOutcome::Approved
        } else {
            TuiCoordOutcome::AwaitingApprovals {
                have,
                need,
                duplicate: !fresh,
            }
        }
    }
}

/// Handle one Telegram `CallbackQuery` in the TUI poller (`#336`, `#337`, `#341`).
///
/// Validates the callback with [`crate::hitl::daemon::verify_callback`]
/// (HMAC tag, originating chat ID, `allowed_approvers`, and `<decision>:<id>`
/// payload grammar), enforces TTL and multi-approver quorum via `coord`, and
/// answers Telegram with `"✅ Approved"` / `"🚫 Denied"` only after a matching
/// pending operation was found and resolved (or `"⚠️ Expired or unknown request"`
/// when no unexpired pending entry matches).
pub async fn handle_tui_callback_query(
    tg: &crate::hitl::telegram::TelegramGateway,
    coord: &HitlCoordinator,
    cb: &crate::hitl::telegram::CallbackQuery,
) -> Option<String> {
    let verified = match crate::hitl::daemon::verify_callback(tg, cb) {
        Ok(v) => v,
        Err(rej) => {
            warn!("TUI HITL callback rejected: {rej:?}");
            let text = rej.answer_text()?;
            let _ = tg.answer_callback(&cb.id, text).await;
            return Some(text.to_string());
        }
    };

    match coord
        .apply_callback(&verified.txn_id, verified.decision, verified.approver_id)
        .await
    {
        TuiCoordOutcome::ExpiredOrUnknown => {
            let msg = "⚠️ Expired or unknown request";
            let _ = tg.answer_callback(&cb.id, msg).await;
            Some(msg.to_string())
        }
        TuiCoordOutcome::Denied => {
            let msg = "🚫 Denied";
            let _ = tg.answer_callback(&cb.id, msg).await;
            Some(msg.to_string())
        }
        TuiCoordOutcome::AwaitingApprovals {
            have,
            need,
            duplicate,
        } => {
            let note = if duplicate {
                format!("You already approved — {have}/{need}")
            } else {
                format!("Recorded — {have}/{need} approvals")
            };
            let _ = tg.answer_callback(&cb.id, &note).await;
            Some(note)
        }
        TuiCoordOutcome::Approved => {
            let msg = "✅ Approved";
            let _ = tg.answer_callback(&cb.id, msg).await;
            Some(msg.to_string())
        }
    }
}

/// Single poller task. Long-polls Telegram `getUpdates` and routes
/// callback queries to the coordinator. Runs until the TUI exits.
async fn run_hitl_poller(
    tg: Arc<crate::hitl::telegram::TelegramGateway>,
    coord: Arc<HitlCoordinator>,
) {
    let mut offset: i64 = 0;
    let mut backoff = Duration::from_secs(1);
    const BACKOFF_CAP: Duration = Duration::from_mins(1);
    loop {
        match tg.poll_updates(offset, 30).await {
            Ok(updates) => {
                backoff = Duration::from_secs(1);
                for u in updates {
                    offset = offset.max(u.update_id + 1);
                    let Some(cb) = u.callback_query.as_ref() else {
                        continue;
                    };
                    let _ = handle_tui_callback_query(&tg, &coord, cb).await;
                }
            }
            Err(e) => {
                warn!("HITL Telegram poll error: {e:#} — backing off {backoff:?}");
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(BACKOFF_CAP);
            }
        }
    }
}

/// Main TUI entry point — runs until user quits
/// Run the TUI. Returns `Ok(Some(profile_name))` when the user switches
/// profiles — the caller should re-enter `run()` with the new profile.
/// Returns `Ok(None)` on normal quit.
#[allow(clippy::too_many_lines)] // audit #272: wide, flat dispatch — see Cargo.toml
pub async fn run(
    profile: Option<&str>,
    cli_secret: Option<&str>,
    secure: bool,
) -> Result<Option<String>> {
    // ── Connect to Proxmox ──────────────────────────────
    let config = match config::load_config(profile) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Config error: {e}");
            eprintln!("  Run with `--profile <name>` or create ~/.config/proxxx/config.toml");
            eprintln!("  Starting with demo data...\n");
            // Fall back to demo mode
            return run_demo().await;
        }
    };

    let policies = config.policies.clone().unwrap_or_default();
    let config_for_ssh = config.clone();

    let client = match PxClient::new(config, cli_secret).await {
        Ok(c) => Arc::new(c),
        Err(e) => {
            eprintln!("Connection failed: {e}");
            eprintln!("  Starting with demo data...\n");
            return run_demo().await;
        }
    };

    // ── SSH session handler (feature 1a) ──────────────────
    // Built unconditionally. If the profile has no [ssh] block (or has
    // a broken known_hosts), the handler still works as a no-op — opens
    // surface a clear error rather than crashing the TUI.
    let ssh_handler = Arc::new(ssh_handler::SshSessionHandler::new(config_for_ssh));

    // ── HITL coordinator (real Telegram round-trip) ───────
    //
    // P0 reviewer finding: the TUI used to "simulate" approval by
    // sleeping 3 s and auto-approving. Replaced with a real Telegram
    // request_approval + a single shared poller that dispatches
    // callback decisions to the matching pending oneshot.
    //
    // The coordinator is built only if `[telegram]` is configured.
    // Without it, secure_mode / policy gates on the TUI side become
    // hard refusals (better safe than secretly bypassing).
    let hitl_coord = Arc::new(HitlCoordinator::new());
    // Phase 5.13 — bot_token now resolves via env / file / inline /
    // keychain hierarchy. A plaintext token in TOML is the lowest
    // priority. If resolution fails (e.g. env var set but file 0644),
    // the gateway is None — secure_mode/policy gates then refuse
    // destructive ops loudly rather than silently bypassing.
    let tg_gateway: Option<Arc<crate::hitl::telegram::TelegramGateway>> =
        match client.profile_config().telegram.as_ref() {
            None => None,
            Some(cfg) => match crate::hitl::telegram::TelegramGateway::from_config(cfg).await {
                Ok(g) => Some(Arc::new(g)),
                Err(e) => {
                    tracing::warn!("Telegram gateway init failed: {e:#} — HITL gates will refuse");
                    None
                }
            },
        };
    // Phase 8 audit fix: capture the JoinHandle so we can abort the
    // poller cleanly on TUI quit AND log if it died on its own (e.g.
    // Telegram credential revoked, panic) before quit fired. Without
    // the handle the task was dropped silently when the runtime tore
    // down — operators saw "TUI exited cleanly" even when HITL had
    // died hours earlier.
    let hitl_handle: Option<tokio::task::JoinHandle<()>> = tg_gateway.as_ref().map(|tg| {
        let coord_clone = Arc::clone(&hitl_coord);
        let tg_clone = Arc::clone(tg);
        tokio::spawn(async move {
            run_hitl_poller(tg_clone, coord_clone).await;
        })
    });

    // flight recorder: panic hook is now installed in main() via
    // util::panic_hook::install() — it runs for both TUI and CLI
    // mode and is idempotent. The previous TUI-only hook is gone.

    // ── Terminal Setup ───────────────────────────────────
    //
    // route through TerminalGuard so an early `?` between here
    // and the explicit teardown at the bottom restores the terminal
    // via Drop instead of stranding the user in raw mode. The guard
    // OUTLIVES `terminal` (one re-borrow); on drop it disables raw
    // mode + leaves alt screen even if any `?` below short-circuits.
    let mut term_guard = TerminalGuard::install()?;
    let terminal = term_guard.terminal_mut();
    terminal.clear()?;

    info!("TUI started — connected to Proxmox");

    let profile_label = client.profile_config().profile_label().to_string();

    // ── State ───────────────────────────────────────────
    let mut state = AppState::new();
    state.profile_label.clone_from(&profile_label);
    // Populate available named profiles for the P-key profile picker.
    // Best-effort: if the config file can't be read, the picker is empty
    // (silently degrades — no popup rather than a hard error at startup).
    state.available_profiles = config::list_profiles().unwrap_or_default();
    // Bug #7 fix: wire --secure CLI flag through to the reducer state.
    // Previously parsed but never applied → Self-HITL never triggered,
    // silently bypassing the gate the user thought they'd enabled.
    state.secure_mode = secure;
    if secure {
        info!("Self-HITL secure mode active: destructive ops require Telegram approval");
    }

    // Load state from cache for instant startup
    if let Ok(cached) = crate::app::cache::load_state(&profile_label) {
        state.nodes = cached.nodes;
        state.guests = cached.guests;
        state.storage = cached.storage;
        state.is_loading = false;
        info!("Loaded state from cache. Timestamp: {}", cached.timestamp);
    }

    // Architectural review #2: restore the operation queue from SQLite.
    // If proxxx crashed or the user quit mid-disk-move, the in-flight
    // ops surface again with their last-known status (Running/Error/etc.)
    // so the user can inspect, retry, or dismiss.
    if let Ok(persisted) = crate::app::cache::load_queue(&profile_label) {
        if !persisted.is_empty() {
            info!(
                "Restored {} queue entries from previous session",
                persisted.len()
            );
            state.op_queue = persisted
                .into_iter()
                .map(crate::app::queue::QueuedOp::from_persisted)
                .collect();
        }
    }

    // Load historical storage data (e.g. from 24h ago) to compute trend and ETA
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let past = now.saturating_sub(24 * 3600);
    if let Ok(past_cache) = crate::app::cache::load_state_at(&profile_label, past) {
        for pool in past_cache.storage {
            state.storage_trend.insert(
                (pool.node.clone(), pool.storage.clone()),
                (past_cache.timestamp, pool.used),
            );
        }
    }

    // ── Data channel (API worker → Controller) ──────────
    let (data_tx, mut data_rx) = mpsc::channel::<DataMsg>(32);

    // ── Spawn API worker ────────────────────────────────
    // Fetches data on startup and every 5 seconds.
    //
    // Phase 8 audit fix: capture the JoinHandle for the same reason as
    // the HITL poller above — graceful abort + post-mortem logging
    // instead of silently dropping the task on runtime teardown.
    let worker_client = Arc::clone(&client);
    let worker_tx = data_tx.clone();
    let api_worker_handle: tokio::task::JoinHandle<()> = tokio::spawn(async move {
        // Audit 2026-09-09 (#277) — sleep for the REMAINDER of the
        // target period, not a flat 5 s on top of however long the
        // cycle took.
        //
        // `fetch_all` fans out per node and each task issues three
        // requests, so a refresh costs 3N requests against a client
        // rate-limited to 10/s by default. Past about three nodes the
        // cycle already takes longer than its own interval, and adding
        // a fixed 5 s on top made the real refresh period grow linearly
        // with the cluster while the code still asked for 5. Nothing
        // said so: no staleness signal, no adaptation, and the queued
        // requests competed with whatever the operator was doing.
        const TARGET: Duration = Duration::from_secs(5);
        loop {
            let started = std::time::Instant::now();
            fetch_all(&worker_client, &worker_tx).await;
            let elapsed = started.elapsed();
            if elapsed > TARGET {
                // Cannot keep up. Say so once per cycle rather than
                // letting the operator infer it from stale numbers.
                tracing::warn!(
                    "cluster refresh took {:?}, longer than the {:?} target — data \
                     will be up to that old. Raise `rate_limit` in the profile, or \
                     accept the slower cadence on a cluster this size.",
                    elapsed,
                    TARGET
                );
                let _ = worker_tx.send(DataMsg::RefreshLagging(elapsed)).await;
            }
            tokio::time::sleep(TARGET.saturating_sub(elapsed)).await;
        }
    });

    // ── Queue writer ────────────────────────────────────
    // Persists the latest queue snapshot off the event loop. A watch
    // channel keeps only the newest snapshot, and the sequence check in
    // `save_queue_snapshot` drops one older than what is already on disk.
    let (queue_snapshot_tx, mut queue_snapshot_rx) = tokio::sync::watch::channel::<
        Option<(u64, Vec<crate::app::cache::PersistedQueueEntry>)>,
    >(None);
    let writer_label = profile_label.clone();
    let queue_writer = tokio::spawn(async move {
        while queue_snapshot_rx.changed().await.is_ok() {
            let snapshot = queue_snapshot_rx.borrow_and_update().clone();
            if let Some((seq, entries)) = snapshot {
                if let Err(e) =
                    crate::app::cache::save_queue_snapshot_async(writer_label.clone(), entries, seq)
                        .await
                {
                    warn!("queue persistence write failed: {e:#}");
                }
            }
        }
    });

    // ── Event Loop (UI events) ──────────────────────────
    let mut events = event::spawn_event_loop(Duration::from_millis(200));

    // Phase 8 audit fix: pin the shutdown future outside the loop so we
    // can poll it across iterations via `&mut`. SIGINT/SIGTERM during
    // the TUI cleanly triggers teardown (cache flush, terminal restore)
    // instead of dying on runtime drop. The `q` keypath still works as
    // before — both paths converge on `break` then teardown.
    let mut shutdown_signal = Box::pin(crate::util::shutdown::wait_for_shutdown_signal());

    // (Gemini audit) — resize debounce. While the user
    // drags the terminal corner, the OS fires Resize events at
    // ~60 Hz. Forwarding each one to the SSH PTY would flood the
    // remote sshd with window-change packets and risk
    // desynchronisation. Coalesce: keep only the most recent size
    // and forward it once the drag has been quiet for >= 50 ms,
    // checked on every loop iteration.
    let mut pending_pty_resize: Option<(u16, u16)> = None;
    let mut last_resize_event_at: Option<std::time::Instant> = None;
    const RESIZE_QUIET_MS: u128 = 50;

    // Set to Some(name) when the user requests a profile switch;
    // inspected after teardown to return the right value to main.rs.
    let mut next_profile: Option<String> = None;

    loop {
        // flush a debounced PTY resize once the drag has
        // been quiet long enough. This runs every loop iteration; the
        // 200 ms Tick guarantees we re-check at least 5×/sec even
        // when no other event arrives.
        if let (Some((w, rows)), Some(last)) = (pending_pty_resize, last_resize_event_at) {
            if last.elapsed().as_millis() >= RESIZE_QUIET_MS
                && matches!(state.mode, app::AppMode::SshSession { .. })
            {
                ssh_handler.resize(w, rows);
                pending_pty_resize = None;
                last_resize_event_at = None;
            }
        }

        // Architectural review #2: persist the queue if it changed since
        // the last tick. The snapshot goes to `queue_writer`, which writes
        // it on the blocking pool; this loop does not wait for the write
        // (audit #383: awaiting it held every keypress for up to the 5 s
        // `busy_timeout` under WAL contention). Best-effort: a transient
        // SQLite error is logged by the writer and the loop carries on.
        // The durability that matters, the write-ahead `Running` state
        // before `ExecuteQueue` dispatches, is saved synchronously there.
        if state.queue_dirty {
            let entries: Vec<crate::app::cache::PersistedQueueEntry> = state
                .op_queue
                .iter()
                .filter_map(super::app::queue::QueuedOp::to_persisted)
                .collect();
            queue_snapshot_tx.send_replace(Some((crate::app::cache::next_queue_seq(), entries)));
            state.queue_dirty = false;
        }

        // Render current state
        let render_ssh_handler = Arc::clone(&ssh_handler);
        terminal.draw(|f| draw(f, &state, &render_ssh_handler))?;

        // Auto-close on remote shell exit. Done before multiplex so the
        // very next render reflects the closed state.
        if matches!(state.mode, app::AppMode::SshSession { .. }) && ssh_handler.is_finished() {
            ssh_handler.close();
            app::update(&mut state, Action::CloseSshSession);
            continue;
        }

        // Multiplex: shutdown signal + UI events + data messages.
        //
        // Phase 8 audit fix: `biased;` orders the arms by priority so
        // SIGINT/SIGTERM and UI events (the user's `q`) cannot be
        // starved by a busy data channel. Without it, tokio's fair
        // (random) select policy could pick the data arm up to ~5 s
        // longer than the user's keypress — visible as quit latency
        // on a slow API tick. `biased` makes the policy deterministic.
        tokio::select! {
            biased;
            // External shutdown signal (SIGINT / SIGTERM) — top priority.
            () = &mut shutdown_signal => {
                info!("TUI: shutdown signal received, exiting cleanly");
                break;
            }
            // UI event (keyboard, tick, resize)
            evt = events.recv() => {
                if let Some(evt) = evt {
                    match evt {
                        event::AppEvent::Key(key) => {
                            // (Gemini wave-3 audit) — Ctrl+L force-redraw.
                            //
                            // crossterm doesn't auto-recover from SIGTSTP/SIGCONT
                            // (Ctrl+Z then `fg`). When the user resumes proxxx
                            // after backgrounding it, the terminal may have lost
                            // the alternate-screen / raw-mode state because the
                            // shell parent reset them. Pressing Ctrl+L re-applies
                            // both and clears the screen — pure terminal hygiene,
                            // no reducer involvement. Works everywhere (NORMAL,
                            // SearchSession, SshSession), so we intercept BEFORE
                            // the SSH/keymap dispatch.
                            {
                                use crossterm::event::{KeyCode, KeyModifiers};
                                if key.modifiers.contains(KeyModifiers::CONTROL)
                                    && matches!(key.code, KeyCode::Char('l'))
                                {
                                    let _ = enable_raw_mode();
                                    let _ = execute!(
                                        terminal.backend_mut(),
                                        EnterAlternateScreen
                                    );
                                    let _ = terminal.clear();
                                    continue;
                                }
                            }
                            // SSH PTY mode bypasses normal key mapping:
                            // Ctrl+] exits, every other key is forwarded
                            // to the remote shell as a byte sequence.
                            if matches!(state.mode, app::AppMode::SshSession { .. }) {
                                use crossterm::event::{KeyCode, KeyModifiers};
                                if key.modifiers.contains(KeyModifiers::CONTROL)
                                    && matches!(key.code, KeyCode::Char(']'))
                                {
                                    ssh_handler.close();
                                    app::update(&mut state, Action::CloseSshSession);
                                } else {
                                    ssh_handler.forward_key(&key);
                                }
                            } else if let Some(action) = event::map_key(key, &state) {
                                let effect = app::update(&mut state, action);
                                match effect {
                                    Some(SideEffect::Quit) => break,
                                    Some(SideEffect::SwitchProfile(name)) => {
                                        next_profile = Some(name);
                                        break;
                                    }
                                    Some(SideEffect::OpenSshSession { vmid }) => {
                                        // Encrypted key + no passphrase yet → prompt
                                        // interactively instead of connecting (which
                                        // would just fail). The prompt's submit
                                        // re-enters here via SetSshPassphraseAndOpen.
                                        if ssh_handler.needs_passphrase() {
                                            app::update(
                                                &mut state,
                                                Action::SshPassphrasePrompt { vmid },
                                            );
                                        } else {
                                            spawn_ssh_open(
                                                &ssh_handler,
                                                &client,
                                                &data_tx,
                                                terminal,
                                                vmid,
                                            );
                                        }
                                    }
                                    Some(SideEffect::SetSshPassphraseAndOpen {
                                        vmid,
                                        passphrase,
                                    }) => {
                                        ssh_handler.set_passphrase(passphrase);
                                        spawn_ssh_open(&ssh_handler, &client, &data_tx, terminal, vmid);
                                    }
                                    Some(SideEffect::CloseSshSession) => {
                                        ssh_handler.close();
                                    }
                                    Some(other) => {
                                        dispatch_side_effect(
                                            other,
                                            &state,
                                            &client,
                                            &data_tx,
                                            &policies,
                                            false,
                                            tg_gateway.as_ref(),
                                            &hitl_coord,
                                            &profile_label,
                                        ).await;
                                    }
                                    None => {}
                                }
                            }
                        }
                        event::AppEvent::Tick => {
                            let _ = app::update(&mut state, Action::Tick);
                        }
                        event::AppEvent::Resize(w, h) => {
                            // stage the latest dimensions and
                            // a quiet-period clock. The actual
                            // SSH window-change is sent below once the
                            // drag goes quiet for >= RESIZE_QUIET_MS.
                            if matches!(state.mode, app::AppMode::SshSession { .. }) {
                                let rows = h.saturating_sub(2).max(5);
                                pending_pty_resize = Some((w, rows));
                                last_resize_event_at = Some(std::time::Instant::now());
                            }
                        }
                    }
                }
            }
            // Data from API worker
            msg = data_rx.recv() => {
                if let Some(msg) = msg {
                    match msg {
                        DataMsg::Nodes(nodes) => {
                            app::update(&mut state, Action::NodesLoaded(nodes));
                        }
                        DataMsg::Guests { guests, failed_nodes } => {
                            app::update(
                                &mut state,
                                Action::GuestsLoaded { guests, failed_nodes },
                            );
                        }
                        DataMsg::Storage { storage, partial } => {
                            app::update(&mut state, Action::StorageLoaded(storage));
                            // Save to cache once a full sync cycle is complete.
                            // Phase 12 audit fix: async wrapper so the SQLite
                            // write doesn't pin this runtime worker through
                            // the busy_timeout under WAL-checkpoint contention.
                            //
                            // #378: only a complete cycle is saved. The cache
                            // seeds the next start, so saving a cycle in which
                            // a node failed would persist a list without that
                            // node's guests or storage.
                            if !cycle_is_complete(&state, partial) {
                                info!(
                                    "skipping state cache save: a node failed this cycle \
                                     (guests stale on {:?}, storage partial: {partial})",
                                    state.guests_stale_nodes
                                );
                            } else {
                                let _ = crate::app::cache::save_state_async(
                                    profile_label.clone(),
                                    state.nodes.clone(),
                                    state.guests.clone(),
                                    state.storage.clone(),
                                )
                                .await;
                            }
                        }
                        DataMsg::ClusterTasks(tasks) => {
                            app::update(&mut state, Action::ClusterTasksLoaded(tasks));
                        }
                        DataMsg::ClusterQuorate(q) => {
                            app::update(&mut state, Action::ClusterQuorateLoaded(q));
                        }
                        DataMsg::GuestsFetchErrors(errs) => {
                            app::update(&mut state, Action::GuestsFetchErrorsLoaded(errs));
                        }
                        DataMsg::Error(err) => {
                            app::update(&mut state, Action::ErrorOccurred(err));
                        }
                        // #277 — surface refresh lag as a visible
                        // condition. Reusing the existing error banner
                        // rather than adding a status field: the
                        // operator needs to know the numbers are stale,
                        // and this is the channel they already read.
                        DataMsg::RefreshLagging(elapsed) => {
                            app::update(
                                &mut state,
                                Action::ErrorOccurred(format!(
                                    "cluster refresh is taking {}s — displayed data may be \
                                     that stale. Raise `rate_limit` in the profile if the \
                                     cluster can take it.",
                                    elapsed.as_secs().max(1)
                                )),
                            );
                        }
                        DataMsg::HitlRequested(txn_id, description) => {
                            app::update(&mut state, Action::ApprovalRequested { txn_id, description });
                        }
                        DataMsg::HitlApproved(txn_id, approved, effect) => {
                            app::update(&mut state, Action::ApprovalReceived { txn_id, approved });
                            if approved {
                                // Execute the original blocked side effect
                                dispatch_side_effect(
                                    *effect,
                                    &state,
                                    &client,
                                    &data_tx,
                                    &policies,
                                    true,
                                    tg_gateway.as_ref(),
                                    &hitl_coord,
                                    &profile_label,
                                ).await;
                            }
                        }
                        DataMsg::TaskStarted(upid) => {
                            app::update(&mut state, Action::TaskStarted(upid));
                        }
                        DataMsg::TaskLogUpdated { upid, lines } => {
                            app::update(&mut state, Action::TaskLogUpdated { upid, lines });
                        }
                        DataMsg::GuestTaskFinished(vmid) => {
                            app::update(&mut state, Action::GuestTaskFinished { vmid });
                        }
                        DataMsg::QueueOpStatusChanged(id, status) => {
                            app::update(&mut state, Action::QueueOpStatusChanged(id, status));
                        }
                        DataMsg::ConfigGrepResults { query, matches } => {
                            app::update(
                                &mut state,
                                Action::ConfigGrepResults { query, matches },
                            );
                        }
                        DataMsg::SshSessionOpenResult { vmid, error } => {
                            if let Some(err) = error {
                                app::update(
                                    &mut state,
                                    Action::SshSessionFailed { vmid, error: err },
                                );
                            }
                            // Success: the handler already holds the
                            // PtySession; the parser will surface in the
                            // next render frame. No reducer change needed.
                        }
                        DataMsg::ShutdownTimeout { vmid, elapsed_secs } => {
                            app::update(
                                &mut state,
                                Action::ShutdownTimedOut { vmid, elapsed_secs },
                            );
                        }
                        DataMsg::GuestStatusPolled { vmid, status, elapsed_secs } => {
                            app::update(
                                &mut state,
                                Action::GuestStatusPolled {
                                    vmid,
                                    status,
                                    elapsed_secs,
                                },
                            );
                        }
                        DataMsg::SnapshotsLoaded { vmid, snaps } => {
                            app::update(
                                &mut state,
                                Action::SnapshotsLoaded { vmid, snaps },
                            );
                        }
                        DataMsg::HwData { node, pci, usb, configs } => {
                            app::update(
                                &mut state,
                                Action::HwDataLoaded { node, pci, usb, configs },
                            );
                        }
                        DataMsg::HaData {
                            groups,
                            resources,
                            manager,
                            cluster,
                            repl_status,
                        } => {
                            app::update(
                                &mut state,
                                Action::HaDataLoaded {
                                    groups,
                                    resources,
                                    manager,
                                    cluster,
                                    repl_status,
                                },
                            );
                        }
                    }
                }
            }
        }
    }

    // ── Background task teardown ─────────────────────────
    //
    // Phase 8 audit fix: abort + await the long-lived spawns so we
    // observe a final state instead of relying on runtime drop to GC
    // them. `is_cancelled()` is the expected outcome here; anything
    // else means the task ended on its own (panic, or — for HITL —
    // poll_updates returned successfully which today is unreachable).
    // Either way, log it so an operator who restarts the TUI knows.
    api_worker_handle.abort();
    match api_worker_handle.await {
        Ok(()) => warn!("API worker task ended unexpectedly without panic"),
        Err(e) if e.is_cancelled() => { /* expected */ }
        Err(e) => warn!("API worker task ended unexpectedly: {e:#}"),
    }
    if let Some(h) = hitl_handle {
        h.abort();
        match h.await {
            Ok(()) => warn!("HITL poller task ended unexpectedly without panic"),
            Err(e) if e.is_cancelled() => { /* expected */ }
            Err(e) => warn!("HITL poller task ended unexpectedly: {e:#}"),
        }
    }
    // Hand the queue writer the final queue if it changed after the last
    // loop iteration, then close the channel and wait for the write.
    if state.queue_dirty {
        let entries: Vec<crate::app::cache::PersistedQueueEntry> = state
            .op_queue
            .iter()
            .filter_map(super::app::queue::QueuedOp::to_persisted)
            .collect();
        queue_snapshot_tx.send_replace(Some((crate::app::cache::next_queue_seq(), entries)));
    }
    drop(queue_snapshot_tx);
    if let Err(e) = queue_writer.await {
        warn!("queue writer task ended unexpectedly: {e:#}");
    }

    // ── Terminal Teardown ────────────────────────────────
    // explicit restore on the happy path so we surface IO
    // errors. Drop is the safety net for early-? returns above.
    // (NLL ends the `terminal` re-borrow at the last use above,
    // so the guard is free to be mutably borrowed here.)
    term_guard.restore()?;

    info!("TUI exited cleanly");
    Ok(next_profile)
}

/// True when every node answered this fetch cycle, so its result may
/// replace the state cache (#378).
fn cycle_is_complete(state: &AppState, storage_partial: bool) -> bool {
    !storage_partial && state.guests_stale_nodes.is_empty()
}

/// Every guest of the cluster from one `/cluster/resources` call (#493),
/// or `None` when that call fails and the nodes have to be walked.
async fn cluster_guests(client: &Arc<PxClient>) -> Option<Vec<Guest>> {
    match client.get_cluster_resources(Some("vm")).await {
        Ok(resources) => Some(
            resources
                .iter()
                .filter_map(crate::api::types::ClusterResource::to_guest)
                .collect(),
        ),
        Err(e) => {
            warn!("cluster/resources failed ({e:#}); walking the nodes for guests");
            None
        }
    }
}

/// Fetch all data from Proxmox and send to controller
async fn fetch_all(client: &Arc<PxClient>, tx: &mpsc::Sender<DataMsg>) {
    // Nodes
    match client.get_nodes().await {
        Ok(nodes) => {
            // #493: a refresh used to cost 3 requests per node (qemu, lxc
            // and storage lists), every node included, offline or not:
            // 3N+3 against a 10/s limiter and a 5 s cycle saturated around
            // 16 nodes. Guests now come from one `/cluster/resources` call
            // (status trails the node's view by a few seconds; the safety
            // checks before a mutation read the node itself), and storage
            // only from online nodes, the only source of an exact `avail`.
            let (online, offline): (Vec<_>, Vec<_>) = nodes
                .iter()
                .partition(|n| matches!(n.status, crate::api::types::NodeStatus::Online));
            let online: Vec<String> = online.into_iter().map(|n| n.node.clone()).collect();
            let offline: Vec<String> = offline.into_iter().map(|n| n.node.clone()).collect();
            let _ = tx.send(DataMsg::Nodes(nodes)).await;

            let cluster_guests = cluster_guests(client).await;
            let walk_guests = cluster_guests.is_none();

            let mut join_set = tokio::task::JoinSet::new();

            // #277 — bound the fan-out, as the batch path at
            // cli::common::execute_batch_op_full already does. This loop
            // runs forever and was the one producer without a gate: on a
            // large cluster it opened one task per node unconditionally
            // and relied entirely on the downstream rate limiter to
            // absorb them.
            const MAX_INFLIGHT_NODES: usize = 16;
            let sem = Arc::new(tokio::sync::Semaphore::new(MAX_INFLIGHT_NODES));

            for node_name in online {
                let client_cloned = Arc::clone(client);
                let permit_source = Arc::clone(&sem);
                join_set.spawn(async move {
                    let _permit = permit_source.acquire_owned().await;
                    let guests = if walk_guests {
                        Some(client_cloned.get_guests(&node_name).await)
                    } else {
                        None
                    };
                    let storage = client_cloned.get_storage_pools(&node_name).await;
                    (node_name, guests, storage)
                });
            }

            let mut all_guests = cluster_guests.unwrap_or_default();
            let mut all_storage = Vec::new();
            let mut guest_errors: Vec<String> = Vec::new();
            // An offline node cannot be asked for its guests or storage:
            // the reducer keeps its last-known guests, marked stale (#378),
            // and its storage pools are missing from this cycle.
            let mut failed_nodes: Vec<String> = offline.clone();
            let mut storage_partial = !offline.is_empty();

            while let Some(res) = join_set.join_next().await {
                if let Ok((node_name, guests_res, storage_res)) = res {
                    match guests_res {
                        None => {}
                        Some(Ok(guests)) => all_guests.extend(guests),
                        Some(Err(e)) => {
                            warn!("Failed to fetch guests from {node_name}: {e}");
                            // Classify the error so the TUI can hint at the cause.
                            let msg = if e.to_string().contains("403")
                                || e.to_string().to_lowercase().contains("permission")
                                || e.to_string().to_lowercase().contains("forbidden")
                            {
                                format!("{node_name}: permission denied (token missing VM.Audit?)")
                            } else {
                                format!("{node_name}: {e}")
                            };
                            guest_errors.push(msg);
                            failed_nodes.push(node_name.clone());
                        }
                    }
                    match storage_res {
                        Ok(pools) => all_storage.extend(pools),
                        Err(e) => {
                            warn!("Failed to fetch storage from {node_name}: {e}");
                            storage_partial = true;
                        }
                    }
                }
            }

            let _ = tx
                .send(DataMsg::Guests {
                    guests: all_guests,
                    failed_nodes,
                })
                .await;
            let _ = tx
                .send(DataMsg::Storage {
                    storage: all_storage,
                    partial: storage_partial,
                })
                .await;
            if !guest_errors.is_empty() {
                let _ = tx.send(DataMsg::GuestsFetchErrors(guest_errors)).await;
            }

            if let Ok(tasks) = client.get_cluster_tasks().await {
                let _ = tx.send(DataMsg::ClusterTasks(tasks)).await;
            }

            // (macro audit) — cluster quorum sanity check.
            //
            // PVE returns `200 OK` from a quorum-less node with a
            // partial / stale view of the cluster (some VMs flip to
            // "unknown", some go missing). We fetch /cluster/status
            // alongside the regular sweep and forward the quorate flag
            // so the TUI can render a red "QUORUM LOST" banner — and
            // the user knows not to act on the dashboard.
            if let Ok(entries) = client.cluster_status().await {
                let quorate = entries
                    .iter()
                    .find(|e| e.entry_type == "cluster")
                    .is_none_or(|e| e.quorate);
                let _ = tx.send(DataMsg::ClusterQuorate(quorate)).await;
            }
        }
        Err(e) => {
            error!("Failed to fetch nodes: {e}");
            let _ = tx.send(DataMsg::Error(format!("API error: {e}"))).await;
        }
    }
}

/// Outcome of polling for a guest to reach `stopped` state after a graceful
/// shutdown. Returned by [`wait_for_stopped`]. Public so the integration
/// tests can construct mock gateways and exercise the polling without the
/// full TUI loop attached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitOutcome {
    Stopped { elapsed_secs: u64 },
    Timeout { elapsed_secs: u64 },
}

/// Poll a guest's status until it reaches `Stopped` or the deadline elapses.
///
/// Implementation notes:
/// - The polling cadence is `poll_interval` and we sleep BEFORE the first
///   check — graceful shutdowns never finish in the first 100ms anyway.
/// - Status fetch errors are tolerated (logged, then keep polling). Many
///   "errors" during shutdown are transient (qemu-guest-agent vanishing as
///   the guest powers down).
/// - The function is `pub` for direct integration testing; it does NOT
///   send any `DataMsg` or touch reducer state directly. Per the
///   architectural invariant ("event-driven, never blocking the render
///   thread"), the caller passes a closure that's invoked for every poll
///   tick — the production caller forwards via the `DataMsg` mpsc channel.
pub async fn wait_for_stopped(
    client: &(dyn crate::api::ProxmoxGateway + Send + Sync),
    node: &str,
    vmid: u32,
    max_wait: Duration,
    poll_interval: Duration,
) -> WaitOutcome {
    wait_for_stopped_with_progress(client, node, vmid, max_wait, poll_interval, |_, _| {}).await
}

/// Same as `wait_for_stopped` but emits a callback on every poll tick
/// with the observed status string and elapsed seconds. Used by the
/// production controller to push `DataMsg::GuestStatusPolled` for the
/// live progress UI.
pub async fn wait_for_stopped_with_progress<F>(
    client: &(dyn crate::api::ProxmoxGateway + Send + Sync),
    node: &str,
    vmid: u32,
    max_wait: Duration,
    poll_interval: Duration,
    mut on_progress: F,
) -> WaitOutcome
where
    F: FnMut(&str, u64) + Send,
{
    let start = std::time::Instant::now();
    loop {
        tokio::time::sleep(poll_interval).await;
        let elapsed = start.elapsed();
        let observed_status: String = match client.get_guest_status(node, vmid).await {
            Ok(g) => {
                let status_str = format!("{:?}", g.status).to_lowercase();
                if g.status == crate::api::types::GuestStatus::Stopped {
                    on_progress(&status_str, elapsed.as_secs());
                    return WaitOutcome::Stopped {
                        elapsed_secs: elapsed.as_secs(),
                    };
                }
                status_str
            }
            Err(e) => {
                warn!("status poll failed for {vmid}: {e:#}");
                "unknown".to_string()
            }
        };
        on_progress(&observed_status, elapsed.as_secs());
        if elapsed >= max_wait {
            return WaitOutcome::Timeout {
                elapsed_secs: elapsed.as_secs(),
            };
        }
    }
}

/// Spawn the async SSH `open` for `vmid`, sizing the PTY from the
/// current terminal and reporting the outcome back via `DataMsg`. Shared
/// by the direct-open path and the post-passphrase-prompt retry so the
/// two stay in lockstep.
fn spawn_ssh_open<B: ratatui::backend::Backend>(
    ssh_handler: &Arc<ssh_handler::SshSessionHandler>,
    client: &Arc<PxClient>,
    data_tx: &mpsc::Sender<DataMsg>,
    terminal: &ratatui::Terminal<B>,
    vmid: u32,
) {
    let h = Arc::clone(ssh_handler);
    let client = Arc::clone(client);
    let tx_c = data_tx.clone();
    let area = terminal.size().unwrap_or_default();
    let cols = area.width.max(20);
    let rows = area.height.saturating_sub(2).max(5);
    crate::util::spawn_traced::spawn_traced("ssh_session_open", async move {
        let res = h.open(&client, vmid, cols, rows).await;
        let error = res.err().map(|e| format!("{e:#}"));
        let _ = tx_c
            .send(DataMsg::SshSessionOpenResult { vmid, error })
            .await;
    });
}

/// HITL classification for a [`SideEffect`]: the canonical policy action
/// name and the target guest VMID (`0` for node/storage-scoped mutations
/// like ISO downloads).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HitlTarget {
    pub action: &'static str,
    pub vmid: u32,
}

/// Classify a [`SideEffect`] for the TUI HITL gate (#339).
///
/// Uses an exhaustive `match` with no wildcard arm so adding a new
/// [`SideEffect`] variant fails to compile until it is explicitly
/// classified here. Every variant that directly mutates PVE state returns
/// `Some(HitlTarget)`; pure UI, local, read-only, and batch-wrapper
/// (`ExecuteQueue`, which gates per queued operation) effects return `None`.
#[must_use]
pub const fn hitl_action(effect: &SideEffect) -> Option<HitlTarget> {
    match effect {
        SideEffect::StartGuest { vmid } => Some(HitlTarget {
            action: "start",
            vmid: *vmid,
        }),
        SideEffect::StopGuest { vmid, .. } => Some(HitlTarget {
            action: "stop",
            vmid: *vmid,
        }),
        SideEffect::RestartGuest { vmid } => Some(HitlTarget {
            action: "restart",
            vmid: *vmid,
        }),
        SideEffect::DeleteGuest { vmid } => Some(HitlTarget {
            action: "delete",
            vmid: *vmid,
        }),
        SideEffect::CreateSnapshot { vmid, .. } => Some(HitlTarget {
            action: "snapshot",
            vmid: *vmid,
        }),
        SideEffect::MigrateGuest { vmid, .. } => Some(HitlTarget {
            action: "migrate",
            vmid: *vmid,
        }),
        SideEffect::ExecuteGuestCommand { vmid, .. } => Some(HitlTarget {
            action: "exec",
            vmid: *vmid,
        }),
        SideEffect::DownloadIso { .. } => Some(HitlTarget {
            action: "download_iso",
            vmid: 0,
        }),
        SideEffect::MoveDisk { vmid, .. } => Some(HitlTarget {
            action: "move_disk",
            vmid: *vmid,
        }),
        SideEffect::ResizeDisk { vmid, .. } => Some(HitlTarget {
            action: "resize_disk",
            vmid: *vmid,
        }),
        SideEffect::Quit
        | SideEffect::FetchTaskLog { .. }
        | SideEffect::ExecuteQueue(_)
        | SideEffect::ConfigGrep { .. }
        | SideEffect::OpenSshSession { .. }
        | SideEffect::SetSshPassphraseAndOpen { .. }
        | SideEffect::CloseSshSession
        | SideEffect::FetchSnapshotTree { .. }
        | SideEffect::FetchHaConsoleData
        | SideEffect::FetchHardwareData { .. }
        | SideEffect::SwitchProfile(_) => None,
    }
}

/// Map a queued [`app::Action`] inside `SideEffect::ExecuteQueue` to its
/// [`HitlTarget`] (#339).
const fn queued_action_hitl_target(action: &app::Action) -> Option<HitlTarget> {
    match action {
        app::Action::StartGuest { vmid } => Some(HitlTarget {
            action: "start",
            vmid: *vmid,
        }),
        app::Action::StopGuest { vmid, .. } => Some(HitlTarget {
            action: "stop",
            vmid: *vmid,
        }),
        app::Action::RestartGuest { vmid } => Some(HitlTarget {
            action: "restart",
            vmid: *vmid,
        }),
        app::Action::DeleteGuest { vmid } => Some(HitlTarget {
            action: "delete",
            vmid: *vmid,
        }),
        app::Action::MigrateGuest { vmid, .. } => Some(HitlTarget {
            action: "migrate",
            vmid: *vmid,
        }),
        app::Action::ExecuteGuestCommand { vmid, .. } => Some(HitlTarget {
            action: "exec",
            vmid: *vmid,
        }),
        app::Action::MoveDisk { vmid, .. } => Some(HitlTarget {
            action: "move_disk",
            vmid: *vmid,
        }),
        app::Action::ResizeDisk { vmid, .. } => Some(HitlTarget {
            action: "resize_disk",
            vmid: *vmid,
        }),
        _ => None,
    }
}

/// Dispatch a side effect to the API. Async because most arms await
/// the API client; some early-return arms (e.g. `SshSession` lifecycle
/// passthroughs, MoveDisk/ResizeDisk warn-and-skip) don't, so clippy
/// flags the function as unused-async on a per-branch basis.
#[allow(clippy::unused_async)]
#[allow(clippy::too_many_lines)] // audit #272: wide, flat dispatch — see Cargo.toml
pub async fn dispatch_side_effect<G: ProxmoxGateway + Send + Sync + 'static>(
    effect: SideEffect,
    state: &AppState,
    client: &Arc<G>,
    tx: &mpsc::Sender<DataMsg>,
    policies: &[crate::hitl::policy::Policy],
    skip_hitl: bool,
    tg_gateway: Option<&Arc<crate::hitl::telegram::TelegramGateway>>,
    hitl_coord: &Arc<HitlCoordinator>,
    profile_label: &str,
) {
    let get_node = |vmid: u32| -> Option<String> {
        state
            .guests
            .iter()
            .find(|g| g.vmid == vmid)
            .map(|g| g.node.clone())
    };

    let get_type = |vmid: u32| -> Option<crate::api::types::GuestType> {
        state
            .guests
            .iter()
            .find(|g| g.vmid == vmid)
            .map(|g| g.guest_type)
    };

    let check_hitl = |action: &str, vmid: u32, effect: SideEffect| -> Option<SideEffect> {
        if skip_hitl {
            return Some(effect);
        }

        let tags = state
            .guests
            .iter()
            .find(|g| g.vmid == vmid)
            .map(|g| g.tag_list())
            .unwrap_or_default();
        let policy_match =
            crate::hitl::policy::check_policies(policies, action, &vmid.to_string(), &tags);

        // Feature #6: disk move/resize join the destructive list — they
        // touch storage state and are irreversible (move with delete=1
        // removes the source; resize is grow-only). HITL gate triggers
        // when secure_mode is on or a TOML policy matches.
        let is_destructive = crate::hitl::is_destructive_action(action);
        let secure_required = state.secure_mode && is_destructive;

        if policy_match.is_some() || secure_required {
            let channel = if secure_required {
                "telegram".to_string()
            } else if let Some(pm) = policy_match {
                pm.channel.clone()
            } else {
                "telegram".to_string()
            };
            warn!(
                "TUI HITL intercepted: {} on {} (via {})",
                action, vmid, channel
            );
            let txn_id = crate::hitl::pending::generate_request_id().unwrap_or_else(|_| {
                let now_ms = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis())
                    .unwrap_or(0);
                format!("{now_ms:016x}")
            });
            // #250 — the quorum the matched policy demands. `secure_mode`
            // without a matching policy is the single-approver case.
            let require = policy_match.map_or(1, |pm| pm.require);
            let desc = format!("Operation {action} on {vmid} requires approval via {channel}");
            let reason = format!("TUI requested {action} on guest {vmid}");
            let action_owned = action.to_string();
            let target_owned = vmid.to_string();

            let tx_cloned = tx.clone();
            let coord_clone = Arc::clone(hitl_coord);
            let tg_clone = tg_gateway.cloned();
            crate::util::spawn_traced::spawn_traced("hitl_approval", async move {
                // P0 reviewer fix: real Telegram round-trip, no
                // simulation. Three terminal outcomes:
                //   1. Telegram not configured → DENY (secure_mode
                //      without a backing channel must not silently
                //      bypass).
                //   2. Telegram send fails → DENY + log (better safe
                //      than silently approving on a network blip).
                //   3. Telegram callback arrives within 120 s →
                //      forward the user's decision.
                //   4. Timeout → DENY (the user didn't decide; we
                //      err on safety).
                let Some(tg) = tg_clone else {
                    let _ = tx_cloned
                        .send(DataMsg::HitlRequested(txn_id.clone(), desc))
                        .await;
                    error!(
                        "TUI HITL on {action_owned}/{target_owned} requires Telegram, \
                         but [telegram] is not configured — denying"
                    );
                    if let SideEffect::ExecuteQueue(ref ops) = effect {
                        for op in ops {
                            let _ = tx_cloned
                                .send(DataMsg::QueueOpStatusChanged(
                                    op.id.clone(),
                                    crate::app::queue::OpStatus::Error(
                                        "HITL approval denied or timed out".into(),
                                    ),
                                ))
                                .await;
                        }
                    }
                    let _ = tx_cloned
                        .send(DataMsg::HitlApproved(txn_id, false, Box::new(effect)))
                        .await;
                    return;
                };

                let receiver = coord_clone
                    .register_with_quorum(txn_id.clone(), require)
                    .await;
                if let Err(e) = tg
                    .request_approval(&action_owned, &target_owned, &reason, &txn_id, require)
                    .await
                {
                    let _ = tx_cloned
                        .send(DataMsg::HitlRequested(txn_id.clone(), desc))
                        .await;
                    error!("Telegram request_approval failed: {e:#} — denying");
                    coord_clone.unregister(&txn_id).await;
                    if let SideEffect::ExecuteQueue(ref ops) = effect {
                        for op in ops {
                            let _ = tx_cloned
                                .send(DataMsg::QueueOpStatusChanged(
                                    op.id.clone(),
                                    crate::app::queue::OpStatus::Error(
                                        "HITL approval denied or timed out".into(),
                                    ),
                                ))
                                .await;
                        }
                    }
                    let _ = tx_cloned
                        .send(DataMsg::HitlApproved(txn_id, false, Box::new(effect)))
                        .await;
                    return;
                }

                let _ = tx_cloned
                    .send(DataMsg::HitlRequested(txn_id.clone(), desc))
                    .await;

                let approved = if let Ok(Ok(b)) =
                    tokio::time::timeout(Duration::from_mins(2), receiver).await
                {
                    b
                } else {
                    warn!("HITL approval timed out / channel dropped — denying");
                    coord_clone.unregister(&txn_id).await;
                    false
                };
                if !approved {
                    if let SideEffect::ExecuteQueue(ref ops) = effect {
                        for op in ops {
                            let _ = tx_cloned
                                .send(DataMsg::QueueOpStatusChanged(
                                    op.id.clone(),
                                    crate::app::queue::OpStatus::Error(
                                        "HITL approval denied or timed out".into(),
                                    ),
                                ))
                                .await;
                        }
                    }
                }
                let _ = tx_cloned
                    .send(DataMsg::HitlApproved(txn_id, approved, Box::new(effect)))
                    .await;
            });
            None
        } else {
            Some(effect)
        }
    };

    let effect = if let Some(target) = hitl_action(&effect) {
        let Some(effect) = check_hitl(target.action, target.vmid, effect) else {
            return;
        };
        effect
    } else {
        effect
    };

    match effect {
        SideEffect::Quit => {}             // handled in caller
        SideEffect::SwitchProfile(_) => {} // handled in caller (breaks the event loop)
        SideEffect::StartGuest { vmid } => {
            if let (Some(node), Some(gt)) = (get_node(vmid), get_type(vmid)) {
                info!("Starting guest {vmid} on {node}");
                let client_cloned = Arc::clone(client);
                let tx_cloned = tx.clone();
                crate::util::spawn_traced::spawn_traced("start_guest", async move {
                    match client_cloned.start_guest(&node, vmid, gt).await {
                        Ok(upid) => {
                            let _ = tx_cloned.send(DataMsg::TaskStarted(upid)).await;
                        }
                        Err(e) => {
                            error!("Failed to start guest {vmid}: {e}");
                            // #380: say it on screen, not only in the log file.
                            let _ = tx_cloned
                                .send(DataMsg::Error(format!("start {vmid} failed: {e}")))
                                .await;
                        }
                    }
                    let _ = tx_cloned.send(DataMsg::GuestTaskFinished(vmid)).await;
                });
            }
        }
        SideEffect::StopGuest { vmid, force } => {
            if let (Some(node), Some(gt)) = (get_node(vmid), get_type(vmid)) {
                info!("Stopping guest {vmid} on {node} (force={force})");
                let client_cloned = Arc::clone(client);
                let tx_cloned = tx.clone();
                // Bug #2 fix: force=false → graceful shutdown, force=true → hard stop.
                crate::util::spawn_traced::spawn_traced("stop_guest", async move {
                    let res = if force {
                        client_cloned.stop_guest(&node, vmid, gt, true).await
                    } else {
                        client_cloned.shutdown_guest(&node, vmid, gt, 60).await
                    };
                    let issued = res.is_ok();
                    match res {
                        Ok(upid) => {
                            let _ = tx_cloned.send(DataMsg::TaskStarted(upid)).await;
                        }
                        Err(e) => {
                            error!("Failed to stop guest {vmid}: {e}");
                            // #380: say it on screen, not only in the log file.
                            let _ = tx_cloned
                                .send(DataMsg::Error(format!("stop {vmid} failed: {e}")))
                                .await;
                        }
                    }

                    // Bug #2 enhancement: poll for actual stopped state on
                    // graceful shutdowns. ACPI signals are advisory — a
                    // pinned guest, a hung kernel, or a init waiting on
                    // open file handles will silently never stop.
                    //
                    // Polling lives in this spawned task, NOT on the render
                    // thread, so the TUI keeps drawing while we wait.
                    if issued && !force {
                        // Per the architectural review: every poll tick
                        // becomes a DataMsg::GuestStatusPolled so the UI
                        // shows live "ACPI 27s/60s — running" progress.
                        // Use try_send for the per-poll updates: if the
                        // channel is briefly full we drop the tick rather
                        // than block the polling loop.
                        let progress_tx = tx_cloned.clone();
                        let outcome = wait_for_stopped_with_progress(
                            client_cloned.as_ref(),
                            &node,
                            vmid,
                            Duration::from_mins(1),
                            Duration::from_secs(3),
                            |status: &str, elapsed: u64| {
                                let _ = progress_tx.try_send(DataMsg::GuestStatusPolled {
                                    vmid,
                                    status: status.to_string(),
                                    elapsed_secs: elapsed,
                                });
                            },
                        )
                        .await;
                        if let WaitOutcome::Timeout { elapsed_secs } = outcome {
                            let _ = tx_cloned
                                .send(DataMsg::ShutdownTimeout { vmid, elapsed_secs })
                                .await;
                        }
                    }

                    let _ = tx_cloned.send(DataMsg::GuestTaskFinished(vmid)).await;
                });
            }
        }
        SideEffect::RestartGuest { vmid } => {
            if let (Some(node), Some(gt)) = (get_node(vmid), get_type(vmid)) {
                info!("Restarting guest {vmid} on {node}");
                let client_cloned = Arc::clone(client);
                let tx_cloned = tx.clone();
                crate::util::spawn_traced::spawn_traced("restart_guest", async move {
                    match client_cloned.restart_guest(&node, vmid, gt).await {
                        Ok(upid) => {
                            let _ = tx_cloned.send(DataMsg::TaskStarted(upid)).await;
                        }
                        Err(e) => {
                            error!("Failed to restart guest {vmid}: {e}");
                            // #380: say it on screen, not only in the log file.
                            let _ = tx_cloned
                                .send(DataMsg::Error(format!("restart {vmid} failed: {e}")))
                                .await;
                        }
                    }
                    let _ = tx_cloned.send(DataMsg::GuestTaskFinished(vmid)).await;
                });
            }
        }
        SideEffect::CreateSnapshot { vmid, name } => {
            if let (Some(node), Some(gt)) = (get_node(vmid), get_type(vmid)) {
                info!("Creating snapshot {name} for guest {vmid} on {node}");
                let client_cloned = Arc::clone(client);
                let tx_cloned = tx.clone();
                crate::util::spawn_traced::spawn_traced("create_snapshot", async move {
                    match client_cloned.create_snapshot(&node, vmid, gt, &name).await {
                        Ok(upid) => {
                            let _ = tx_cloned.send(DataMsg::TaskStarted(upid)).await;
                        }
                        Err(e) => {
                            error!("Failed to create snapshot for {vmid}: {e}");
                            // #380: say it on screen, not only in the log file.
                            let _ = tx_cloned
                                .send(DataMsg::Error(format!("snapshot of {vmid} failed: {e}")))
                                .await;
                        }
                    }
                });
            }
        }
        SideEffect::DeleteGuest { vmid } => {
            if let (Some(node), Some(gt)) = (get_node(vmid), get_type(vmid)) {
                info!("Deleting guest {vmid} on {node}");
                let client_cloned = Arc::clone(client);
                let tx_cloned = tx.clone();
                crate::util::spawn_traced::spawn_traced("delete_guest", async move {
                    match client_cloned.delete_guest(&node, vmid, gt).await {
                        Ok(upid) => {
                            let _ = tx_cloned.send(DataMsg::TaskStarted(upid)).await;
                        }
                        Err(e) => {
                            error!("Failed to delete guest {vmid}: {e}");
                            // #380: say it on screen, not only in the log file.
                            let _ = tx_cloned
                                .send(DataMsg::Error(format!("delete {vmid} failed: {e}")))
                                .await;
                        }
                    }
                });
            }
        }
        SideEffect::MigrateGuest {
            node,
            vmid,
            target_node,
        } => {
            // Look up type at dispatch time (we receive node here but not type).
            let gt = state
                .guests
                .iter()
                .find(|g| g.vmid == vmid)
                .map(|g| g.guest_type);
            if let Some(gt) = gt {
                let client_cloned = Arc::clone(client);
                let tx_cloned = tx.clone();
                crate::util::spawn_traced::spawn_traced("migrate_guest", async move {
                    // TUI migrate path: assume online (TUI typically operates
                    // on running guests) and accept local-disks for now —
                    // a future TUI dialog can let the user opt out. PVE
                    // will reject loudly if either assumption is wrong.
                    match client_cloned
                        // TUI assumes online=true; use restart=false for QEMU,
                        // restart=true for LXC (caller doesn't know which).
                        // We branch on gt to do the right thing.
                        .migrate_guest(
                            &node,
                            vmid,
                            gt,
                            &target_node,
                            matches!(gt, crate::api::types::GuestType::Qemu),
                            true,
                            matches!(gt, crate::api::types::GuestType::Lxc),
                        )
                        .await
                    {
                        Ok(upid) => {
                            let _ = tx_cloned.send(DataMsg::TaskStarted(upid)).await;
                        }
                        Err(e) => {
                            error!("Failed to migrate guest {vmid}: {e}");
                            // #380: say it on screen, not only in the log file.
                            let _ = tx_cloned
                                .send(DataMsg::Error(format!("migrate {vmid} failed: {e}")))
                                .await;
                        }
                    }
                });
            } else {
                error!("Cannot migrate {vmid}: guest type unknown (not in state)");
                // #380: the key press did nothing; say why.
                let _ = tx
                    .send(DataMsg::Error(format!(
                        "migrate {vmid}: guest type unknown, refresh and retry"
                    )))
                    .await;
            }
        }
        SideEffect::ExecuteGuestCommand {
            node,
            vmid,
            guest_type,
            command,
        } => {
            let client_cloned = Arc::clone(client);
            let tx_cloned = tx.clone();
            crate::util::spawn_traced::spawn_traced("execute_guest_command", async move {
                match client_cloned
                    .execute_guest_command(&node, vmid, &guest_type, &command)
                    .await
                {
                    Ok(res) => {
                        info!(
                            "Guest {vmid} command exit={} stdout_bytes={} stderr_bytes={}",
                            res.exit_code,
                            res.stdout.len(),
                            res.stderr.len()
                        );
                    }
                    Err(e) => {
                        error!("Guest {vmid} command failed: {e}");
                        // #380: say it on screen, not only in the log file.
                        let _ = tx_cloned
                            .send(DataMsg::Error(format!("command in {vmid} failed: {e}")))
                            .await;
                    }
                }
            });
        }

        SideEffect::FetchTaskLog { upid, node } => {
            let client_cloned = Arc::clone(client);
            let tx_cloned = tx.clone();
            crate::util::spawn_traced::spawn_traced("fetch_task_log", async move {
                match client_cloned.get_task_log(&node, &upid, 0, 500).await {
                    Ok(log) => {
                        let _ = tx_cloned
                            .send(DataMsg::TaskLogUpdated {
                                upid,
                                lines: log.data,
                            })
                            .await;
                    }
                    Err(e) => {
                        error!("Failed to fetch task log: {e}");
                        // #380: the operator asked for it; say why it is missing.
                        let _ = tx_cloned
                            .send(DataMsg::Error(format!("task log: {e}")))
                            .await;
                    }
                }
            });
        }
        SideEffect::ExecuteQueue(ops) => {
            // WRITE-AHEAD (fail-safe idempotency): the reducer has already
            // flipped these ops to `Running` in `state.op_queue`. Persist that
            // durably BEFORE any PVE call goes out, so a crash mid-dispatch
            // leaves the op recorded as `Running` — which `ExecuteQueue` never
            // re-dispatches (it only picks `Pending`). Without this, the status
            // save races the spawned dispatch below: a crash after the PVE call
            // but before the periodic save would persist the op as `Pending`,
            // and a user re-running the queue would double-execute a
            // non-idempotent op (migrate / delete / move-disk delete-source).
            let entries: Vec<crate::app::cache::PersistedQueueEntry> = state
                .op_queue
                .iter()
                .filter_map(super::app::queue::QueuedOp::to_persisted)
                .collect();
            if let Err(e) = crate::app::cache::save_queue_snapshot_async(
                profile_label.to_owned(),
                entries,
                crate::app::cache::next_queue_seq(),
            )
            .await
            {
                // Fail CLOSED: if we can't durably record intent-to-dispatch, do
                // NOT dispatch — a silent double-execute risk is worse than not
                // running the batch. The ops stay `Running` in memory; the user
                // sees them un-progressed and can retry once persistence is back.
                warn!("execute_queue: write-ahead persist failed ({e:#}) — refusing to dispatch this batch");
                return;
            }

            // #339 — Gate each queued op individually before batch dispatch.
            // Any op that requires HITL approval is sent through `check_hitl`
            // as a single-op `ExecuteQueue` and excluded from the immediate
            // batch; on approval it re-enters `dispatch_side_effect` with
            // `skip_hitl = true`.
            let mut immediate_ops = Vec::with_capacity(ops.len());
            for op in ops {
                if let Some(target) = queued_action_hitl_target(&op.action) {
                    let Some(SideEffect::ExecuteQueue(mut unblocked)) = check_hitl(
                        target.action,
                        target.vmid,
                        SideEffect::ExecuteQueue(vec![op]),
                    ) else {
                        continue;
                    };
                    immediate_ops.append(&mut unblocked);
                } else {
                    immediate_ops.push(op);
                }
            }
            if immediate_ops.is_empty() {
                return;
            }

            let client_cloned = Arc::clone(client);
            let tx_cloned = tx.clone();

            crate::util::spawn_traced::spawn_traced("execute_queue", async move {
                for op in immediate_ops {
                    let id = op.id.clone();
                    let target_vmid = queued_action_hitl_target(&op.action).map(|t| t.vmid);
                    let action = *op.action;

                    if let Some(vmid) = target_vmid {
                        // find node + capture the full Guest for pre-flight
                        // risk assessment (lock, HA, traffic, tags, ...).
                        // The cheap `assess` is called below; deep checks
                        // (snapshots, backup, listening ports) are skipped
                        // here because each adds 1+ extra round-trip and
                        // the TUI queue is async — we don't want a 6-op
                        // batch to take 30s of preflight before anything
                        // executes. CLI uses `assess_deep` for the full
                        // picture; TUI traded depth for snappy execution.
                        //
                        // One `/cluster/resources` lookup plus the owning
                        // node's guest list, not a walk of every node per
                        // op; a failed lookup is reported as itself rather
                        // than as "Node not found" (audit #383).
                        let mut target_node = None;
                        let mut g_type = crate::api::types::GuestType::Qemu;
                        let mut full_guest: Option<crate::api::types::Guest> = None;
                        let mut lookup_error: Option<String> = None;
                        match crate::cli::common::find_guest_full_with(client_cloned.as_ref(), vmid)
                            .await
                        {
                            Ok(g) => {
                                target_node = Some(g.node.clone());
                                g_type = g.guest_type;
                                full_guest = Some(g);
                            }
                            Err(e) => lookup_error = Some(format!("{e:#}")),
                        }

                        // BREAK-GLASS: when the queued op carries
                        // bypass_preflight (set by ConfirmForce), skip
                        // the entire pre-flight check. Audit-log so
                        // the override is traceable post-incident.
                        let bypass = op.bypass_preflight;
                        if bypass {
                            tracing::error!(
                                "BREAK-GLASS: queue op {id} (vmid={vmid}) bypassing preflight"
                            );
                        }

                        // Pre-flight check: map the queued action onto a
                        // preflight Op, run cheap assess, abort with a
                        // descriptive error in OpStatus if any SEVERE
                        // risk fires. Warnings and notices are logged
                        // via tracing (visible in proxxx.log) but don't
                        // block — the user already chose to queue, so
                        // surface the soft signals without overruling.
                        if let (false, Some(g)) = (bypass, full_guest.as_ref()) {
                            let preflight_op = match action {
                                app::Action::DeleteGuest { .. } => {
                                    Some(crate::app::preflight::Op::Delete)
                                }
                                app::Action::StopGuest { .. } => {
                                    Some(crate::app::preflight::Op::Stop)
                                }
                                app::Action::RestartGuest { .. } => {
                                    Some(crate::app::preflight::Op::Restart)
                                }
                                app::Action::MigrateGuest { .. } => {
                                    Some(crate::app::preflight::Op::Migrate)
                                }
                                app::Action::MoveDisk { .. } => {
                                    Some(crate::app::preflight::Op::MoveDisk)
                                }
                                app::Action::ResizeDisk { .. } => {
                                    Some(crate::app::preflight::Op::ResizeDisk)
                                }
                                _ => None,
                            };
                            if let Some(op) = preflight_op {
                                let risks = crate::app::preflight::assess(op, g);
                                let max = crate::app::preflight::max_level(&risks);
                                for (r, l) in &risks {
                                    if *l == crate::app::preflight::RiskLevel::Severe {
                                        tracing::error!(
                                            "queue preflight {} vmid={}: SEVERE: {}",
                                            op.as_str(),
                                            vmid,
                                            r.describe()
                                        );
                                    } else {
                                        tracing::warn!(
                                            "queue preflight {} vmid={}: {}: {}",
                                            op.as_str(),
                                            vmid,
                                            l.as_str(),
                                            r.describe()
                                        );
                                    }
                                }
                                if max == crate::app::preflight::RiskLevel::Severe {
                                    let detail = risks
                                        .iter()
                                        .filter(|(_, l)| {
                                            *l == crate::app::preflight::RiskLevel::Severe
                                        })
                                        .map(|(r, _)| r.describe())
                                        .collect::<Vec<_>>()
                                        .join("; ");
                                    let _ = tx_cloned
                                        .send(DataMsg::QueueOpStatusChanged(
                                            id.clone(),
                                            crate::app::queue::OpStatus::Error(format!(
                                                "preflight refused: {detail}"
                                            )),
                                        ))
                                        .await;
                                    continue;
                                }
                            }
                        }

                        if let Some(node) = target_node {
                            // Bug #2 fix: queue StopGuest with force=false → graceful shutdown.
                            // Feature #6: MoveDisk / ResizeDisk dispatched here from the queue.
                            let res = match action {
                                app::Action::StartGuest { .. } => {
                                    client_cloned.start_guest(&node, vmid, g_type).await
                                }
                                app::Action::StopGuest { force: true, .. } => {
                                    client_cloned.stop_guest(&node, vmid, g_type, true).await
                                }
                                app::Action::StopGuest { force: false, .. } => {
                                    client_cloned.shutdown_guest(&node, vmid, g_type, 60).await
                                }
                                app::Action::RestartGuest { .. } => {
                                    client_cloned.restart_guest(&node, vmid, g_type).await
                                }
                                app::Action::MigrateGuest { target_node, .. } => {
                                    // Queue dispatch — same as direct TUI
                                    // migrate (online for QEMU, restart for
                                    // LXC, with-local-disks accepted).
                                    client_cloned
                                        .migrate_guest(
                                            &node,
                                            vmid,
                                            g_type,
                                            &target_node,
                                            matches!(g_type, crate::api::types::GuestType::Qemu),
                                            true,
                                            matches!(g_type, crate::api::types::GuestType::Lxc),
                                        )
                                        .await
                                }
                                app::Action::ExecuteGuestCommand { command, .. } => {
                                    // Other queue arms return Result<String> (a UPID
                                    // or a status line); collapse the rich exec result
                                    // to the same shape so the queue's status reporting
                                    // can stay uniform.
                                    client_cloned
                                        .execute_guest_command(&node, vmid, &g_type, &command)
                                        .await
                                        .map(|r| {
                                            format!(
                                                "exit={} stdout={}B stderr={}B",
                                                r.exit_code,
                                                r.stdout.len(),
                                                r.stderr.len()
                                            )
                                        })
                                }
                                app::Action::MoveDisk {
                                    disk,
                                    target_storage,
                                    delete_source,
                                    ..
                                } => {
                                    client_cloned
                                        .move_disk(
                                            &node,
                                            vmid,
                                            g_type,
                                            &disk,
                                            &target_storage,
                                            delete_source,
                                        )
                                        .await
                                }
                                app::Action::ResizeDisk { disk, size, .. } => {
                                    client_cloned
                                        .resize_disk(&node, vmid, g_type, &disk, &size)
                                        .await
                                }
                                app::Action::DeleteGuest { .. } => {
                                    // The `d` key in GuestList enqueues delete via
                                    // EnqueueBatchOperation; without this arm those
                                    // queued deletes failed with "Unsupported in
                                    // queue yet". The queue's pre-flight gate above
                                    // already guards the destructive op.
                                    client_cloned.delete_guest(&node, vmid, g_type).await
                                }
                                _ => Err(anyhow::anyhow!(
                                    "action not dispatchable from the operation queue"
                                )),
                            };

                            match res {
                                Ok(_) => {
                                    let _ = tx_cloned
                                        .send(DataMsg::QueueOpStatusChanged(
                                            id,
                                            crate::app::queue::OpStatus::Success,
                                        ))
                                        .await;
                                }
                                Err(e) => {
                                    let _ = tx_cloned
                                        .send(DataMsg::QueueOpStatusChanged(
                                            id,
                                            crate::app::queue::OpStatus::Error(e.to_string()),
                                        ))
                                        .await;
                                }
                            }
                        } else {
                            let _ = tx_cloned
                                .send(DataMsg::QueueOpStatusChanged(
                                    id,
                                    crate::app::queue::OpStatus::Error(
                                        lookup_error.unwrap_or_else(|| "Node not found".into()),
                                    ),
                                ))
                                .await;
                        }
                    } else {
                        let _ = tx_cloned
                            .send(DataMsg::QueueOpStatusChanged(
                                id,
                                crate::app::queue::OpStatus::Error("Invalid Action".into()),
                            ))
                            .await;
                    }
                }
            });
        }
        SideEffect::OpenSshSession { .. }
        | SideEffect::SetSshPassphraseAndOpen { .. }
        | SideEffect::CloseSshSession => {
            // SSH session lifecycle is handled directly in the run loop
            // because it owns the SshSessionHandler. Reaching here means
            // the dispatch was invoked from a path that shouldn't —
            // log + ignore so we don't crash.
            warn!("SSH session SideEffect reached dispatch_side_effect — ignored");
        }
        // Feature #2: server-side ISO/cloud-image download.
        // Proxmox does the actual fetch — we just trigger it and surface
        // the UPID so the user can watch the task log if they want.
        SideEffect::DownloadIso {
            node,
            storage,
            url,
            filename,
            checksum,
            content,
        } => {
            let client_cloned = Arc::clone(client);
            let tx_cloned = tx.clone();
            crate::util::spawn_traced::spawn_traced("download_iso", async move {
                let (algo, hex): (Option<&str>, Option<&str>) = match checksum.as_ref() {
                    Some((a, h)) => (Some(a.as_str()), Some(h.as_str())),
                    None => (None, None),
                };
                match client_cloned
                    .download_to_storage(&node, &storage, &url, &filename, algo, hex, &content)
                    .await
                {
                    Ok(upid) => {
                        info!("ISO download started: {url} → {storage} (UPID {upid})");
                        let _ = tx_cloned.send(DataMsg::TaskStarted(upid)).await;
                    }
                    Err(e) => {
                        error!("ISO download failed for {url}: {e}");
                        let _ = tx_cloned
                            .send(DataMsg::Error(format!("ISO download: {e}")))
                            .await;
                    }
                }
            });
        }

        // Feature #6: disk ops are queue-dispatched. Reaching here means
        // a caller bypassed the reducer's force-enqueue invariant — log
        // and execute anyway (the API call is type-aware), but flag it.
        SideEffect::MoveDisk {
            node,
            vmid,
            guest_type,
            disk,
            target_storage,
            delete_source,
        } => {
            warn!("MoveDisk SideEffect bypassed queue — running directly for {vmid}");
            let client_cloned = Arc::clone(client);
            let tx_cloned = tx.clone();
            crate::util::spawn_traced::spawn_traced("move_disk", async move {
                match client_cloned
                    .move_disk(
                        &node,
                        vmid,
                        guest_type,
                        &disk,
                        &target_storage,
                        delete_source,
                    )
                    .await
                {
                    Ok(upid) => {
                        let _ = tx_cloned.send(DataMsg::TaskStarted(upid)).await;
                    }
                    Err(e) => {
                        error!("move_disk {vmid} failed: {e}");
                        let _ = tx_cloned
                            .send(DataMsg::Error(format!("move disk of {vmid} failed: {e}")))
                            .await;
                    }
                }
            });
        }
        SideEffect::ResizeDisk {
            node,
            vmid,
            guest_type,
            disk,
            size,
        } => {
            warn!("ResizeDisk SideEffect bypassed queue — running directly for {vmid}");
            let client_cloned = Arc::clone(client);
            let tx_cloned = tx.clone();
            crate::util::spawn_traced::spawn_traced("resize_disk", async move {
                match client_cloned
                    .resize_disk(&node, vmid, guest_type, &disk, &size)
                    .await
                {
                    Ok(upid) => {
                        let _ = tx_cloned.send(DataMsg::TaskStarted(upid)).await;
                    }
                    Err(e) => {
                        error!("resize_disk {vmid} failed: {e}");
                        let _ = tx_cloned
                            .send(DataMsg::Error(format!("resize disk of {vmid} failed: {e}")))
                            .await;
                    }
                }
            });
        }
        SideEffect::FetchHardwareData { node } => {
            // Feature #4: fetch PCI/USB inventory + every guest's config
            // (so the assignment scanner can run). N+1 calls — fanned out
            // in a JoinSet so total latency = max not sum.
            let client_cloned = Arc::clone(client);
            let tx_cloned = tx.clone();
            let guests_snapshot = state.guests.clone();
            crate::util::spawn_traced::spawn_traced("fetch_hardware", async move {
                let (pci_res, usb_res) =
                    tokio::join!(client_cloned.list_pci(&node), client_cloned.list_usb(&node),);
                let mut config_set = tokio::task::JoinSet::new();
                for g in guests_snapshot {
                    let c = Arc::clone(&client_cloned);
                    config_set.spawn(async move {
                        let cfg = c.get_guest_config(&g.node, g.vmid, &g.guest_type).await;
                        (g.vmid, cfg)
                    });
                }
                let mut configs: std::collections::HashMap<
                    u32,
                    std::collections::HashMap<String, String>,
                > = std::collections::HashMap::new();
                while let Some(res) = config_set.join_next().await {
                    if let Ok((vmid, Ok(cfg))) = res {
                        configs.insert(vmid, cfg);
                    }
                }
                let payload = DataMsg::HwData {
                    node,
                    pci: pci_res.unwrap_or_default(),
                    usb: usb_res.unwrap_or_default(),
                    configs,
                };
                let _ = tx_cloned.send(payload).await;
            });
        }
        SideEffect::FetchHaConsoleData => {
            // Feature #5: parallel fetch of all 6 endpoints. Best-effort —
            // a single failed sub-call returns an empty list rather than
            // failing the whole console (the UI distinguishes "empty" from
            // "loading" via `state.ha_loading`).
            let client_cloned = Arc::clone(client);
            let tx_cloned = tx.clone();
            let nodes_snapshot: Vec<String> = state
                .nodes
                .iter()
                .filter(|n| n.status == crate::api::types::NodeStatus::Online)
                .map(|n| n.node.clone())
                .collect();
            crate::util::spawn_traced::spawn_traced("fetch_ha_console", async move {
                // (Gemini audit) — explicit per-call timeouts.
                //
                // reqwest already enforces a 30 s request-level timeout
                // ([api/client.rs]), but a partially fenced node can
                // accept TCP and never send HTTP body — pvedaemon
                // freezing on a corosync filesystem lock is the
                // canonical case. A 30 s wait is way above the 5 s
                // user-perceptual cliff. Explicit per-call timeouts at
                // the application layer:
                //   - cap the HA Console at FETCH_TIMEOUT seconds
                //     regardless of what reqwest does.
                //   - make the bound self-documenting in this code
                //     instead of action-at-a-distance via reqwest.
                //
                // Timed-out futures yield `Err(Elapsed)` which the
                // existing `unwrap_or_default()` arms already coalesce
                // into empty lists — the UI shows "no data" for the
                // stuck endpoint and the rest of the console works.
                const FETCH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(8);

                let groups_fut =
                    tokio::time::timeout(FETCH_TIMEOUT, client_cloned.list_ha_groups());
                let resources_fut =
                    tokio::time::timeout(FETCH_TIMEOUT, client_cloned.list_ha_resources());
                let manager_fut =
                    tokio::time::timeout(FETCH_TIMEOUT, client_cloned.ha_manager_status());
                let cluster_fut =
                    tokio::time::timeout(FETCH_TIMEOUT, client_cloned.cluster_status());
                // (replication-jobs fetch removed — pre-cleanup we
                // pulled `list_replication_jobs` here too, but no
                // view rendered it. The CLI `proxxx replication
                // jobs` reads it directly via the gateway, bypassing
                // AppState — that path is unaffected.)
                // Per-node replication status: fan out across online nodes
                // and concatenate. Each per-node call gets the same
                // budget; one fenced node cannot stall the whole sweep.
                let mut status_set = tokio::task::JoinSet::new();
                for n in nodes_snapshot {
                    let c = Arc::clone(&client_cloned);
                    status_set.spawn(async move {
                        tokio::time::timeout(FETCH_TIMEOUT, c.list_replication_status(&n)).await
                    });
                }
                let (g, r, m, cl) =
                    tokio::join!(groups_fut, resources_fut, manager_fut, cluster_fut);
                // `timeout` returns Result<inner, Elapsed>. The inner is
                // itself anyhow::Result<T>. Coalesce timeout + transport
                // failure into "empty list" so a single fenced node
                // can't blank the whole console.
                macro_rules! flatten_or_default {
                    ($outer:expr, $label:literal) => {
                        match $outer {
                            Ok(Ok(v)) => v,
                            Ok(Err(e)) => {
                                warn!("HA fetch error ({}): {e:#}", $label);
                                Default::default()
                            }
                            Err(_) => {
                                warn!("HA fetch timed out ({}) after {FETCH_TIMEOUT:?}", $label);
                                Default::default()
                            }
                        }
                    };
                }
                let mut all_status = Vec::new();
                while let Some(res) = status_set.join_next().await {
                    if let Ok(Ok(Ok(list))) = res {
                        all_status.extend(list);
                    }
                }
                let payload = DataMsg::HaData {
                    groups: flatten_or_default!(g, "ha_groups"),
                    resources: flatten_or_default!(r, "ha_resources"),
                    manager: flatten_or_default!(m, "ha_manager"),
                    cluster: flatten_or_default!(cl, "cluster_status"),
                    repl_status: all_status,
                };
                let _ = tx_cloned.send(payload).await;
            });
        }
        SideEffect::FetchSnapshotTree { vmid } => {
            // Feature #7: fetch snapshots in a worker, hand back via DataMsg.
            // We deliberately read node + type from the live state at
            // fetch time — if the guest got migrated mid-flight we'd
            // rather see the stale node fail loudly than spoof success.
            if let (Some(node), Some(gt)) = (get_node(vmid), get_type(vmid)) {
                let client_cloned = Arc::clone(client);
                let tx_cloned = tx.clone();
                crate::util::spawn_traced::spawn_traced("fetch_snapshot_tree", async move {
                    match client_cloned.list_snapshots(&node, vmid, gt).await {
                        Ok(snaps) => {
                            let _ = tx_cloned
                                .send(DataMsg::SnapshotsLoaded { vmid, snaps })
                                .await;
                        }
                        Err(e) => {
                            error!("Failed to fetch snapshots for {vmid}: {e}");
                            let _ = tx_cloned
                                .send(DataMsg::Error(format!("snapshots {vmid}: {e}")))
                                .await;
                            // Surface an empty list so loading flag clears.
                            let _ = tx_cloned
                                .send(DataMsg::SnapshotsLoaded {
                                    vmid,
                                    snaps: Vec::new(),
                                })
                                .await;
                        }
                    }
                });
            }
        }
        SideEffect::ConfigGrep { query } => {
            let client_cloned = Arc::clone(client);
            let tx_cloned = tx.clone();
            let guests = state.guests.clone();
            let query_lower = query.to_lowercase();

            crate::util::spawn_traced::spawn_traced("config_grep", async move {
                let mut matches = Vec::new();
                for guest in guests {
                    if let Ok(config) = client_cloned
                        .get_guest_config(&guest.node, guest.vmid, &guest.guest_type)
                        .await
                    {
                        for (k, v) in config {
                            if k.to_lowercase().contains(&query_lower)
                                || v.to_lowercase().contains(&query_lower)
                            {
                                matches.push(crate::app::GrepMatch {
                                    vmid: guest.vmid,
                                    name: guest.name.clone(),
                                    key: k,
                                    value: v,
                                });
                            }
                        }
                    }
                }
                let _ = tx_cloned
                    .send(DataMsg::ConfigGrepResults { query, matches })
                    .await;
            });
        }
    }
}

/// Fallback demo mode when no Proxmox connection is available
async fn run_demo() -> Result<Option<String>> {
    // — same TerminalGuard treatment as `run()`.
    let mut term_guard = TerminalGuard::install()?;
    let terminal = term_guard.terminal_mut();
    terminal.clear()?;

    let mut state = AppState::new();
    load_demo_data(&mut state);

    let mut events = event::spawn_event_loop(Duration::from_millis(200));

    // Demo mode has no live SSH — pass an inert handler.
    let demo_handler = ssh_handler::SshSessionHandler::new(crate::config::ProfileConfig {
        url: String::new(),
        user: String::new(),
        auth: "token".into(),
        token_id: None,
        token_secret: None,
        token_secret_file: None,
        password: None,
        verify_tls: false,
        tls_pin_mode: None,
        read_only: false,
        rate_limit: None,
        policies: None,
        telegram: None,
        ssh: None,
        pbs: None,
        alerts: None,
        mcp_token: None,
        reconcile: None,
        profile_name: None,
    });

    loop {
        terminal.draw(|f| draw(f, &state, &demo_handler))?;
        if let Some(evt) = events.recv().await {
            match evt {
                event::AppEvent::Key(key) => {
                    if let Some(action) = event::map_key(key, &state) {
                        if matches!(app::update(&mut state, action), Some(SideEffect::Quit)) {
                            break;
                        }
                    }
                }
                event::AppEvent::Tick => {
                    let _ = app::update(&mut state, Action::Tick);
                }
                event::AppEvent::Resize(_, _) => {}
            }
        }
    }

    term_guard.restore()?;
    Ok(None)
}

/// Minimum frame dimensions — below this we refuse to dispatch to any
/// view and instead render a single "terminal too small" notice.
///
/// SPOF 3.1 (Category 3 audit): a sub-minimum terminal causes views to
/// hand zero/near-zero rects to widgets and slice indices, which can
/// underflow / panic deep inside the render path. Gating here gives us
/// a single mathematical proof site instead of N per-view branches.
const MIN_FRAME_WIDTH: u16 = 40;
const MIN_FRAME_HEIGHT: u16 = 8;

/// Top-level render dispatcher — routes to the correct view
#[allow(clippy::too_many_lines)] // audit #272: wide, flat dispatch — see Cargo.toml
fn draw(f: &mut Frame, state: &AppState, ssh: &ssh_handler::SshSessionHandler) {
    let area = f.area();

    // SPOF 3.1 — refuse to render below a sane minimum. Anything finer
    // would either crash on slice indexing in views or produce garbage.
    if area.width < MIN_FRAME_WIDTH || area.height < MIN_FRAME_HEIGHT {
        use ratatui::widgets::Paragraph;
        let msg = format!(
            " Terminal too small ({}×{}). Need at least {}×{}. ",
            area.width, area.height, MIN_FRAME_WIDTH, MIN_FRAME_HEIGHT
        );
        let p = Paragraph::new(msg)
            .style(
                ratatui::style::Style::default()
                    .fg(theme::Theme::DANGER)
                    .add_modifier(ratatui::style::Modifier::BOLD),
            )
            .alignment(ratatui::layout::Alignment::Center);
        f.render_widget(p, area);
        return;
    }

    // Reserve the bottom row for the contextual keybindings footer.
    // The input-bar overlay (Command / InputTag / InputBroadcast) and
    // the help/confirm modals render on TOP of this layout, so they
    // naturally hide the footer when active without explicit gating.
    use ratatui::layout::{Constraint, Layout};
    let [view_area, footer_area] =
        Layout::vertical([Constraint::Min(1), Constraint::Length(1)]).areas(area);

    match state.current_view() {
        View::Dashboard => views::dashboard::draw(f, view_area, state),
        View::NodeList => views::nodes::draw(f, view_area, state),
        View::GuestList | View::GuestDetail { .. } => views::guests::draw(f, view_area, state),
        View::StorageList => views::storage::draw(f, view_area, state),
        View::TaskLog { upid } => views::tasks::draw(f, view_area, state, upid),
        View::ApprovalQueue => views::approval::draw(f, view_area, state),
        View::OperationQueue => views::queue::draw(f, view_area, state),
        View::GuestCompare { guests } => views::compare::draw(f, view_area, state, guests),
        View::Heatmap => views::heatmap::draw(f, view_area, state),
        View::BackupBoard => views::backup::draw(f, view_area, state),
        View::AuditTimeline => views::timeline::draw(f, view_area, state),
        View::ConfigGrep => views::grep::draw(f, view_area, state),
        View::SnapshotTree { vmid } => {
            views::snaptree::draw(f, view_area, state, *vmid);
        }
        View::IsoLibrary => views::iso_library::draw(f, view_area, state),
        View::HaConsole => views::ha_console::draw(f, view_area, state),
        View::Hardware { node } => views::hardware::draw(f, view_area, state, node),
        View::GuestSshSession { vmid } => {
            let parser = ssh.parser();
            let host = ssh.active_host();
            let user = ssh.active_user();
            let finished = ssh.is_finished();
            views::ssh_session::draw(
                f,
                view_area,
                &views::ssh_session::SessionFrameInput {
                    vmid: *vmid,
                    host: host.as_deref(),
                    user: user.as_deref(),
                    parser: parser.as_ref(),
                    finished,
                },
            );
        }
    }

    // Footer last, so it draws under any modal overlays the block
    // below adds for Confirm / Help / Search / InputBar.
    widgets::status_footer::draw_status_footer(f, footer_area, state);

    if let app::AppMode::Confirm { description, .. } = &state.mode {
        widgets::modal::draw_confirm_modal(f, area, description);
    } else if matches!(&state.mode, app::AppMode::Help) {
        widgets::modal::draw_help_overlay(f, area);
    } else if matches!(&state.mode, app::AppMode::Search) {
        views::search::draw(f, area, state);
    } else if let app::AppMode::Command
    | app::AppMode::InputTag
    | app::AppMode::InputBroadcast
    | app::AppMode::SshPassphrase { .. } = &state.mode
    {
        widgets::input_bar::draw_input_bar(f, area, &state.mode, &state.command_input);
    } else if let app::AppMode::ProfilePicker { profiles, selected } = &state.mode {
        widgets::modal::draw_profile_picker(f, area, profiles, *selected);
    }

    // ── Global Status Overlays ───────────────────────────
    draw_status_overlays(f, area, state);
}

/// The error banner and the QUORUM LOST / STALE DATA badges, over the
/// top rows of the view.
///
/// The error is drawn across the full width and wraps onto up to
/// [`MAX_ERROR_ROWS`] rows, keeping its own line breaks: a one-row
/// banner cut every message longer than the terminal (the SSH hint
/// that names the `[ssh]` table never showed its example), and a short
/// one landed on top of whatever title sat on row 0. The badges stay
/// right-aligned on the row below the error, or on row 0 without one.
fn draw_status_overlays(
    f: &mut ratatui::Frame,
    area: ratatui::layout::Rect,
    state: &app::AppState,
) {
    use ratatui::layout::Rect;
    use ratatui::style::{Color, Modifier, Style};
    use ratatui::text::{Line, Span, Text};
    use ratatui::widgets::{Clear, Paragraph, Wrap};

    let mut top = 0u16;
    if let Some(err) = &state.error {
        let style = Style::default()
            .bg(theme::Theme::DANGER)
            .fg(Color::White)
            .add_modifier(Modifier::BOLD);
        let rows = error_banner_rows(err, area.width);
        let banner = Rect {
            x: area.x,
            y: area.y,
            width: area.width,
            height: rows.min(area.height),
        };
        let text = Text::from(
            err.lines()
                .map(|l| Line::from(format!(" {l}")))
                .collect::<Vec<_>>(),
        );
        f.render_widget(Clear, banner);
        f.render_widget(
            Paragraph::new(text).style(style).wrap(Wrap { trim: false }),
            banner,
        );
        top = banner.height;
    }

    let mut badges = Vec::new();
    // Render the QUORUM LOST banner whenever the most recent
    // /cluster/status fetch reported quorate=false. Highest visual
    // priority (red, bold) because every other rendered field could be
    // silently stale at this point.
    if state.cluster_quorate == Some(false) {
        badges.push(Span::styled(
            " QUORUM LOST — STALE DATA ".to_string(),
            Style::default()
                .bg(theme::Theme::DANGER)
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        ));
    }
    if let Some(last) = state.last_sync {
        let age = std::time::Instant::now().duration_since(last).as_secs();
        if age > 10 {
            badges.push(Span::styled(
                format!(" STALE DATA ({age}s) "),
                Style::default()
                    .bg(theme::Theme::WARNING)
                    .fg(Color::Black)
                    .add_modifier(Modifier::BOLD),
            ));
        }
    }
    if !badges.is_empty() && top < area.height {
        let row = Rect {
            x: area.x,
            y: area.y + top,
            width: area.width,
            height: 1,
        };
        f.render_widget(
            Paragraph::new(Line::from(badges)).alignment(ratatui::layout::Alignment::Right),
            row,
        );
    }
}

/// Rows the error banner takes at `width`: each of the message's own
/// lines, plus its leading space, wrapped; at most [`MAX_ERROR_ROWS`].
fn error_banner_rows(err: &str, width: u16) -> u16 {
    let width = usize::from(width.max(1));
    let rows: usize = err
        .lines()
        .map(|l| (l.chars().count() + 1).div_ceil(width).max(1))
        .sum();
    u16::try_from(rows.clamp(1, usize::from(MAX_ERROR_ROWS))).unwrap_or(MAX_ERROR_ROWS)
}

/// The error banner's height cap, so a long message cannot hide the view.
const MAX_ERROR_ROWS: u16 = 4;

/// Demo data fallback for offline development
fn load_demo_data(state: &mut AppState) {
    use crate::api::types::{Guest, GuestStatus, GuestType, Node, NodeStatus};
    state.is_loading = false;
    state.nodes = vec![Node {
        node: "demo-node".into(),
        status: NodeStatus::Online,
        cpu: 2.4,
        maxcpu: 8,
        mem: 12_884_901_888,
        maxmem: 34_359_738_368,
        disk: 107_374_182_400,
        maxdisk: 536_870_912_000,
        uptime: 389520,
    }];
    state.guests = vec![Guest {
        vmid: 100,
        name: "demo-vm".into(),
        status: GuestStatus::Running,
        guest_type: GuestType::Qemu,
        node: "demo-node".into(),
        cpu: 0.45,
        cpus: 2,
        mem: 2_147_483_648,
        maxmem: 4_294_967_296,
        disk: 10_737_418_240,
        maxdisk: 34_359_738_368,
        uptime: 389520,
        tags: "demo".into(),
        lock: String::new(),
        hastate: String::new(),
        template: false,
        netin: 0,
        netout: 0,
    }];
}

#[cfg(test)]
mod cache_save_tests {
    use super::*;

    /// #378: the state cache seeds the next start, so a cycle in which a
    /// node failed is not saved.
    #[test]
    fn only_a_complete_cycle_is_saved() {
        let mut state = AppState::new();
        assert!(cycle_is_complete(&state, false));
        assert!(!cycle_is_complete(&state, true), "storage of a node failed");
        state.guests_stale_nodes.insert("pve2".into());
        assert!(!cycle_is_complete(&state, false), "guests of a node failed");
    }
}

#[cfg(test)]
mod refresh_cost_tests {
    use super::{fetch_all, DataMsg};
    use std::sync::Arc;
    use wiremock::matchers::{method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    async fn client(server: &MockServer) -> Arc<crate::api::PxClient> {
        let cfg = crate::config::ProfileConfig {
            url: server.uri(),
            user: "root@pam".into(),
            auth: "token".into(),
            token_id: Some("test".into()),
            token_secret: None,
            token_secret_file: None,
            password: None,
            verify_tls: false,
            tls_pin_mode: None,
            read_only: false,
            rate_limit: Some(100),
            policies: None,
            telegram: None,
            ssh: None,
            pbs: None,
            alerts: None,
            mcp_token: None,
            reconcile: None,
            profile_name: None,
        };
        Arc::new(
            crate::api::PxClient::new(cfg, Some("fake-secret"))
                .await
                .expect("client builds"),
        )
    }

    fn data(v: &serde_json::Value) -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_json(serde_json::json!({ "data": v }))
    }

    /// Two online nodes and one offline. `expect` counts are the assertion.
    async fn cluster(server: &MockServer, resources_ok: bool, per_node_guests: u64) {
        Mock::given(method("GET"))
            .and(path("/api2/json/nodes"))
            .respond_with(data(&serde_json::json!([
                {"node": "pve1", "status": "online"},
                {"node": "pve2", "status": "online"},
                {"node": "pve3", "status": "offline"}
            ])))
            .mount(server)
            .await;
        let resources = Mock::given(method("GET"))
            .and(path("/api2/json/cluster/resources"))
            .and(query_param("type", "vm"));
        if resources_ok {
            resources
                .respond_with(data(&serde_json::json!([
                    {"id": "qemu/100", "type": "qemu", "node": "pve1", "vmid": 100, "status": "running", "maxcpu": 2},
                    {"id": "lxc/200", "type": "lxc", "node": "pve2", "vmid": 200, "status": "stopped"},
                    {"id": "qemu/300", "type": "qemu", "node": "pve3", "vmid": 300, "status": "unknown"}
                ])))
                .expect(1)
                .mount(server)
                .await;
        } else {
            resources
                .respond_with(ResponseTemplate::new(501))
                .expect(1)
                .mount(server)
                .await;
        }
        for n in ["pve1", "pve2"] {
            Mock::given(method("GET"))
                .and(path(format!("/api2/json/nodes/{n}/storage")))
                .respond_with(data(&serde_json::json!([
                    {"storage": "local", "type": "dir", "total": 10, "used": 4, "avail": 5, "active": 1, "content": "iso"}
                ])))
                .expect(1)
                .mount(server)
                .await;
            for kind in ["qemu", "lxc"] {
                Mock::given(method("GET"))
                    .and(path(format!("/api2/json/nodes/{n}/{kind}")))
                    .respond_with(data(&serde_json::json!([])))
                    .expect(per_node_guests)
                    .mount(server)
                    .await;
            }
        }
        // The offline node is never asked.
        for p in ["storage", "qemu", "lxc"] {
            Mock::given(method("GET"))
                .and(path(format!("/api2/json/nodes/pve3/{p}")))
                .respond_with(ResponseTemplate::new(595))
                .expect(0)
                .mount(server)
                .await;
        }
        for p in ["/api2/json/cluster/tasks", "/api2/json/cluster/status"] {
            Mock::given(method("GET"))
                .and(path(p))
                .respond_with(data(&serde_json::json!([])))
                .mount(server)
                .await;
        }
    }

    async fn run(server: &MockServer) -> (Vec<crate::api::types::Guest>, Vec<String>, bool, usize) {
        let (tx, mut rx) = tokio::sync::mpsc::channel(32);
        fetch_all(&client(server).await, &tx).await;
        drop(tx);
        let (mut guests, mut failed, mut partial, mut pools) = (Vec::new(), Vec::new(), false, 0);
        while let Some(msg) = rx.recv().await {
            match msg {
                DataMsg::Guests {
                    guests: g,
                    failed_nodes,
                } => {
                    guests = g;
                    failed = failed_nodes;
                }
                DataMsg::Storage {
                    storage,
                    partial: p,
                } => {
                    pools = storage.len();
                    partial = p;
                }
                _ => {}
            }
        }
        (guests, failed, partial, pools)
    }

    /// #493: one `/cluster/resources` call for the guests, storage from the
    /// online nodes only, no per-node guest lists, nothing sent to the
    /// offline node.
    #[tokio::test]
    async fn a_refresh_reads_guests_once_and_skips_offline_nodes() {
        let server = MockServer::start().await;
        cluster(&server, true, 0).await;
        let (guests, failed, partial, pools) = run(&server).await;
        let mut vmids: Vec<u32> = guests.iter().map(|g| g.vmid).collect();
        vmids.sort_unstable();
        assert_eq!(vmids, vec![100, 200, 300]);
        assert_eq!(failed, vec!["pve3".to_string()]);
        assert!(partial, "pve3's storage is missing from this cycle");
        assert_eq!(pools, 2);
        server.verify().await;
    }

    /// #294: the per-refresh fan-out never has more than
    /// `MAX_INFLIGHT_NODES` (16) storage requests in flight, on a
    /// multi-threaded runtime. 33 nodes whose storage answers after 300 ms
    /// need three waves at a ceiling of 16 (at least 900 ms); a ceiling of
    /// 17 would need two, no ceiling one. The semaphore guarantees the
    /// lower bound, so the check cannot flake on a slow machine.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_refresh_fan_out_keeps_its_ceiling_on_a_multi_threaded_runtime() {
        const NODES: usize = 33;
        const DELAY: std::time::Duration = std::time::Duration::from_millis(300);
        let server = MockServer::start().await;
        let nodes: Vec<serde_json::Value> = (0..NODES)
            .map(|i| serde_json::json!({"node": format!("n{i}"), "status": "online"}))
            .collect();
        Mock::given(method("GET"))
            .and(path("/api2/json/nodes"))
            .respond_with(data(&serde_json::Value::Array(nodes)))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api2/json/cluster/resources"))
            .respond_with(data(&serde_json::json!([])))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(wiremock::matchers::path_regex(
                r"^/api2/json/nodes/n\d+/storage$",
            ))
            .respond_with(data(&serde_json::json!([])).set_delay(DELAY))
            .expect(NODES as u64)
            .mount(&server)
            .await;
        for p in ["/api2/json/cluster/tasks", "/api2/json/cluster/status"] {
            Mock::given(method("GET"))
                .and(path(p))
                .respond_with(data(&serde_json::json!([])))
                .mount(&server)
                .await;
        }
        let client = client(&server).await;
        let (tx, mut rx) = tokio::sync::mpsc::channel(64);
        let started = std::time::Instant::now();
        fetch_all(&client, &tx).await;
        let elapsed = started.elapsed();
        drop(tx);
        while rx.recv().await.is_some() {}
        assert!(
            elapsed >= DELAY * 3,
            "33 storage requests finished in {elapsed:?}: more than 16 were in flight at once"
        );
        server.verify().await;
    }

    /// Without `/cluster/resources` the online nodes are walked as before.
    #[tokio::test]
    async fn without_cluster_resources_the_online_nodes_are_walked() {
        let server = MockServer::start().await;
        cluster(&server, false, 1).await;
        let (guests, failed, _, pools) = run(&server).await;
        assert!(guests.is_empty());
        assert_eq!(failed, vec!["pve3".to_string()]);
        assert_eq!(pools, 2);
        server.verify().await;
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod status_overlay_tests {
    use super::*;
    use ratatui::{backend::TestBackend, Terminal};

    fn screen(state: &app::AppState, w: u16, h: u16) -> Vec<String> {
        let mut terminal = Terminal::new(TestBackend::new(w, h)).expect("terminal");
        terminal
            .draw(|f| draw_status_overlays(f, f.area(), state))
            .expect("draw");
        let buf = terminal.backend().buffer().clone();
        (0..h)
            .map(|y| (0..w).map(|x| buf[(x, y)].symbol()).collect::<String>())
            .collect()
    }

    /// A message longer than the terminal wraps onto the next rows and
    /// keeps its own line breaks, instead of being cut at the edge.
    #[test]
    fn a_long_error_wraps_and_keeps_its_line_breaks() {
        let mut state = app::AppState::new();
        state.error = Some(
            "SSH to 7777 failed: no SSH target for guest 7777: the profile has no [ssh] table.\n\
             [ssh]\nuser = \"root\""
                .to_string(),
        );
        let rows = screen(&state, 60, 10);
        let text = rows[..4].join("");
        for word in ["7777:", "profile", "table.", "[ssh]", "user", "\"root\""] {
            assert!(
                text.contains(word),
                "{word:?} missing from the banner: {rows:#?}"
            );
        }
        assert!(
            rows[3].trim_start().starts_with("user = \"root\""),
            "{rows:#?}"
        );
        assert!(
            rows[4].trim().is_empty(),
            "the banner stops after its rows: {rows:#?}"
        );
    }

    #[test]
    fn the_banner_is_capped_at_four_rows() {
        assert_eq!(error_banner_rows("short", 80), 1);
        assert_eq!(error_banner_rows(&"x".repeat(1000), 80), MAX_ERROR_ROWS);
        assert_eq!(error_banner_rows("a\nb\nc", 80), 3);
    }
}
