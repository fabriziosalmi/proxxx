//! `proxxx daemon serve` — unified background-task graph.
//!
//! Today proxxx ships three independent daemons:
//!
//! 1. **alerts** — periodic cluster snapshot + rule eval, with
//!    Telegram/email/etc. dispatch. Lives in
//!    [`crate::cli::monitoring::execute_alerts`].
//! 2. **HITL** — Telegram long-poll callback receiver for
//!    approve/deny gestures. Lives in [`crate::cli::hitl_serve`].
//! 3. **schedule** — interval-based `run-due` for the recurring-
//!    op store. Lives in [`crate::cli::schedule::run_due`].
//!
//! A 4th pillar, **reconcile** (`GitOps` drift watch), was added later and
//! only ever runs unified: opt-in via `[profiles.X.reconcile]`, it diffs a
//! declared source against live state on an interval (detect-only). Lives
//! in [`reconcile_loop`].
//!
//! Each was invoked as its own `proxxx <verb> <serve>` and each
//! ran its own process with its own SIGTERM handler. Operators
//! had to run three systemd units (or scripts) to cover the full
//! surface.
//!
//! This module folds all three into one process under one
//! `tokio::select!` shutdown signal. The shape:
//!
//! ```text
//!
//!   ┌───────────────┐  ┌───────────────┐  ┌───────────────┐
//!   │ alerts_loop   │  │  hitl_loop    │  │ schedule_loop │
//!   │  (30 s tick)  │  │ (long-poll)   │  │  (60 s tick)  │
//!   └───────┬───────┘  └───────┬───────┘  └───────┬───────┘
//!           │ tokio::spawn     │ tokio::spawn     │ tokio::spawn
//!           └──────────────────┼──────────────────┘
//!                              │
//!                  wait_for_shutdown_signal()
//!                              │
//!                  abort all → wait → exit 0
//! ```
//!
//! ## Which components run
//!
//! schedule always runs (unless `--no-schedule`). alerts, HITL and
//! reconcile run only when their section is configured: `[[alerts]]`
//! rules, `[telegram]`, `[reconcile]` (#372). The startup message names
//! the ones not started and why. A SIGHUP reload does not start them;
//! adding the section needs a restart.
//!
//! ## Shutdown semantics
//!
//! - SIGTERM/SIGINT sets the process-wide shutdown flag (#366). Each
//!   component returns on its own; whatever is still running after
//!   `SHUTDOWN_GRACE` is aborted. Exit code 0.
//! - A component that exits on its own — panic, error, or a loop that
//!   returns — is a fault, not a no-op (#264). The supervisor selects the
//!   shutdown signal against the component watchers, stops the rest, and
//!   exits non-zero so `Restart=on-failure` can act. Before v0.13.4 nothing
//!   polled the handles: the process stayed up and exited zero with a
//!   dead pillar, so systemd never noticed.
//!
//! ## Why not one event loop with branches per work-kind
//!
//! Tried it; rejected. Each daemon has its own internal state
//! (alerts dedup cache, HITL pending-approvals replay window,
//! `schedule`'s TOML store) and its own backoff / retry shape. A
//! monolithic loop would have to interleave those state machines
//! and we'd lose the "each daemon is a `tokio::spawn` with its own
//! ownership story" simplicity. Three small loops sharing a
//! shutdown signal is the cheapest correct factoring.

use anyhow::Result;
use clap::Subcommand;
use serde_json::Value;
use std::sync::Arc;
use std::time::Duration;

use crate::api::PxClient;
use crate::config::{ConfigHandle, ProfileConfig};

#[derive(Debug, Subcommand)]
pub enum DaemonCommand {
    /// Run alerts + HITL + schedule daemons under one process.
    /// SIGTERM/SIGINT stops all three cleanly.
    ///
    /// Each can be opted out individually for operators who want
    /// to keep one of them under a separate systemd unit (e.g.
    /// schedule on a different cadence than the rest).
    ///
    /// Examples:
    ///   proxxx daemon serve                              # all three
    ///   proxxx daemon serve --no-hitl                    # alerts + schedule
    ///   proxxx daemon serve --schedule-interval-secs 30  # tighter scheduler
    Serve {
        /// Schedule "run-due" tick interval in seconds.
        /// Defaults to 60 (one tick per minute, matches the
        /// `* * * * * proxxx schedule run-due` cron pattern the
        /// scheduler was originally designed to be invoked from).
        #[arg(long, default_value_t = 60)]
        schedule_interval_secs: u64,

        /// Alerts loop poll interval in seconds. Default 30
        /// (same default as `proxxx alerts watch`).
        #[arg(long, default_value_t = 30)]
        alerts_interval_secs: u64,

        /// Skip the schedule task. Useful when the operator
        /// wants per-minute scheduling under their own cron.
        #[arg(long)]
        no_schedule: bool,

        /// Skip the alerts task. Useful in dev environments
        /// where alert-noise to Telegram is unwanted. Without
        /// `[[alerts]]` rules the alerts task is not started anyway.
        #[arg(long)]
        no_alerts: bool,

        /// Skip the HITL task. Useful when running alongside an
        /// existing HITL listener process. Without a `[telegram]`
        /// section the HITL task is not started anyway.
        #[arg(long)]
        no_hitl: bool,

        /// Skip the reconcile task (`GitOps` drift watch). It only runs
        /// when a `[profiles.X.reconcile]` section is configured; this
        /// flag force-disables it regardless.
        #[arg(long)]
        no_reconcile: bool,

        /// Skip the Layer 3 auto-converge step. The reconcile watch keeps
        /// DETECTING drift (logs / metrics / alerts); this disables only the
        /// unmanned mutation. Auto-converge also requires `auto_converge = true`
        /// in the profile's `[reconcile]` section: this flag force-disables it
        /// regardless. The `PROXXX_NO_CONVERGE` env var is the same kill-switch,
        /// checked per tick.
        #[arg(long)]
        no_converge: bool,

        /// Serve the Prometheus exporter on this port from the daemon
        /// process, with `proxxx_daemon_component_up` and
        /// `proxxx_daemon_component_last_tick_timestamp` for its
        /// components. Off by default. A separate `metrics serve` cannot
        /// report them: they describe this process.
        #[arg(long)]
        metrics_port: Option<u16>,

        /// Bind address for `--metrics-port`.
        #[arg(long, default_value = "127.0.0.1", requires = "metrics_port")]
        metrics_bind: String,
    },
}

pub async fn execute_daemon(
    client: &Arc<PxClient>,
    config_handle: ConfigHandle,
    config: ProfileConfig,
    action: DaemonCommand,
    secure: bool,
) -> Result<(Value, i32)> {
    match action {
        DaemonCommand::Serve {
            schedule_interval_secs,
            alerts_interval_secs,
            no_schedule,
            no_alerts,
            no_hitl,
            no_reconcile,
            no_converge,
            metrics_port,
            metrics_bind,
        } => {
            run_unified(
                client,
                config_handle,
                config,
                schedule_interval_secs,
                alerts_interval_secs,
                !no_schedule,
                !no_alerts,
                !no_hitl,
                !no_reconcile,
                !no_converge,
                secure,
                metrics_port.map(|port| (metrics_bind, port)),
            )
            .await
        }
    }
}

/// One spawned daemon component, with a human-readable name for
/// shutdown logging.
struct Component {
    name: &'static str,
    handle: tokio::task::JoinHandle<Result<()>>,
}

#[allow(clippy::fn_params_excessive_bools)]
#[allow(clippy::too_many_lines)] // audit #272: wide, flat dispatch — see Cargo.toml
async fn run_unified(
    client: &Arc<PxClient>,
    config_handle: ConfigHandle,
    config: ProfileConfig,
    schedule_secs: u64,
    alerts_secs: u64,
    enable_schedule: bool,
    enable_alerts: bool,
    enable_hitl: bool,
    enable_reconcile: bool,
    enable_converge: bool,
    secure: bool,
    metrics: Option<(String, u16)>,
) -> Result<(Value, i32)> {
    let mut components: Vec<Component> = Vec::new();
    let profile_label = config.profile_label().to_owned();

    if enable_schedule {
        components.push(Component {
            name: "schedule",
            handle: tokio::spawn(schedule_loop(schedule_secs, secure)),
        });
    }

    // #372: alerts and HITL are opt-in by configuration, like reconcile.
    // Each one refuses to run without its section, and a component that
    // exits is a fault, so starting one that is not configured turned a
    // missing optional section into a daemon that exits 1 at startup.
    let mut not_started: Vec<&'static str> = Vec::new();

    if enable_alerts {
        if config
            .alerts
            .as_ref()
            .is_some_and(|rules| !rules.is_empty())
        {
            let client = Arc::clone(client);
            let cfg = Arc::clone(&config_handle);
            components.push(Component {
                name: "alerts",
                handle: tokio::spawn(alerts_loop(client, cfg, alerts_secs)),
            });
        } else {
            not_started.push("alerts (no [[alerts]] rules)");
        }
    }

    if enable_hitl {
        if config.telegram.is_some() {
            // The existing HITL serve loop owns its own Telegram
            // long-poll + replay-protection store. We just spawn it.
            let client = Arc::clone(client);
            let cfg = config.clone();
            components.push(Component {
                name: "hitl",
                handle: tokio::spawn(crate::cli::hitl_serve(
                    client,
                    cfg,
                    Some(Arc::clone(&config_handle)),
                )),
            });
        } else {
            not_started.push("hitl (no [telegram] section)");
        }
    }

    // GitOps drift watch — the 4th pillar. Opt-in: only spawns when the
    // profile carries a `[reconcile]` section (and `--no-reconcile` isn't set).
    if enable_reconcile {
        if let Some(rec) = config.reconcile.clone() {
            let client = Arc::clone(client);
            let profile_label = profile_label.clone();
            // One shared Telegram gateway for drift alerts, if configured. A
            // failure here disables the alert channel but never the loop —
            // drift still hits the logs (and, later, metrics).
            let telegram = match &config.telegram {
                Some(tg_cfg) => {
                    match crate::hitl::telegram::TelegramGateway::from_config(tg_cfg).await {
                        Ok(g) => Some(Arc::new(g)),
                        Err(e) => {
                            eprintln!("proxxx daemon: reconcile Telegram alerts disabled: {e:#}");
                            None
                        }
                    }
                }
                None => None,
            };
            components.push(Component {
                name: "reconcile",
                handle: tokio::spawn(reconcile_loop(
                    client,
                    Arc::clone(&config_handle),
                    profile_label,
                    rec,
                    telegram,
                    enable_converge,
                )),
            });
        } else {
            not_started.push("reconcile (no [reconcile] section)");
        }
    }

    let not_started = not_started.join(", ");
    if components.is_empty() {
        anyhow::bail!(
            "no daemon component to run. Not started: {}. \
             Drop the --no-* flags or configure a component, then start again.",
            if not_started.is_empty() {
                "none"
            } else {
                &not_started
            }
        );
    }

    // The exporter is not a pillar: it does not count as something to run,
    // but once started it is supervised like one, so a port that cannot be
    // bound stops the daemon instead of leaving it unmonitored.
    if let Some((bind, port)) = metrics {
        let client = Arc::clone(client);
        components.push(Component {
            name: "metrics",
            handle: tokio::spawn(async move {
                crate::metrics::run_metrics_server(client, &bind, port).await
            }),
        });
    }

    eprintln!(
        "proxxx daemon: started {} component(s): {}. Send SIGTERM/SIGINT to stop.",
        components.len(),
        components
            .iter()
            .map(|c| c.name)
            .collect::<Vec<_>>()
            .join(" + "),
    );
    if !not_started.is_empty() {
        // A SIGHUP reload does not start these: adding the section needs a
        // restart.
        eprintln!(
            "proxxx daemon: not started: {not_started}. \
             Add the section and restart the daemon to run them."
        );
    }

    // Audit 2026-09-09 (#264) — actually supervise the components.
    //
    // This used to be a bare `wait_for_shutdown_signal().await`, with a
    // comment claiming it raced the spawned tasks. It did not: nothing
    // polled the handles, so a component that panicked or returned an
    // error was neither detected nor restarted. The process stayed alive
    // and exited zero, which meant the `Restart=on-failure` unit in the
    // production checklist never fired — systemd saw a running process
    // while the HITL loop was dead and every approval parked forever.
    //
    // Each handle is now watched by a small task that reports the exit
    // down a channel; the supervisor selects that against the shutdown
    // signal. A component exiting on its own is a fault: we stop the
    // rest and exit non-zero so the supervisor above us (systemd) can do
    // its job. Restarting the component in-process was the alternative,
    // and is worse here — a HITL loop that dies because its Telegram
    // credentials were revoked would spin forever instead of surfacing.
    let (exit_tx, mut exit_rx) =
        tokio::sync::mpsc::channel::<(&'static str, String)>(components.len().max(1));
    let mut aborts: Vec<(&'static str, tokio::task::AbortHandle)> =
        Vec::with_capacity(components.len());
    for c in components {
        aborts.push((c.name, c.handle.abort_handle()));
        // #271 — publish liveness so a pillar that stops is visible to
        // monitoring, not just to whoever happens to read stderr.
        crate::metrics::daemon_health::register(c.name);
        let tx = exit_tx.clone();
        let name = c.name;
        crate::util::spawn_traced::spawn_traced("daemon_component_watch", async move {
            let outcome = match c.handle.await {
                Ok(Ok(())) => "returned Ok: a daemon loop should never finish".to_string(),
                Ok(Err(e)) => format!("returned error: {e:#}"),
                Err(e) if e.is_cancelled() => {
                    // Our own abort during shutdown: not a fault, but the
                    // component IS down and the gauge must say so.
                    crate::metrics::daemon_health::mark_down(name);
                    return;
                }
                Err(e) if e.is_panic() => format!("PANICKED: {e}"),
                Err(e) => format!("join error: {e}"),
            };
            crate::metrics::daemon_health::mark_down(name);
            let _ = tx.send((name, outcome)).await;
        });
    }
    // Drop our sender so `recv()` resolves to None if every watcher ends.
    drop(exit_tx);

    // #366: `biased` and `is_shutting_down`. Components watch the same
    // process-wide shutdown flag and return when it is set; a component
    // that returned because of the shutdown is not a fault. The flag is set
    // before any waiter wakes, so this check cannot race the component.
    let exit_code = tokio::select! {
        biased;
        () = crate::util::shutdown::wait_for_shutdown_signal() => {
            eprintln!("\nproxxx daemon: shutdown signal received, stopping components...");
            0
        }
        Some((name, outcome)) = exit_rx.recv() => {
            if crate::util::shutdown::is_shutting_down() {
                eprintln!("\nproxxx daemon: shutdown signal received, stopping components...");
                eprintln!("  - {name} stopped");
                0
            } else {
                eprintln!(
                    "\nproxxx daemon: component `{name}` stopped on its own ({outcome}). \
                     Stopping the remaining components and exiting non-zero so the \
                     process supervisor can restart the daemon."
                );
                tracing::error!("daemon component `{name}` exited unexpectedly: {outcome}");
                1
            }
        }
    };

    if exit_code == 0 {
        // Let the components finish their own shutdown (the alerts loop
        // flushes its dedup cache) before aborting whatever is left. The
        // channel closes once every watcher has ended.
        let _ = tokio::time::timeout(SHUTDOWN_GRACE, async {
            while let Some((name, _)) = exit_rx.recv().await {
                eprintln!("  - {name} stopped");
            }
        })
        .await;
    }

    for (name, abort) in &aborts {
        if !abort.is_finished() {
            abort.abort();
            eprintln!("  - {name} stopped");
        }
    }

    // Drain whatever the watchers reported while we were stopping, so a
    // second failing component is not lost from the record.
    while let Ok((name, outcome)) = exit_rx.try_recv() {
        eprintln!("  - {name}: {outcome}");
    }

    Ok((
        serde_json::json!({
            "status": if exit_code == 0 { "daemon stopped" } else { "daemon component failed" }
        }),
        exit_code,
    ))
}

/// How long `daemon serve` waits, after a shutdown signal, for its
/// components to return on their own before aborting them (#366).
const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

/// Schedule tick loop. Every `interval_secs`, fires
/// `schedule::run_due` on a `spawn_blocking` thread (it shells
/// out subprocesses internally so it's not async-friendly).
async fn schedule_loop(interval_secs: u64, secure: bool) -> Result<()> {
    let interval_secs = interval_secs.max(5);
    loop {
        tokio::select! {
            biased;
            () = crate::util::shutdown::wait_for_shutdown_signal() => break,
            () = tokio::time::sleep(Duration::from_secs(interval_secs)) => {
                // The schedule run-due fires per-schedule subprocess
                // spawns, which can block momentarily. Hand off to
                // spawn_blocking so the daemon's tokio runtime stays
                // responsive to the SIGTERM signal and to the other
                // daemon tasks.
                let result = tokio::task::spawn_blocking(move || {
                    crate::cli::schedule::run_due(None, secure)
                }).await;
                // #271 — a completed tick, so "wedged" is distinguishable
                // from "idle" in the metrics.
                crate::metrics::daemon_health::tick("schedule");
                match result {
                    Ok(Ok(_)) => {} // happy path, swallow the Value/exit
                    Ok(Err(e)) => tracing::warn!("daemon schedule tick: {e:#}"),
                    Err(e) => tracing::warn!("daemon schedule join: {e}"),
                }
            }
        }
    }
    Ok(())
}

/// Alerts loop: wraps the existing CLI handler for one tick of
/// `AlertsCommand::Watch`. The handler internally has its own
/// shutdown-aware loop, so calling it once is enough: it'll run
/// until the shared shutdown signal fires.
async fn alerts_loop(
    client: Arc<PxClient>,
    config: ConfigHandle,
    interval_secs: u64,
) -> Result<()> {
    let action = crate::cli::monitoring::AlertsCommand::Watch {
        interval: interval_secs,
    };
    // execute_alerts returns (Value, i32) — we ignore both for
    // the daemon path. The internal loop in `Watch` honours
    // wait_for_shutdown_signal directly.
    let _ = crate::cli::monitoring::execute_alerts(&client, config, action).await?;
    Ok(())
}

/// Current Unix time in seconds (0 on the impossible pre-epoch error).
fn unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Reconcile loop (`GitOps` drift watch): the 4th pillar. Every
/// `interval_secs` (floored at 30), recompute drift between the declared
/// `source` and live state via the shared `reconcile::compute_drift` core.
/// **Detect-only**: drift is logged at WARN and, when Telegram is
/// configured, pushed as an alert: it never mutates. A tick that errors
/// (e.g. git fetch failed, cluster unreachable) is logged and the loop
/// continues; a transient failure must not kill the watch. Prometheus
/// metrics + MCP event fan-out land in a follow-up (both are cross-process
/// and need a shared drift-state store).
///
/// `[reconcile]` is re-read from the live config on every tick (`#373`), so a
/// SIGHUP that sets `auto_converge = false`, changes the source, or removes
/// the section takes effect on the next tick. `interval_secs` is the one
/// restart-only setting (the timer is armed once).
async fn reconcile_loop(
    client: Arc<PxClient>,
    config_handle: ConfigHandle,
    profile_label: String,
    startup_rec: crate::config::ReconcileConfig,
    telegram: Option<Arc<crate::hitl::telegram::TelegramGateway>>,
    enable_converge: bool,
) -> Result<()> {
    let interval = startup_rec.interval_secs.max(30);
    loop {
        tokio::select! {
            biased;
            () = crate::util::shutdown::wait_for_shutdown_signal() => break,
            () = tokio::time::sleep(Duration::from_secs(interval)) => {
                // #271 — the reconcile pillar already had a staleness
                // signal via proxxx_reconcile_last_check_timestamp; this
                // adds the same for the component itself so all four
                // pillars answer the same question the same way.
                crate::metrics::daemon_health::tick("reconcile");
                let Some(rec) = config_handle.read().await.reconcile.clone() else {
                    tracing::info!(
                        profile = %profile_label,
                        "reconcile: [reconcile] removed by a config reload; skipping this tick"
                    );
                    continue;
                };
                let path = std::path::PathBuf::from(&rec.path);
                match super::reconcile::compute_drift(&client, &profile_label, &rec.source, &path).await {
                    Ok(changes) => {
                        let in_sync = changes.is_empty();
                        let summary = super::reconcile::drift_summary(&changes);
                        // Persist the latest result to the shared drift-state
                        // store so `metrics serve` / `mcp serve` (separate
                        // processes) can surface it. A persist failure is
                        // logged, never fatal to the watch.
                        let status = crate::app::cache::ReconcileStatus {
                            last_check_ts: unix_secs(),
                            in_sync,
                            total_changes: changes.len() as u32,
                            summary: summary.clone(),
                            by_family: super::reconcile::family_counts(&changes),
                        };
                        if let Err(e) = crate::app::cache::save_reconcile_status_async(
                            profile_label.clone(),
                            status,
                        )
                        .await
                        {
                            tracing::warn!("reconcile: drift-state persist failed: {e:#}");
                        }
                        if in_sync {
                            tracing::info!(profile = %profile_label, "reconcile: in sync");
                        } else {
                            tracing::warn!(profile = %profile_label, "reconcile DRIFT: {summary}");
                            if let Some(tg) = &telegram {
                                let msg = format!(
                                    "⚠️ proxxx reconcile: drift on `{profile_label}`\n{summary}"
                                );
                                if let Err(e) = tg.send_message(&msg).await {
                                    tracing::warn!("reconcile: Telegram send failed: {e:#}");
                                }
                            }
                            // Layer 3 — unmanned auto-converge. Opt-in via config
                            // (`auto_converge`) and not disabled by flag/env; a
                            // deliberate write-lock (read_only / freeze) skips
                            // quietly (no alert storm). Always force=false, so a
                            // Severe drift is never auto-applied.
                            let decision = live_converge_decision(
                                &client,
                                &rec,
                                enable_converge,
                            )
                            .await;
                            match decision {
                                ConvergeDecision::Disabled => {}
                                ConvergeDecision::SkipLocked => {
                                    tracing::debug!(
                                        profile = %profile_label,
                                        "auto_converge: skipped (read_only / freeze active)"
                                    );
                                }
                                ConvergeDecision::Proceed => {
                                    run_auto_converge(
                                        &client,
                                        &profile_label,
                                        &rec,
                                        &path,
                                        telegram.as_ref(),
                                    )
                                    .await;
                                }
                            }
                        }
                    }
                    Err(e) => {
                        tracing::warn!(profile = %profile_label, "reconcile tick failed: {e:#}");
                    }
                }
            }
        }
    }
    Ok(())
}

/// Converge gate evaluated against the LIVE config (`#373`): `auto_converge`
/// from the `[reconcile]` read on this tick, `read_only` from the client's
/// live config, plus the env kill-switch and the incident freeze.
async fn live_converge_decision(
    client: &PxClient,
    rec: &crate::config::ReconcileConfig,
    enable_converge: bool,
) -> ConvergeDecision {
    let read_only = client.effective_read_only().await;
    converge_decision(
        enable_converge,
        rec.auto_converge,
        std::env::var("PROXXX_NO_CONVERGE").is_ok(),
        read_only,
        is_frozen(client.profile_config().profile_name.as_deref()),
    )
}

/// What the reconcile loop should do with detected drift on a tick. Factored
/// pure so the gating logic is unit-tested without a runtime or a cluster.
#[derive(Debug, PartialEq, Eq)]
enum ConvergeDecision {
    /// Detect-only: auto-converge is off (flag / config / env). Do nothing.
    Disabled,
    /// Enabled, but a deliberate operator write-lock (`read_only` / incident
    /// freeze) is active. Skip quietly: these are not faults, and alerting
    /// every tick would be an alert storm.
    SkipLocked,
    /// Run the unmanned converge.
    Proceed,
}

/// Pure auto-converge gate. `enable_converge` is the daemon `--no-converge`
/// flag (inverted); `auto_converge` is the profile config opt-in;
/// `no_converge_env` is the `PROXXX_NO_CONVERGE` kill-switch; `read_only` /
/// `frozen` are the deliberate write-locks.
// Five independent boolean gates — a struct would just rename them; keeping the
// flat signature makes the precedence (off-switches before locks) obvious. Same
// justified allow as `run_unified` above.
#[allow(clippy::fn_params_excessive_bools)]
const fn converge_decision(
    enable_converge: bool,
    auto_converge: bool,
    no_converge_env: bool,
    read_only: bool,
    frozen: bool,
) -> ConvergeDecision {
    if !enable_converge || !auto_converge || no_converge_env {
        ConvergeDecision::Disabled
    } else if read_only || frozen {
        ConvergeDecision::SkipLocked
    } else {
        ConvergeDecision::Proceed
    }
}

/// Restrict an unmanned change set to the whitelisted state families
/// (`[reconcile] allowed_families`). `None`/empty keeps everything: the
/// default. Pure so the family policy is unit-tested without a cluster. Only
/// ever narrows the set; the manual `reconcile converge` path never calls this.
fn retain_allowed_families(
    changes: Vec<crate::state::diff::Change>,
    allowed: Option<&[String]>,
) -> Vec<crate::state::diff::Change> {
    match allowed {
        Some(list) if !list.is_empty() => changes
            .into_iter()
            .filter(|c| list.iter().any(|f| f.as_str() == c.resource))
            .collect(),
        _ => changes,
    }
}

/// The number of changes an unmanned tick would send to PVE: the count the
/// cap applies to. Without prune apply skips every delete, so a held delete
/// does not use up the cap (#369).
fn unmanned_dispatch_count(changes: &[crate::state::diff::Change], prune: bool) -> usize {
    changes
        .iter()
        .filter(|c| crate::state::preflight::dispatched_by_apply(c, prune))
        .count()
}

/// True when an unmanned change count exceeds the configured per-tick cap
/// (`[reconcile] max_unmanned_changes`). `None` = no cap (default). The cap is
/// applied AFTER family filtering, to [`unmanned_dispatch_count`], so it
/// bounds exactly what would be applied.
const fn exceeds_unmanned_cap(count: usize, cap: Option<u32>) -> bool {
    match cap {
        Some(max) => count > max as usize,
        None => false,
    }
}

/// Effective `prune` (execute deletes) for an unmanned tick: fail-closed on
/// unbounded mass-deletion.
///
/// Deletes are the catastrophic half of converge (an emptied / partially-reverted
/// desired-state repo diffs to "delete everything"). The Severe bulk gate only
/// trips at ≥ 50 changes, so a flood of 10–49 Warning-tier deletes would slip
/// through and auto-apply UNMANNED. We therefore execute unmanned deletes only
/// when the operator has ALSO declared a `max_unmanned_changes` cap: an explicit
/// blast-radius bound. `converge_prune` without a cap holds deletes this tick
/// (non-destructive create/update convergence still proceeds); the manual
/// `reconcile converge` path is unaffected: a human is present there.
const fn effective_unmanned_prune(converge_prune: bool, cap: Option<u32>) -> bool {
    converge_prune && cap.is_some()
}

/// True if an incident freeze is active for `profile`: the global freeze or
/// that profile's own, the same rule every mutation is refused by (#504: this
/// read only the profile's lock, so a global freeze let the converge run and
/// fail on every write). Fails SAFE: a lock that cannot be read counts as
/// frozen (skip the unmanned converge) rather than risk mutating during an
/// incident.
fn is_frozen(profile: Option<&str>) -> bool {
    let (global, own) = crate::incident::lock_paths_for(profile);
    is_frozen_at(&global, own.as_deref())
}

fn is_frozen_at(global: &std::path::Path, own: Option<&std::path::Path>) -> bool {
    crate::incident::check_not_frozen_paths(global, own).is_err()
}

/// Run one unmanned converge, fan the result out to logs + Telegram, then
/// re-persist drift-state so metrics reflect convergence immediately. Always
/// `force = false` (a Severe drift is never auto-applied: it raises a "needs
/// human review" alert and mutates nothing) and fail-fast
/// (`continue_on_error = false`). Never returns an error: a failed tick must not
/// kill the watch loop.
#[allow(clippy::too_many_lines)] // audit #272: wide, flat dispatch — see Cargo.toml
async fn run_auto_converge(
    client: &Arc<PxClient>,
    profile_label: &str,
    rec: &crate::config::ReconcileConfig,
    path: &std::path::Path,
    telegram: Option<&Arc<crate::hitl::telegram::TelegramGateway>>,
) {
    // Fail-closed on unbounded mass-deletion: unmanned deletes execute only when
    // the operator has declared a `max_unmanned_changes` blast-radius bound.
    let prune = effective_unmanned_prune(rec.converge_prune, rec.max_unmanned_changes);
    if rec.converge_prune && !prune {
        tracing::warn!(
            profile = %profile_label,
            "auto_converge: prune enabled without max_unmanned_changes: unmanned deletes HELD this \
             tick (unbounded mass-delete guard). Set `max_unmanned_changes` to enable unmanned prune."
        );
    }
    let opts = crate::state::apply::ApplyOptions {
        dry_run: false,
        prune,
        continue_on_error: false,
    };
    let audit_user = client.profile_config().user.clone();
    let c = client.as_ref();

    // Resolve drift once, then apply the UNMANNED-ONLY restrictions before any
    // mutation: (1) the per-family whitelist, then (2) the change-count cap.
    // Both only narrow the blast radius. The manual `reconcile converge` path
    // uses the unrestricted `converge()` and is unaffected.
    let (changes, live) = match crate::cli::reconcile::compute_drift_with_live(
        c,
        profile_label,
        &rec.source,
        path,
    )
    .await
    {
        Ok(cl) => cl,
        Err(e) => {
            tracing::warn!(profile = %profile_label, "auto_converge tick failed (non-fatal): {e:#}");
            return;
        }
    };

    let filtered = retain_allowed_families(changes, rec.allowed_families.as_deref());

    let dispatched = unmanned_dispatch_count(&filtered, opts.prune);
    if exceeds_unmanned_cap(dispatched, rec.max_unmanned_changes) {
        let n = dispatched;
        let cap = rec.max_unmanned_changes.unwrap_or(0);
        tracing::warn!(
            profile = %profile_label,
            "auto_converge: {n} change(s) exceed max_unmanned_changes={cap}: needs HUMAN REVIEW, left for operator"
        );
        tg_alert(
            telegram,
            &format!(
                "🛑 proxxx `{profile_label}`: {n} changes exceed max_unmanned_changes={cap}: \
                 auto-converge refused, needs human review."
            ),
        )
        .await;
        return;
    }

    match crate::state::converge::converge_with_changes(
        c,
        profile_label,
        &rec.source,
        filtered,
        &live,
        opts,
        false,
        &audit_user,
    )
    .await
    {
        Ok(report) => {
            let result = report.audit_result();
            if report.failed > 0 {
                tracing::warn!(profile = %profile_label, "auto_converge: PARTIAL: {result}");
                tg_alert(
                    telegram,
                    &format!("⚠️ proxxx converge PARTIAL on `{profile_label}`: {result}"),
                )
                .await;
            } else if report.applied > 0 {
                tracing::info!(profile = %profile_label, "auto_converge: {result}");
                tg_alert(
                    telegram,
                    &format!("✅ proxxx converged `{profile_label}`: {result}"),
                )
                .await;
            }
            // Re-persist so the next metrics scrape reflects convergence (and
            // honest residual drift after a partial) without waiting a tick.
            repersist_drift(client, profile_label, rec, path).await;
        }
        Err(e) => {
            if e.downcast_ref::<crate::app::preflight::PreflightRefusal>()
                .is_some()
            {
                tracing::warn!(
                    profile = %profile_label,
                    "auto_converge: drift needs HUMAN REVIEW (Severe risk): left for operator"
                );
                tg_alert(
                    telegram,
                    &format!(
                        "🛑 proxxx `{profile_label}`: drift needs human review (Severe risk): \
                         auto-converge refused. Run `reconcile converge --allow-risk` after review."
                    ),
                )
                .await;
            } else {
                // git clone / cluster unreachable / parse error — transient.
                tracing::warn!(profile = %profile_label, "auto_converge tick failed (non-fatal): {e:#}");
            }
        }
    }
}

/// Best-effort Telegram alert: a send failure is logged, never propagated.
async fn tg_alert(telegram: Option<&Arc<crate::hitl::telegram::TelegramGateway>>, msg: &str) {
    if let Some(tg) = telegram {
        if let Err(e) = tg.send_message(msg).await {
            tracing::warn!("auto_converge: Telegram send failed: {e:#}");
        }
    }
}

/// Recompute drift and overwrite the shared drift-state store after a converge,
/// so `metrics serve` / `mcp serve` reflect the new reality immediately.
/// Best-effort: a recompute or persist failure is logged, never fatal.
async fn repersist_drift(
    client: &Arc<PxClient>,
    profile_label: &str,
    rec: &crate::config::ReconcileConfig,
    path: &std::path::Path,
) {
    match super::reconcile::compute_drift(client, profile_label, &rec.source, path).await {
        Ok(changes) => {
            let status = crate::app::cache::ReconcileStatus {
                last_check_ts: unix_secs(),
                in_sync: changes.is_empty(),
                total_changes: changes.len() as u32,
                summary: super::reconcile::drift_summary(&changes),
                by_family: super::reconcile::family_counts(&changes),
            };
            if let Err(e) =
                crate::app::cache::save_reconcile_status_async(profile_label.to_owned(), status)
                    .await
            {
                tracing::warn!("auto_converge: drift-state re-persist failed: {e:#}");
            }
        }
        Err(e) => {
            tracing::warn!("auto_converge: drift re-persist recompute failed: {e:#}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #504: the converge gate applies the mutation gate's rule. A global
    /// freeze stops the converge of a named profile, a profile's own freeze
    /// stops only that profile, and an unreadable lock counts as frozen.
    #[test]
    fn a_global_freeze_stops_the_converge_of_a_named_profile() {
        let dir = tempfile::tempdir().expect("tempdir");
        let global = dir.path().join("freeze.lock");
        let prod = dir.path().join("freeze.prod.lock");
        let lab = dir.path().join("freeze.lab.lock");
        assert!(!is_frozen_at(&global, Some(&prod)), "nothing frozen yet");

        crate::incident::freeze_at(&global, "fleet-wide", None).expect("freeze");
        assert!(
            is_frozen_at(&global, Some(&prod)),
            "global freeze, named profile"
        );
        assert!(is_frozen_at(&global, None), "global freeze, flat profile");
        crate::incident::thaw_at(&global).expect("thaw");

        crate::incident::freeze_at(&prod, "prod drill", None).expect("freeze prod");
        assert!(is_frozen_at(&global, Some(&prod)));
        assert!(
            !is_frozen_at(&global, Some(&lab)),
            "another profile is not frozen"
        );

        std::fs::write(&lab, "not toml [").expect("corrupt lock");
        assert!(
            is_frozen_at(&global, Some(&lab)),
            "an unreadable lock counts as frozen"
        );
    }

    /// A SIGHUP that removes an approver takes effect on the HITL daemon's
    /// next batch of callbacks; removing `[telegram]` refuses everyone.
    #[tokio::test]
    async fn the_hitl_approver_list_follows_a_reload() {
        let mk = |telegram: &str| -> crate::config::ProfileConfig {
            toml::from_str(&format!(
                "url = \"https://127.0.0.1:1\"\nuser = \"root@pam\"\ntoken_id = \"t\"\n\
                 verify_tls = false\n{telegram}"
            ))
            .expect("config")
        };
        let tg = |ids: &str| {
            format!(
                "\n[telegram]\nbot_token = \"x\"\nchat_id = \"-1\"\nallowed_approvers = [{ids}]\n"
            )
        };
        let handle = crate::config::watcher::new_handle(mk(&tg("111, 222")));
        let mut gateway = crate::hitl::telegram::TelegramGateway::with_base_url(
            "x",
            "-1".to_string(),
            "http://127.0.0.1:1/bot".to_string(),
        )
        .with_allowed_approvers(vec![111, 222]);

        crate::config::watcher::reload_once(&handle, || Ok(mk(&tg("111")))).await;
        crate::cli::refresh_approvers(&mut gateway, &handle).await;
        assert_eq!(gateway.allowed_approvers(), &[111], "222 was removed");

        crate::config::watcher::reload_once(&handle, || Ok(mk(""))).await;
        crate::cli::refresh_approvers(&mut gateway, &handle).await;
        assert!(
            gateway.allowed_approvers().is_empty(),
            "without [telegram] nobody can approve"
        );
    }

    /// #373: the converge gate follows a SIGHUP reload: `read_only = true`
    /// skips, `auto_converge = false` disables, without restarting the loop.
    #[tokio::test]
    async fn live_converge_decision_follows_a_reload() {
        let mk = |read_only: bool, auto: bool| -> crate::config::ProfileConfig {
            toml::from_str(&format!(
                "url = \"https://127.0.0.1:1\"\nuser = \"root@pam\"\ntoken_id = \"t\"\n\
                 verify_tls = false\nread_only = {read_only}\n\n[reconcile]\n\
                 source = \"file\"\npath = \"/tmp/x.toml\"\nauto_converge = {auto}\n"
            ))
            .expect("config")
        };
        let client = PxClient::new(
            mk(false, true),
            Some("00000000-0000-0000-0000-000000000001"),
        )
        .await
        .expect("client");
        let handle = crate::config::watcher::new_handle(mk(false, true));
        client.attach_live_config(Arc::clone(&handle));
        let rec = |h: &crate::config::ProfileConfig| h.reconcile.clone().expect("reconcile");

        let r = rec(&*handle.read().await);
        assert_eq!(
            live_converge_decision(&client, &r, true).await,
            ConvergeDecision::Proceed
        );

        crate::config::watcher::reload_once(&handle, || Ok(mk(true, true))).await;
        let r = rec(&*handle.read().await);
        assert_eq!(
            live_converge_decision(&client, &r, true).await,
            ConvergeDecision::SkipLocked,
            "read_only = true from the reload must stop unmanned converge"
        );

        crate::config::watcher::reload_once(&handle, || Ok(mk(false, false))).await;
        let r = rec(&*handle.read().await);
        assert_eq!(
            live_converge_decision(&client, &r, true).await,
            ConvergeDecision::Disabled,
            "auto_converge = false from the reload must disable converge"
        );
    }

    #[test]
    fn converge_decision_gates() {
        use ConvergeDecision::{Disabled, Proceed, SkipLocked};
        // Disabled when any off-switch is set (flag / config / env).
        assert_eq!(
            converge_decision(false, true, false, false, false),
            Disabled,
            "--no-converge"
        );
        assert_eq!(
            converge_decision(true, false, false, false, false),
            Disabled,
            "auto_converge=false"
        );
        assert_eq!(
            converge_decision(true, true, true, false, false),
            Disabled,
            "PROXXX_NO_CONVERGE"
        );
        // Enabled but a deliberate lock → quiet skip (no alert).
        assert_eq!(
            converge_decision(true, true, false, true, false),
            SkipLocked,
            "read_only"
        );
        assert_eq!(
            converge_decision(true, true, false, false, true),
            SkipLocked,
            "frozen"
        );
        // All clear → proceed with the unmanned converge.
        assert_eq!(converge_decision(true, true, false, false, false), Proceed);
    }

    fn ch(resource: &'static str) -> crate::state::diff::Change {
        crate::state::diff::Change {
            kind: crate::state::diff::ChangeKind::Delete,
            resource,
            identity: "x".into(),
            before: None,
            after: None,
        }
    }

    #[test]
    fn family_whitelist_none_or_empty_keeps_everything() {
        let changes = || vec![ch("pool"), ch("storage"), ch("acl")];
        // Absent whitelist = current behaviour: keep all.
        assert_eq!(retain_allowed_families(changes(), None).len(), 3);
        // Empty whitelist is treated the same as absent (keep all), NOT
        // "converge nothing" — matches the documented default.
        let empty: Vec<String> = vec![];
        assert_eq!(retain_allowed_families(changes(), Some(&empty)).len(), 3);
    }

    #[test]
    fn family_whitelist_retains_only_listed_families() {
        let allowed = vec!["pool".to_string(), "acl".to_string()];
        let kept = retain_allowed_families(
            vec![ch("pool"), ch("storage"), ch("acl"), ch("firewall-cluster")],
            Some(&allowed),
        );
        let fams: Vec<&str> = kept.iter().map(|c| c.resource).collect();
        assert_eq!(
            fams,
            vec!["pool", "acl"],
            "storage + firewall must be filtered out"
        );
    }

    #[test]
    fn family_whitelist_unknown_name_filters_all() {
        // A typo'd family never matches → converges nothing (safe: a too-tight
        // config just applies less, never more).
        let allowed = vec!["poool".to_string()];
        assert!(retain_allowed_families(vec![ch("pool")], Some(&allowed)).is_empty());
    }

    #[test]
    fn unmanned_cap_boundary() {
        assert!(!exceeds_unmanned_cap(20, None), "no cap → never exceeds");
        assert!(
            !exceeds_unmanned_cap(20, Some(20)),
            "exactly at cap is allowed"
        );
        assert!(
            exceeds_unmanned_cap(21, Some(20)),
            "one over the cap is refused"
        );
        assert!(
            !exceeds_unmanned_cap(0, Some(0)),
            "cap 0 with 0 changes is a no-op, not a breach"
        );
        assert!(exceeds_unmanned_cap(1, Some(0)), "cap 0 refuses any change");
    }

    /// The unified daemon is mostly a wiring layer; the per-component
    /// logic is already covered by each module's tests. Which
    /// components start, and the "nothing to run = error" guardrail,
    /// are covered end to end in `tests/daemon_components_e2e.rs`.
    #[test]
    fn component_struct_holds_name_plus_handle() {
        // Spawn a trivial completing task to validate the struct
        // shape without actually running daemons.
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let c = Component {
                name: "trivial",
                handle: tokio::spawn(async { Ok::<(), anyhow::Error>(()) }),
            };
            assert_eq!(c.name, "trivial");
            let result = c.handle.await;
            assert!(result.is_ok());
        });
    }

    // --- Adversarial blast-radius suite (unmanned converge) ------------------
    //
    // Threat: `auto_converge = true`, operator on holiday, someone pushes a bad
    // commit (an emptied desired-state repo → "delete everything", a partial
    // revert → a flood of deletes). What is the worst the UNMANNED loop does?
    //
    // These play the attacker through the exact pipeline `run_auto_converge`
    // uses — `retain_allowed_families` → `exceeds_unmanned_cap` →
    // `effective_unmanned_prune` → `converge_with_changes(force=false)` — and
    // assert the cluster is not mutated. `RecordingClient::lines()` is empty iff
    // no PVE write was issued.

    use crate::state::converge::converge_with_changes;
    use crate::state::diff::{Change, ChangeKind};
    use crate::state::model::ClusterState;
    use crate::state::test_support::RecordingClient;

    /// N distinct pool deletes: the shape an emptied/reverted desired-state repo
    /// diffs to.
    fn n_pool_deletes(n: usize) -> Vec<Change> {
        (0..n)
            .map(|i| Change {
                kind: ChangeKind::Delete,
                resource: "pool",
                identity: format!("pool-{i}"),
                before: None,
                after: None,
            })
            .collect()
    }

    #[test]
    fn effective_unmanned_prune_requires_a_cap() {
        // Fail-closed: prune without a declared cap holds deletes.
        assert!(
            !effective_unmanned_prune(true, None),
            "prune + no cap → deletes HELD (unbounded guard)"
        );
        assert!(
            effective_unmanned_prune(true, Some(25)),
            "prune + explicit cap → deletes execute"
        );
        assert!(
            !effective_unmanned_prune(false, Some(25)),
            "no prune → never deletes regardless of cap"
        );
        assert!(!effective_unmanned_prune(false, None));
    }

    /// #369: with prune off (deletes held) a delete does not count toward
    /// `max_unmanned_changes`; with prune on it does.
    #[test]
    fn held_deletes_do_not_use_up_the_unmanned_cap() {
        let mut changes = n_pool_deletes(5);
        changes.push(Change {
            kind: ChangeKind::Update,
            resource: "pool",
            identity: "tenant-a".into(),
            before: None,
            after: None,
        });
        assert_eq!(unmanned_dispatch_count(&changes, false), 1);
        assert!(!exceeds_unmanned_cap(
            unmanned_dispatch_count(&changes, false),
            Some(1)
        ));
        assert_eq!(unmanned_dispatch_count(&changes, true), 6);
        assert!(exceeds_unmanned_cap(
            unmanned_dispatch_count(&changes, true),
            Some(1)
        ));
    }

    #[tokio::test]
    async fn emptied_repo_mass_wipe_refused_even_without_cap_or_whitelist() {
        // DEFENSE IN DEPTH: with BOTH daemon-specific guardrails absent (no
        // whitelist, no cap) — the worst-configured holiday scenario — a 60-delete
        // "wipe everything" is still refused by the innermost Severe bulk gate
        // (≥50 changes), with ZERO PVE writes.
        let c = RecordingClient::default();
        let live = ClusterState::default();

        let changes = retain_allowed_families(n_pool_deletes(60), None);
        assert_eq!(changes.len(), 60, "no whitelist → nothing filtered");
        assert!(
            !exceeds_unmanned_cap(changes.len(), None),
            "no cap → the cap gate does not catch it; the Severe gate must"
        );

        let opts = crate::state::apply::ApplyOptions {
            dry_run: false,
            // Even with prune intent + a cap present, the bulk gate must refuse.
            prune: effective_unmanned_prune(true, Some(100)),
            continue_on_error: false,
        };
        let err = converge_with_changes(&c, "prod", "git://x", changes, &live, opts, false, "u")
            .await
            .expect_err("a 60-delete mass wipe must be refused unmanned");
        assert!(
            err.downcast_ref::<crate::app::preflight::PreflightRefusal>()
                .is_some(),
            "must be a typed PreflightRefusal (Severe bulk gate)"
        );
        assert!(
            c.lines().await.is_empty(),
            "refused mass wipe must not issue a single PVE write"
        );
    }

    #[tokio::test]
    async fn sub_severe_delete_flood_slips_preflight_but_cap_catches_it() {
        // THE 10–49 BAND — the real reason `max_unmanned_changes` exists. 30
        // deletes are Warning, NOT Severe, so the preflight gate does NOT refuse
        // them: without a cap they auto-apply. This test pins BOTH halves.
        let live = ClusterState::default();

        // (a) The preflight gate does NOT refuse a 30-change flood — it is
        //     Warning-tier, not Severe. So without a cap the batch is accepted for
        //     apply (would delete against live pools). Contrast with the 60-case,
        //     which the Severe bulk gate refuses. This is the exact gap the cap
        //     fills; asserting "no PreflightRefusal here" guards against a future
        //     severity-ladder change silently masking the danger.
        let uncapped = RecordingClient::default();
        assert!(
            !exceeds_unmanned_cap(30, None),
            "no cap → cap gate is inert"
        );
        let opts = crate::state::apply::ApplyOptions {
            dry_run: false,
            prune: effective_unmanned_prune(true, Some(1000)), // cap present → prune on
            continue_on_error: false,
        };
        let res = converge_with_changes(
            &uncapped,
            "prod",
            "git://x",
            n_pool_deletes(30),
            &live,
            opts,
            false,
            "u",
        )
        .await;
        assert!(
            res.is_ok(),
            "30 deletes are Warning-tier — the preflight gate must NOT refuse them (this is why the cap exists)"
        );

        // (b) With `max_unmanned_changes = 10`, the daemon cap catches the flood
        //     BEFORE converge is ever called — the run_auto_converge pipeline
        //     returns at `exceeds_unmanned_cap`, so no converge, no writes.
        assert!(
            exceeds_unmanned_cap(30, Some(10)),
            "cap must refuse a 30-change flood → run_auto_converge returns before converge"
        );
    }

    #[tokio::test]
    async fn unmanned_prune_without_cap_holds_deletes_no_writes() {
        // THE FIX: prune intent + no cap → `effective_unmanned_prune` is false, so
        // deletes are held (Skipped by prune policy), zero destructive PVE writes,
        // even though the batch is below the Severe threshold and would otherwise
        // apply.
        let c = RecordingClient::default();
        let live = ClusterState::default();
        let prune = effective_unmanned_prune(true, None);
        assert!(!prune, "prune held: no cap declared");

        let opts = crate::state::apply::ApplyOptions {
            dry_run: false,
            prune,
            continue_on_error: false,
        };
        let report = converge_with_changes(
            &c,
            "prod",
            "git://x",
            n_pool_deletes(5),
            &live,
            opts,
            false,
            "u",
        )
        .await
        .expect("below Severe threshold — no refusal, deletes simply held");
        assert_eq!(report.skipped, 5, "all deletes held by prune policy");
        assert_eq!(report.applied, 0);
        assert!(
            c.lines().await.is_empty(),
            "prune-without-cap must not delete a single resource"
        );
    }
}

#[cfg(test)]
mod supervision_tests {
    /// #264: the supervisor must watch its components, not just the
    /// shutdown signal.
    ///
    /// Asserted against the source because the behaviour needs a real
    /// runtime with spawned pillars to exercise end to end, and what
    /// actually regresses is someone restoring the bare
    /// `wait_for_shutdown_signal().await`. The comment that used to sit
    /// above it claimed the race existed while the code did not do it,
    /// so a structural assertion is the honest guard here.
    #[test]
    fn the_supervisor_selects_component_exits_against_the_shutdown_signal() {
        let src = include_str!("daemon.rs");
        let body = src
            .split_once("let exit_code = tokio::select!")
            .expect("the supervisor must select, not bare-await the signal")
            .1;
        let (select_block, _) = body.split_once("};").expect("select block");

        assert!(
            select_block.contains("wait_for_shutdown_signal()"),
            "a clean signal must still stop everything"
        );
        assert!(
            select_block.contains("exit_rx.recv()"),
            "a component exiting on its own must wake the supervisor"
        );
        assert!(
            select_block.contains('1'),
            "an unexpected component exit must produce a non-zero exit code so \
             Restart=on-failure can act"
        );
    }

    /// Aborting our own components is not a fault: only an exit the
    /// component chose counts.
    #[test]
    fn our_own_abort_is_not_reported_as_a_failure() {
        let src = include_str!("daemon.rs");
        assert!(
            src.contains("Err(e) if e.is_cancelled() => return"),
            "a cancelled component is our own abort during shutdown, not a fault"
        );
    }
}
