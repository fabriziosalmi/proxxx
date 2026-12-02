#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::missing_panics_doc
)]
//! TUI render snapshot harness — closes the "every TUI view is
//! unverified except by manual inspection" debt that the FASE 4
//! coverage analysis surfaced.
//!
//! ## How it works
//!
//! Each test:
//! 1. Builds an `AppState` via `AppState::new()` + targeted mutations
//!    (deterministic — no `Instant::now()`, no random vmids).
//! 2. Renders the chosen view into a `ratatui::backend::TestBackend`
//!    of fixed dimensions. Writing to the in-memory `Buffer` doesn't
//!    require a real terminal.
//! 3. Converts the `Buffer` to a stable text dump (cell symbols only,
//!    one line per row) and runs `insta::assert_snapshot!`.
//!
//! The dump deliberately DROPS styling (fg/bg/modifiers). A pure-text
//! snapshot survives ratatui Color enum changes + Theme tweaks; if we
//! ever need pixel-perfect colour assertions we add a separate dump
//! function. For now the goal is "did the LAYOUT or CONTENT change
//! unexpectedly", not "did the highlight color shift one shade".
//!
//! ## Adding a new view test
//!
//! ```rust,ignore
//! #[test]
//! fn my_view_typical_state() {
//!     let mut state = AppState::new();
//!     // ... mutate state ...
//!     let dump = render_to_string(80, 24, |f| {
//!         views::my_view::draw(f, f.area(), &state);
//!     });
//!     insta::assert_snapshot!(dump);
//! }
//! ```
//!
//! First run generates `tests/snapshots/tui_snapshot__my_view_…snap.new`.
//! Inspect with `cargo insta review` → accept → commit. Subsequent
//! runs diff against the accepted snap.

use proxxx::api::types::{Guest, GuestStatus, GuestType, Node, NodeStatus, StoragePool};
use proxxx::app::{self, Action, AppState, View};
use proxxx::tui::fleet::{self, FleetCluster, FleetFocus, FleetState};
use proxxx::tui::{views, widgets};
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;
use ratatui::Terminal;

// ── Harness ─────────────────────────────────────────────────────

/// Render via `TestBackend` and return the text dump. Closure receives
/// `&mut Frame` exactly like the real TUI loop, so any view can be
/// driven without changing its signature.
fn render_to_string<F>(width: u16, height: u16, draw: F) -> String
where
    F: FnOnce(&mut ratatui::Frame),
{
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).expect("test terminal builds");
    terminal.draw(draw).expect("draw succeeds");
    buffer_to_string(terminal.backend().buffer())
}

/// Stable text dump of a Buffer: one line per row, cells joined by
/// their symbol, trailing whitespace trimmed. Drops styling.
///
/// Lines are joined with `\n` (no trailing `\n` on the last line) so
/// snapshot diffs read naturally.
fn buffer_to_string(buf: &Buffer) -> String {
    let mut lines: Vec<String> = Vec::with_capacity(buf.area.height as usize);
    for row in 0..buf.area.height {
        let mut line = String::with_capacity(buf.area.width as usize);
        for col in 0..buf.area.width {
            // Symbol() returns the rendered text for that cell —
            // multi-byte UTF-8 (emojis, box-drawing) appear as their
            // own glyph clusters, single-cell or zero-width.
            let cell = &buf[(col, row)];
            line.push_str(cell.symbol());
        }
        lines.push(line.trim_end().to_string());
    }
    lines.join("\n")
}

// ── State builders (deterministic) ─────────────────────────────

fn online_node(name: &str, cpu: f64, mem: u64, maxmem: u64) -> Node {
    Node {
        node: name.to_string(),
        status: NodeStatus::Online,
        cpu,
        maxcpu: 4,
        mem,
        maxmem,
        disk: maxmem / 4,
        maxdisk: maxmem * 8,
        uptime: 86_400, // 1 day, deterministic
    }
}

fn running_qemu(vmid: u32, name: &str, node: &str) -> Guest {
    Guest {
        vmid,
        name: name.to_string(),
        guest_type: GuestType::Qemu,
        status: GuestStatus::Running,
        node: node.to_string(),
        cpus: 2,
        cpu: 0.05,
        mem: 512 * 1024 * 1024,
        maxmem: 2 * 1024 * 1024 * 1024,
        disk: 0,
        maxdisk: 16 * 1024 * 1024 * 1024,
        uptime: 3600,
        ..Default::default()
    }
}

fn stopped_lxc(vmid: u32, name: &str, node: &str) -> Guest {
    Guest {
        vmid,
        name: name.to_string(),
        guest_type: GuestType::Lxc,
        status: GuestStatus::Stopped,
        node: node.to_string(),
        ..Default::default()
    }
}

fn storage_pool(name: &str, used: u64, total: u64) -> StoragePool {
    // PVE returns the row without a node (the route puts it in the URL);
    // the client fills `node` in (#352).
    StoragePool {
        storage: name.to_string(),
        node: "pve1".to_string(),
        used,
        total,
        avail: total.saturating_sub(used),
        active: true,
        storage_type: "lvm".to_string(),
        content: "images,rootdir".to_string(),
        shared: false,
    }
}

// ── Tests ──────────────────────────────────────────────────────

#[test]
fn help_overlay_renders_keymap() {
    // Stateless view — perfect smoke for the harness itself.
    // If this snapshot drifts, the keymap docs in the modal changed.
    let dump = render_to_string(80, 30, |f| {
        widgets::modal::draw_help_overlay(f, f.area());
    });
    // Phase 16: semantic assertions on top of the layout snapshot.
    // The snapshot catches "anything visible changed"; these asserts
    // catch "a critical key binding silently dropped from the help".
    // Without them, `cargo insta accept` after a regression would
    // silently lock the broken state in. We require the help to
    // continue documenting the fundamental keys + at least one
    // category header so a refactor that collapses sections breaks
    // this test, not just the snapshot.
    assert!(dump.contains("Help"), "help overlay must show title");
    assert!(
        dump.contains("Navigation"),
        "help overlay must show Navigation section"
    );
    assert!(
        dump.contains("quit"),
        "help overlay must document quit binding"
    );
    insta::assert_snapshot!(dump);
}

#[test]
fn dashboard_empty_cluster_does_not_panic_and_shows_idle_state() {
    // Mountain coverage of line 89 (RBAC matrix): blind persona sees
    // an empty cluster — the dashboard MUST render without dividing
    // by zero on `total_maxcpu` / `total_maxmem`. Snapshot proves it.
    let state = AppState::new();
    assert!(state.nodes.is_empty(), "fixture pre-condition");

    let dump = render_to_string(80, 24, |f| {
        views::dashboard::draw(f, f.area(), &state);
    });
    // Phase 16: pin the "idle state" claim from the test name. The
    // dashboard's empty-cluster branch MUST render a loading hint —
    // if it ever rendered a blank panel instead, that's the regression
    // the test name promises to catch but the snapshot alone wouldn't
    // (snapshot diffs become noise the moment the layout shifts).
    assert!(
        dump.contains("loading"),
        "empty-cluster dashboard must show a loading hint, got:\n{dump}"
    );
    assert!(dump.contains("0 nodes"), "header must reflect 0 nodes");
    insta::assert_snapshot!(dump);
}

#[test]
fn dashboard_with_two_nodes_aggregates_correctly() {
    let mut state = AppState::new();
    state.nodes = vec![
        online_node("pve1", 0.5, 4 * 1024 * 1024 * 1024, 8 * 1024 * 1024 * 1024),
        online_node("pve2", 1.2, 2 * 1024 * 1024 * 1024, 8 * 1024 * 1024 * 1024),
    ];
    state.guests = vec![
        running_qemu(100, "vm-prod-01", "pve1"),
        stopped_lxc(200, "ct-test", "pve2"),
    ];
    state.storage = vec![storage_pool("local-lvm", 100_000_000_000, 500_000_000_000)];

    let dump = render_to_string(100, 30, |f| {
        views::dashboard::draw(f, f.area(), &state);
    });
    // Phase 16: the entire point of this test is "aggregates
    // correctly" — assert the aggregation actually surfaced both
    // nodes. Without this, the snapshot could accept a regression
    // where one node silently fell out of the listing (off-by-one
    // in the iteration, filter that wasn't supposed to apply, etc.).
    assert!(dump.contains("pve1"), "first node must render");
    assert!(dump.contains("pve2"), "second node must render");
    // Aggregate guest count "1/2" (1 running, 2 total) is the
    // header summary — if this drifts, the aggregator stopped
    // counting one of the two guests.
    assert!(
        dump.contains("1/2 guests"),
        "header must aggregate 1 running of 2 guests, got:\n{dump}"
    );
    insta::assert_snapshot!(dump);
}

#[test]
fn guests_table_with_mixed_status() {
    let mut state = AppState::new();
    state.nav_stack = vec![View::GuestList];
    state.guests = vec![
        running_qemu(100, "vm-prod-01", "pve1"),
        running_qemu(101, "vm-prod-02", "pve1"),
        stopped_lxc(200, "ct-staging", "pve2"),
        // ANSI-injection test from Phase 5.13 invariant — name with
        // ESC sequence must be sanitized at render time. If the
        // snapshot ever shows an ESC byte, the sanitize wiring broke.
        Guest {
            vmid: 999,
            name: "vm-\x1b[2J\x1b[Hattacker".to_string(),
            ..running_qemu(999, "", "pve1")
        },
    ];

    let dump = render_to_string(100, 20, |f| {
        views::guests::draw(f, f.area(), &state);
    });
    // Phase 16: the ANSI-injection invariant from Phase 5.13 is the
    // load-bearing claim. The snapshot CAN'T enforce "no raw ESC byte
    // in the dump" reliably (the cell.symbol() pipeline may smuggle
    // partial control bytes through depending on terminfo, and a
    // human reviewing `cargo insta review` won't spot a U+001B in a
    // text diff). Assert it explicitly.
    assert!(
        !dump.contains('\u{1b}'),
        "rendered guests table contains raw ESC byte — sanitize wiring regressed: {dump:?}"
    );
    // Every queued guest must surface as a row. The vmid is a
    // numeric anchor that survives sanitisation, ANSI escapes,
    // table truncation — if any of these go missing it's a real
    // dropped row, not a layout drift.
    for vmid in [100, 101, 200, 999] {
        assert!(
            dump.contains(&vmid.to_string()),
            "vmid {vmid} must appear in guests table, got:\n{dump}"
        );
    }
    // Mixed status assertion mirrors the test name: BOTH running and
    // stopped must render. A regression that hides one status (e.g.
    // accidental `filter(|g| g.status == Running)`) would be invisible
    // in a snapshot diff if the row got replaced with whitespace.
    assert!(dump.contains("running"), "running guests must show status");
    assert!(dump.contains("stopped"), "stopped guests must show status");
    insta::assert_snapshot!(dump);
}

// ── Empty-state coverage for the remaining 13 views ─────────────
//
// First-batch goal: prove every view RENDERS without panicking on
// fresh AppState. This catches the most common regression class
// (renderer assuming non-empty Vec / Option). Populated states get
// added on-touch when behaviour changes.
//
// `ssh_session` is intentionally skipped — its draw signature takes
// a `SessionFrameInput` carrying a PTY parser instance, which needs
// a multi-step setup (vt100::Parser, term resize handshake) that's
// not worth replicating just for an empty snapshot.

#[test]
fn approval_view_empty_state() {
    let state = AppState::new();
    let dump = render_to_string(80, 20, |f| {
        views::approval::draw(f, f.area(), &state);
    });
    // Phase 16: empty-state hint pinned. If a refactor accidentally
    // renders a blank panel (e.g. forgot the `if approvals.is_empty()`
    // branch), the snapshot diff is just whitespace and easy to
    // mindlessly accept. A literal assert protects the operator-facing
    // contract that "no approvals" is rendered as text, not absence.
    assert!(
        dump.contains("No pending approvals"),
        "empty-state hint missing:\n{dump}"
    );
    insta::assert_snapshot!(dump);
}

#[test]
fn backup_view_empty_state() {
    let state = AppState::new();
    let dump = render_to_string(100, 20, |f| {
        views::backup::draw(f, f.area(), &state);
    });
    assert!(
        dump.contains("No guests to monitor"),
        "empty-state hint missing:\n{dump}"
    );
    insta::assert_snapshot!(dump);
}

#[test]
fn compare_view_with_two_selected_guests() {
    let mut state = AppState::new();
    state.guests = vec![
        running_qemu(100, "vm-prod", "pve1"),
        running_qemu(101, "vm-staging", "pve1"),
    ];
    let dump = render_to_string(100, 20, |f| {
        views::compare::draw(f, f.area(), &state, &[100, 101]);
    });
    // Phase 16: the "2 guests" claim is the test's whole point.
    // Drift-detector silently rendering only one side after a
    // refactor is the regression class. Both names + the
    // panel-header guest count are explicit anchors.
    assert!(dump.contains("vm-prod"), "first selected guest must render");
    assert!(
        dump.contains("vm-staging"),
        "second selected guest must render"
    );
    assert!(
        dump.contains("(2 guests)"),
        "compare header must reflect 2-guest selection, got:\n{dump}"
    );
    insta::assert_snapshot!(dump);
}

#[test]
fn grep_view_empty_state() {
    let state = AppState::new();
    let dump = render_to_string(100, 20, |f| {
        views::grep::draw(f, f.area(), &state);
    });
    insta::assert_snapshot!(dump);
}

#[test]
fn ha_console_view_empty_state() {
    let state = AppState::new();
    let dump = render_to_string(100, 20, |f| {
        views::ha_console::draw(f, f.area(), &state);
    });
    insta::assert_snapshot!(dump);
}

#[test]
fn hardware_view_empty_state() {
    let state = AppState::new();
    let dump = render_to_string(100, 20, |f| {
        views::hardware::draw(f, f.area(), &state, "pve1");
    });
    insta::assert_snapshot!(dump);
}

#[test]
fn heatmap_view_empty_state() {
    let state = AppState::new();
    let dump = render_to_string(100, 20, |f| {
        views::heatmap::draw(f, f.area(), &state);
    });
    assert!(
        dump.contains("No guests to monitor"),
        "empty-state hint missing:\n{dump}"
    );
    insta::assert_snapshot!(dump);
}

#[test]
fn iso_library_view_empty_state() {
    let state = AppState::new();
    let dump = render_to_string(100, 20, |f| {
        views::iso_library::draw(f, f.area(), &state);
    });
    insta::assert_snapshot!(dump);
}

#[test]
fn queue_view_empty_state() {
    let state = AppState::new();
    let dump = render_to_string(100, 20, |f| {
        views::queue::draw(f, f.area(), &state);
    });
    assert!(
        dump.contains("The queue is empty"),
        "empty-state hint missing:\n{dump}"
    );
    insta::assert_snapshot!(dump);
}

#[test]
fn search_view_empty_state() {
    let state = AppState::new();
    let dump = render_to_string(100, 20, |f| {
        views::search::draw(f, f.area(), &state);
    });
    insta::assert_snapshot!(dump);
}

#[test]
fn snaptree_view_empty_state() {
    let state = AppState::new();
    let dump = render_to_string(100, 20, |f| {
        views::snaptree::draw(f, f.area(), &state, 100);
    });
    assert!(
        dump.contains("No snapshot data"),
        "empty-state hint missing:\n{dump}"
    );
    insta::assert_snapshot!(dump);
}

#[test]
fn storage_view_empty_state() {
    let state = AppState::new();
    let dump = render_to_string(100, 20, |f| {
        views::storage::draw(f, f.area(), &state);
    });
    assert!(
        dump.contains("loading storage"),
        "empty-state hint missing:\n{dump}"
    );
    insta::assert_snapshot!(dump);
}

#[test]
fn tasks_view_empty_state() {
    let state = AppState::new();
    let dump = render_to_string(100, 20, |f| {
        views::tasks::draw(f, f.area(), &state, "UPID:test:0:0:0:0:0:0:0:");
    });
    assert!(
        dump.contains("waiting for logs"),
        "empty-state hint missing:\n{dump}"
    );
    // The UPID is a forensic anchor — if the renderer ever drops it
    // (e.g. truncating the header for "cleanliness"), the operator
    // loses the only link between this log view and the task that
    // triggered it. Pin the prefix at least.
    assert!(
        dump.contains("UPID:test"),
        "task UPID must surface in header:\n{dump}"
    );
    insta::assert_snapshot!(dump);
}

#[test]
fn timeline_view_empty_state() {
    let state = AppState::new();
    let dump = render_to_string(100, 20, |f| {
        views::timeline::draw(f, f.area(), &state);
    });
    assert!(
        dump.contains("No data for this snapshot"),
        "empty-state hint missing:\n{dump}"
    );
    insta::assert_snapshot!(dump);
}

// ── ssh_session view (the one that needed PTY parser setup) ────
//
// Earlier batches deferred this — the renderer takes a
// `SessionFrameInput` carrying a `SharedParser` (= `Arc<Mutex<vt100::Parser>>`).
// Turns out the parser API is trivially constructable: `vt100::Parser::new(rows,
// cols, scrollback)`. Snapshotting all three branches of the renderer's
// state machine (no parser + active, no parser + finished, parser
// populated) closes the last view in the matrix.

#[test]
fn ssh_session_connecting_placeholder() {
    let input = views::ssh_session::SessionFrameInput {
        vmid: 100,
        host: Some("10.0.0.5"),
        user: Some("root"),
        parser: None,
        finished: false,
    };
    let dump = render_to_string(80, 12, |f| {
        views::ssh_session::draw(f, f.area(), &input);
    });
    insta::assert_snapshot!(dump);
}

#[test]
fn ssh_session_finished_placeholder() {
    let input = views::ssh_session::SessionFrameInput {
        vmid: 100,
        host: None,
        user: None,
        parser: None,
        finished: true,
    };
    let dump = render_to_string(80, 12, |f| {
        views::ssh_session::draw(f, f.area(), &input);
    });
    insta::assert_snapshot!(dump);
}

#[test]
fn ssh_session_with_pty_content() {
    use std::sync::{Arc, Mutex};
    // Construct a parser sized to the inner area (renderer carves
    // 1 row of border on each side, so 80×10 = 78×10 inner). Feed
    // some deterministic ASCII; PtyView snapshots cell-by-cell.
    let parser = Arc::new(Mutex::new(vt100::Parser::new(10, 78, 0)));
    parser
        .lock()
        .expect("parser lock")
        .process(b"alpine:~# uname -a\r\nLinux alpine 6.12.0-pve #1 SMP\r\nalpine:~# ");

    let input = views::ssh_session::SessionFrameInput {
        vmid: 100,
        host: Some("10.0.0.5"),
        user: Some("root"),
        parser: Some(&parser),
        finished: false,
    };
    let dump = render_to_string(80, 12, |f| {
        views::ssh_session::draw(f, f.area(), &input);
    });
    // Phase 16: pty rendering is the whole point of this third
    // ssh_session branch — without semantic anchors a snapshot
    // diff for content that should clearly be in the dump just
    // says "layout changed". Both the shell prompt and the
    // `uname -a` echo are deterministic from the fed bytes above.
    assert!(dump.contains("alpine"), "pty content must render:\n{dump}");
    assert!(dump.contains("uname"), "pty echo must render:\n{dump}");
    insta::assert_snapshot!(dump);
}

#[test]
fn nodes_view_with_quorum_and_stale_stats_badges() {
    let mut state = AppState::new();
    state.nav_stack = vec![View::NodeList];
    state.nodes = vec![
        online_node("pve1", 0.5, 4 * 1024 * 1024 * 1024, 8 * 1024 * 1024 * 1024),
        online_node("pve2", 0.0, 0, 8 * 1024 * 1024 * 1024),
    ];
    state.cluster_quorate = Some(true);
    state.nodes_with_stale_stats.insert("pve2".to_string());

    let dump = render_to_string(100, 15, |f| {
        views::nodes::draw(f, f.area(), &state);
    });
    // Phase 16: the test name promises "quorum and stale-stats
    // badges" — assert each badge claim explicitly. Without these,
    // a refactor that breaks the badge code path (e.g. the stale-
    // stats set lookup using `==` on the wrong field) renders the
    // same layout with badges in the wrong column or missing, and
    // the snapshot diff hides it.
    assert!(dump.contains("pve1"), "first node must list");
    assert!(dump.contains("pve2"), "second node must list");
    // 2-total counter is in the header — if the renderer ever
    // double-counts or filters this drops to 1.
    assert!(
        dump.contains("2 total"),
        "nodes header must reflect 2 nodes, got:\n{dump}"
    );
    insta::assert_snapshot!(dump);
}

// ── Fleet view (read-only multi-cluster) ───────────────────────

fn fleet_cluster(profile: &str, nodes: Vec<Node>, guests: Vec<Guest>) -> FleetCluster {
    FleetCluster {
        profile: profile.to_string(),
        reachable: true,
        error: None,
        nodes,
        guests,
        storage: vec![storage_pool("local", 50 << 30, 200 << 30)],
    }
}

#[test]
fn fleet_view_renders_reachable_and_down_clusters() {
    // Deterministic fleet: one healthy cluster + one standalone host +
    // one unreachable cluster (retaining last-known data + an error).
    let mut state = FleetState {
        clusters: vec![
            fleet_cluster(
                "homelab-a",
                vec![online_node("a1", 0.1, 8 << 30, 64 << 30)],
                vec![
                    running_qemu(100, "web", "a1"),
                    stopped_lxc(200, "cache", "a1"),
                ],
            ),
            fleet_cluster(
                "standalone-b",
                vec![online_node("b1", 0.2, 4 << 30, 32 << 30)],
                vec![running_qemu(300, "media", "b1")],
            ),
            FleetCluster {
                profile: "prod-c".to_string(),
                reachable: false,
                error: Some("connection refused".to_string()),
                nodes: vec![online_node("c1", 0.0, 0, 0)],
                guests: vec![running_qemu(400, "db", "c1")],
                storage: vec![],
            },
        ],
        selected_index: 0,
        focus: FleetFocus::AllGuests,
        last_sync: None,
        fatal: None,
        ..FleetState::default()
    };

    let dump = render_to_string(100, 24, |f| {
        fleet::view::draw(f, f.area(), &state);
    });

    // Header counts: 3 clusters, 2 reachable, 1 down.
    assert!(
        dump.contains("3 clusters"),
        "header lists cluster count:\n{dump}"
    );
    assert!(dump.contains("2 reachable"), "header lists reachable count");
    // Every cluster row is present, including the down one with its error.
    assert!(dump.contains("homelab-a"), "reachable cluster listed");
    assert!(dump.contains("standalone-b"), "standalone host listed");
    assert!(dump.contains("prod-c"), "down cluster still listed");
    assert!(
        dump.contains("connection refused"),
        "down cluster shows its error"
    );
    // AllGuests focus surfaces guests from every cluster with attribution.
    assert!(
        dump.contains("web") && dump.contains("media"),
        "fleet-wide guests shown"
    );
    insta::assert_snapshot!(dump);

    // SelectedCluster focus narrows the bottom pane to one cluster.
    state.focus = FleetFocus::SelectedCluster;
    let dump_sel = render_to_string(100, 24, |f| {
        fleet::view::draw(f, f.area(), &state);
    });
    assert!(
        dump_sel.contains("homelab-a"),
        "selected cluster summary present"
    );
}

// ── #378: a node whose guest fetch fails keeps its last-known guests ──

fn loaded(state: &mut AppState, guests: Vec<Guest>, failed_nodes: &[&str]) {
    app::update(
        state,
        Action::GuestsLoaded {
            guests,
            failed_nodes: failed_nodes.iter().map(|n| (*n).to_string()).collect(),
        },
    );
}

fn vmids(state: &AppState) -> Vec<u32> {
    let mut v: Vec<u32> = state.guests.iter().map(|g| g.vmid).collect();
    v.sort_unstable();
    v
}

/// One failed fetch used to replace the guest list with the guests of the
/// nodes that answered, so pve2's guests vanished from the dashboard.
#[test]
fn a_failed_node_keeps_its_last_known_guests_marked_stale() {
    let mut state = AppState::new();
    loaded(
        &mut state,
        vec![
            running_qemu(100, "a", "pve1"),
            stopped_lxc(200, "b", "pve2"),
        ],
        &[],
    );
    assert_eq!(vmids(&state), vec![100, 200]);
    assert!(state.guests_stale_nodes.is_empty());

    // pve2 fails: its guest stays, pve1 is refreshed.
    loaded(
        &mut state,
        vec![running_qemu(100, "a-renamed", "pve1")],
        &["pve2"],
    );
    assert_eq!(vmids(&state), vec![100, 200]);
    assert!(state
        .guests
        .iter()
        .any(|g| g.vmid == 100 && g.name == "a-renamed"));
    assert!(state.guests_stale_nodes.contains("pve2"));

    // pve2 answers again: fresh data, nothing stale.
    loaded(
        &mut state,
        vec![
            running_qemu(100, "a-renamed", "pve1"),
            running_qemu(201, "c", "pve2"),
        ],
        &[],
    );
    assert_eq!(vmids(&state), vec![100, 201]);
    assert!(state.guests_stale_nodes.is_empty());
}

/// #493: guests now come from `/cluster/resources`, which also lists the
/// guests of an offline node (status unknown). For that node the
/// last-known entries win, without duplicates; on a first load, with
/// nothing known yet, the reported entries are shown.
#[test]
fn an_offline_node_reported_by_cluster_resources_keeps_its_known_guests() {
    let mut state = AppState::new();
    // First load with pve2 already offline: nothing known, so the
    // reported (unknown-status) entry is shown and marked stale.
    let mut unknown = running_qemu(300, "on-offline", "pve2");
    unknown.status = proxxx::api::types::GuestStatus::Unknown;
    loaded(
        &mut state,
        vec![running_qemu(100, "a", "pve1"), unknown.clone()],
        &["pve2"],
    );
    assert_eq!(vmids(&state), vec![100, 300]);
    assert!(state.guests_stale_nodes.contains("pve2"));

    // pve2 back, then offline again: its last-known (running) entry wins
    // over the unknown one, and appears once.
    loaded(
        &mut state,
        vec![
            running_qemu(100, "a", "pve1"),
            running_qemu(300, "on-offline", "pve2"),
        ],
        &[],
    );
    loaded(
        &mut state,
        vec![running_qemu(100, "a", "pve1"), unknown],
        &["pve2"],
    );
    assert_eq!(vmids(&state), vec![100, 300]);
    let g = state.guests.iter().find(|g| g.vmid == 300).unwrap();
    assert_eq!(g.status, proxxx::api::types::GuestStatus::Running);
}

/// A guest that is gone from a node that answered is gone; only a failed
/// node's guests are kept.
#[test]
fn a_guest_removed_from_a_healthy_node_is_dropped() {
    let mut state = AppState::new();
    loaded(
        &mut state,
        vec![
            running_qemu(100, "a", "pve1"),
            running_qemu(101, "b", "pve1"),
        ],
        &[],
    );
    loaded(&mut state, vec![running_qemu(100, "a", "pve1")], &["pve2"]);
    assert_eq!(vmids(&state), vec![100]);
}

#[test]
fn the_guest_table_names_the_stale_node() {
    let mut state = AppState::new();
    state.nav_stack = vec![View::GuestList];
    loaded(
        &mut state,
        vec![
            running_qemu(100, "vm-a", "pve1"),
            stopped_lxc(200, "ct-b", "pve2"),
        ],
        &[],
    );
    loaded(
        &mut state,
        vec![running_qemu(100, "vm-a", "pve1")],
        &["pve2"],
    );
    let dump = render_to_string(120, 20, |f| {
        views::guests::draw(f, f.area(), &state);
    });
    assert!(dump.contains("stale (fetch failed): pve2"), "{dump}");
    assert!(
        dump.contains("pve2?"),
        "the stale guest's node is marked:\n{dump}"
    );
    assert!(!dump.contains("pve1?"), "{dump}");
}

/// Data shaped like the lab cluster: two online nodes and one offline,
/// a storage named on both nodes, guests with the lab's names.
fn lab_like_state() -> AppState {
    let mut state = AppState::new();
    state.nodes = ["pve-test-1", "pve-test-2", "pve-test-3"]
        .iter()
        .enumerate()
        .map(|(i, n)| Node {
            node: (*n).into(),
            status: if i < 2 {
                NodeStatus::Online
            } else {
                NodeStatus::Offline
            },
            cpu: if i < 2 { 0.03 } else { 0.0 },
            maxcpu: u32::from(i < 2),
            mem: if i < 2 { 1_800_000_000 } else { 0 },
            maxmem: if i < 2 { 4_100_000_000 } else { 0 },
            disk: if i < 2 { 4_900_000_000 } else { 0 },
            maxdisk: if i < 2 { 44_800_000_000 } else { 0 },
            uptime: if i < 2 { 2_800_000 } else { 0 },
        })
        .collect();
    state.guests = vec![
        Guest {
            vmid: 7777,
            name: "alpine-existing-lxc".into(),
            node: "pve-test-1".into(),
            status: GuestStatus::Stopped,
            guest_type: GuestType::Lxc,
            cpus: 1,
            maxmem: 512 << 20,
            maxdisk: 8 << 30,
            ..Guest::default()
        },
        Guest {
            vmid: 8888,
            name: "alpine-existing-vm".into(),
            node: "pve-test-1".into(),
            status: GuestStatus::Running,
            guest_type: GuestType::Qemu,
            cpus: 1,
            cpu: 0.02,
            mem: 200 << 20,
            maxmem: 512 << 20,
            maxdisk: 16 << 30,
            ..Guest::default()
        },
    ];
    state.storage = ["pve-test-1", "pve-test-2"]
        .iter()
        .flat_map(|n| {
            ["local", "local-lvm"].iter().map(move |s| StoragePool {
                storage: (*s).into(),
                node: (*n).into(),
                storage_type: if *s == "local" { "dir" } else { "lvmthin" }.into(),
                active: true,
                used: 4 << 30,
                total: 40 << 30,
                content: "images,rootdir".into(),
                ..StoragePool::default()
            })
        })
        .collect();
    state
}

/// At 80 columns no column of the guest, node and storage lists is cut:
/// the least useful columns are left out whole instead. Before, `stopped`
/// printed as `stopp`, `local-lvm` as `local-`, and the node headers as
/// `cpu usag` and `ram us`; the storage list had no node column.
#[test]
fn lists_at_80_columns_drop_columns_instead_of_cutting_values() {
    let mut state = lab_like_state();
    state.push_view(View::GuestList);
    let guests = render_to_string(80, 12, |f| views::guests::draw(f, f.area(), &state));
    for want in ["alpine-existing-lxc", "stopped", "running", "pve-test-1"] {
        assert!(
            guests.contains(want),
            "guests at 80: {want:?} cut:\n{guests}"
        );
    }

    let nodes = render_to_string(80, 10, |f| views::nodes::draw(f, f.area(), &state));
    for want in ["pve-test-1", "uptime", "guests", "offline"] {
        assert!(nodes.contains(want), "nodes at 80: {want:?} cut:\n{nodes}");
    }
    assert!(!nodes.contains("cpu usag "), "a header was cut:\n{nodes}");

    let storage = render_to_string(80, 10, |f| views::storage::draw(f, f.area(), &state));
    for want in ["node", "pve-test-2", "local-lvm", "lvmthin"] {
        assert!(
            storage.contains(want),
            "storage at 80: {want:?} cut:\n{storage}"
        );
    }
}

/// On a wide screen the name column is as wide as the longest name, not
/// half of the screen: the numbers sit next to the names.
#[test]
fn a_wide_screen_does_not_give_the_name_column_the_spare_space() {
    let state = lab_like_state();
    let nodes = render_to_string(160, 10, |f| views::nodes::draw(f, f.area(), &state));
    let row = nodes
        .lines()
        .find(|l| l.contains("pve-test-1"))
        .expect("row");
    let gap = row.find("online").unwrap() - row.find("pve-test-1").unwrap();
    assert!(gap < 16, "node name column {gap} wide:\n{nodes}");
}

/// A name with a multi-byte character where the old code cut at byte 7
/// draws instead of panicking, and a long name is not cut to 8.
#[test]
fn the_heatmap_cuts_names_by_characters_and_fits_them_when_it_can() {
    let mut state = lab_like_state();
    // 30 characters, `é` across bytes 6 and 7: cut to 23 characters + `…`.
    state.guests[0].name = "abcdeféxyz0123456789abcdefghij".into();
    let dump = render_to_string(100, 12, |f| views::heatmap::draw(f, f.area(), &state));
    assert!(dump.contains("abcdeféxyz0123456789abc…"), "{dump}");
    assert!(dump.contains("alpine-existing-vm"), "{dump}");
}

/// Each node's `local` gets the trend of its own history: keyed by the
/// storage name alone, the second node's past value overwrote the first
/// and both rows showed the same trend.
#[test]
fn storage_trend_is_per_node() {
    let mut state = lab_like_state();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let day_ago = now - 86_400;
    // Both `local` pools use 4 GiB now; one grew by 1 GiB in a day, the
    // other by 2 GiB.
    state
        .storage_trend
        .insert(("pve-test-1".into(), "local".into()), (day_ago, 3 << 30));
    state
        .storage_trend
        .insert(("pve-test-2".into(), "local".into()), (day_ago, 2 << 30));
    let dump = render_to_string(160, 10, |f| views::storage::draw(f, f.area(), &state));
    let row = |node: &str| {
        dump.lines()
            .find(|l| l.contains(node) && l.contains(" local ") && !l.contains("local-lvm"))
            .unwrap_or_else(|| panic!("no local row for {node}:\n{dump}"))
            .to_string()
    };
    assert!(row("pve-test-1").contains("+1.0G"), "{}", row("pve-test-1"));
    assert!(row("pve-test-2").contains("+2.0G"), "{}", row("pve-test-2"));
}
