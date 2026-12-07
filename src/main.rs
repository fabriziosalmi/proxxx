// Bin entry point. Consumes the library via `proxxx::*` rather than
// re-declaring `mod api; mod app; …` — that duplicate-compilation pattern
// caused 50+ spurious "dead code" warnings from clippy because each
// module appeared twice (once per crate target). Now main.rs is a thin
// orchestrator and the lib is the single compilation unit.
use anyhow::Result;
use clap::{CommandFactory, FromArgMatches, Parser};
use tracing::info;

use proxxx::{cli, tui, util};

#[derive(Parser)]
#[command(name = "proxxx", version, about = "The ultimate Proxmox TUI")]
struct Cli {
    /// Subcommand (omit for interactive TUI mode)
    #[command(subcommand)]
    command: Option<cli::Command>,

    /// Connection profile name
    #[arg(long, global = true)]
    profile: Option<String>,

    /// Output format (only in CLI mode)
    #[arg(long, global = true, default_value = "table")]
    format: util::format::OutputFormat,

    /// API token secret. **Visible in the process listing** (`ps`,
    /// `/proc/<pid>/cmdline`) for as long as the command runs, and in
    /// shell history and CI logs. Prefer `--token-secret-file`,
    /// `PROXXX_TOKEN_SECRET`, or the OS keychain: especially for
    /// `daemon serve`, which is long-running.
    #[arg(long, global = true)]
    token_secret: Option<String>,

    /// Read the API token secret from a file.
    ///
    /// Unlike `--token-secret` this leaves nothing in the process
    /// listing. The file must be readable by this process; trailing
    /// whitespace is trimmed. Takes precedence over `--token-secret`
    /// when both are given, because it is the safer of the two and a
    /// caller passing both most likely means the file.
    #[arg(long, global = true, value_name = "PATH")]
    token_secret_file: Option<std::path::PathBuf>,

    /// Require Telegram 2FA for destructive operations in the TUI; refuse destructive CLI commands (exit 8)
    #[arg(long, global = true)]
    secure: bool,
}

/// True when the innermost subcommand's own output flag (`--output`,
/// `--print`, `--json`) was given on the command line, not defaulted.
fn local_output_flag_given(matches: &clap::ArgMatches) -> bool {
    let mut leaf = matches;
    while let Some((_, sub)) = leaf.subcommand() {
        leaf = sub;
    }
    cli::LOCAL_OUTPUT_FLAG_IDS.iter().any(|id| {
        leaf.ids().any(|i| i.as_str() == *id)
            && leaf.value_source(id) == Some(clap::parser::ValueSource::CommandLine)
    })
}

/// `--version` and the startup line: the package version, plus the commit a
/// release build was made from (#384; `release.yml` sets
/// `PROXXX_BUILD_COMMIT`). A local build has no commit to report.
static VERSION: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| version_string(option_env!("PROXXX_BUILD_COMMIT")));

fn version_string(commit: Option<&str>) -> String {
    let version = env!("CARGO_PKG_VERSION");
    match commit.map(str::trim).filter(|c| !c.is_empty()) {
        Some(c) => format!("{version} (commit {})", c.get(..12).unwrap_or(c)),
        None => version.to_string(),
    }
}

#[allow(clippy::too_many_lines)] // audit #272: wide, flat dispatch — see Cargo.toml
fn main() -> Result<()> {
    // #363: positional identifiers refuse "" before any request.
    let matches = proxxx::cli::args::usage_with_parent_positionals(
        proxxx::cli::args::reject_empty_positionals(Cli::command().version(VERSION.as_str())),
    )
    .get_matches();
    let mut cli = Cli::from_arg_matches(&matches).unwrap_or_else(|e| e.exit());
    // #362: the global `--format json` selects JSON for commands with their
    // own output flag, unless that flag was given on the command line.
    if let Some(cmd) = cli.command.as_mut() {
        cli::honour_global_json(cmd, cli.format, local_output_flag_given(&matches));
    }

    // #283 — resolve the file form once, here, so every downstream call
    // site sees one value and neither has to know which flag supplied
    // it. `--token-secret-file` wins when both are given: it is the
    // safer of the two, and a caller passing both most likely means the
    // file.
    let cli_secret: Option<String> = match &cli.token_secret_file {
        Some(path) => {
            let raw = std::fs::read_to_string(path).map_err(|e| {
                anyhow::anyhow!("reading --token-secret-file {}: {e}", path.display())
            })?;
            let trimmed = raw.trim().to_string();
            if trimmed.is_empty() {
                anyhow::bail!("--token-secret-file {} is empty", path.display());
            }
            Some(trimmed)
        }
        None => cli.token_secret.clone(),
    };

    // Tracing → rotating file always; stderr as well outside the TUI
    // (see the block below and #270).
    //
    // (macro audit) — capped log rotation. Without
    // `max_log_files` a daemon left running for months on a flapping
    // network would create one file per day forever (each potentially
    // multi-MB), eventually filling the disk or exhausting inodes.
    // Cap at 14 daily files (~2 weeks of forensic trail) — enough to
    // diagnose any incident without unbounded growth.
    //
    // (audit) — path traversal via $HOME injection.
    //
    // `directories::ProjectDirs` resolves XDG paths via $HOME (or
    // platform equivalents). A hostile $HOME like `/tmp/../../etc`
    // would land logs under `/etc/.local/share/proxxx/`. This is
    // ONLY exploitable if the attacker already controls proxxx's
    // process environment AND proxxx runs as root — at which point
    // they can write to `/etc/` directly, with or without proxxx.
    // The threat model says "the user controls their own env";
    // we don't try to defend against the user attacking themselves.
    //
    // Containerised / system-service deploys should pass an explicit
    // $XDG_DATA_HOME or run as a non-root user — the standard
    // hardening for any XDG-aware tool. proxxx documents this in
    // README; no in-app canonicalisation gate (it would break
    // legitimate $HOME=/var/lib/proxxx setups in containers).
    //
    // `PROXXX_LOG_DIR` (when set and non-empty) relocates the log files;
    // `.cargo/config.toml` points it into the build tree so the binaries
    // the e2e tests spawn do not log into the developer's data dir (#386).
    let log_dir_env = std::env::var_os("PROXXX_LOG_DIR").filter(|d| !d.is_empty());
    let log_dir = match &log_dir_env {
        Some(dir) => std::path::PathBuf::from(dir),
        None => directories::ProjectDirs::from("dev", "proxxx", "proxxx").map_or_else(
            || std::path::PathBuf::from("/tmp/proxxx"),
            |d| d.data_local_dir().to_path_buf(),
        ),
    };
    // #384: the default log dir is also the default audit dir, and it is
    // created here first; created 0755 it held a world-readable log and
    // audit.db. The appender cannot set a file mode, so the dir is the
    // guard: 0700 when created, and the default dir is tightened when it
    // already exists. A pre-existing PROXXX_LOG_DIR is the operator's.
    util::durable::create_private_dir(&log_dir, log_dir_env.is_none())?;
    // The appender writes `<prefix>.<date>.<suffix>`; the startup line below
    // names the file from the same constants (#420).
    const LOG_FILE_PREFIX: &str = "proxxx";
    const LOG_FILE_SUFFIX: &str = "log";
    let file_appender = tracing_appender::rolling::Builder::new()
        .rotation(tracing_appender::rolling::Rotation::DAILY)
        .filename_prefix(LOG_FILE_PREFIX)
        .filename_suffix(LOG_FILE_SUFFIX)
        .max_log_files(14)
        .build(&log_dir)
        .map_err(|e| anyhow::anyhow!("log appender init failed: {e}"))?;
    // The guard flushes the writer's buffer when dropped. Every
    // `std::process::exit` below goes through `exit_flushed`, which drops
    // it first: `process::exit` runs no destructors, so a command that
    // failed could leave the log file empty (the startup record and the
    // error lost; tests/logging_surface_test.rs failed 7 runs in 80 under
    // load).
    let (non_blocking, log_guard) = tracing_appender::non_blocking(file_appender);

    // Audit 2026-09-09 (#270) — two fixes here.
    //
    // 1. STDERR AS WELL AS THE FILE, outside the TUI. "The TUI owns
    //    stdout" is right for the TUI and wrong for everything else: a
    //    daemon under the systemd unit this project recommends produced
    //    a journald stream containing its start and stop lines and
    //    nothing else, forever. Every diagnostic that matters was
    //    diverted to a file the operator had not been told about and no
    //    log shipper was watching — including "freeze: lock unreadable"
    //    (the write kill-switch has disengaged) and "tls_pin_mode is not
    //    recognised" (certificate pinning is off).
    //
    //    stderr, not stdout: `--format json` and `state export` write
    //    machine-readable output to stdout, and log lines interleaved
    //    with it would corrupt every pipeline.
    //
    // 2. `RUST_LOG` IS HONOURED. The filter was the compile-time literal
    //    "proxxx=debug", so every request URL was written to disk on
    //    every run and retained for 14 days, while an operator debugging
    //    a TLS or russh problem could not raise those crates above their
    //    defaults. Worse, setting `RUST_LOG` silently did nothing, which
    //    is more misleading than not supporting it.
    //
    //    The default drops to `info` for the file too: `debug` was
    //    logging a line per HTTP request, which is a lot of disk for a
    //    long-running daemon and is one `RUST_LOG=proxxx=debug` away
    //    when someone actually needs it.
    //
    // 3. THE TERMINAL GETS LESS THAN THE FILE. With `RUST_LOG` unset, a
    //    one-shot command at a terminal prints only warnings and errors
    //    on stderr; daemons and non-terminal stderr keep `info` (see
    //    `cli::stderr_log_directive`). The file always keeps `info`, and
    //    without colour codes: escape sequences in a log file break
    //    `grep` and every log shipper that reads it.
    let filter = || {
        tracing_subscriber::EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("proxxx=info"))
    };
    match &cli.command {
        None => {
            tracing_subscriber::fmt()
                .with_writer(non_blocking)
                .with_ansi(false)
                .with_env_filter(filter())
                .init();
        }
        Some(cmd) => {
            use tracing_subscriber::layer::SubscriberExt as _;
            use tracing_subscriber::util::SubscriberInitExt as _;
            use tracing_subscriber::Layer as _;
            let stderr_is_terminal = std::io::IsTerminal::is_terminal(&std::io::stderr());
            let stderr_filter = tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| {
                    tracing_subscriber::EnvFilter::new(cli::stderr_log_directive(
                        cmd,
                        stderr_is_terminal,
                    ))
                });
            tracing_subscriber::registry()
                .with(
                    tracing_subscriber::fmt::layer()
                        .with_writer(non_blocking)
                        .with_ansi(false)
                        .with_filter(filter()),
                )
                .with(
                    tracing_subscriber::fmt::layer()
                        .with_writer(util::term_gate::GatedStderrMakeWriter::stderr())
                        .with_ansi(stderr_is_terminal)
                        .with_filter(stderr_filter),
                )
                .init();
        }
    }

    info!(
        "proxxx v{} starting (log file: {})",
        VERSION.as_str(),
        log_dir
            .join(format!("{LOG_FILE_PREFIX}.<date>.{LOG_FILE_SUFFIX}"))
            .display()
    );

    // flight recorder: install the flight-recorder panic hook BEFORE the
    // tokio runtime / TUI / CLI runs. This way a panic anywhere — in
    // either mode — restores the terminal and writes the trace to the
    // audit log. Idempotent: the install function guards against a
    // second tui::run-side install layering on top.
    util::panic_hook::set_log_file(
        &log_dir.join(format!("{LOG_FILE_PREFIX}.<date>.{LOG_FILE_SUFFIX}")),
    );
    util::panic_hook::install();

    let rt = tokio::runtime::Runtime::new()?;

    // `single_match_else` would suggest `if let Some(cmd) = cli.command
    // { … } else { … }` which forces a 120-line dedent of the CLI arm
    // for zero readability gain — the two branches are genuinely
    // symmetrical ("either a CLI subcommand OR fall into the TUI
    // run-loop"), which `match` expresses better than an `if let`.
    #[allow(clippy::single_match_else)]
    match cli.command {
        // CLI mode: no ratatui, no crossterm, just stdout
        Some(cmd) => {
            if let cli::Command::Completions { shell } = &cmd {
                let mut clap_cmd = Cli::command();
                clap_complete::generate(*shell, &mut clap_cmd, "proxxx", &mut std::io::stdout());
                return Ok(());
            }

            // Fleet is a read-only full-screen TUI, not a stdout
            // command — intercept it before `cli::execute` (mirrors the
            // Completions early-exit). It aggregates ALL profiles, so it
            // ignores `--profile`; `--secure` is irrelevant (no writes).
            // Drill-in loop: pressing Enter on a cluster returns its
            // profile name; we open that profile's full single-profile
            // TUI, then re-enter the fleet view when the user quits it.
            if matches!(cmd, cli::Command::Fleet) {
                if let Err(e) = cli::refuse_cli_secret_for_fanout(cli_secret.as_deref(), "fleet") {
                    // Same exit code as the CLI path maps a ConfigError to.
                    eprintln!("Fatal Error: {e:#}");
                    exit_flushed(log_guard, 3);
                }
                rt.block_on(async {
                    while let Some(profile) = tui::fleet::run_fleet(None).await? {
                        // Hold the terminal gate across the drill-in handoff so
                        // `tui::run`'s pre-`TerminalGuard` `PxClient::new` log
                        // cannot write to stderr between leaving the fleet
                        // alternate screen and entering the single-profile one.
                        let _drill_gate = util::term_gate::acquire();
                        // Open the selected cluster's full TUI. Its own
                        // profile-switch return value is ignored — on exit
                        // we always come back to the fleet overview.
                        let _ = tui::run(Some(&profile), None, cli.secure).await?;
                    }
                    Ok::<(), anyhow::Error>(())
                })?;
                return Ok(());
            }

            match rt.block_on(cli::execute(
                cmd,
                cli.profile.as_deref(),
                cli_secret.as_deref(),
                cli.secure,
                cli.format,
            )) {
                Ok((result, exit_code)) => {
                    // `Value::Null` is the convention for commands
                    // that have already printed their full output
                    // directly to stdout (e.g. `state export` emits
                    // raw TOML; re-serialising through the format
                    // pipeline would either escape the newlines or
                    // wrap the document in a JSON array). Skip the
                    // print step entirely on Null and exit cleanly.
                    if !result.is_null() {
                        // Ensure the output is a JSON array if Json
                        // format is requested.
                        let result_array = if matches!(
                            cli.format,
                            util::format::OutputFormat::Json
                                | util::format::OutputFormat::JsonEnvelope
                        ) && !result.is_array()
                        {
                            serde_json::json!([result])
                        } else {
                            result
                        };

                        let _ = util::format::print(&result_array, cli.format);
                    }
                    if exit_code != 0 {
                        exit_flushed(log_guard, exit_code);
                    }
                }
                Err(e) => {
                    // Phase 10 audit fix: walk the anyhow chain for a
                    // typed ApiError and surface its actionable hint
                    // alongside the error. The v0.1.10 audit found that
                    // is_unauthorized() / is_not_found() / etc. were
                    // defined on ApiError but had zero call sites — the
                    // typed-error architecture existed but the operator
                    // saw the same generic message for 401/403/404/595.
                    // The hint is the differentiator: "rotate token via
                    // `proxxx init --interactive`" beats "Proxmox rejected
                    // our credentials" without follow-up.
                    let hint = proxxx::api::error::extract_hint(&e);
                    // Phase 11 — typed exit codes per docs/reference/
                    // exit-codes.md. The doc has shipped the contract
                    // for releases but proxxx itself always exited 1.
                    // Walk the chain for typed errors and map: ApiError
                    // variants → 4/5/7/1, PreflightRefusal → 6.
                    // Anything else falls back to 1.
                    let typed_exit = e.chain().find_map(|cause| {
                        if let Some(api) = cause.downcast_ref::<proxxx::api::ApiError>() {
                            return Some(api.exit_code());
                        }
                        if cause
                            .downcast_ref::<proxxx::app::preflight::PreflightRefusal>()
                            .is_some()
                        {
                            return Some(proxxx::app::preflight::PreflightRefusal::EXIT_CODE);
                        }
                        // Phase 15 — typed config-load errors. The doc
                        // has promised exit 3 for "Configuration error"
                        // since v0.1.10 but every config-load failure
                        // fell through to 1 because the variants didn't
                        // exist. Same downcast pattern as the two above.
                        if cause
                            .downcast_ref::<proxxx::config::ConfigError>()
                            .is_some()
                        {
                            return Some(proxxx::config::ConfigError::EXIT_CODE);
                        }
                        // Read-only profile lock — exit 8, the same
                        // "mutation refused by a local lock" family as
                        // the incident freeze below.
                        if cause
                            .downcast_ref::<proxxx::config::ReadOnlyRefusal>()
                            .is_some()
                        {
                            return Some(proxxx::config::ReadOnlyRefusal::EXIT_CODE);
                        }
                        // Incident lockdown — exit 8 maps to the
                        // "fleet is frozen, refused mutation" case.
                        if cause
                            .downcast_ref::<proxxx::incident::FreezeRefusal>()
                            .is_some()
                        {
                            return Some(proxxx::incident::FreezeRefusal::EXIT_CODE);
                        }
                        // CLI `--secure` destructive-op gate (#338) — exit 8,
                        // same "mutation refused by a local lock" family.
                        if cause
                            .downcast_ref::<proxxx::hitl::SecureModeRefusal>()
                            .is_some()
                        {
                            return Some(proxxx::hitl::SecureModeRefusal::EXIT_CODE);
                        }
                        // Write-ahead audit log failure (#344) — exit 8,
                        // same "mutation refused by a local lock" family:
                        // no mutation without a tamper-evident audit record.
                        if cause
                            .downcast_ref::<proxxx::audit::AuditWriteRefusal>()
                            .is_some()
                        {
                            return Some(proxxx::audit::AuditWriteRefusal::EXIT_CODE);
                        }
                        None
                    });
                    let exit_code = typed_exit.unwrap_or(1);
                    if matches!(
                        cli.format,
                        util::format::OutputFormat::Json | util::format::OutputFormat::JsonEnvelope
                    ) {
                        match util::format::render_fatal_error(&e, exit_code, hint, cli.format) {
                            Ok(s) => println!("{s}"),
                            Err(_) => println!(
                                "[{{\"error\":\"<unrenderable>\",\"causes\":[],\"exit_code\":{exit_code},\"status\":\"fatal_error\"}}]"
                            ),
                        }
                    } else {
                        // `{:#}` renders the anyhow Error chain — outermost
                        // context first, then `: <next>` for each wrapped
                        // cause. Without this, every "Failed to parse
                        // response from /X" message hid the actual serde
                        // / TLS / IO error one level down, leaving the
                        // operator with nothing to act on.
                        // Wrapped between words on a terminal.
                        util::wrap::eprint_wrapped(&format!("Fatal Error: {e:#}"), 2);
                        if let Some(h) = hint {
                            util::wrap::eprint_wrapped(&format!("  hint: {h}"), 2);
                        }
                    }
                    exit_flushed(log_guard, exit_code);
                }
            }
        }
        // TUI mode: full ratatui. Loops when user requests a profile
        // switch (tui::run returns Some(name)); exits on normal quit.
        None => {
            let mut active_profile: Option<String> = cli.profile.clone();
            // #374: the CLI secret belongs to the profile the TUI started
            // on. After an in-app profile switch the next profile resolves
            // its own secret, so one cluster's credential is never sent to
            // another.
            let mut secret_for_profile = cli_secret;
            loop {
                let next = rt.block_on(tui::run(
                    active_profile.as_deref(),
                    secret_for_profile.as_deref(),
                    cli.secure,
                ))?;
                match next {
                    Some(name) => {
                        active_profile = Some(name);
                        secret_for_profile = None;
                    }
                    None => break,
                }
            }
        }
    }

    Ok(())
}

/// Drop the log writer's guard, which flushes what it buffered to the log
/// file, then exit with `code`. `std::process::exit` alone runs no
/// destructors.
fn exit_flushed(log_guard: tracing_appender::non_blocking::WorkerGuard, code: i32) -> ! {
    drop(log_guard);
    std::process::exit(code)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    /// The flag pair is exclusive, and `access password` needs one of them.
    #[test]
    fn password_flags_are_exclusive_and_one_is_required() {
        let parse = |args: &[&str]| Cli::try_parse_from(args).map(|_| ());
        assert!(parse(&["proxxx", "access", "password", "a@pve", "--password-stdin"]).is_ok());
        assert!(parse(&["proxxx", "access", "password", "a@pve", "--password", "x"]).is_ok());
        assert!(parse(&["proxxx", "access", "password", "a@pve"]).is_err());
        assert!(parse(&[
            "proxxx",
            "access",
            "password",
            "a@pve",
            "--password",
            "x",
            "--password-stdin"
        ])
        .is_err());
        assert!(parse(&[
            "proxxx",
            "access",
            "user-create",
            "a@pve",
            "--password",
            "x",
            "--password-stdin"
        ])
        .is_err());
    }

    fn collect_global_arg_collisions(
        cmd: &clap::Command,
        path: &str,
        global_ids: &BTreeSet<String>,
        collisions: &mut Vec<String>,
    ) {
        for sub in cmd.get_subcommands() {
            let sub_path = format!("{path} {}", sub.get_name());
            for arg in sub.get_arguments() {
                let id = arg.get_id().as_str();
                // `incident freeze` and `incident thaw` (`src/cli/incident.rs:50,64`)
                // declare a local `profile` with the same id and the same type
                // (`Option<String>`) as the global `--profile`. Clap fills both fields
                // from either position (verified by parse assertions below), so it does
                // not panic and does not misroute; it is exempted as a deliberate,
                // harmless duplicate.
                if (sub_path == "proxxx incident freeze" || sub_path == "proxxx incident thaw")
                    && id == "profile"
                {
                    continue;
                }
                if global_ids.contains(id) {
                    collisions.push(format!("{sub_path} (arg `{id}`)"));
                }
            }
            collect_global_arg_collisions(sub, &sub_path, global_ids, collisions);
        }
    }

    #[test]
    fn no_subcommand_arg_collides_with_global_args() {
        let root = Cli::command();
        let global_ids: BTreeSet<String> = root
            .get_arguments()
            .filter(|a| a.is_global_set())
            .map(|a| a.get_id().as_str().to_owned())
            .collect();
        assert!(
            !global_ids.is_empty(),
            "expected at least one global argument on root Cli"
        );

        let mut collisions = Vec::new();
        collect_global_arg_collisions(&root, root.get_name(), &global_ids, &mut collisions);
        assert!(
            collisions.is_empty(),
            "subcommands define arguments whose id collides with a global argument: [{}]",
            collisions.join(", ")
        );
    }

    #[test]
    fn formerly_colliding_subcommands_parse_without_panic() {
        Cli::try_parse_from(["proxxx", "audit", "export"]).unwrap();
        Cli::try_parse_from(["proxxx", "audit", "export", "--export-format", "csv"]).unwrap();
        Cli::try_parse_from(["proxxx", "events", "stream"]).unwrap();
        let events_json =
            Cli::try_parse_from(["proxxx", "--format", "json", "events", "stream"]).unwrap();
        assert!(matches!(
            events_json.format,
            util::format::OutputFormat::Json
        ));
        Cli::try_parse_from(["proxxx", "import", "x.vmdk", "--source-format", "vmdk"]).unwrap();

        let bad_export =
            Cli::try_parse_from(["proxxx", "audit", "export", "--export-format", "xml"]);
        assert!(
            bad_export.is_err(),
            "expected --export-format xml to be rejected by clap"
        );

        let bad_import =
            Cli::try_parse_from(["proxxx", "import", "x.vmdk", "--source-format", "iso"]);
        assert!(
            bad_import.is_err(),
            "expected --source-format iso to be rejected by clap"
        );

        let freeze_before = Cli::try_parse_from([
            "proxxx",
            "--profile",
            "prod",
            "incident",
            "freeze",
            "--reason",
            "x",
        ])
        .unwrap();
        assert_eq!(freeze_before.profile.as_deref(), Some("prod"));
        assert_eq!(
            format!("{:?}", freeze_before.command),
            "Some(Incident { action: Freeze { reason: \"x\", ttl: None, profile: Some(\"prod\") } })"
        );

        let freeze_after = Cli::try_parse_from([
            "proxxx",
            "incident",
            "freeze",
            "--reason",
            "x",
            "--profile",
            "prod",
        ])
        .unwrap();
        assert_eq!(freeze_after.profile.as_deref(), Some("prod"));
        assert_eq!(
            format!("{:?}", freeze_after.command),
            "Some(Incident { action: Freeze { reason: \"x\", ttl: None, profile: Some(\"prod\") } })"
        );

        let freeze_none =
            Cli::try_parse_from(["proxxx", "incident", "freeze", "--reason", "x"]).unwrap();
        assert_eq!(freeze_none.profile, None);
        assert_eq!(
            format!("{:?}", freeze_none.command),
            "Some(Incident { action: Freeze { reason: \"x\", ttl: None, profile: None } })"
        );
    }

    /// #384: a release build reports the commit it was built from.
    #[test]
    fn the_version_names_the_build_commit_when_there_is_one() {
        let v = env!("CARGO_PKG_VERSION");
        assert_eq!(
            super::version_string(Some("3c206c0a1b2c3d4e5f60718293a4b5c6d7e8f901")),
            format!("{v} (commit 3c206c0a1b2c)")
        );
        assert_eq!(
            super::version_string(Some("abc")),
            format!("{v} (commit abc)")
        );
        assert_eq!(super::version_string(Some("  ")), v);
        assert_eq!(super::version_string(None), v);
    }

    fn collect_help(cmd: &clap::Command, path: &str, out: &mut String) {
        out.push_str(&format!("===== {path} --help =====\n"));
        out.push_str(&cmd.clone().render_long_help().to_string());
        out.push('\n');
        for sub in cmd.get_subcommands().filter(|s| s.get_name() != "help") {
            collect_help(sub, &format!("{path} {}", sub.get_name()), out);
        }
    }

    /// #296: the `--help` of every command, built the way `main` builds
    /// the parser. A renamed flag, a dropped subcommand or a changed
    /// default shows up as a snapshot diff, so the documented CLI cannot
    /// drift from the binary unnoticed. After an intended change, review
    /// the diff and accept it with `cargo insta review` (or
    /// `INSTA_UPDATE=always cargo test --bin proxxx`).
    #[test]
    fn every_command_help_matches_the_snapshot() {
        let mut root = proxxx::cli::args::usage_with_parent_positionals(
            proxxx::cli::args::reject_empty_positionals(Cli::command()),
        );
        root.build();
        let mut out = String::new();
        collect_help(&root, "proxxx", &mut out);
        insta::assert_snapshot!("cli_help", out);
    }

    /// The help is written for the person running proxxx: no issue or
    /// audit references, no notes about how a bug was found, no Rust type
    /// paths, no em dashes. Every page of the command tree is checked, so
    /// a doc comment written for a reviewer fails here instead of
    /// reaching `--help`.
    #[test]
    fn the_help_is_written_for_users() {
        let mut root = proxxx::cli::args::usage_with_parent_positionals(
            proxxx::cli::args::reject_empty_positionals(Cli::command()),
        );
        root.build();
        let mut out = String::new();
        collect_help(&root, "proxxx", &mut out);
        type Rule = (&'static str, fn(&str) -> bool);
        let rules: [Rule; 8] = [
            ("an issue or PR number", |l| {
                l.match_indices('#')
                    .any(|(i, _)| l[i + 1..].chars().take_while(char::is_ascii_digit).count() >= 2)
            }),
            ("an audit reference", |l| {
                let l = l.to_ascii_lowercase();
                l.contains("audit #") || l.contains("audit 20") || l.contains("(audit")
            }),
            ("a bug note", |l| l.to_ascii_lowercase().contains("bug #")),
            ("an epic or follow-up", |l| {
                let l = l.to_ascii_lowercase();
                l.contains("epic") || l.contains("follow-up") || l.contains("deferred to")
            }),
            ("a note on how it was fixed", |l| {
                let l = l.to_ascii_lowercase();
                l.contains("was missing") || l.contains("pre-fix") || l.contains("caller would")
            }),
            ("a Rust type path", |l| {
                l.split(|c: char| !(c.is_alphanumeric() || c == ':' || c == '_'))
                    .any(|w| {
                        w.split_once("::").is_some_and(|(a, b)| {
                            a.starts_with(char::is_uppercase) && b.starts_with(char::is_uppercase)
                        })
                    })
            }),
            ("MVP", |l| l.contains("MVP")),
            ("an em dash", |l| l.contains('\u{2014}')),
        ];
        let mut found: Vec<String> = Vec::new();
        for line in out.lines() {
            for (what, hit) in &rules {
                if hit(line) {
                    let entry = format!("{what}: {}", line.trim());
                    if !found.contains(&entry) {
                        found.push(entry);
                    }
                }
            }
        }
        assert!(
            found.is_empty(),
            "{} help lines are not written for users:\n{}",
            found.len(),
            found.join("\n")
        );
    }

    /// #296: every entry point in the process table of `ARCHITECTURE.md`
    /// is a command line this parser accepts.
    #[test]
    fn the_process_table_names_real_commands() {
        let doc = include_str!("../ARCHITECTURE.md");
        let table = doc
            .split("## Process model")
            .nth(1)
            .and_then(|rest| rest.split("\n## ").next())
            .expect("process model section");
        let mut checked = 0;
        for row in table.lines().filter(|l| l.starts_with("| ")) {
            let Some(cmd) = row.split('`').nth(1) else {
                continue;
            };
            if !cmd.starts_with("proxxx") || cmd.contains('<') {
                continue;
            }
            let parsed = Cli::try_parse_from(cmd.split_whitespace());
            assert!(parsed.is_ok(), "`{cmd}` does not parse: {:?}", parsed.err());
            checked += 1;
        }
        assert!(
            checked >= 7,
            "only {checked} commands found in the process table"
        );
    }
}
