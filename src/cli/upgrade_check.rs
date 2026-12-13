//! `proxxx upgrade-check --target <version>` — pre-flight scanner
//! for PVE major upgrades.
//!
//! The "Friday upgrade → Saturday emergency" failure mode comes
//! from breaking changes (removed endpoints, deprecated config
//! fields, changed defaults) that nobody noticed until after the
//! reboot. This scanner runs the equivalent of `pve8to9`'s checks
//! cluster-wide PLUS scans proxxx's own config for fields that will
//! break in the target version.
//!
//! ## What lands in this MVP
//!
//! - **Bundled rule set** at compile time. Each rule has a `target`
//!   (the upgrade target it applies to), `severity`, `component`,
//!   `description`, and `remediation`. Rules are easy to add: append
//!   a new [`UpgradeRule`] to [`RULES`].
//! - **Cluster scan**: hits every node's `/version` endpoint and
//!   reports anything below the target version (still on the
//!   pre-upgrade major).
//! - **Security advisories**: reads every node's installed package
//!   versions (`/nodes/{node}/apt/versions`) and lists each package below
//!   the version that fixes a published Proxmox advisory (see
//!   [`ADVISORIES`]). This is patch currency, independent of the upgrade
//!   target, so it is reported apart from the findings (`advisories`,
//!   `advisories_unchecked` in JSON) and never changes `result` or the
//!   exit code, not even when a node's package list cannot be read.
//! - **Config scan**: reads the live `ProfileConfig` and checks
//!   known-deprecated fields against the rules.
//! - **Output**: text (default) for humans; JSON for CI gating.
//! - **Exit code**: 0 on info/warn only; 1 on any `block`-severity
//!   finding or when a node could not be checked (indeterminate, #355);
//!   2 for a target with no rules. Operators can `proxxx upgrade-check --target 9.x ||
//!   echo "DO NOT UPGRADE"` in their CI pipelines.
//!
//! ## Scope deferred per #60
//!
//! - **`pve8to9` parity** — the full perl script checks ~30 things
//!   (apt sources, ceph version, corosync version, free space,
//!   kernel modules, etc.). Implementing each requires SSH + bash
//!   probing. v1 covers the PVE-version-floor check; the rest is
//!   one PR per category.
//! - **Audit-log scan** for deprecated endpoint usage. Requires
//!   walking `audit_log.params_json` against an endpoint-removal
//!   list. Separate work.
//! - **Per-guest scan** (cloud-init schema drift, OS support matrix).
//!   Touches guest config; out-of-scope for the platform pre-flight.

use anyhow::Result;
use serde::Serialize;
use serde_json::Value;
use std::sync::Arc;

use crate::api::{ProxmoxGateway, PxClient};

/// Severity ladder. `Block` flips the CLI exit code to 1 so
/// `proxxx upgrade-check && proxxx patch apply` gates correctly.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Informational only: no action needed.
    Info,
    /// Should be addressed before upgrade; doesn't gate.
    Warn,
    /// Will break on upgrade. Gates the exit code.
    Block,
}

/// One bundled rule. `'static` everywhere: the rule table is a
/// compile-time const.
#[derive(Debug, Clone, Serialize)]
pub struct UpgradeRule {
    /// Target version this rule applies to (e.g. `"9"`). A scan
    /// for `--target 9.x` runs every rule whose target string is
    /// a prefix match for the requested target's major.
    pub target: &'static str,
    pub severity: Severity,
    /// Short component tag for grouping output (`"config"`,
    /// `"node"`, `"ceph"`, `"corosync"`, etc.).
    pub component: &'static str,
    /// One-line description. Imperative or declarative: both
    /// styles are fine.
    pub description: &'static str,
    /// Numbered remediation steps in one string. Concrete enough
    /// for an operator to act without lookups.
    pub remediation: &'static str,
    /// URL or wiki anchor with the canonical reference. Empty
    /// when no public reference exists (e.g. proxxx-internal).
    pub reference: &'static str,
}

/// The bundled rule set. Append-only: never remove a rule once
/// shipped because operators may script against the `component` +
/// `description` text.
pub const RULES: &[UpgradeRule] = &[
    // ── PVE 8 → 9 ───────────────────────────────────────────────
    UpgradeRule {
        target: "9",
        severity: Severity::Block,
        component: "node",
        description: "Node running pre-9.x PVE: upgrade in place is required before \
                      target 9.x features (state apply, new firewall syntax) work.",
        remediation: "1. `apt update && apt full-upgrade` on each node. \
                      2. Reboot one node at a time (drain HA-managed guests first). \
                      3. Re-run `proxxx upgrade-check --target 9.x` until all nodes report 9.x.",
        reference: "https://pve.proxmox.com/wiki/Upgrade_from_8_to_9",
    },
    UpgradeRule {
        target: "9",
        severity: Severity::Warn,
        component: "config",
        description: "Config has `verify_tls = false`: PVE 9.x ships stricter TLS \
                      defaults; consider rotating to a proper certificate before \
                      upgrade so you don't lose the option to enable verification.",
        remediation: "1. Install a real cert on every pveproxy (Let's Encrypt or \
                      private CA). \
                      2. Update `config.toml` → `verify_tls = true`. \
                      3. Probe with `proxxx doctor` to confirm.",
        reference: "https://pve.proxmox.com/wiki/Certificate_Management",
    },
    UpgradeRule {
        target: "9",
        severity: Severity::Info,
        component: "feature",
        description: "PVE 9.x adds the cluster-firewall syntax `direction = forward`: \
                      proxxx's state-apply layer (`proxxx state apply`) handles this \
                      natively from the export side. No action needed for current users.",
        remediation: "No action: informational. Operators upgrading from `proxxx ≤ 0.1.x` \
                      should re-export firewall state after upgrade.",
        reference: "",
    },
];

/// Find every rule that applies to the requested target. Match is
/// prefix-based on `major`: `--target 9.1.1` matches rules with
/// `target = "9"` or `target = "9.1"`.
#[must_use]
pub fn rules_for_target(target: &str) -> Vec<&'static UpgradeRule> {
    let target_major = target.split('.').next().unwrap_or(target);
    RULES.iter().filter(|r| r.target == target_major).collect()
}

/// One published Proxmox security advisory, keyed on the Debian package
/// that carries the fix. Unlike [`RULES`], advisories are about patch
/// currency, not the upgrade target: they are evaluated on every scan,
/// reported at `warn` in their own list, and never change `result` or the
/// exit code. Append-only, for the same reason [`RULES`] is.
#[derive(Debug, Clone, Serialize)]
pub struct SecurityAdvisory {
    /// Proxmox advisory ID, e.g. `PSA-2026-00124-1`.
    pub id: &'static str,
    /// Debian package name as it appears in `/nodes/{node}/apt/versions`.
    pub package: &'static str,
    /// First package version that carries the fix. A node whose installed
    /// version compares lower (see [`deb_version_lt`]) is flagged.
    pub fixed_version: &'static str,
    pub severity: Severity,
    pub description: &'static str,
    pub remediation: &'static str,
    pub reference: &'static str,
}

/// Proxmox VE security advisories of 2026-12-10, each pinned to the
/// package version its post names as fixed. Source: the Proxmox forum
/// thread "Proxmox Virtual Environment - Security Advisories", one post per
/// advisory (`reference`). PSA-2026-00120-1 of the same day is not listed:
/// its post names `pve-manager, libpve-cluster-api-perl` as the packages but
/// `libpve-cluster-perl >= 9.1.12` as the fix, so the package to check is
/// not clear from the advisory itself.
pub const ADVISORIES: &[SecurityAdvisory] = &[
    SecurityAdvisory {
        id: "PSA-2026-00122-1",
        package: "libpve-access-control",
        fixed_version: "9.2.4",
        severity: Severity::Warn,
        description: "User config newline injection via OIDC claims.",
        remediation: "Upgrade libpve-access-control to 9.2.4 or later on the node \
                      (`apt update && apt full-upgrade`).",
        reference: "https://forum.proxmox.com/threads/proxmox-virtual-environment-security-advisories.149331/post-878103",
    },
    SecurityAdvisory {
        id: "PSA-2026-00123-1",
        package: "libpve-access-control",
        fixed_version: "9.2.4",
        severity: Severity::Warn,
        description: "Incomplete privilege check for legacy TFA keys.",
        remediation: "Upgrade libpve-access-control to 9.2.4 or later on the node \
                      (`apt update && apt full-upgrade`).",
        reference: "https://forum.proxmox.com/threads/proxmox-virtual-environment-security-advisories.149331/post-878104",
    },
    SecurityAdvisory {
        id: "PSA-2026-00124-1",
        package: "pve-container",
        fixed_version: "6.1.29",
        severity: Severity::Warn,
        description: "LXC local privilege escalation via custom environment: whoever can set a \
                      container's `env` or `lxc.environment.runtime` can run code as \
                      host root.",
        remediation: "Upgrade pve-container to 6.1.29 or later on the node \
                      (`apt update && apt full-upgrade`).",
        reference: "https://forum.proxmox.com/threads/proxmox-virtual-environment-security-advisories.149331/post-878105",
    },
    SecurityAdvisory {
        id: "PSA-2026-00125-1",
        package: "pve-container",
        fixed_version: "6.1.29",
        severity: Severity::Warn,
        description: "LXC host file leak during setup: symlinks planted in a container or \
                      template rootfs can leak host file contents in error messages.",
        remediation: "Upgrade pve-container to 6.1.29 or later on the node \
                      (`apt update && apt full-upgrade`).",
        reference: "https://forum.proxmox.com/threads/proxmox-virtual-environment-security-advisories.149331/post-878106",
    },
    SecurityAdvisory {
        id: "PSA-2026-00126-1",
        package: "libpve-access-control",
        fixed_version: "9.2.4",
        severity: Severity::Warn,
        description: "Missing protection of the TFA of root@pam: a user administrator can \
                      delete the root@pam entry, which is re-added without TFA.",
        remediation: "Upgrade libpve-access-control to 9.2.4 or later on the node \
                      (`apt update && apt full-upgrade`).",
        reference: "https://forum.proxmox.com/threads/proxmox-virtual-environment-security-advisories.149331/post-878107",
    },
    SecurityAdvisory {
        id: "PSA-2026-00127-1",
        package: "libpve-cluster-api-perl",
        fixed_version: "9.1.18",
        severity: Severity::Warn,
        description: "Insecure permissions on /etc/corosync/authkey: a node that joins a \
                      cluster creates the key world-readable.",
        remediation: "Upgrade libpve-cluster-api-perl to 9.1.18 or later on the node \
                      (`apt update && apt full-upgrade`).",
        reference: "https://forum.proxmox.com/threads/proxmox-virtual-environment-security-advisories.149331/post-878111",
    },
    SecurityAdvisory {
        id: "PSA-2026-00128-1",
        package: "qemu-server",
        fixed_version: "9.2.19",
        severity: Severity::Warn,
        description: "Unsalted password hash leak for Cloud-Init enabled Windows VMs: read \
                      access to the Cloud-Init metadata allows brute-forcing the password.",
        remediation: "Upgrade qemu-server to 9.2.19 or later on the node \
                      (`apt update && apt full-upgrade`).",
        reference: "https://forum.proxmox.com/threads/proxmox-virtual-environment-security-advisories.149331/post-878112",
    },
];

/// Compare two Debian-style version strings for `installed < fixed`.
///
/// This is a deliberately small comparator sized for the dotted-numeric
/// Proxmox package versions in [`ADVISORIES`] (e.g. `6.1.28` vs `6.1.29`).
/// It drops an epoch (`N:` prefix) and any Debian revision (everything from
/// the first `-`), then compares the remaining numeric components left to
/// right, padding the shorter side with zeros. Non-numeric separators are
/// treated as component boundaries; a component that does not parse as a
/// number counts as zero. It is not a full `dpkg --compare-versions`
/// (no `~`, alphabetic, or revision ordering) and is not meant to be.
#[must_use]
pub fn deb_version_lt(installed: &str, fixed: &str) -> bool {
    fn components(v: &str) -> Vec<u64> {
        let v = v.split_once(':').map_or(v, |(_, rest)| rest);
        let upstream = v.split('-').next().unwrap_or(v);
        upstream
            .split(|c: char| !c.is_ascii_digit())
            .filter(|s| !s.is_empty())
            .map(|s| s.parse::<u64>().unwrap_or(0))
            .collect()
    }
    let a = components(installed);
    let b = components(fixed);
    for i in 0..a.len().max(b.len()) {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        if x != y {
            return x < y;
        }
    }
    false
}

/// A node with an installed package below an advisory's fixed version.
#[derive(Debug, Clone, Serialize)]
pub struct AdvisoryFinding {
    /// Proxmox advisory ID, e.g. `PSA-2026-00124-1`.
    pub id: &'static str,
    pub node: String,
    pub package: &'static str,
    pub installed: String,
    pub fixed_version: &'static str,
    pub severity: Severity,
    pub description: &'static str,
    pub remediation: &'static str,
    pub reference: &'static str,
}

/// Match one node's package list against [`ADVISORIES`]. The installed
/// version is `OldVersion`: PVE puts the apt candidate in `Version`, so after
/// an `apt update` without an upgrade `Version` already shows the fixed
/// release while the node still runs the vulnerable one. PVE leaves
/// `OldVersion` out for a package that is not installed, so such a row is
/// skipped. A package in state `ConfigFiles` or `NotInstalled` is skipped
/// too: only its configuration is left, so there is nothing to patch. A row
/// without a state is taken as installed, so a response that omits the field
/// cannot hide a vulnerable package.
#[must_use]
pub fn advisory_findings(
    node: &str,
    pkgs: &[crate::api::types::AptInstalledPackage],
) -> Vec<AdvisoryFinding> {
    ADVISORIES
        .iter()
        .filter_map(|adv| {
            let pkg = pkgs.iter().find(|p| {
                p.package == adv.package
                    && (p.current_state.is_empty() || p.current_state == "Installed")
            })?;
            let installed = &pkg.old_version;
            if installed.is_empty() || !deb_version_lt(installed, adv.fixed_version) {
                return None;
            }
            Some(AdvisoryFinding {
                id: adv.id,
                node: node.to_owned(),
                package: adv.package,
                installed: installed.clone(),
                fixed_version: adv.fixed_version,
                severity: adv.severity,
                description: adv.description,
                remediation: adv.remediation,
                reference: adv.reference,
            })
        })
        .collect()
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub rule_id: usize,
    pub severity: Severity,
    pub component: &'static str,
    pub description: &'static str,
    pub remediation: &'static str,
    pub reference: &'static str,
    /// Per-node context when the finding came from a per-node
    /// check (e.g. version floor). Empty for global findings.
    pub node: Option<String>,
    /// Free-form additional detail (current value, observed
    /// version, etc.) that the static rule text can't carry.
    pub detail: Option<String>,
}

#[derive(Debug, clap::Args)]
pub struct UpgradeCheckArgs {
    /// Upgrade target version (e.g. `9.1`, `9.x`, `10`). Match is
    /// prefix-based on the major; minor/patch are accepted but
    /// only the major is used for rule filtering.
    #[arg(long)]
    pub target: String,

    /// Output format. `text` (default) for humans, `json` for CI.
    #[arg(long, value_enum, default_value_t = UpgradeOutput::Text)]
    pub output: UpgradeOutput,
}

#[derive(Debug, Clone, Copy, clap::ValueEnum, Default)]
pub enum UpgradeOutput {
    #[default]
    Text,
    Json,
}

#[allow(clippy::too_many_lines)] // audit #272: wide, flat dispatch — see Cargo.toml
pub async fn execute_upgrade_check(
    client: &Arc<PxClient>,
    config: &crate::config::ProfileConfig,
    args: UpgradeCheckArgs,
) -> Result<(Value, i32)> {
    let target = args.target.trim();
    if target.is_empty() {
        anyhow::bail!("--target is required (e.g. `--target 9.x`)");
    }
    let target_major = target.split('.').next().unwrap_or(target);
    // #355: a target with no rules used to report "no findings", exit 0.
    // Nothing was checked, so it is a usage error.
    let supported = supported_targets();
    if !supported.contains(&target_major) {
        eprintln!(
            "upgrade-check: no checks exist for target `{}`; supported targets: {}",
            crate::util::sanitize::sanitize_display(target),
            supported.join(", ")
        );
        return Ok((Value::Null, 2));
    }
    let applicable = rules_for_target(target);

    let mut findings: Vec<Finding> = Vec::new();
    // Nodes whose version could not be read (#355). Any entry makes the
    // result indeterminate: a gate must not pass on a check it could not
    // make.
    let mut indeterminate: Vec<Indeterminate> = Vec::new();
    // Security advisories, kept apart from `findings` so the JSON stays
    // additive and the gate keeps its meaning: they never change `result`.
    let mut advisories: Vec<AdvisoryFinding> = Vec::new();
    let mut advisories_unchecked: Vec<Indeterminate> = Vec::new();

    // Per-node version check, one `GET /nodes/{node}/version` per node.
    // It used to read `/version` once, which answers for the API node
    // only: a cluster with that node on 9.x and the others on 8.x passed.
    // Propagate the node-list fetch — a transient failure must not read
    // as "no upgrade issues".
    let nodes = client.get_nodes().await?;
    let node_rule = applicable
        .iter()
        .enumerate()
        .find(|(_, r)| r.component == "node");
    for n in nodes {
        match client.get_node_version(&n.node).await {
            Ok(v) => {
                let observed_major = v.version.split('.').next().unwrap_or(&v.version);
                if observed_major != target_major {
                    if let Some((rule_id, rule)) = node_rule {
                        findings.push(Finding {
                            rule_id,
                            severity: rule.severity,
                            component: rule.component,
                            description: rule.description,
                            remediation: rule.remediation,
                            reference: rule.reference,
                            node: Some(n.node.clone()),
                            detail: Some(format!("observed PVE {}", v.version)),
                        });
                    }
                }
            }
            Err(e) => indeterminate.push(Indeterminate {
                node: n.node.clone(),
                error: format!("could not read its PVE version: {e:#}"),
            }),
        }

        // Security advisories: one `GET /nodes/{node}/apt/versions` per node.
        // A node whose package list cannot be read is listed as unchecked;
        // it does not make the upgrade result indeterminate.
        match client.node_apt_versions(&n.node).await {
            Ok(pkgs) => advisories.extend(advisory_findings(&n.node, &pkgs)),
            Err(e) => advisories_unchecked.push(Indeterminate {
                node: n.node.clone(),
                error: format!("could not read its package versions: {e:#}"),
            }),
        }
    }

    // Config-side rules.
    for (rule_id, rule) in applicable.iter().enumerate() {
        match rule.component {
            "config" if rule.description.contains("verify_tls = false") && !config.verify_tls => {
                findings.push(Finding {
                    rule_id,
                    severity: rule.severity,
                    component: rule.component,
                    description: rule.description,
                    remediation: rule.remediation,
                    reference: rule.reference,
                    node: None,
                    detail: Some("config.toml has `verify_tls = false`".into()),
                });
            }
            // Info-tier rules without a runtime predicate are
            // always emitted so operators see them in the report.
            "feature" => {
                findings.push(Finding {
                    rule_id,
                    severity: rule.severity,
                    component: rule.component,
                    description: rule.description,
                    remediation: rule.remediation,
                    reference: rule.reference,
                    node: None,
                    detail: None,
                });
            }
            _ => {}
        }
    }

    // Exit code: 1 if any Block-severity finding or any node could not be
    // checked; 0 otherwise.
    let has_block = findings.iter().any(|f| f.severity == Severity::Block);
    let result = if has_block {
        "block"
    } else if indeterminate.is_empty() {
        "pass"
    } else {
        "indeterminate"
    };

    match args.output {
        UpgradeOutput::Json => {
            let v = serde_json::json!({
                "target": target,
                "result": result,
                "findings": findings,
                "indeterminate": indeterminate,
                "advisories": advisories,
                "advisories_unchecked": advisories_unchecked,
                "summary": {
                    "blocks": findings.iter().filter(|f| f.severity == Severity::Block).count(),
                    "warns": findings.iter().filter(|f| f.severity == Severity::Warn).count(),
                    "infos": findings.iter().filter(|f| f.severity == Severity::Info).count(),
                    "indeterminate": indeterminate.len(),
                    "advisories": advisories.len(),
                }
            });
            // raw-output: JSON for machines; removing characters would change the data
            println!("{}", serde_json::to_string_pretty(&v)?);
        }
        UpgradeOutput::Text => {
            if findings.is_empty() && indeterminate.is_empty() {
                crate::outln!("✓ no upgrade-check findings for target {target}");
            } else {
                crate::outln!("upgrade-check → target {target}\n");
                for f in &findings {
                    let sigil = match f.severity {
                        Severity::Block => "✗ BLOCK",
                        Severity::Warn => "! WARN ",
                        Severity::Info => "ℹ INFO ",
                    };
                    let node = f.node.as_deref().unwrap_or("(cluster)");
                    crate::outln!("{sigil}  [{}] on {node}", f.component);
                    crate::outln!("  {}", f.description);
                    if let Some(d) = &f.detail {
                        crate::outln!("  detail: {d}");
                    }
                    crate::outln!("  remediation: {}", f.remediation);
                    if !f.reference.is_empty() {
                        crate::outln!("  reference: {}", f.reference);
                    }
                    crate::outln!();
                }
                for i in &indeterminate {
                    crate::outln!("? INDETERMINATE  on {}: {}", i.node, i.error);
                }
                if !indeterminate.is_empty() {
                    crate::outln!(
                        "\n{} node(s) could not be checked; the result is not a pass.",
                        indeterminate.len()
                    );
                }
            }
            if !advisories.is_empty() || !advisories_unchecked.is_empty() {
                crate::outln!("\nsecurity advisories (do not change the result):\n");
                for a in &advisories {
                    crate::outln!("! WARN   [security] {} on {}", a.id, a.node);
                    crate::outln!("  {}", a.description);
                    crate::outln!(
                        "  detail: {} {} installed; fixed in {}",
                        a.package,
                        a.installed,
                        a.fixed_version
                    );
                    crate::outln!("  remediation: {}", a.remediation);
                    crate::outln!("  reference: {}", a.reference);
                    crate::outln!();
                }
                for u in &advisories_unchecked {
                    crate::outln!("? NOT CHECKED  on {}: {}", u.node, u.error);
                }
            }
        }
    }

    Ok((Value::Null, i32::from(result != "pass")))
}

/// A node the check could not run against.
#[derive(Debug, Clone, Serialize)]
pub struct Indeterminate {
    pub node: String,
    pub error: String,
}

/// Upgrade targets (majors) with at least one rule, sorted.
#[must_use]
pub fn supported_targets() -> Vec<&'static str> {
    let mut t: Vec<&'static str> = RULES.iter().map(|r| r.target).collect();
    t.sort_unstable();
    t.dedup();
    t
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_for_target_matches_by_major_prefix() {
        assert!(!rules_for_target("9").is_empty());
        assert!(!rules_for_target("9.1.1").is_empty());
        assert!(!rules_for_target("9.x").is_empty());
        assert!(rules_for_target("10").is_empty());
        assert!(rules_for_target("").is_empty());
    }

    #[test]
    fn supported_targets_are_the_rule_majors() {
        assert_eq!(supported_targets(), vec!["9"]);
    }

    #[test]
    fn rules_have_well_formed_metadata() {
        for r in RULES {
            assert!(!r.target.is_empty());
            assert!(!r.component.is_empty());
            assert!(!r.description.is_empty());
            assert!(!r.remediation.is_empty());
            // Reference can be empty (no public ref); not asserted.
        }
    }

    #[test]
    fn severity_serialises_lowercase() {
        let v = serde_json::to_value(Severity::Block).unwrap();
        assert_eq!(v, "block");
        let v2 = serde_json::to_value(Severity::Warn).unwrap();
        assert_eq!(v2, "warn");
        let v3 = serde_json::to_value(Severity::Info).unwrap();
        assert_eq!(v3, "info");
    }

    #[test]
    fn deb_version_lt_orders_proxmox_versions() {
        // Below the fix: flagged.
        assert!(deb_version_lt("6.1.28", "6.1.29"));
        assert!(deb_version_lt("6.1.9", "6.1.29")); // not lexicographic: 9 < 29
        assert!(deb_version_lt("6.0.99", "6.1.29"));
        assert!(deb_version_lt("5.9.9", "6.1.29"));
        // At or above the fix: not flagged.
        assert!(!deb_version_lt("6.1.29", "6.1.29"));
        assert!(!deb_version_lt("6.1.30", "6.1.29"));
        assert!(!deb_version_lt("6.2.0", "6.1.29"));
        assert!(!deb_version_lt("7.0.0", "6.1.29"));
    }

    #[test]
    fn deb_version_lt_handles_epoch_and_revision() {
        // Debian revision (-N) and epoch (N:) are stripped before compare.
        assert!(deb_version_lt("6.1.28-1", "6.1.29"));
        assert!(!deb_version_lt("6.1.29-2", "6.1.29"));
        assert!(!deb_version_lt("1:6.1.29", "6.1.29"));
        assert!(deb_version_lt("1:6.1.28", "6.1.29"));
        // The other two advisory packages.
        assert!(deb_version_lt("9.2.3", "9.2.4"));
        assert!(!deb_version_lt("9.2.4", "9.2.4"));
        assert!(deb_version_lt("9.1.17", "9.1.18"));
        assert!(!deb_version_lt("9.1.18", "9.1.18"));
    }

    #[test]
    fn advisories_are_well_formed_and_cover_the_lxc_fix() {
        for a in ADVISORIES {
            assert!(!a.package.is_empty());
            assert!(!a.fixed_version.is_empty());
            assert!(!a.description.is_empty());
            assert!(!a.remediation.is_empty());
            // Advisories warn; they must not gate the exit code.
            assert_eq!(a.severity, Severity::Warn);
        }
        let lxc = ADVISORIES
            .iter()
            .find(|a| a.id == "PSA-2026-00124-1")
            .expect("PSA-2026-00124-1 present");
        assert_eq!(
            (lxc.package, lxc.fixed_version),
            ("pve-container", "6.1.29")
        );
        let mut ids: Vec<&str> = ADVISORIES.iter().map(|a| a.id).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), ADVISORIES.len(), "advisory IDs are unique");
        for a in ADVISORIES {
            assert!(a.id.starts_with("PSA-"), "{}", a.id);
            assert!(
                a.reference.starts_with(
                    "https://forum.proxmox.com/threads/proxmox-virtual-environment-security-advisories.149331/post-"
                ),
                "{}: {}",
                a.id,
                a.reference
            );
        }
    }

    /// A row as PVE sends it when the candidate is the installed version.
    fn pkg(name: &str, installed: &str, state: &str) -> crate::api::types::AptInstalledPackage {
        pkg_with_candidate(name, installed, installed, state)
    }

    fn pkg_with_candidate(
        name: &str,
        installed: &str,
        candidate: &str,
        state: &str,
    ) -> crate::api::types::AptInstalledPackage {
        crate::api::types::AptInstalledPackage {
            package: name.into(),
            version: candidate.into(),
            old_version: installed.into(),
            current_state: state.into(),
            ..Default::default()
        }
    }

    #[test]
    fn the_installed_version_is_old_version_not_the_apt_candidate() {
        // What a node shows after `apt update` without an upgrade: the
        // candidate is already fixed, the installed package is not.
        let pending = [pkg_with_candidate(
            "pve-container",
            "6.0.18",
            "6.1.29",
            "Installed",
        )];
        assert_eq!(
            flagged(&pending),
            vec![
                ("PSA-2026-00124-1", "6.0.18".to_owned()),
                ("PSA-2026-00125-1", "6.0.18".to_owned()),
            ]
        );
        // Installed and fixed, with a newer candidate: nothing to report.
        let patched = [pkg_with_candidate(
            "pve-container",
            "6.1.29",
            "6.1.30",
            "Installed",
        )];
        assert!(flagged(&patched).is_empty());
    }

    fn flagged(pkgs: &[crate::api::types::AptInstalledPackage]) -> Vec<(&'static str, String)> {
        advisory_findings("pve1", pkgs)
            .into_iter()
            .map(|a| {
                assert_eq!(a.node, "pve1");
                (a.id, a.installed)
            })
            .collect()
    }

    #[test]
    fn advisory_findings_flags_only_packages_below_the_fix() {
        let pkgs = [
            pkg("pve-container", "6.1.28", "Installed"),
            pkg("libpve-access-control", "9.2.4", "Installed"),
            pkg("libpve-cluster-api-perl", "9.1.17", "Installed"),
            pkg("proxmox-ve", "9.1.0", "Installed"),
        ];
        assert_eq!(
            flagged(&pkgs),
            [
                ("PSA-2026-00124-1", "6.1.28".to_owned()),
                ("PSA-2026-00125-1", "6.1.28".to_owned()),
                ("PSA-2026-00127-1", "9.1.17".to_owned()),
            ]
        );
        // One package version can fall under several advisories.
        assert_eq!(
            flagged(&[pkg("libpve-access-control", "9.2.3", "Installed")])
                .into_iter()
                .map(|(id, _)| id)
                .collect::<Vec<_>>(),
            ["PSA-2026-00122-1", "PSA-2026-00123-1", "PSA-2026-00126-1"]
        );
    }

    #[test]
    fn advisory_findings_skips_patched_removed_absent_and_versionless() {
        assert_eq!(flagged(&[pkg("pve-container", "6.1.29", "Installed")]), []);
        // Removed package, only its configuration left: nothing to patch.
        assert_eq!(
            flagged(&[pkg("pve-container", "6.1.20", "ConfigFiles")]),
            []
        );
        assert_eq!(
            flagged(&[pkg("pve-container", "6.1.20", "NotInstalled")]),
            []
        );
        // No `OldVersion`: PVE says the package is not installed.
        assert_eq!(flagged(&[pkg("pve-container", "", "Installed")]), []);
        assert_eq!(flagged(&[pkg("proxmox-ve", "1.0", "Installed")]), []);
        assert_eq!(flagged(&[]), []);
    }

    #[test]
    fn advisory_findings_takes_a_row_without_state_as_installed() {
        // A response that omits CurrentState must not hide a vulnerable package.
        assert_eq!(
            flagged(&[pkg("pve-container", "6.1.28", "")]),
            [
                ("PSA-2026-00124-1", "6.1.28".to_owned()),
                ("PSA-2026-00125-1", "6.1.28".to_owned()),
            ]
        );
    }
}
