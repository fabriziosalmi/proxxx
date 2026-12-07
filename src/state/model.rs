//! Serde model for cluster state — the on-disk schema of the
//! declaratively-managed slice of a Proxmox cluster.
//!
//! Each resource family is a separate `*Decl` struct. The top-level
//! [`ClusterState`] is a forest of those: a partial state (e.g. only
//! `[[pools]]`) is a valid file, since every field defaults to empty.
//! A file must declare at least one family (#371); `pools = []` declares
//! an empty one.
//! This lets operators export only what they care about and merge
//! cross-PR without conflict.
//!
//! Identity rules:
//! * Pools — keyed by `poolid`.
//! * Members of a pool — encoded as stable strings (`qemu/100`,
//!   `lxc/200`, `storage/<name>`) so a member set is a `Vec<String>`
//!   directly serialisable as a TOML array.
//!
//! Future resource families (ACL, storage, firewall, backup jobs,
//! notifications) will follow the same shape: a `*Decl` struct with
//! the PVE-side identifier as the first field, a `default` impl so
//! empty fields don't bloat the TOML, and a stable serialise order
//! enforced at the export layer.
//!
//! ```
//! use proxxx::state::model::{ClusterState, CURRENT_STATE_SCHEMA};
//!
//! let state = ClusterState::from_toml_str(
//!     r#"
//! [meta]
//! profile = "prod"
//!
//! [[pools]]
//! poolid = "web"
//! members = ["qemu/100", "lxc/200"]
//! "#,
//! )?;
//! assert_eq!(state.pools[0].members, ["qemu/100", "lxc/200"]);
//! assert_eq!(state.meta.as_ref().map(|m| m.schema_version), Some(CURRENT_STATE_SCHEMA));
//! // Only the families the document mentions are reconciled.
//! assert!(state.manages("pools"));
//! assert!(!state.manages("storage"));
//!
//! // The same identity twice in one family is refused.
//! let twice = "[[pools]]\npoolid = \"web\"\n[[pools]]\npoolid = \"web\"\n";
//! assert!(ClusterState::from_toml_str(twice).is_err());
//! # Ok::<(), anyhow::Error>(())
//! ```

use serde::{Deserialize, Serialize};

/// Top-level cluster state — the union of every declared resource.
///
/// Every field is optional (defaults to empty / `None`) so partial
/// exports are valid documents. `meta` is emitted on export but
/// optional on import; a hand-written declared state can omit it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ClusterState {
    /// Provenance: where this state came from and when. Skipped on
    /// serialisation when absent so hand-authored declared states
    /// don't need it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub meta: Option<StateMeta>,

    /// Which resource families the source document actually mentioned
    /// (audit 2026-09-09, #259).
    ///
    /// Every family below is a `Vec` with `#[serde(default)]`, so "not
    /// managed by this file" and "should be empty" deserialize to the
    /// same value — and `diff` reads an empty declared family as
    /// "delete every live member of it". A mistyped or dropped section
    /// header (`[[pool]]` for `[[pools]]`, a family lost in a merge)
    /// therefore parses cleanly and, under `--prune`, destroys that
    /// family. `firewall_options` is the one family that escaped this,
    /// because being a singleton it is an `Option` and `None` already
    /// meant "leave it alone".
    ///
    /// Rather than change ten field types (and every construction site
    /// with them), the loader records the top-level keys it saw. `None`
    /// means "no provenance available" — a state built in memory, as
    /// `export` does — and is treated as "all families declared", which
    /// is correct for a fresh export.
    ///
    /// `#[serde(skip)]`: this is provenance about the document, not
    /// content of it, and must never round-trip into an exported file.
    #[serde(skip)]
    pub declared_families: Option<std::collections::BTreeSet<String>>,

    /// Pools — `GET /pools` + `GET /pools/{poolid}` for membership.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub pools: Vec<PoolDecl>,

    /// ACL entries — `GET /access/acl`. Identity is the 4-tuple
    /// `(path, kind, ugid, roleid)`; PVE's response is flat, one row
    /// per (subject, role, path) combination. `propagate` is part of
    /// the value, not the identity (toggling it is an update).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub acl: Vec<AclDecl>,

    /// Cluster-wide storage definitions — `GET /storage`. Identity
    /// is the `storage` field (operator-chosen storage id). Type-
    /// specific fields (path, pool, server, export, datastore, …)
    /// are emitted only when present, so a `dir` storage doesn't
    /// pollute the TOML with empty `server=""`/`pool=""` lines.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub storage: Vec<StorageDecl>,

    /// Cluster backup (vzdump) jobs — `GET /cluster/backup`. Identity
    /// is the `id` field. PVE autogenerates an id when none is given
    /// on create, but it ALSO accepts a caller-supplied id — so a
    /// declared state pins a stable `id` (e.g. `nightly-all`) and
    /// re-apply is idempotent. The volatile `next-run` field is
    /// deliberately NOT modelled (like storage's `digest`): it's
    /// scheduler-computed, not desired state, and would churn the TOML.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub backup_jobs: Vec<BackupJobDecl>,

    /// Cluster-wide firewall options — `GET /cluster/firewall/options`.
    /// A singleton (the firewall always has exactly one options object),
    /// so this is an `Option`, not a `Vec`: `None` means "don't manage
    /// the firewall switch / default policy" and apply leaves it
    /// untouched. `Some` means converge live options toward it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub firewall_options: Option<FirewallOptionsDecl>,

    /// Cluster firewall CIDR aliases — `GET /cluster/firewall/aliases`.
    /// Identity is `name`. Aliases are reusable named CIDRs referenced
    /// from rules as `+name`. Full CRUD (PVE exposes create/update/
    /// delete). The derived `ipversion` and `digest` fields are not
    /// modelled — `ipversion` is inferred from the CIDR, `digest` is a
    /// stale-check token.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub firewall_aliases: Vec<FirewallAliasDecl>,

    /// Cluster firewall IP sets — `GET /cluster/firewall/ipset` plus the
    /// per-set CIDR membership. Identity is `name`. PVE has no update
    /// endpoint for the set itself, so a `comment` change forces a
    /// delete+recreate (the modelled CIDRs are re-added, so it's
    /// lossless); CIDR membership changes are applied as incremental
    /// add/remove.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub firewall_ipsets: Vec<FirewallIpsetDecl>,

    /// Cluster firewall security groups — `GET /cluster/firewall/groups`.
    /// Identity is `group`. Only create/delete are modelled: PVE has no
    /// group-update endpoint and the group's *rules* are read-only here,
    /// so a delete+recreate would silently drop them. Comment drift on
    /// an existing group is therefore NOT applied (documented limitation).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub firewall_groups: Vec<FirewallGroupDecl>,

    /// Notification matchers — `GET /cluster/notifications/matchers`.
    /// Identity is `name`. These are the PVE-native routing rules
    /// ("send vzdump failures to gotify-oncall"); full CRUD.
    ///
    /// Scope note: the notification *endpoints* (sendmail/smtp/gotify/
    /// webhook) are deliberately NOT modelled — they carry secrets
    /// (gotify tokens, SMTP passwords) that PVE never returns on `GET`,
    /// so an export→apply round-trip could not recreate them. Operators
    /// provision endpoints out-of-band (web UI / `proxxx notifications
    /// endpoint`); state manages the routing rules that reference them
    /// by name. A matcher whose `target` names a missing endpoint will
    /// fail at apply with PVE's own error.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notification_matchers: Vec<NotificationMatcherDecl>,

    /// HA resources — `GET /cluster/ha/resources` (PVE 9+). Identity is
    /// `sid` (e.g. `vm:100`, `ct:200`). Closes epic
    /// [#74](https://github.com/fabriziosalmi/proxxx/issues/74) at 7/6
    /// (resources is the epilogue family — HA rules at 6/6 reference
    /// these SIDs; managing both as state makes the `GitOps` loop
    /// self-contained without raw-API pre-registration).
    ///
    /// Note on inter-family ordering: HA rules reference HA resource
    /// SIDs. The diff/apply pipeline emits `ha_resources` BEFORE
    /// `ha_rules` so creates flow in the right sequence
    /// (resources → rules). On the delete side, PVE's
    /// `DELETE /cluster/ha/resources/{sid}` defaults to `purge=1`
    /// which auto-removes the SID from any referencing rules
    /// (deleting a rule entirely if it had only this resource), so the
    /// subsequent `ha_rules` delete may find the rule already gone —
    /// `apply_ha_rule_delete` tolerates that 404 idempotently.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ha_resources: Vec<HaResourceDecl>,

    /// HA rules — `GET /cluster/ha/rules` (PVE 9+). Identity is `rule`.
    /// Closes epic [#74](https://github.com/fabriziosalmi/proxxx/issues/74).
    ///
    /// Two `rule_type` values today: `node-affinity` (pin resources to a
    /// node set, optionally with `:priority` and `strict` mode) and
    /// `resource-affinity` (collocate or anti-collocate a set). The
    /// legacy PVE-8 `/cluster/ha/groups` endpoint is NOT modelled: PVE 9
    /// migrated it to rules (the old POST 500s), and we don't ship
    /// two parallel families for the same desired-state surface.
    ///
    /// `digest` is server-generated for optimistic concurrency and is
    /// deliberately NOT exported (would churn the TOML on every read).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ha_rules: Vec<HaRuleDecl>,

    /// PCI passthrough resource mappings (`/cluster/mapping/pci`). Identity is
    /// `id`. Declaring a GPU/device map in git lets `state apply` replicate it
    /// identically across nodes and detect drift (a device whose path moved).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub mappings_pci: Vec<MappingPciDecl>,

    /// USB passthrough resource mappings (`/cluster/mapping/usb`). Identity `id`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub mappings_usb: Vec<MappingUsbDecl>,
}

impl ClusterState {
    /// Whether `family` (a top-level TOML key such as `pools`) should be
    /// reconciled for this document.
    ///
    /// True when the document mentioned it, or when no provenance is
    /// recorded at all. A family the document never mentions is left
    /// alone entirely — it is not "declared empty".
    #[must_use]
    pub fn manages(&self, family: &str) -> bool {
        self.declared_families
            .as_ref()
            .is_none_or(|d| d.contains(family))
    }

    /// Refuse a pool member that is not `qemu/<vmid>`, `lxc/<vmid>` or
    /// `storage/<name>`, the three forms `export` writes and `apply` sends.
    ///
    /// `apply` cannot send any other form to PVE, so such a member would be
    /// left out of every apply while `diff` kept reporting it: a drift that
    /// never closes and never says why.
    ///
    /// # Errors
    /// Names the pool and the member.
    pub fn validate_pool_members(&self) -> Result<(), String> {
        for pool in &self.pools {
            for member in &pool.members {
                let valid = match member.split_once('/') {
                    Some(("qemu" | "lxc", id)) => {
                        !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit())
                    }
                    Some(("storage", name)) => !name.is_empty(),
                    _ => false,
                };
                if !valid {
                    return Err(format!(
                        "pool '{}': member '{member}' is not qemu/<vmid>, lxc/<vmid> or \
                         storage/<name>, so apply could not send it to PVE",
                        pool.poolid
                    ));
                }
            }
        }
        Ok(())
    }

    /// Reject a document that declares the same identity twice within a
    /// family (audit 2026-09-09, #261).
    ///
    /// Every family documents an identity — `poolid`, `name`, `storage`,
    /// the ACL 4-tuple — and `diff` keys a `HashMap` on it, so a
    /// duplicate silently kept whichever entry the iteration inserted
    /// last. An operator merging two branches that both add
    /// `[[pools]] poolid = "tenant-a"` got a clean parse, a clean diff,
    /// and a converge that applied one of the two with no warning that
    /// the other was discarded. In `acl`, the discarded entry may be the
    /// more restrictive grant.
    ///
    /// # Errors
    /// Names the family and the duplicated identity.
    pub fn validate_unique_identities(&self) -> Result<(), String> {
        fn check<T, K, F>(family: &str, items: &[T], key: F) -> Result<(), String>
        where
            K: Ord + std::fmt::Display,
            F: Fn(&T) -> K,
        {
            let mut seen = std::collections::BTreeSet::new();
            for item in items {
                let k = key(item);
                if !seen.insert(k.to_string()) {
                    return Err(format!(
                        "`{family}` declares `{k}` more than once. Each entry in a \
                         family must have a distinct identity: a duplicate is \
                         silently discarded at diff time, so this is refused instead."
                    ));
                }
            }
            Ok(())
        }

        check("pools", &self.pools, |p| p.poolid.clone())?;
        check("acl", &self.acl, |a| {
            // Identity is the 4-tuple; `propagate` is part of the value.
            format!("{}|{}|{}|{}", a.path, a.kind, a.ugid, a.roleid)
        })?;
        check("storage", &self.storage, |x| x.storage.clone())?;
        check("backup_jobs", &self.backup_jobs, |x| x.id.clone())?;
        check("firewall_aliases", &self.firewall_aliases, |x| {
            x.name.clone()
        })?;
        check("firewall_ipsets", &self.firewall_ipsets, |x| x.name.clone())?;
        check("firewall_groups", &self.firewall_groups, |x| {
            x.group.clone()
        })?;
        check("notification_matchers", &self.notification_matchers, |x| {
            x.name.clone()
        })?;
        check("ha_resources", &self.ha_resources, |x| x.sid.clone())?;
        check("ha_rules", &self.ha_rules, |x| x.rule.clone())?;
        check("mappings_pci", &self.mappings_pci, |x| x.id.clone())?;
        check("mappings_usb", &self.mappings_usb, |x| x.id.clone())?;
        Ok(())
    }

    /// Parse a state document, recording which families it mentions.
    ///
    /// Prefer this over a bare `toml::from_str` for anything an operator
    /// authored: without the provenance, an omitted family is
    /// indistinguishable from one declared empty, and `diff` reads the
    /// latter as "delete everything in it" (#259).
    ///
    /// # Errors
    /// When the text is not valid TOML, does not match the schema,
    /// declares the same identity twice within a family (#261), or
    /// declares no family at all (#371).
    pub fn from_toml_str(text: &str) -> anyhow::Result<Self> {
        let mut state: Self = toml::from_str(text)?;
        let raw: toml::Value = toml::from_str(text)?;
        state.record_declared_families(&raw);
        state
            .validate_unique_identities()
            .map_err(|e| anyhow::anyhow!(e))?;
        state
            .validate_pool_members()
            .map_err(|e| anyhow::anyhow!(e))?;
        if let Some(meta) = &state.meta {
            anyhow::ensure!(
                meta.schema_version <= CURRENT_STATE_SCHEMA,
                "state document declares schema_version {} but this proxxx \
                 understands at most {}. Upgrade proxxx rather than letting an \
                 older binary reinterpret a newer document.",
                meta.schema_version,
                CURRENT_STATE_SCHEMA
            );
        }
        // #371: a document that mentions no family manages nothing, so
        // `diff` reports "no changes" whatever the cluster holds. An empty
        // or cut-off file passed a CI drift gate that way.
        let declares_a_family = state
            .declared_families
            .as_ref()
            .is_some_and(|keys| keys.iter().any(|k| k != "meta"));
        anyhow::ensure!(
            declares_a_family,
            "state document declares no resource family (it is empty, holds only \
             comments or only [meta]), so there would be nothing to compare. \
             Export one with `proxxx state export`, or declare a family; \
             `pools = []` declares that the cluster has no pools."
        );
        Ok(state)
    }

    /// Record which top-level keys the source document contained.
    ///
    /// Called by the loaders right after deserialization; `raw` is the
    /// same text parsed as a generic TOML table.
    pub fn record_declared_families(&mut self, raw: &toml::Value) {
        if let Some(table) = raw.as_table() {
            self.declared_families = Some(table.keys().cloned().collect());
        }
    }

    /// Check whether this state document's `[meta] profile` matches the
    /// resolved target `profile_label` (`#346`, Decision 3):
    /// - When `[meta]` or `profile` is absent/empty, or matches `target_profile`,
    ///   returns `Ok(())`.
    /// - On mismatch, if `enforce_match && !allow_mismatch`, refuses with a
    ///   typed [`crate::config::ConfigError::ProfileMismatch`] (exit code 3)
    ///   before any PVE call is made.
    /// - On mismatch when `enforce_match == false` (`state diff`,
    ///   `reconcile run` / `watch`) or `allow_mismatch == true`
    ///   (`--allow-profile-mismatch`), prints a warning to stderr and
    ///   continues.
    ///
    /// # Errors
    /// Returns [`crate::config::ConfigError::ProfileMismatch`] when
    /// `enforce_match && !allow_mismatch` and `[meta] profile` is non-empty
    /// and differs from `target_profile`.
    pub fn check_profile_match(
        &self,
        target_profile: &str,
        source_desc: &str,
        enforce_match: bool,
        allow_mismatch: bool,
    ) -> anyhow::Result<()> {
        let Some(meta) = &self.meta else {
            return Ok(());
        };
        if meta.profile.is_empty() || meta.profile == target_profile {
            return Ok(());
        }
        if enforce_match && !allow_mismatch {
            return Err(crate::config::ConfigError::ProfileMismatch {
                source_desc: source_desc.to_string(),
                declared: meta.profile.clone(),
                target: target_profile.to_string(),
            }
            .into());
        }
        eprintln!(
            "warning: state document `{source_desc}` declares [meta] profile = \"{}\", \
             which differs from target profile \"{target_profile}\"",
            meta.profile
        );
        Ok(())
    }
}

/// Metadata header emitted by the export layer. Captures *which*
/// cluster the state was read from, *when*, and *with what proxxx
/// version*. Useful for audit trail and forensic comparison; ignored
/// by the apply layer (apply consults live state, not metadata).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StateMeta {
    /// Shape of this document (audit 2026-09-09, #263).
    ///
    /// The cache DB and the audit chain both version their shapes and
    /// can therefore step old data forward or refuse it. This document —
    /// the artefact operators commit to git and keep for years — could
    /// not: every field defaults, so an old file parses into new structs
    /// successfully and converge computes a diff against a misread
    /// desired state, with no place to hang a migration or a refusal.
    ///
    /// Defaults to 1 when absent so documents written before v0.13.4
    /// keep loading as the shape they were written in; a version NEWER than this
    /// binary understands is refused, the same posture
    /// `app::cache::migrate_schema` takes for the cache DB.
    #[serde(default = "default_state_schema")]
    pub schema_version: u32,
    /// proxxx profile name the state was exported from.
    pub profile: String,
    /// RFC 3339 timestamp at export.
    pub exported_at: String,
    /// proxxx version that produced the export (from `CARGO_PKG_VERSION`).
    pub exported_from_proxxx: String,
    /// PVE API version reported by `GET /version` (e.g. `"9.1.9"`).
    pub pve_version: String,
}

/// Schema version this binary writes and understands.
///
/// Bump when a family's identity or field set changes in a way that
/// would make an older document parse into something it did not mean.
/// A purely additive family does not need a bump — absent fields already
/// default, and `manages()` keeps an unmentioned family out of the diff.
pub const CURRENT_STATE_SCHEMA: u32 = 1;

/// Schema of a document written before `schema_version` existed.
///
/// Fixed at 1 rather than tied to [`CURRENT_STATE_SCHEMA`]: once the schema
/// is bumped, a document without the field must still be read as the shape
/// it was written against, not as the new one.
const LEGACY_STATE_SCHEMA: u32 = 1;

const fn default_state_schema() -> u32 {
    LEGACY_STATE_SCHEMA
}

/// One pool declaration — poolid + comment + members.
///
/// Members are emitted as `kind/id` strings (`qemu/<vmid>`,
/// `lxc/<vmid>`, `storage/<name>`) so the TOML is diff-readable: the
/// PVE API returns a richer object per member, but only the kind + id
/// is identity-bearing — every other field is recomputable.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PoolDecl {
    pub poolid: String,
    /// Free-form description. Empty by default; suppressed in the
    /// serialised TOML when empty so the file stays terse.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub comment: String,
    /// Sorted, deduplicated list of member references. Serialised as
    /// a TOML array of strings.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub members: Vec<String>,
}

/// One ACL grant — the 4-tuple `(path, kind, ugid, roleid)` is the
/// identity, plus the `propagate` bit as a value field.
///
/// PVE's `GET /access/acl` returns one row per (subject, role, path)
/// combination — a single user can hold N roles on M paths and each
/// shows up as a separate entry. We mirror that 1:1: the on-disk
/// state is a flat array of `AclDecl`, identity-keyed at apply time.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AclDecl {
    /// ACL path — e.g. `/`, `/vms/100`, `/pool/team-platform`,
    /// `/storage/ceph-rbd`.
    pub path: String,
    /// `"user"` | `"group"` | `"token"`. PVE's discriminator
    /// between the three subject kinds; matters because the same
    /// `ugid` string could in principle conflict across kinds (it
    /// doesn't in practice, but PVE's API requires the explicit
    /// type on every mutation).
    pub kind: String,
    /// Subject identifier. For `user`: `<user>@<realm>` (e.g.
    /// `alice@pve`, `root@pam`). For `group`: just the group name.
    /// For `token`: `<userid>!<tokenid>`.
    pub ugid: String,
    /// PVE role id — e.g. `Administrator`, `PVEAuditor`,
    /// `PVEVMAdmin`, `PVEPoolUser`, or any custom role created with
    /// `proxxx access user-create` / `pveum role add`.
    pub roleid: String,
    /// Whether the grant propagates to child paths. PVE's API
    /// default is `true`; mirroring that here so a hand-written TOML
    /// without an explicit `propagate` line behaves the same as one
    /// with `propagate = true`. To pin "this role applies ONLY to
    /// the path itself, not children", set `propagate = false`
    /// explicitly.
    #[serde(default = "default_true")]
    pub propagate: bool,
}

const fn default_true() -> bool {
    true
}

/// Serde `skip_serializing_if` helper. The signature is fixed by serde
/// (`fn(&T) -> bool`), so we must take `&bool` here even though clippy
/// would prefer `bool` by value — passing by reference is the contract.
#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_false(b: &bool) -> bool {
    !*b
}

/// Companion to [`is_false`] — skip-serialize a bool that defaults to
/// `true`, so the common case (an *enabled* backup job) omits the line.
#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_true(b: &bool) -> bool {
    *b
}

/// Skip-serialize a `u32` whose unset / default value is `0`. Used by
/// [`HaResourceDecl`] for `max_restart` / `max_relocate` so a TOML
/// declaration that omits them stays terse, while PVE's own defaults
/// apply at the server.
#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_zero_u32(n: &u32) -> bool {
    *n == 0
}

/// One cluster backup (vzdump) job — `GET /cluster/backup`. The `id`
/// is the identity; everything else is value.
///
/// Modelled fields are the ones an operator manages declaratively.
/// Deliberately NOT exported:
/// * `next-run` — scheduler-computed (Unix epoch of the next fire),
///   the backup-job analogue of storage's `digest`. Including it would
///   churn the TOML on every export even when the job is unchanged.
///
/// Selector semantics: a job targets either ALL guests (`all = true`)
/// or an explicit `vmid` CSV. The two are mutually exclusive in PVE;
/// the apply layer sends whichever is set.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BackupJobDecl {
    /// Job id — the identity. Stable across re-apply. Operators pick a
    /// readable one (`nightly-all`, `weekly-prod`); PVE accepts it on
    /// create instead of autogenerating.
    pub id: String,
    /// systemd-time schedule expression, e.g. `mon..fri 02:00`,
    /// `*-*-* 03:30`.
    pub schedule: String,
    /// Target storage id (e.g. `local`, `pbs-prod`).
    pub storage: String,
    /// `snapshot` (default) | `stop` | `suspend`. Omitted from the
    /// TOML when empty; the apply layer lets PVE default it.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub mode: String,
    /// Whether the job runs. Defaults to `true` (PVE's default on
    /// create), so an enabled job omits the line; a disabled job
    /// emits `enabled = false`.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub enabled: bool,
    /// `true` = back up every guest. Mutually exclusive with `vmid`.
    #[serde(skip_serializing_if = "is_false")]
    pub all: bool,
    /// CSV of VMIDs when `all` is false.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub vmid: String,
    /// Restrict to a single node by name. Empty = cluster-wide.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub node: String,
    /// Notify destination — single email address. Empty = no mail.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub mailto: String,
    /// `none` | `lzo` | `gzip` | `zstd`. Empty = PVE default (`zstd`).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub compress: String,
    /// Free-text job comment.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub comment: String,
    /// vzdump notes template (`{{guestname}}`, `{{cluster}}`, …).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub notes_template: String,
    /// Retention DSL: `keep-last=3,keep-daily=7,keep-monthly=12`.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub prune_backups: String,
}

/// Cluster firewall options — the global switch + default policy.
/// `GET|PUT /cluster/firewall/options`. A singleton; the `digest`
/// stale-check token from PVE's response is not modelled (it would
/// churn the TOML).
///
/// Every key is optional (#349). An absent key is not managed: the diff
/// does not compare it and apply does not send it, so PVE keeps its value.
/// Export writes only the keys PVE returned. These used to be plain
/// values: an unset `ebtables` (PVE default ON) was exported as `false`
/// and dropped from the file, and every firewall-options update then sent
/// `ebtables=0`, turning L2 filtering off; an undeclared policy diffed
/// against the live one on every tick without ever being sent.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FirewallOptionsDecl {
    /// Master switch. `false` disables the entire cluster firewall.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enable: Option<bool>,
    /// Default inbound action with no matching rule: `ACCEPT` |
    /// `REJECT` | `DROP`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_in: Option<String>,
    /// Default outbound action.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_out: Option<String>,
    /// Default forward action (PVE 8.2+): `ACCEPT` | `DROP`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_forward: Option<String>,
    /// Whether ebtables (L2) hooks are wired alongside iptables. PVE
    /// default when unset: on.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ebtables: Option<bool>,
    /// Encoded ratelimit sub-spec, e.g. `enable=1,burst=5,rate=1/second`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_ratelimit: Option<String>,
}

impl FirewallOptionsDecl {
    /// True when every key this declaration sets has the same value in
    /// `live`. Keys the declaration leaves out are not managed.
    #[must_use]
    pub fn satisfied_by(&self, live: &Self) -> bool {
        fn ok<T: PartialEq>(declared: Option<&T>, live: Option<&T>) -> bool {
            declared.is_none() || declared == live
        }
        ok(self.enable.as_ref(), live.enable.as_ref())
            && ok(self.policy_in.as_ref(), live.policy_in.as_ref())
            && ok(self.policy_out.as_ref(), live.policy_out.as_ref())
            && ok(self.policy_forward.as_ref(), live.policy_forward.as_ref())
            && ok(self.ebtables.as_ref(), live.ebtables.as_ref())
            && ok(self.log_ratelimit.as_ref(), live.log_ratelimit.as_ref())
    }
}

/// One cluster firewall CIDR alias. `name` is the identity; `cidr` +
/// `comment` are the value. PVE infers `ipversion` from the CIDR, so
/// it's not modelled (a derived field would round-trip-drift).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FirewallAliasDecl {
    /// Alias name — referenced from rules as `+name`. The identity.
    pub name: String,
    /// The CIDR this alias resolves to (e.g. `10.0.0.0/8`, `1.2.3.4`).
    pub cidr: String,
    /// Free-text comment.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub comment: String,
}

/// One PCI passthrough resource mapping (`/cluster/mapping/pci`). `id` is the
/// identity. `map` is the per-node device list — each entry a literal PVE CSV
/// `node=…,path=…,id=…[,iommugroup=…,subsystem-id=…]`. NOTE: `iommugroup` inside
/// a map entry is host-DERIVED — a diff there means the hardware moved, not
/// config drift. `mdev` is the only PCI-specific top-level field.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MappingPciDecl {
    /// Mapping id — referenced from a guest as `hostpciN: mapping=<id>`. Identity.
    pub id: String,
    /// Free-text description.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub description: String,
    /// Whether the mapped device(s) are mediated (mdev / vGPU).
    #[serde(skip_serializing_if = "is_false")]
    pub mdev: bool,
    /// Per-node device entries (PVE CSV). Sorted on export for diff-stability.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub map: Vec<String>,
}

/// One USB passthrough resource mapping (`/cluster/mapping/usb`). `id` is the
/// identity; `map` is the per-node device list (`node=…,path=…,id=…`). No `mdev`
/// (USB has no mediated-device concept).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MappingUsbDecl {
    /// Mapping id — referenced from a guest as `usbN: mapping=<id>`. Identity.
    pub id: String,
    /// Free-text description.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub description: String,
    /// Per-node device entries (PVE CSV). Sorted on export for diff-stability.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub map: Vec<String>,
}

/// One cluster firewall IP set: a named collection of CIDRs.
/// `name` is the identity; `comment` + the `cidrs` membership are the
/// value. CIDRs are sorted by `cidr` on export for diff-stability.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FirewallIpsetDecl {
    /// IP set name — referenced from rules as `+name`. The identity.
    pub name: String,
    /// Free-text comment.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub comment: String,
    /// Member CIDRs. Empty is valid (an empty set).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub cidrs: Vec<FirewallIpsetCidrDecl>,
}

/// One CIDR entry within an IP set. `cidr` is the identity within the
/// set; `comment` + `nomatch` are the value. `nomatch` inverts
/// membership for this entry (carve an exception out of a range).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FirewallIpsetCidrDecl {
    /// The CIDR or address (e.g. `10.0.0.0/24`, `1.2.3.4`).
    pub cidr: String,
    /// Free-text comment.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub comment: String,
    /// Invert membership for this entry.
    #[serde(skip_serializing_if = "is_false")]
    pub nomatch: bool,
}

/// One cluster firewall security group. `group` is the identity;
/// `comment` is the value. The group's rules are NOT modelled (the
/// rules endpoint is read-only here), so only create/delete are
/// applied — see [`ClusterState::firewall_groups`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FirewallGroupDecl {
    /// Group name — referenced from `group`-direction rules. Identity.
    pub group: String,
    /// Free-text comment.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub comment: String,
}

/// One notification matcher — a PVE-native routing rule. `name` is the
/// identity; everything else is value. The `origin` field
/// (`builtin`/`modified-builtin`/`user-created`) from PVE's response is
/// not modelled — it's derived provenance, not desired state.
///
/// The three list fields are sorted on export for diff-stability;
/// order is not semantically meaningful for `all`/`any` matching.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NotificationMatcherDecl {
    /// Matcher name. The identity. Operators pick a readable one
    /// (`vzdump-failures`, `oncall`); PVE accepts it on create.
    pub name: String,
    /// Free-text comment.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub comment: String,
    /// Delivery target names (endpoints or groups) matching events are
    /// routed to. Empty = matched events are dropped (a valid config).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub target: Vec<String>,
    /// Per-field match clauses, e.g. `exact:type=vzdump`,
    /// `regex:hostname=^pve-.*`. Empty = match every event.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub match_field: Vec<String>,
    /// Severity filters, e.g. `error`, `warning`. Empty = any severity.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub match_severity: Vec<String>,
    /// `all` (default) | `any` — how multiple clauses combine. Empty
    /// lets PVE default it to `all`.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub mode: String,
    /// Invert the overall match decision.
    #[serde(skip_serializing_if = "is_false")]
    pub invert_match: bool,
    /// `true` = matcher is kept but inactive (no routing).
    #[serde(skip_serializing_if = "is_false")]
    pub disable: bool,
}

/// One HA placement rule — `GET /cluster/ha/rules` (PVE 9+). Identity
/// is `rule`. Two rule types today (more may land upstream):
///
/// * **`node-affinity`** — pin `resources` to `nodes` (optionally with
///   `node:priority` notation), optionally `strict` (no fallback).
///   Replaces what PVE-8 HA groups did. Plugin-specific fields:
///   `nodes`, `strict`.
/// * **`resource-affinity`** — `positive` collocates a set on the same
///   node; `negative` keeps them on different nodes (anti-affinity).
///   No `nodes` field — placement is computed against the set itself.
///   Plugin-specific field: `affinity`.
///
/// Resources are kept as a sorted `Vec<String>` of HA SIDs (`vm:100`,
/// `ct:200`) on disk; the wire form uses a comma-encoded string. The
/// list-form is friendlier for TOML editing and identity equality in
/// the diff (`{"vm:100","ct:200"} == {"ct:200","vm:100"}`).
///
/// `nodes` is kept as `String` (priority-encoded) to match PVE's wire
/// form exactly — splitting and recomposing would lose validation that
/// PVE's parser does (e.g. duplicate-node rejection). Diff equality is
/// byte-by-byte, so operators should write the canonical form
/// (sorted nodes, `:priority` only where != 0).
///
/// `digest` is deliberately NOT modelled — server-generated, would
/// churn the TOML on every export.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HaRuleDecl {
    /// Rule identifier — the URL last-segment. Operator-chosen on
    /// create (`keep-db-on-pve1`, `web-spread`).
    pub rule: String,
    /// `node-affinity` or `resource-affinity`. Mutating this on an
    /// existing rule is rejected by PVE; the diff/apply layer treats a
    /// `rule_type` change as Delete + Create (handled by identity
    /// remaining the same, equality differing → Update; PVE will reject
    /// the Update PUT; operators should delete + re-declare).
    #[serde(rename = "type")]
    pub rule_type: String,
    /// HA SIDs the rule constrains, e.g. `vm:100`, `ct:200`. Sorted on
    /// export. Empty = no resources bound (PVE rejects this on create).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub resources: Vec<String>,
    /// Free-text comment.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub comment: String,
    /// `true` = rule kept but inactive (CRM ignores it).
    #[serde(skip_serializing_if = "is_false")]
    pub disable: bool,

    // ── node-affinity specific ─────────────────────────────────────
    /// Target nodes with optional `:priority` (`pve1:5,pve2`). Only
    /// meaningful for `node-affinity`; empty for `resource-affinity`.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub nodes: String,
    /// `true` = resources MUST run on `nodes` (no fallback). Only
    /// meaningful for `node-affinity`.
    #[serde(skip_serializing_if = "is_false")]
    pub strict: bool,

    // ── resource-affinity specific ─────────────────────────────────
    /// `positive` (collocate) or `negative` (anti-collocate). Only
    /// meaningful for `resource-affinity`.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub affinity: String,
}

/// One HA-managed resource — `GET /cluster/ha/resources` (PVE 9+).
/// Identity is `sid` (e.g. `vm:100`, `ct:200`). The companion to
/// [`HaRuleDecl`]: rules reference resources by SID, and CRM enforces
/// placement based on the rule set for each resource.
///
/// PVE 9 dropped the legacy `group` field — it returns
/// `invalid parameter 'group': ha groups have been migrated to rules`
/// on POST/PUT if `group` is sent. We deliberately do NOT model
/// `group` here; the apply layer never emits it.
///
/// `type` (`vm` or `ct`) is required by PVE on both create and update
/// but is fully derivable from the SID prefix — the apply layer
/// derives it and emits it; operators never set it in the TOML.
///
/// State values that PVE 9 accepts:
/// * `started` (default if `state` is unset) — CRM keeps it running
/// * `enabled` — alias of `started`, accepted but `started` is canonical
/// * `stopped` — CRM keeps it stopped (still HA-aware)
/// * `disabled` — CRM ignores this resource until you re-enable it
/// * `ignored` — fully HA-decoupled; CRM passes through
///
/// `failback` and `auto-rebalance` are PVE 9 fields; both default `true`
/// at the server. We emit them only when the operator declares `false`
/// (`is_true` skip — matches the `enabled` / `is_true` precedent on
/// [`BackupJobDecl`]).
///
/// `max_restart` and `max_relocate` use 0 as "unset" (PVE applies its
/// own defaults — typically 1 and 1). Emitted only when > 0.
///
/// `digest` is deliberately NOT modelled — server-generated, would
/// churn the TOML on every export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HaResourceDecl {
    /// HA SID. Identity. `vm:<vmid>` or `ct:<vmid>`.
    pub sid: String,
    /// Desired CRM state. Empty = PVE default (`started`). Valid:
    /// `started`, `enabled`, `stopped`, `disabled`, `ignored`.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub state: String,
    /// Maximum restart attempts before giving up. `0` = PVE default.
    #[serde(skip_serializing_if = "is_zero_u32")]
    pub max_restart: u32,
    /// Maximum relocations to other nodes before giving up. `0` = PVE
    /// default.
    #[serde(skip_serializing_if = "is_zero_u32")]
    pub max_relocate: u32,
    /// `true` (PVE default) = CRM fails back to the preferred node when
    /// it returns. `false` = sticky on the recovery node until manual
    /// intervention. Emitted only when `false`.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub failback: bool,
    /// `true` (PVE default) = participates in CRM's auto-rebalance pass.
    /// `false` = excluded. Emitted only when `false`. PVE wire field is
    /// `auto-rebalance` (hyphen).
    #[serde(
        rename = "auto-rebalance",
        default = "default_true",
        skip_serializing_if = "is_true"
    )]
    pub auto_rebalance: bool,
    /// Free-text comment.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub comment: String,
}

impl Default for HaResourceDecl {
    fn default() -> Self {
        Self {
            sid: String::new(),
            state: String::new(),
            max_restart: 0,
            max_relocate: 0,
            failback: true,
            auto_rebalance: true,
            comment: String::new(),
        }
    }
}

/// One cluster-wide storage definition — `GET /storage`. The
/// `storage` field is the identity; everything else is value.
///
/// Type-specific fields (path / pool / server / export / datastore /
/// fingerprint / username / vgname / thinpool) are all `#[serde(
/// skip_serializing_if = "String::is_empty")]` so a `dir` storage's
/// TOML doesn't carry empty `server=""`/`pool=""` lines. PVE's API
/// returns the full union shape; we mirror that on disk but emit
/// only the populated subset.
///
/// Deliberately NOT exported:
/// * `digest` — PVE's stale-check identifier, not desired state.
///   Including it would make the TOML churn on every API call even
///   when nothing's changed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StorageDecl {
    /// Storage id (operator-chosen name, unique across the cluster).
    pub storage: String,
    /// Storage type: `dir` | `lvm` | `lvmthin` | `zfspool` | `nfs` |
    /// `cifs` | `iscsi` | `glusterfs` | `cephfs` | `rbd` | `pbs` |
    /// `btrfs` | `esxi`.
    #[serde(rename = "type")]
    pub storage_type: String,
    /// CSV of allowed content kinds, e.g.
    /// `"vztmpl,iso,backup,images,rootdir,snippets"`. PVE accepts
    /// CSV on input and emits CSV on output; we keep it as a string
    /// rather than parsing into an array, since the order PVE
    /// preserves on read-back is not stable.
    pub content: String,
    /// CSV of nodes this storage is restricted to. Empty = all
    /// nodes (the default).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub nodes: String,
    /// `true` = config kept but storage is administratively disabled.
    #[serde(skip_serializing_if = "is_false")]
    pub disable: bool,
    /// `true` = visible to every node (NFS, PBS, `CephFS`, …). Local
    /// storages (`dir`, `lvm`, `zfspool` against a node-local pool)
    /// have this `false`.
    #[serde(skip_serializing_if = "is_false")]
    pub shared: bool,
    // ── Type-specific subset (skip when empty) ──
    /// `dir` / `btrfs`: filesystem path on the host.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub path: String,
    /// `zfspool` / `rbd`: ZFS dataset / Ceph pool name.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub pool: String,
    /// `nfs` / `cifs` / `pbs` / `iscsi`: server hostname / IP.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub server: String,
    /// `nfs`: export path on the server.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub export: String,
    /// `pbs`: PBS datastore name.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub datastore: String,
    /// `pbs` / `cifs`: TLS fingerprint for verification (SHA-256
    /// over the leaf cert).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub fingerprint: String,
    /// `cifs` / `pbs`: auth username. For PBS, this is
    /// `user@realm!tokenname`.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub username: String,
    /// `lvm` / `lvmthin`: volume group name.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub vgname: String,
    /// `lvmthin`: thin pool name within `vgname`.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub thinpool: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_cluster_state_serializes_to_empty_toml() {
        // Default ClusterState has no meta, no pools — every field is
        // `skip_serializing_if` empty, so the resulting TOML is the
        // empty string. Pinning this so an "all fields empty" export
        // produces a stable, smallest possible file (useful for diffs
        // against a freshly-provisioned cluster).
        let s = ClusterState::default();
        let toml_str = toml::to_string(&s).expect("serialize empty state");
        assert!(toml_str.is_empty(), "expected empty, got {toml_str:?}");
    }

    #[test]
    fn pool_decl_with_only_id_omits_comment_and_members() {
        let p = PoolDecl {
            poolid: "team-platform".to_string(),
            comment: String::new(),
            members: Vec::new(),
        };
        let s = ClusterState {
            meta: None,
            pools: vec![p],
            ..Default::default()
        };
        let toml_str = toml::to_string(&s).expect("serialize");
        // No "comment = " line, no "members = " line — only poolid.
        assert!(toml_str.contains("poolid = \"team-platform\""));
        assert!(!toml_str.contains("comment"));
        assert!(!toml_str.contains("members"));
    }

    #[test]
    fn pool_decl_with_members_emits_sorted_array() {
        let p = PoolDecl {
            poolid: "team-platform".to_string(),
            comment: "platform engineering".to_string(),
            members: vec![
                "qemu/100".to_string(),
                "qemu/101".to_string(),
                "storage/ceph-rbd".to_string(),
            ],
        };
        let toml_str = toml::to_string(&p).expect("serialize");
        assert!(toml_str.contains("poolid = \"team-platform\""));
        assert!(toml_str.contains("comment = \"platform engineering\""));
        assert!(toml_str.contains("\"qemu/100\""));
        assert!(toml_str.contains("\"storage/ceph-rbd\""));
    }

    #[test]
    fn round_trip_preserves_pool_membership() {
        // Build a state, serialize, deserialize, compare. Pins the
        // serde contract: every field that round-trips through TOML
        // survives unchanged. Catches accidental case-sensitivity
        // issues, missing #[serde(default)], etc.
        let s = ClusterState {
            meta: Some(StateMeta {
                schema_version: crate::state::model::CURRENT_STATE_SCHEMA,
                profile: "prod".into(),
                exported_at: "2026-05-19T22:00:00Z".into(),
                exported_from_proxxx: "0.2.1".into(),
                pve_version: "9.1.9".into(),
            }),
            pools: vec![
                PoolDecl {
                    poolid: "p1".into(),
                    comment: "first".into(),
                    members: vec!["qemu/100".into(), "lxc/200".into()],
                },
                PoolDecl {
                    poolid: "p2".into(),
                    comment: String::new(),
                    members: vec![],
                },
            ],
            ..Default::default()
        };
        let toml_str = toml::to_string(&s).expect("serialize");
        let parsed: ClusterState = toml::from_str(&toml_str).expect("deserialize");
        assert_eq!(s, parsed);
    }

    #[test]
    fn acl_decl_defaults_to_propagate_true() {
        // PVE's API default for `propagate` is true; a hand-written
        // TOML without an explicit `propagate` line should behave
        // identically. Pins this so a future schema change can't
        // silently flip the default.
        let toml_str = r#"
[[acl]]
path = "/vms/100"
kind = "user"
ugid = "alice@pve"
roleid = "PVEVMAdmin"
"#;
        let s: ClusterState = toml::from_str(toml_str).expect("deserialize");
        assert_eq!(s.acl.len(), 1);
        assert!(s.acl[0].propagate, "default should be true");
    }

    #[test]
    fn acl_decl_round_trip_preserves_all_fields() {
        let entry = AclDecl {
            path: "/pool/team-platform".into(),
            kind: "group".into(),
            ugid: "platform-engineers".into(),
            roleid: "PVEPoolUser".into(),
            propagate: false,
        };
        let s = ClusterState {
            meta: None,
            acl: vec![entry.clone()],
            ..Default::default()
        };
        let toml_str = toml::to_string(&s).expect("serialize");
        let parsed: ClusterState = toml::from_str(&toml_str).expect("deserialize");
        assert_eq!(s, parsed);
        assert_eq!(parsed.acl[0], entry);
    }

    #[test]
    fn acl_explicit_propagate_false_is_preserved() {
        // The non-default value — propagate=false — must survive
        // the round trip. Pins that we don't accidentally collapse
        // it to the default.
        let toml_str = r#"
[[acl]]
path = "/storage/local"
kind = "user"
ugid = "ops@pve"
roleid = "PVEDatastoreUser"
propagate = false
"#;
        let s: ClusterState = toml::from_str(toml_str).expect("deserialize");
        assert_eq!(s.acl.len(), 1);
        assert!(!s.acl[0].propagate);
    }

    #[test]
    fn storage_decl_omits_type_specific_empty_fields() {
        // A `dir` storage doesn't have a `server`, `pool`, `datastore`,
        // etc. — its `StorageDecl` must serialise to TOML without any
        // of those empty fields appearing. Pins the
        // `skip_serializing_if = "String::is_empty"` discipline so a
        // future "add a default" regression doesn't pollute the
        // diff.
        let s = StorageDecl {
            storage: "local".into(),
            storage_type: "dir".into(),
            content: "iso,backup".into(),
            path: "/var/lib/vz".into(),
            ..Default::default()
        };
        let toml_str = toml::to_string(&s).expect("serialize");
        assert!(toml_str.contains("storage = \"local\""));
        assert!(toml_str.contains("type = \"dir\""));
        assert!(toml_str.contains("path = \"/var/lib/vz\""));
        // None of the type-specific empties survive.
        for k in &[
            "server",
            "pool",
            "export",
            "datastore",
            "fingerprint",
            "username",
            "vgname",
            "thinpool",
        ] {
            assert!(
                !toml_str.contains(&format!("{k} =")),
                "field '{k}' should be omitted (empty), got:\n{toml_str}"
            );
        }
        // Defaulted bools (disable/shared) should also be omitted.
        assert!(!toml_str.contains("disable"));
        assert!(!toml_str.contains("shared"));
    }

    #[test]
    fn storage_decl_emits_type_specific_fields_when_present() {
        // A `pbs` storage has server + datastore + fingerprint +
        // username; all four must survive serialisation. A `nfs`
        // storage has server + export; pbs-only fields must NOT
        // appear on it.
        let pbs = StorageDecl {
            storage: "backup-fra1".into(),
            storage_type: "pbs".into(),
            content: "backup".into(),
            server: "pbs.example.com".into(),
            datastore: "default".into(),
            fingerprint: "AA:BB:CC".into(),
            username: "backup@pbs!proxxx".into(),
            shared: true,
            ..Default::default()
        };
        let toml_str = toml::to_string(&pbs).expect("serialize");
        assert!(toml_str.contains("server = \"pbs.example.com\""));
        assert!(toml_str.contains("datastore = \"default\""));
        assert!(toml_str.contains("fingerprint"));
        assert!(toml_str.contains("username"));
        assert!(toml_str.contains("shared = true"));
        // No `pool`, `export`, `path` (those are for other types).
        assert!(!toml_str.contains("pool"));
        assert!(!toml_str.contains("export"));
        assert!(!toml_str.contains("path"));
    }

    #[test]
    fn storage_decl_round_trip_preserves_all_fields() {
        let entries = vec![
            StorageDecl {
                storage: "local".into(),
                storage_type: "dir".into(),
                content: "iso,backup,vztmpl".into(),
                path: "/var/lib/vz".into(),
                disable: false,
                shared: false,
                ..Default::default()
            },
            StorageDecl {
                storage: "ceph-rbd".into(),
                storage_type: "rbd".into(),
                content: "images,rootdir".into(),
                pool: "rbd".into(),
                shared: true,
                ..Default::default()
            },
            StorageDecl {
                storage: "shared-nfs".into(),
                storage_type: "nfs".into(),
                content: "backup".into(),
                server: "10.0.0.5".into(),
                export: "/exports/proxmox-backup".into(),
                shared: true,
                ..Default::default()
            },
        ];
        let s = ClusterState {
            meta: None,
            storage: entries.clone(),
            ..Default::default()
        };
        let toml_str = toml::to_string(&s).expect("serialize");
        let parsed: ClusterState = toml::from_str(&toml_str).expect("deserialize");
        assert_eq!(parsed.storage, entries);
    }

    #[test]
    fn partial_state_with_only_pools_deserializes() {
        // Operators hand-authoring a declared state should not need
        // a `[meta]` header. Pins the "partial document is valid"
        // contract.
        let toml_str = r#"
[[pools]]
poolid = "team-platform"
comment = "engineering"
members = ["qemu/100", "storage/ceph-rbd"]
"#;
        let s: ClusterState = toml::from_str(toml_str).expect("deserialize");
        assert!(s.meta.is_none());
        assert_eq!(s.pools.len(), 1);
        assert_eq!(s.pools[0].poolid, "team-platform");
        assert_eq!(s.pools[0].members.len(), 2);
    }

    #[test]
    fn firewall_families_round_trip_through_toml() {
        // The firewall families (singleton options + nested-CIDR ipsets)
        // are the trickiest serde shapes in the model. Pin a full
        // round-trip: serialize → deserialize → equal.
        let s = ClusterState {
            firewall_options: Some(FirewallOptionsDecl {
                enable: Some(true),
                policy_in: Some("DROP".into()),
                policy_out: Some("ACCEPT".into()),
                policy_forward: None,
                ebtables: Some(true),
                log_ratelimit: Some("enable=1,rate=1/second".into()),
            }),
            firewall_aliases: vec![FirewallAliasDecl {
                name: "web".into(),
                cidr: "10.0.0.0/8".into(),
                comment: "web tier".into(),
            }],
            firewall_ipsets: vec![FirewallIpsetDecl {
                name: "blocklist".into(),
                comment: "bad actors".into(),
                cidrs: vec![
                    FirewallIpsetCidrDecl {
                        cidr: "1.2.3.0/24".into(),
                        comment: "spam".into(),
                        nomatch: false,
                    },
                    FirewallIpsetCidrDecl {
                        cidr: "1.2.3.4".into(),
                        comment: String::new(),
                        nomatch: true,
                    },
                ],
            }],
            firewall_groups: vec![FirewallGroupDecl {
                group: "web-tier".into(),
                comment: "frontend".into(),
            }],
            ..Default::default()
        };
        let toml_str = toml::to_string(&s).expect("serialize");
        let parsed: ClusterState = toml::from_str(&toml_str).expect("deserialize");
        assert_eq!(parsed, s);
    }

    #[test]
    fn firewall_ipset_cidr_skips_empty_comment_and_false_nomatch() {
        // A minimal CIDR entry must serialise to just `cidr = "…"`.
        let decl = FirewallIpsetDecl {
            name: "s".into(),
            comment: String::new(),
            cidrs: vec![FirewallIpsetCidrDecl {
                cidr: "1.2.3.0/24".into(),
                comment: String::new(),
                nomatch: false,
            }],
        };
        let toml_str = toml::to_string(&decl).expect("serialize");
        assert!(!toml_str.contains("comment"), "empty comment skipped");
        assert!(!toml_str.contains("nomatch"), "false nomatch skipped");
    }

    #[test]
    fn notification_matcher_round_trips_through_toml() {
        let s = ClusterState {
            notification_matchers: vec![NotificationMatcherDecl {
                name: "vzdump-failures".into(),
                comment: "page oncall on backup failure".into(),
                target: vec!["gotify-oncall".into(), "mail-to-root".into()],
                match_field: vec!["exact:type=vzdump".into()],
                match_severity: vec!["error".into()],
                mode: "all".into(),
                invert_match: false,
                disable: false,
            }],
            ..Default::default()
        };
        let toml_str = toml::to_string(&s).expect("serialize");
        let parsed: ClusterState = toml::from_str(&toml_str).expect("deserialize");
        assert_eq!(parsed, s);
    }

    #[test]
    fn notification_matcher_minimal_skips_empty_fields() {
        // A match-everything matcher with one target is just name +
        // target + the two always-false bools (which skip).
        let m = NotificationMatcherDecl {
            name: "catch-all".into(),
            target: vec!["mail-to-root".into()],
            ..Default::default()
        };
        let toml_str = toml::to_string(&m).expect("serialize");
        assert!(!toml_str.contains("comment"));
        assert!(!toml_str.contains("match_field"));
        assert!(!toml_str.contains("match_severity"));
        assert!(!toml_str.contains("mode"));
        assert!(!toml_str.contains("invert_match"));
        assert!(!toml_str.contains("disable"));
    }
}

#[cfg(test)]
mod identity_uniqueness_tests {
    use super::ClusterState;

    /// #261 — `diff` keys a `HashMap` on the identity, so a duplicate was
    /// silently discarded. The realistic shape is a branch merge where
    /// both sides added the same pool with different members.
    #[test]
    fn duplicate_pool_identity_is_refused() {
        let err = ClusterState::from_toml_str(
            r#"
[[pools]]
poolid = "tenant-a"
members = ["qemu/100"]

[[pools]]
poolid = "tenant-a"
members = ["qemu/200"]
"#,
        )
        .expect_err("a duplicated poolid must not parse");
        let msg = format!("{err}");
        assert!(
            msg.contains("pools") && msg.contains("tenant-a"),
            "the error must name the family and the identity: {msg}"
        );
    }

    /// ACL identity is the 4-tuple, not the path alone — two grants on
    /// the same path with different roles are legitimate.
    #[test]
    fn acl_identity_is_the_full_tuple() {
        ClusterState::from_toml_str(
            r#"
[[acl]]
path = "/vms/100"
kind = "user"
ugid = "alice@pve"
roleid = "PVEVMAdmin"

[[acl]]
path = "/vms/100"
kind = "user"
ugid = "alice@pve"
roleid = "PVEAuditor"
"#,
        )
        .expect("distinct roles on the same path are two distinct grants");

        ClusterState::from_toml_str(
            r#"
[[acl]]
path = "/vms/100"
kind = "user"
ugid = "alice@pve"
roleid = "PVEVMAdmin"

[[acl]]
path = "/vms/100"
kind = "user"
ugid = "alice@pve"
roleid = "PVEVMAdmin"
propagate = false
"#,
        )
        .expect_err("the same 4-tuple twice is a duplicate, whatever the value differs by");
    }

    #[test]
    fn distinct_identities_still_parse() {
        ClusterState::from_toml_str(
            r#"
[[pools]]
poolid = "tenant-a"

[[pools]]
poolid = "tenant-b"
"#,
        )
        .expect("distinct identities are fine");
    }
}

#[cfg(test)]
mod schema_version_tests {
    use super::{ClusterState, CURRENT_STATE_SCHEMA};

    /// #263 — a document written by a NEWER proxxx must be refused, not
    /// reinterpreted. Same posture the cache DB takes when its
    /// `user_version` exceeds the binary's.
    #[test]
    fn a_newer_schema_is_refused() {
        let toml = format!(
            r#"
[meta]
schema_version = {}
profile = "prod"
exported_at = "2026-09-09T00:00:00Z"
exported_from_proxxx = "9.9.9"
pve_version = "9.1.9"
"#,
            CURRENT_STATE_SCHEMA + 1
        );
        let err = ClusterState::from_toml_str(&toml).expect_err("a newer document must be refused");
        let msg = format!("{err}");
        assert!(
            msg.contains("schema_version") && msg.contains("Upgrade proxxx"),
            "the refusal must say what to do: {msg}"
        );
    }

    /// Documents written before the field existed keep loading — they
    /// are schema 1 by definition, being the shape it was introduced to
    /// describe.
    #[test]
    fn a_document_without_the_field_still_loads() {
        let s = ClusterState::from_toml_str(
            r#"
pools = []

[meta]
profile = "prod"
exported_at = "2026-07-01T00:00:00Z"
exported_from_proxxx = "0.13.3"
pve_version = "9.1.9"
"#,
        )
        .expect("pre-v0.13.4 documents must keep loading");
        // 1, not CURRENT_STATE_SCHEMA: after a bump the two differ, and an
        // old document must not be read as the new shape.
        assert_eq!(
            s.meta.expect("meta").schema_version,
            1,
            "an absent version means the shape the field was introduced for"
        );
    }

    #[test]
    fn the_current_schema_loads() {
        let toml = format!(
            r#"
pools = []

[meta]
schema_version = {CURRENT_STATE_SCHEMA}
profile = "prod"
exported_at = "2026-09-09T00:00:00Z"
exported_from_proxxx = "0.13.4"
pve_version = "9.1.9"
"#
        );
        ClusterState::from_toml_str(&toml).expect("the current schema must load");
    }
}

#[cfg(test)]
mod declares_no_family_tests {
    use super::ClusterState;

    fn refusal(text: &str) -> String {
        let err = ClusterState::from_toml_str(text).expect_err("must be refused");
        format!("{err:#}")
    }

    /// #371: `: > empty.toml; proxxx state diff empty.toml` reported no
    /// drift and exited 0. An empty, comment-only or `[meta]`-only
    /// document manages nothing and is refused instead.
    #[test]
    fn a_document_without_a_family_is_refused() {
        for text in [
            "",
            "\n  \n",
            "# state for prod\n",
            "[meta]\nprofile = \"prod\"\nexported_at = \"2026-10-21T00:00:00Z\"\n",
        ] {
            let msg = refusal(text);
            assert!(
                msg.contains("declares no resource family") && msg.contains("pools = []"),
                "{text:?}: {msg}"
            );
        }
    }

    #[test]
    fn one_declared_family_is_enough() {
        for text in [
            "pools = []\n",
            "[[storage]]\nstorage = \"local\"\n",
            "[firewall_options]\n",
        ] {
            ClusterState::from_toml_str(text).unwrap_or_else(|e| panic!("{text:?}: {e:#}"));
        }
    }
}

#[cfg(test)]
mod firewall_options_compat_tests {
    use super::ClusterState;

    /// #349: a state file exported before this change has `enable` and,
    /// when they were set, the policies; `ebtables` only when it was on.
    /// It loads with the missing keys unmanaged, so a converge does not
    /// send `ebtables=0` to a cluster where it is on by default.
    #[test]
    fn an_older_export_leaves_missing_keys_unmanaged() {
        let s = ClusterState::from_toml_str(
            "[firewall_options]\nenable = true\npolicy_in = \"DROP\"\n",
        )
        .expect("an older export still loads");
        let o = s.firewall_options.expect("declared");
        assert_eq!(o.enable, Some(true));
        assert_eq!(o.policy_in.as_deref(), Some("DROP"));
        assert_eq!(o.ebtables, None);
        assert_eq!(o.policy_out, None);
    }
}

#[cfg(test)]
mod pool_member_tests {
    use super::ClusterState;

    fn doc(member: &str) -> String {
        format!("[[pools]]\npoolid = \"dev\"\nmembers = [\"qemu/100\", \"{member}\"]\n")
    }

    #[test]
    fn the_three_exported_forms_load() {
        for member in ["qemu/101", "lxc/200", "storage/local-lvm"] {
            ClusterState::from_toml_str(&doc(member)).expect(member);
        }
    }

    /// A member apply would drop is refused at load, naming pool and member.
    #[test]
    fn a_member_apply_cannot_send_is_refused() {
        for member in ["vm/100", "100", "qemu/", "lxc/abc", "storage/", "sdn/zone1"] {
            let err = ClusterState::from_toml_str(&doc(member)).expect_err(member);
            let msg = format!("{err}");
            assert!(
                msg.contains("pool 'dev'") && msg.contains(member),
                "{member}: {msg}"
            );
        }
    }
}
