//! Apply layer — converge live cluster state toward declared state.
//!
//! Consumes a [`Vec<Change>`] from [`crate::state::diff`] and
//! dispatches each change to the right PVE API call. Returns one
//! [`ApplyOutcome`] per change so the caller can render a per-row
//! summary (applied / skipped / failed).
//!
//! ## Safety model
//!
//! * **`--dry-run`** — every change is reported as `Skipped { reason:
//!   DryRun }`; no PVE call is issued. Always safe.
//! * **`--prune`** — required to actually execute `Delete` changes.
//!   Without it, `Delete` reports as `Skipped { reason: PrunePolicy }`
//!   — useful as a "what would prune?" preview.
//! * **Failure semantics** — by default, the first failure halts the
//!   apply (the remaining changes report as `Skipped { reason:
//!   AbortedByPrior }`). `--continue-on-error` reverses this.
//!
//! Pre-flight + HITL gating per change is layered ON TOP of this
//! dispatch (shipped v0.3.0): the apply layer dispatches via the raw
//! `StateWriteView` trait, and `state::preflight` interposes the risk
//! gate (refusing Severe changes without `--allow-risk`, with optional
//! `--interactive` per-Severe stdin prompts) before the dispatch runs.
//! Keeping the gate in an outer layer is why this module stays a clean
//! pure-dispatch unit.
//!
//! ## What apply supports today (per epic #74)
//!
//! | Resource | Create | Update | Delete |
//! | :--- | :---: | :---: | :---: |
//! | Pool | ✓ | ✓ (comment + membership diff) | ✓ |
//! | ACL | ✓ | ✓ (delete + recreate with new propagate) | ✓ |
//! | Storage | ✓ | ✓ (mutable fields only) | ✓ |
//! | Backup job | ✓ | ✓ (all mutable fields) | ✓ |
//! | Firewall options | — | ✓ (singleton, update-only) | — |
//! | Firewall alias | ✓ | ✓ (cidr + comment) | ✓ |
//! | Firewall ipset | ✓ | ✓ (comment → recreate; CIDR delta) | ✓ |
//! | Firewall group | ✓ | — (no PVE update; rules read-only) | ✓ |
//! | Notification matcher | ✓ | ✓ (all fields) | ✓ |

use anyhow::{Context, Result};
use async_trait::async_trait;
use serde::Serialize;

use crate::api::types::{Pool, PoolDetails};
use crate::state::diff::{Change, ChangeKind};
use crate::state::model::{
    AclDecl, BackupJobDecl, FirewallAliasDecl, FirewallGroupDecl, FirewallIpsetCidrDecl,
    FirewallIpsetDecl, FirewallOptionsDecl, HaResourceDecl, HaRuleDecl, MappingPciDecl,
    MappingUsbDecl, NotificationMatcherDecl, PoolDecl, StorageDecl,
};

/// Options controlling apply behaviour.
#[derive(Debug, Clone, Copy, Default)]
pub struct ApplyOptions {
    /// If true, no PVE call is issued — every change is reported as
    /// `Skipped { reason: DryRun }`.
    pub dry_run: bool,
    /// If true, `Delete` changes are executed. Without `--prune`,
    /// deletes report as `Skipped { reason: PrunePolicy }`.
    pub prune: bool,
    /// If true, individual change failures don't halt the apply —
    /// the remainder of the changes continues. Default behaviour
    /// is fail-fast.
    pub continue_on_error: bool,
}

/// Why a change was skipped instead of applied. Surfaced verbatim in
/// the JSON output so operators can grep for the exact policy that
/// blocked an action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SkipReason {
    /// `--dry-run` was set; no PVE call issued for any change.
    DryRun,
    /// `Delete` change but `--prune` was NOT set.
    PrunePolicy,
    /// A previous change in this apply failed and
    /// `--continue-on-error` was not set, so the rest of the apply
    /// is aborted.
    AbortedByPrior,
}

/// Outcome of attempting to apply a single change.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ApplyResult {
    /// Change was applied successfully — PVE returned 2xx.
    Applied,
    /// Change was deliberately not attempted; see `reason`.
    Skipped { reason: SkipReason },
    /// PVE rejected the change. `error` carries the full error
    /// chain for operator diagnosis.
    Failed { error: String },
}

/// One row in the apply output. Pairs the original [`Change`] with
/// what happened. The full original `Change` is kept so JSON
/// consumers can correlate without a second lookup.
#[derive(Debug, Clone, Serialize)]
pub struct ApplyOutcome {
    pub change: Change,
    #[serde(flatten)]
    pub result: ApplyResult,
}

/// Narrow write-side trait. Blanket impl over [`ProxmoxGateway`]
/// covers production; tests implement this directly so the apply
/// dispatch logic can be unit-tested without the 200+ methods of
/// `ProxmoxGateway`.
#[async_trait]
pub trait StateWriteView: Send + Sync {
    // ── Pool surface ──────────────────────────────────────
    async fn list_pools_view(&self) -> Result<Vec<Pool>>;
    async fn get_pool_view(&self, poolid: &str) -> Result<PoolDetails>;
    async fn create_pool_view(&self, params: &[(&str, &str)]) -> Result<()>;
    async fn update_pool_view(&self, poolid: &str, params: &[(&str, &str)]) -> Result<()>;
    async fn delete_pool_view(&self, poolid: &str) -> Result<()>;

    // ── ACL surface ───────────────────────────────────────
    #[allow(clippy::too_many_arguments)]
    async fn modify_acl_view(
        &self,
        path: &str,
        roles: &str,
        users: Option<&str>,
        groups: Option<&str>,
        tokens: Option<&str>,
        propagate: bool,
        delete: bool,
    ) -> Result<()>;

    // ── Storage surface ───────────────────────────────────
    async fn create_cluster_storage_view(&self, params: &[(&str, &str)]) -> Result<()>;
    async fn update_cluster_storage_view(
        &self,
        storage: &str,
        params: &[(&str, &str)],
    ) -> Result<()>;
    async fn delete_cluster_storage_view(&self, storage: &str) -> Result<()>;

    // ── Backup-job surface ────────────────────────────────
    async fn create_backup_job_view(&self, params: &[(&str, &str)]) -> Result<()>;
    async fn update_backup_job_view(&self, id: &str, params: &[(&str, &str)]) -> Result<()>;
    async fn delete_backup_job_view(&self, id: &str) -> Result<()>;

    // ── Cluster-firewall surface ──────────────────────────
    async fn update_cluster_firewall_options_view(&self, params: &[(&str, &str)]) -> Result<()>;
    async fn create_cluster_firewall_alias_view(&self, params: &[(&str, &str)]) -> Result<()>;
    async fn update_cluster_firewall_alias_view(
        &self,
        name: &str,
        params: &[(&str, &str)],
    ) -> Result<()>;
    async fn delete_cluster_firewall_alias_view(&self, name: &str) -> Result<()>;
    async fn create_cluster_firewall_ipset_view(&self, params: &[(&str, &str)]) -> Result<()>;
    async fn delete_cluster_firewall_ipset_view(&self, name: &str) -> Result<()>;
    async fn add_cluster_firewall_ipset_cidr_view(
        &self,
        name: &str,
        params: &[(&str, &str)],
    ) -> Result<()>;
    async fn remove_cluster_firewall_ipset_cidr_view(&self, name: &str, cidr: &str) -> Result<()>;
    async fn create_cluster_firewall_group_view(&self, params: &[(&str, &str)]) -> Result<()>;
    async fn delete_cluster_firewall_group_view(&self, group: &str) -> Result<()>;

    // ── Notification matchers ─────────────────────────────
    async fn create_notification_matcher_view(&self, params: &[(&str, &str)]) -> Result<()>;
    async fn update_notification_matcher_view(
        &self,
        name: &str,
        params: &[(&str, &str)],
    ) -> Result<()>;
    async fn delete_notification_matcher_view(&self, name: &str) -> Result<()>;

    // ── HA rules (PVE 9, epic #74) ────────────────────────
    async fn create_ha_rule_view(&self, params: &[(&str, &str)]) -> Result<()>;
    async fn update_ha_rule_view(&self, rule: &str, params: &[(&str, &str)]) -> Result<()>;
    async fn delete_ha_rule_view(&self, rule: &str) -> Result<()>;

    // ── HA resources (PVE 9, epic #74 epilogue) ──────────
    async fn create_ha_resource_view(&self, params: &[(&str, &str)]) -> Result<()>;
    async fn update_ha_resource_view(&self, sid: &str, params: &[(&str, &str)]) -> Result<()>;
    async fn delete_ha_resource_view(&self, sid: &str) -> Result<()>;

    // ── Resource mappings (PCI / USB passthrough, /cluster/mapping) ──
    async fn create_mapping_pci_view(&self, params: &[(&str, &str)]) -> Result<()>;
    async fn update_mapping_pci_view(&self, id: &str, params: &[(&str, &str)]) -> Result<()>;
    async fn delete_mapping_pci_view(&self, id: &str) -> Result<()>;
    async fn create_mapping_usb_view(&self, params: &[(&str, &str)]) -> Result<()>;
    async fn update_mapping_usb_view(&self, id: &str, params: &[(&str, &str)]) -> Result<()>;
    async fn delete_mapping_usb_view(&self, id: &str) -> Result<()>;
}

#[async_trait]
impl<T> StateWriteView for T
where
    T: crate::api::ProxmoxGateway + Send + Sync + ?Sized,
{
    async fn list_pools_view(&self) -> Result<Vec<Pool>> {
        crate::api::ProxmoxGateway::list_pools(self).await
    }
    async fn get_pool_view(&self, poolid: &str) -> Result<PoolDetails> {
        crate::api::ProxmoxGateway::get_pool(self, poolid).await
    }
    async fn create_pool_view(&self, params: &[(&str, &str)]) -> Result<()> {
        crate::api::ProxmoxGateway::create_pool(self, params).await
    }
    async fn update_pool_view(&self, poolid: &str, params: &[(&str, &str)]) -> Result<()> {
        crate::api::ProxmoxGateway::update_pool(self, poolid, params).await
    }
    async fn delete_pool_view(&self, poolid: &str) -> Result<()> {
        crate::api::ProxmoxGateway::delete_pool(self, poolid).await
    }

    async fn modify_acl_view(
        &self,
        path: &str,
        roles: &str,
        users: Option<&str>,
        groups: Option<&str>,
        tokens: Option<&str>,
        propagate: bool,
        delete: bool,
    ) -> Result<()> {
        crate::api::ProxmoxGateway::modify_acl(
            self, path, roles, users, groups, tokens, propagate, delete,
        )
        .await
    }

    async fn create_cluster_storage_view(&self, params: &[(&str, &str)]) -> Result<()> {
        crate::api::ProxmoxGateway::create_cluster_storage(self, params).await
    }
    async fn update_cluster_storage_view(
        &self,
        storage: &str,
        params: &[(&str, &str)],
    ) -> Result<()> {
        crate::api::ProxmoxGateway::update_cluster_storage(self, storage, params).await
    }
    async fn create_backup_job_view(&self, params: &[(&str, &str)]) -> Result<()> {
        crate::api::ProxmoxGateway::create_backup_job(self, params).await
    }
    async fn update_backup_job_view(&self, id: &str, params: &[(&str, &str)]) -> Result<()> {
        crate::api::ProxmoxGateway::update_backup_job(self, id, params).await
    }
    async fn delete_backup_job_view(&self, id: &str) -> Result<()> {
        crate::api::ProxmoxGateway::delete_backup_job(self, id).await
    }

    async fn delete_cluster_storage_view(&self, storage: &str) -> Result<()> {
        crate::api::ProxmoxGateway::delete_cluster_storage(self, storage).await
    }

    async fn update_cluster_firewall_options_view(&self, params: &[(&str, &str)]) -> Result<()> {
        crate::api::ProxmoxGateway::update_cluster_firewall_options(self, params).await
    }
    async fn create_cluster_firewall_alias_view(&self, params: &[(&str, &str)]) -> Result<()> {
        crate::api::ProxmoxGateway::create_cluster_firewall_alias(self, params).await
    }
    async fn update_cluster_firewall_alias_view(
        &self,
        name: &str,
        params: &[(&str, &str)],
    ) -> Result<()> {
        crate::api::ProxmoxGateway::update_cluster_firewall_alias(self, name, params).await
    }
    async fn delete_cluster_firewall_alias_view(&self, name: &str) -> Result<()> {
        crate::api::ProxmoxGateway::delete_cluster_firewall_alias(self, name).await
    }
    async fn create_cluster_firewall_ipset_view(&self, params: &[(&str, &str)]) -> Result<()> {
        crate::api::ProxmoxGateway::create_cluster_firewall_ipset(self, params).await
    }
    async fn delete_cluster_firewall_ipset_view(&self, name: &str) -> Result<()> {
        crate::api::ProxmoxGateway::delete_cluster_firewall_ipset(self, name).await
    }
    async fn add_cluster_firewall_ipset_cidr_view(
        &self,
        name: &str,
        params: &[(&str, &str)],
    ) -> Result<()> {
        crate::api::ProxmoxGateway::add_cluster_firewall_ipset_cidr(self, name, params).await
    }
    async fn remove_cluster_firewall_ipset_cidr_view(&self, name: &str, cidr: &str) -> Result<()> {
        crate::api::ProxmoxGateway::remove_cluster_firewall_ipset_cidr(self, name, cidr).await
    }
    async fn create_cluster_firewall_group_view(&self, params: &[(&str, &str)]) -> Result<()> {
        crate::api::ProxmoxGateway::create_cluster_firewall_group(self, params).await
    }
    async fn delete_cluster_firewall_group_view(&self, group: &str) -> Result<()> {
        crate::api::ProxmoxGateway::delete_cluster_firewall_group(self, group).await
    }

    async fn create_notification_matcher_view(&self, params: &[(&str, &str)]) -> Result<()> {
        crate::api::ProxmoxGateway::create_notification_matcher(self, params).await
    }
    async fn update_notification_matcher_view(
        &self,
        name: &str,
        params: &[(&str, &str)],
    ) -> Result<()> {
        crate::api::ProxmoxGateway::update_notification_matcher(self, name, params).await
    }
    async fn delete_notification_matcher_view(&self, name: &str) -> Result<()> {
        crate::api::ProxmoxGateway::delete_notification_matcher(self, name).await
    }

    async fn create_ha_rule_view(&self, params: &[(&str, &str)]) -> Result<()> {
        crate::api::ProxmoxGateway::create_ha_rule(self, params).await
    }
    async fn update_ha_rule_view(&self, rule: &str, params: &[(&str, &str)]) -> Result<()> {
        crate::api::ProxmoxGateway::update_ha_rule(self, rule, params).await
    }
    async fn delete_ha_rule_view(&self, rule: &str) -> Result<()> {
        crate::api::ProxmoxGateway::delete_ha_rule(self, rule).await
    }

    async fn create_ha_resource_view(&self, params: &[(&str, &str)]) -> Result<()> {
        crate::api::ProxmoxGateway::create_ha_resource(self, params).await
    }
    async fn update_ha_resource_view(&self, sid: &str, params: &[(&str, &str)]) -> Result<()> {
        crate::api::ProxmoxGateway::update_ha_resource(self, sid, params).await
    }
    async fn delete_ha_resource_view(&self, sid: &str) -> Result<()> {
        crate::api::ProxmoxGateway::delete_ha_resource(self, sid).await
    }

    async fn create_mapping_pci_view(&self, params: &[(&str, &str)]) -> Result<()> {
        crate::api::ProxmoxGateway::create_cluster_mapping_pci(self, params).await
    }
    async fn update_mapping_pci_view(&self, id: &str, params: &[(&str, &str)]) -> Result<()> {
        crate::api::ProxmoxGateway::update_cluster_mapping_pci(self, id, params).await
    }
    async fn delete_mapping_pci_view(&self, id: &str) -> Result<()> {
        crate::api::ProxmoxGateway::delete_cluster_mapping_pci(self, id).await
    }
    async fn create_mapping_usb_view(&self, params: &[(&str, &str)]) -> Result<()> {
        crate::api::ProxmoxGateway::create_cluster_mapping_usb(self, params).await
    }
    async fn update_mapping_usb_view(&self, id: &str, params: &[(&str, &str)]) -> Result<()> {
        crate::api::ProxmoxGateway::update_cluster_mapping_usb(self, id, params).await
    }
    async fn delete_mapping_usb_view(&self, id: &str) -> Result<()> {
        crate::api::ProxmoxGateway::delete_cluster_mapping_usb(self, id).await
    }
}

/// Apply a list of changes, in order, against a live cluster.
///
/// Order matters: the caller (typically `state::diff::diff`) already
/// produces a sensible order — Delete → Update → Create per family,
/// and pool → acl → storage across families. We honour that.
pub async fn apply<C: StateWriteView + ?Sized>(
    client: &C,
    changes: Vec<Change>,
    opts: ApplyOptions,
) -> Vec<ApplyOutcome> {
    let mut out: Vec<ApplyOutcome> = Vec::with_capacity(changes.len());
    let mut aborted = false;

    for change in changes {
        if aborted {
            out.push(ApplyOutcome {
                change,
                result: ApplyResult::Skipped {
                    reason: SkipReason::AbortedByPrior,
                },
            });
            continue;
        }
        if opts.dry_run {
            out.push(ApplyOutcome {
                change,
                result: ApplyResult::Skipped {
                    reason: SkipReason::DryRun,
                },
            });
            continue;
        }
        if change.kind == ChangeKind::Delete && !opts.prune {
            out.push(ApplyOutcome {
                change,
                result: ApplyResult::Skipped {
                    reason: SkipReason::PrunePolicy,
                },
            });
            continue;
        }

        let result = apply_one(client, &change).await;
        let failed = matches!(result, ApplyResult::Failed { .. });
        out.push(ApplyOutcome { change, result });
        if failed && !opts.continue_on_error {
            aborted = true;
        }
    }

    out
}

async fn apply_one<C: StateWriteView + ?Sized>(client: &C, change: &Change) -> ApplyResult {
    let res = match (change.resource, change.kind) {
        ("pool", ChangeKind::Create) => apply_pool_create(client, change).await,
        ("pool", ChangeKind::Update) => apply_pool_update(client, change).await,
        ("pool", ChangeKind::Delete) => apply_pool_delete(client, change).await,
        ("acl", ChangeKind::Create) => apply_acl_create(client, change).await,
        ("acl", ChangeKind::Update) => apply_acl_update(client, change).await,
        ("acl", ChangeKind::Delete) => apply_acl_delete(client, change).await,
        ("storage", ChangeKind::Create) => apply_storage_create(client, change).await,
        ("storage", ChangeKind::Update) => apply_storage_update(client, change).await,
        ("storage", ChangeKind::Delete) => apply_storage_delete(client, change).await,
        ("backup_job", ChangeKind::Create) => apply_backupjob_create(client, change).await,
        ("backup_job", ChangeKind::Update) => apply_backupjob_update(client, change).await,
        ("backup_job", ChangeKind::Delete) => apply_backupjob_delete(client, change).await,
        ("firewall_options", ChangeKind::Update) => apply_fw_options_update(client, change).await,
        ("firewall_alias", ChangeKind::Create) => apply_fw_alias_create(client, change).await,
        ("firewall_alias", ChangeKind::Update) => apply_fw_alias_update(client, change).await,
        ("firewall_alias", ChangeKind::Delete) => apply_fw_alias_delete(client, change).await,
        ("mapping_pci", ChangeKind::Create) => apply_mapping_pci_create(client, change).await,
        ("mapping_pci", ChangeKind::Update) => apply_mapping_pci_update(client, change).await,
        ("mapping_pci", ChangeKind::Delete) => apply_mapping_pci_delete(client, change).await,
        ("mapping_usb", ChangeKind::Create) => apply_mapping_usb_create(client, change).await,
        ("mapping_usb", ChangeKind::Update) => apply_mapping_usb_update(client, change).await,
        ("mapping_usb", ChangeKind::Delete) => apply_mapping_usb_delete(client, change).await,
        ("firewall_ipset", ChangeKind::Create) => apply_fw_ipset_create(client, change).await,
        ("firewall_ipset", ChangeKind::Update) => apply_fw_ipset_update(client, change).await,
        ("firewall_ipset", ChangeKind::Delete) => apply_fw_ipset_delete(client, change).await,
        ("firewall_group", ChangeKind::Create) => apply_fw_group_create(client, change).await,
        ("firewall_group", ChangeKind::Delete) => apply_fw_group_delete(client, change).await,
        ("notification_matcher", ChangeKind::Create) => {
            apply_notif_matcher_create(client, change).await
        }
        ("notification_matcher", ChangeKind::Update) => {
            apply_notif_matcher_update(client, change).await
        }
        ("notification_matcher", ChangeKind::Delete) => {
            apply_notif_matcher_delete(client, change).await
        }
        ("ha_rule", ChangeKind::Create) => apply_ha_rule_create(client, change).await,
        ("ha_rule", ChangeKind::Update) => apply_ha_rule_update(client, change).await,
        ("ha_rule", ChangeKind::Delete) => apply_ha_rule_delete(client, change).await,
        ("ha_resource", ChangeKind::Create) => apply_ha_resource_create(client, change).await,
        ("ha_resource", ChangeKind::Update) => apply_ha_resource_update(client, change).await,
        ("ha_resource", ChangeKind::Delete) => apply_ha_resource_delete(client, change).await,
        (resource, kind) => Err(anyhow::anyhow!(
            "unhandled change shape: resource={resource} kind={kind:?}"
        )),
    };
    match res {
        Ok(()) => ApplyResult::Applied,
        Err(e) => ApplyResult::Failed {
            error: format!("{e:#}"),
        },
    }
}

// ── Pool ─────────────────────────────────────────────────────

async fn apply_pool_create<C: StateWriteView + ?Sized>(client: &C, change: &Change) -> Result<()> {
    let decl: PoolDecl = serde_json::from_value(
        change
            .after
            .clone()
            .context("pool create change missing `after` value")?,
    )
    .context("decoding PoolDecl from change.after")?;

    let mut params: Vec<(&str, &str)> = vec![("poolid", decl.poolid.as_str())];
    if !decl.comment.is_empty() {
        params.push(("comment", decl.comment.as_str()));
    }
    client.create_pool_view(&params).await?;

    // Membership is set in a follow-up update — `create_pool` doesn't
    // accept members. Translate the declared members into the
    // `vms` / `storage` CSV split PVE expects.
    let (vms_csv, storage_csv) = split_pool_members(&decl.members);
    if !vms_csv.is_empty() || !storage_csv.is_empty() {
        let mut params: Vec<(&str, &str)> = Vec::new();
        if !vms_csv.is_empty() {
            params.push(("vms", vms_csv.as_str()));
        }
        if !storage_csv.is_empty() {
            params.push(("storage", storage_csv.as_str()));
        }
        client.update_pool_view(&decl.poolid, &params).await?;
    }
    Ok(())
}

async fn apply_pool_update<C: StateWriteView + ?Sized>(client: &C, change: &Change) -> Result<()> {
    let before: PoolDecl = serde_json::from_value(
        change
            .before
            .clone()
            .context("pool update change missing `before` value")?,
    )
    .context("decoding PoolDecl from change.before")?;
    let after: PoolDecl = serde_json::from_value(
        change
            .after
            .clone()
            .context("pool update change missing `after` value")?,
    )
    .context("decoding PoolDecl from change.after")?;

    // Comment change → single PUT.
    if before.comment != after.comment {
        let params: Vec<(&str, &str)> = vec![("comment", after.comment.as_str())];
        client.update_pool_view(&after.poolid, &params).await?;
    }

    // Membership change → compute add + remove sets, fire as two
    // PUTs (PVE doesn't have a "replace members" operation).
    let to_remove = members_diff(&before.members, &after.members);
    let to_add = members_diff(&after.members, &before.members);

    if !to_remove.is_empty() {
        let (vms_csv, storage_csv) = split_pool_members(&to_remove);
        let mut params: Vec<(&str, &str)> = vec![("delete", "1")];
        if !vms_csv.is_empty() {
            params.push(("vms", vms_csv.as_str()));
        }
        if !storage_csv.is_empty() {
            params.push(("storage", storage_csv.as_str()));
        }
        client.update_pool_view(&after.poolid, &params).await?;
    }
    if !to_add.is_empty() {
        let (vms_csv, storage_csv) = split_pool_members(&to_add);
        let mut params: Vec<(&str, &str)> = Vec::new();
        if !vms_csv.is_empty() {
            params.push(("vms", vms_csv.as_str()));
        }
        if !storage_csv.is_empty() {
            params.push(("storage", storage_csv.as_str()));
        }
        client.update_pool_view(&after.poolid, &params).await?;
    }
    Ok(())
}

async fn apply_pool_delete<C: StateWriteView + ?Sized>(client: &C, change: &Change) -> Result<()> {
    let decl: PoolDecl = serde_json::from_value(
        change
            .before
            .clone()
            .context("pool delete change missing `before` value")?,
    )
    .context("decoding PoolDecl from change.before")?;

    // PVE refuses to delete a non-empty pool. Drain members first.
    if !decl.members.is_empty() {
        let (vms_csv, storage_csv) = split_pool_members(&decl.members);
        let mut params: Vec<(&str, &str)> = vec![("delete", "1")];
        if !vms_csv.is_empty() {
            params.push(("vms", vms_csv.as_str()));
        }
        if !storage_csv.is_empty() {
            params.push(("storage", storage_csv.as_str()));
        }
        client.update_pool_view(&decl.poolid, &params).await?;
    }
    client.delete_pool_view(&decl.poolid).await
}

/// Split a `Vec<"qemu/100" | "lxc/200" | "storage/foo">` into the
/// `(vms_csv, storage_csv)` pair PVE expects on `POST /pools/<id>`.
/// `ClusterState::validate_pool_members` refuses any other prefix when the
/// document is loaded, so nothing reaches this point to be dropped.
fn split_pool_members(members: &[String]) -> (String, String) {
    let mut vms: Vec<&str> = Vec::new();
    let mut storage: Vec<&str> = Vec::new();
    for m in members {
        if let Some(id) = m.strip_prefix("qemu/").or_else(|| m.strip_prefix("lxc/")) {
            vms.push(id);
        } else if let Some(name) = m.strip_prefix("storage/") {
            storage.push(name);
        }
    }
    (vms.join(","), storage.join(","))
}

/// Set-difference: items in `a` but not in `b`. Order-preserving.
fn members_diff(a: &[String], b: &[String]) -> Vec<String> {
    use std::collections::HashSet;
    let b_set: HashSet<&str> = b.iter().map(String::as_str).collect();
    a.iter()
        .filter(|m| !b_set.contains(m.as_str()))
        .cloned()
        .collect()
}

// ── ACL ──────────────────────────────────────────────────────

async fn apply_acl_create<C: StateWriteView + ?Sized>(client: &C, change: &Change) -> Result<()> {
    let decl: AclDecl = serde_json::from_value(
        change
            .after
            .clone()
            .context("acl create change missing `after` value")?,
    )
    .context("decoding AclDecl from change.after")?;
    modify_acl_for_decl(client, &decl, false).await
}

async fn apply_acl_delete<C: StateWriteView + ?Sized>(client: &C, change: &Change) -> Result<()> {
    let decl: AclDecl = serde_json::from_value(
        change
            .before
            .clone()
            .context("acl delete change missing `before` value")?,
    )
    .context("decoding AclDecl from change.before")?;
    modify_acl_for_decl(client, &decl, true).await
}

async fn apply_acl_update<C: StateWriteView + ?Sized>(client: &C, change: &Change) -> Result<()> {
    // PVE's `PUT /access/acl` is set-or-clear, no in-place update. So
    // an Update on ACL (typically a propagate toggle, since the
    // identity 4-tuple covers everything else) is delete + recreate.
    let before: AclDecl = serde_json::from_value(
        change
            .before
            .clone()
            .context("acl update change missing `before` value")?,
    )
    .context("decoding AclDecl from change.before")?;
    let after: AclDecl = serde_json::from_value(
        change
            .after
            .clone()
            .context("acl update change missing `after` value")?,
    )
    .context("decoding AclDecl from change.after")?;

    modify_acl_for_decl(client, &before, true).await?;
    modify_acl_for_decl(client, &after, false).await?;
    Ok(())
}

async fn modify_acl_for_decl<C: StateWriteView + ?Sized>(
    client: &C,
    decl: &AclDecl,
    delete: bool,
) -> Result<()> {
    // PVE's `modify_acl` takes the subject in one of three optional
    // CSV fields depending on `kind`. Map the AclDecl's discriminator
    // here.
    let (users, groups, tokens) = match decl.kind.as_str() {
        "user" => (Some(decl.ugid.as_str()), None, None),
        "group" => (None, Some(decl.ugid.as_str()), None),
        "token" => (None, None, Some(decl.ugid.as_str())),
        other => anyhow::bail!(
            "ACL kind '{other}' not supported by `modify_acl`: expected user / group / token"
        ),
    };
    client
        .modify_acl_view(
            &decl.path,
            &decl.roleid,
            users,
            groups,
            tokens,
            decl.propagate,
            delete,
        )
        .await
}

// ── Storage ──────────────────────────────────────────────────

async fn apply_storage_create<C: StateWriteView + ?Sized>(
    client: &C,
    change: &Change,
) -> Result<()> {
    let decl: StorageDecl = serde_json::from_value(
        change
            .after
            .clone()
            .context("storage create change missing `after` value")?,
    )
    .context("decoding StorageDecl from change.after")?;

    let mut params: Vec<(String, String)> = Vec::new();
    params.push(("storage".to_string(), decl.storage.clone()));
    params.push(("type".to_string(), decl.storage_type.clone()));
    if !decl.content.is_empty() {
        params.push(("content".to_string(), decl.content.clone()));
    }
    if !decl.nodes.is_empty() {
        params.push(("nodes".to_string(), decl.nodes.clone()));
    }
    if decl.disable {
        params.push(("disable".to_string(), "1".to_string()));
    }
    if decl.shared {
        params.push(("shared".to_string(), "1".to_string()));
    }
    push_optional(&mut params, "path", &decl.path);
    push_optional(&mut params, "pool", &decl.pool);
    push_optional(&mut params, "server", &decl.server);
    push_optional(&mut params, "export", &decl.export);
    push_optional(&mut params, "datastore", &decl.datastore);
    push_optional(&mut params, "fingerprint", &decl.fingerprint);
    push_optional(&mut params, "username", &decl.username);
    push_optional(&mut params, "vgname", &decl.vgname);
    push_optional(&mut params, "thinpool", &decl.thinpool);

    let borrowed: Vec<(&str, &str)> = params
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    client.create_cluster_storage_view(&borrowed).await
}

async fn apply_storage_update<C: StateWriteView + ?Sized>(
    client: &C,
    change: &Change,
) -> Result<()> {
    let decode = |v: &Option<serde_json::Value>, what: &str| -> Result<StorageDecl> {
        serde_json::from_value(
            v.clone()
                .with_context(|| format!("storage update change missing `{what}` value"))?,
        )
        .with_context(|| format!("decoding StorageDecl from change.{what}"))
    };
    let before = decode(&change.before, "before")?;
    let after = decode(&change.after, "after")?;
    let Some(params) = storage_update_params(&before, &after)? else {
        return Ok(());
    };
    let borrowed: Vec<(&str, &str)> = params
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    client
        .update_cluster_storage_view(&after.storage, &borrowed)
        .await
}

/// The `PUT /storage/{storage}` body that turns `before` into `after`
/// (#370), or `None` when nothing PVE stores differs.
///
/// Only fields that changed are sent: PVE refuses a body that names a
/// parameter fixed at creation for that storage type, even with its
/// current value. A field cleared in `after` goes into `delete=`, since
/// omitting it would leave the old value in place. `type`, `path`,
/// `export`, `datastore`, `vgname` and `thinpool` are not accepted by
/// `PUT /storage/{storage}` on any type (PVE 9.1 API schema); changing
/// one is an error that asks for a recreate, before any request. `pool`
/// and `server` are accepted for some types only; PVE answers for the
/// others.
///
/// # Errors
/// When an immutable field differs.
pub(crate) fn storage_update_params(
    before: &StorageDecl,
    after: &StorageDecl,
) -> Result<Option<Vec<(String, String)>>> {
    let immutable: Vec<&str> = [
        ("type", &before.storage_type, &after.storage_type),
        ("path", &before.path, &after.path),
        ("export", &before.export, &after.export),
        ("datastore", &before.datastore, &after.datastore),
        ("vgname", &before.vgname, &after.vgname),
        ("thinpool", &before.thinpool, &after.thinpool),
    ]
    .into_iter()
    .filter(|(_, b, a)| b != a)
    .map(|(name, _, _)| name)
    .collect();
    anyhow::ensure!(
        immutable.is_empty(),
        "storage `{}`: {} cannot be changed in place (PVE fixes it when the \
         storage is created); recreate the storage to change it",
        after.storage,
        immutable.join(", ")
    );

    let csv = crate::state::export::normalize_csv;
    let mut params: Vec<(String, String)> = Vec::new();
    let mut delete: Vec<&str> = Vec::new();
    for (name, b, a, is_csv) in [
        ("content", &before.content, &after.content, true),
        ("nodes", &before.nodes, &after.nodes, true),
        ("pool", &before.pool, &after.pool, false),
        ("server", &before.server, &after.server, false),
        (
            "fingerprint",
            &before.fingerprint,
            &after.fingerprint,
            false,
        ),
        ("username", &before.username, &after.username, false),
    ] {
        let same = if is_csv { csv(b) == csv(a) } else { b == a };
        if same {
            continue;
        }
        if a.is_empty() {
            delete.push(name);
        } else {
            params.push((name.to_string(), a.clone()));
        }
    }
    for (name, b, a) in [
        ("disable", before.disable, after.disable),
        ("shared", before.shared, after.shared),
    ] {
        if b == a {
            continue;
        }
        if a {
            params.push((name.to_string(), "1".to_string()));
        } else {
            delete.push(name);
        }
    }
    if !delete.is_empty() {
        params.push(("delete".to_string(), delete.join(",")));
    }
    Ok((!params.is_empty()).then_some(params))
}

async fn apply_storage_delete<C: StateWriteView + ?Sized>(
    client: &C,
    change: &Change,
) -> Result<()> {
    let decl: StorageDecl = serde_json::from_value(
        change
            .before
            .clone()
            .context("storage delete change missing `before` value")?,
    )
    .context("decoding StorageDecl from change.before")?;
    client.delete_cluster_storage_view(&decl.storage).await
}

// ── Backup job ───────────────────────────────────────────────

/// Build the `POST`/`PUT /cluster/backup` param set from a decl.
/// `include_id` is true for create (PVE accepts a caller id) and
/// false for update (the id is the URL segment, not a body param).
fn backup_job_params(decl: &BackupJobDecl, include_id: bool) -> Vec<(String, String)> {
    let mut params: Vec<(String, String)> = Vec::new();
    if include_id {
        params.push(("id".to_string(), decl.id.clone()));
    }
    push_optional(&mut params, "schedule", &decl.schedule);
    push_optional(&mut params, "storage", &decl.storage);
    push_optional(&mut params, "mode", &decl.mode);
    // `enabled` is always sent (0/1) so an Update that flips it to
    // false actually disables the job rather than leaving it enabled.
    params.push((
        "enabled".to_string(),
        if decl.enabled { "1" } else { "0" }.to_string(),
    ));
    // `all` and `vmid` are mutually exclusive in PVE — send whichever
    // the decl set. `all = true` wins; otherwise the explicit vmid CSV.
    if decl.all {
        params.push(("all".to_string(), "1".to_string()));
    } else {
        push_optional(&mut params, "vmid", &decl.vmid);
    }
    push_optional(&mut params, "node", &decl.node);
    push_optional(&mut params, "mailto", &decl.mailto);
    push_optional(&mut params, "compress", &decl.compress);
    push_optional(&mut params, "comment", &decl.comment);
    // PVE serialises these two with hyphens.
    push_optional(&mut params, "notes-template", &decl.notes_template);
    push_optional(&mut params, "prune-backups", &decl.prune_backups);
    params
}

async fn apply_backupjob_create<C: StateWriteView + ?Sized>(
    client: &C,
    change: &Change,
) -> Result<()> {
    let decl: BackupJobDecl = serde_json::from_value(
        change
            .after
            .clone()
            .context("backup_job create change missing `after` value")?,
    )
    .context("decoding BackupJobDecl from change.after")?;
    let params = backup_job_params(&decl, true);
    let borrowed: Vec<(&str, &str)> = params
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    client.create_backup_job_view(&borrowed).await
}

async fn apply_backupjob_update<C: StateWriteView + ?Sized>(
    client: &C,
    change: &Change,
) -> Result<()> {
    let after: BackupJobDecl = serde_json::from_value(
        change
            .after
            .clone()
            .context("backup_job update change missing `after` value")?,
    )
    .context("decoding BackupJobDecl from change.after")?;
    let params = backup_job_params(&after, false);
    let borrowed: Vec<(&str, &str)> = params
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    client.update_backup_job_view(&after.id, &borrowed).await
}

async fn apply_backupjob_delete<C: StateWriteView + ?Sized>(
    client: &C,
    change: &Change,
) -> Result<()> {
    let decl: BackupJobDecl = serde_json::from_value(
        change
            .before
            .clone()
            .context("backup_job delete change missing `before` value")?,
    )
    .context("decoding BackupJobDecl from change.before")?;
    client.delete_backup_job_view(&decl.id).await
}

// ── Cluster firewall ─────────────────────────────────────────

fn decode<T: serde::de::DeserializeOwned>(v: Option<&serde_json::Value>, what: &str) -> Result<T> {
    let val = v
        .cloned()
        .with_context(|| format!("{what}: missing value"))?;
    serde_json::from_value(val).with_context(|| format!("decoding {what}"))
}

fn borrow(params: &[(String, String)]) -> Vec<(&str, &str)> {
    params
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect()
}

/// Update the firewall options singleton. `enable` and `ebtables` are
/// always sent (0/1) — the declared block is authoritative, so an
/// omitted bool means "off". Policy / ratelimit strings are sent only
/// when non-empty (empty = leave PVE's current value).
async fn apply_fw_options_update<C: StateWriteView + ?Sized>(
    client: &C,
    change: &Change,
) -> Result<()> {
    let after: FirewallOptionsDecl = decode(change.after.as_ref(), "firewall options")?;
    // #349: send only the keys the declaration sets. `ebtables` used to be
    // sent on every update, as `0` whenever the file did not say `true`.
    let flag = |b: bool| if b { "1" } else { "0" }.to_string();
    let mut params: Vec<(String, String)> = Vec::new();
    if let Some(v) = after.enable {
        params.push(("enable".to_string(), flag(v)));
    }
    if let Some(v) = after.ebtables {
        params.push(("ebtables".to_string(), flag(v)));
    }
    for (key, value) in [
        ("policy_in", &after.policy_in),
        ("policy_out", &after.policy_out),
        ("policy_forward", &after.policy_forward),
        ("log_ratelimit", &after.log_ratelimit),
    ] {
        if let Some(v) = value {
            params.push((key.to_string(), v.clone()));
        }
    }
    if params.is_empty() {
        return Ok(());
    }
    client
        .update_cluster_firewall_options_view(&borrow(&params))
        .await
}

fn fw_alias_params(decl: &FirewallAliasDecl, include_name: bool) -> Vec<(String, String)> {
    let mut params: Vec<(String, String)> = Vec::new();
    if include_name {
        params.push(("name".to_string(), decl.name.clone()));
    }
    params.push(("cidr".to_string(), decl.cidr.clone()));
    push_optional(&mut params, "comment", &decl.comment);
    params
}

async fn apply_fw_alias_create<C: StateWriteView + ?Sized>(
    client: &C,
    change: &Change,
) -> Result<()> {
    let decl: FirewallAliasDecl = decode(change.after.as_ref(), "firewall alias")?;
    let params = fw_alias_params(&decl, true);
    client
        .create_cluster_firewall_alias_view(&borrow(&params))
        .await
}

async fn apply_fw_alias_update<C: StateWriteView + ?Sized>(
    client: &C,
    change: &Change,
) -> Result<()> {
    let after: FirewallAliasDecl = decode(change.after.as_ref(), "firewall alias")?;
    let params = fw_alias_params(&after, false);
    client
        .update_cluster_firewall_alias_view(&after.name, &borrow(&params))
        .await
}

async fn apply_fw_alias_delete<C: StateWriteView + ?Sized>(
    client: &C,
    change: &Change,
) -> Result<()> {
    let decl: FirewallAliasDecl = decode(change.before.as_ref(), "firewall alias")?;
    client.delete_cluster_firewall_alias_view(&decl.name).await
}

// ── Resource mappings (PCI / USB passthrough) ──────────────────────
// Two SEPARATE param builders so the PCI-only `mdev` field can never leak into
// a USB mapping (the rule-type-aware lesson from epic #74's HA rules). `id` is
// the URL segment on update, never a body param; this family has no `type`
// discriminator so the HA `type`-on-PUT trap does not apply.

fn mapping_pci_params(decl: &MappingPciDecl, include_id: bool) -> Vec<(String, String)> {
    let mut p: Vec<(String, String)> = Vec::new();
    if include_id {
        p.push(("id".to_string(), decl.id.clone()));
    }
    // Always send `description` (empty clears it on update) and `mdev` (so a
    // true→false flip converges — PVE PUT keeps unspecified fields otherwise).
    p.push(("description".to_string(), decl.description.clone()));
    p.push((
        "mdev".to_string(),
        if decl.mdev { "1" } else { "0" }.to_string(),
    ));
    // `map` is a REPEATED form key (`map=…&map=…`), not a CSV.
    for m in &decl.map {
        p.push(("map".to_string(), m.clone()));
    }
    p
}

fn mapping_usb_params(decl: &MappingUsbDecl, include_id: bool) -> Vec<(String, String)> {
    let mut p: Vec<(String, String)> = Vec::new();
    if include_id {
        p.push(("id".to_string(), decl.id.clone()));
    }
    p.push(("description".to_string(), decl.description.clone()));
    for m in &decl.map {
        p.push(("map".to_string(), m.clone()));
    }
    p
}

async fn apply_mapping_pci_create<C: StateWriteView + ?Sized>(
    client: &C,
    change: &Change,
) -> Result<()> {
    let decl: MappingPciDecl = decode(change.after.as_ref(), "PCI mapping")?;
    let params = mapping_pci_params(&decl, true);
    client.create_mapping_pci_view(&borrow(&params)).await
}

async fn apply_mapping_pci_update<C: StateWriteView + ?Sized>(
    client: &C,
    change: &Change,
) -> Result<()> {
    let after: MappingPciDecl = decode(change.after.as_ref(), "PCI mapping")?;
    let params = mapping_pci_params(&after, false);
    client
        .update_mapping_pci_view(&after.id, &borrow(&params))
        .await
}

async fn apply_mapping_pci_delete<C: StateWriteView + ?Sized>(
    client: &C,
    change: &Change,
) -> Result<()> {
    let decl: MappingPciDecl = decode(change.before.as_ref(), "PCI mapping")?;
    client.delete_mapping_pci_view(&decl.id).await
}

async fn apply_mapping_usb_create<C: StateWriteView + ?Sized>(
    client: &C,
    change: &Change,
) -> Result<()> {
    let decl: MappingUsbDecl = decode(change.after.as_ref(), "USB mapping")?;
    let params = mapping_usb_params(&decl, true);
    client.create_mapping_usb_view(&borrow(&params)).await
}

async fn apply_mapping_usb_update<C: StateWriteView + ?Sized>(
    client: &C,
    change: &Change,
) -> Result<()> {
    let after: MappingUsbDecl = decode(change.after.as_ref(), "USB mapping")?;
    let params = mapping_usb_params(&after, false);
    client
        .update_mapping_usb_view(&after.id, &borrow(&params))
        .await
}

async fn apply_mapping_usb_delete<C: StateWriteView + ?Sized>(
    client: &C,
    change: &Change,
) -> Result<()> {
    let decl: MappingUsbDecl = decode(change.before.as_ref(), "USB mapping")?;
    client.delete_mapping_usb_view(&decl.id).await
}

fn fw_cidr_params(c: &FirewallIpsetCidrDecl) -> Vec<(String, String)> {
    let mut params: Vec<(String, String)> = vec![("cidr".to_string(), c.cidr.clone())];
    push_optional(&mut params, "comment", &c.comment);
    if c.nomatch {
        params.push(("nomatch".to_string(), "1".to_string()));
    }
    params
}

/// Create an IP set, then add every declared CIDR. Order: the set must
/// exist before its members can be attached.
async fn apply_fw_ipset_create<C: StateWriteView + ?Sized>(
    client: &C,
    change: &Change,
) -> Result<()> {
    let decl: FirewallIpsetDecl = decode(change.after.as_ref(), "firewall ipset")?;
    let mut set_params: Vec<(String, String)> = vec![("name".to_string(), decl.name.clone())];
    push_optional(&mut set_params, "comment", &decl.comment);
    client
        .create_cluster_firewall_ipset_view(&borrow(&set_params))
        .await?;
    for c in &decl.cidrs {
        let p = fw_cidr_params(c);
        client
            .add_cluster_firewall_ipset_cidr_view(&decl.name, &borrow(&p))
            .await?;
    }
    Ok(())
}

/// Delete an IP set. Members are removed first (some PVE versions
/// refuse to delete a non-empty set), then the set itself.
async fn apply_fw_ipset_delete<C: StateWriteView + ?Sized>(
    client: &C,
    change: &Change,
) -> Result<()> {
    let decl: FirewallIpsetDecl = decode(change.before.as_ref(), "firewall ipset")?;
    for c in &decl.cidrs {
        client
            .remove_cluster_firewall_ipset_cidr_view(&decl.name, &c.cidr)
            .await?;
    }
    client.delete_cluster_firewall_ipset_view(&decl.name).await
}

/// Reconcile an IP set update. A `comment` change forces delete+
/// recreate (PVE has no set-update endpoint) — the declared CIDRs are
/// re-added afterwards, so it's lossless. When only the membership
/// changed, apply the minimal CIDR delta (a changed entry = remove +
/// re-add, since CIDR entries have no in-place update either).
async fn apply_fw_ipset_update<C: StateWriteView + ?Sized>(
    client: &C,
    change: &Change,
) -> Result<()> {
    use std::collections::HashMap;
    let before: FirewallIpsetDecl = decode(change.before.as_ref(), "firewall ipset")?;
    let after: FirewallIpsetDecl = decode(change.after.as_ref(), "firewall ipset")?;

    if before.comment != after.comment {
        // No set-update endpoint: delete (members first) then recreate
        // with the new comment and re-add every declared CIDR.
        for c in &before.cidrs {
            client
                .remove_cluster_firewall_ipset_cidr_view(&before.name, &c.cidr)
                .await?;
        }
        client
            .delete_cluster_firewall_ipset_view(&before.name)
            .await?;
        let mut set_params: Vec<(String, String)> = vec![("name".to_string(), after.name.clone())];
        push_optional(&mut set_params, "comment", &after.comment);
        client
            .create_cluster_firewall_ipset_view(&borrow(&set_params))
            .await?;
        for c in &after.cidrs {
            let p = fw_cidr_params(c);
            client
                .add_cluster_firewall_ipset_cidr_view(&after.name, &borrow(&p))
                .await?;
        }
        return Ok(());
    }

    // Comment unchanged: incremental CIDR delta keyed on the cidr string.
    let before_by: HashMap<&str, &FirewallIpsetCidrDecl> =
        before.cidrs.iter().map(|c| (c.cidr.as_str(), c)).collect();
    let after_by: HashMap<&str, &FirewallIpsetCidrDecl> =
        after.cidrs.iter().map(|c| (c.cidr.as_str(), c)).collect();

    // Remove entries that vanished or whose attributes changed.
    for bc in &before.cidrs {
        match after_by.get(bc.cidr.as_str()) {
            Some(ac) if *ac == bc => {}
            _ => {
                client
                    .remove_cluster_firewall_ipset_cidr_view(&before.name, &bc.cidr)
                    .await?;
            }
        }
    }
    // Add entries that are new or whose attributes changed (re-added).
    for ac in &after.cidrs {
        match before_by.get(ac.cidr.as_str()) {
            Some(bc) if *bc == ac => {}
            _ => {
                let p = fw_cidr_params(ac);
                client
                    .add_cluster_firewall_ipset_cidr_view(&after.name, &borrow(&p))
                    .await?;
            }
        }
    }
    Ok(())
}

async fn apply_fw_group_create<C: StateWriteView + ?Sized>(
    client: &C,
    change: &Change,
) -> Result<()> {
    let decl: FirewallGroupDecl = decode(change.after.as_ref(), "firewall group")?;
    let mut params: Vec<(String, String)> = vec![("group".to_string(), decl.group.clone())];
    push_optional(&mut params, "comment", &decl.comment);
    client
        .create_cluster_firewall_group_view(&borrow(&params))
        .await
}

async fn apply_fw_group_delete<C: StateWriteView + ?Sized>(
    client: &C,
    change: &Change,
) -> Result<()> {
    let decl: FirewallGroupDecl = decode(change.before.as_ref(), "firewall group")?;
    client.delete_cluster_firewall_group_view(&decl.group).await
}

// ── Notification matchers ────────────────────────────────────

/// Build the `POST`/`PUT /cluster/notifications/matchers` param set.
/// The three list fields go as repeated form keys (PVE's array
/// convention). `invert-match` + `disable` are always sent (0/1) so an
/// update that flips them off actually takes effect. `include_name` is
/// true for create (name is a body param) and false for update (name is
/// the URL segment).
fn notif_matcher_params(
    decl: &NotificationMatcherDecl,
    include_name: bool,
) -> Vec<(String, String)> {
    let mut params: Vec<(String, String)> = Vec::new();
    if include_name {
        params.push(("name".to_string(), decl.name.clone()));
    }
    push_optional(&mut params, "comment", &decl.comment);
    for t in &decl.target {
        params.push(("target".to_string(), t.clone()));
    }
    for m in &decl.match_field {
        params.push(("match-field".to_string(), m.clone()));
    }
    for s in &decl.match_severity {
        params.push(("match-severity".to_string(), s.clone()));
    }
    push_optional(&mut params, "mode", &decl.mode);
    params.push((
        "invert-match".to_string(),
        if decl.invert_match { "1" } else { "0" }.to_string(),
    ));
    params.push((
        "disable".to_string(),
        if decl.disable { "1" } else { "0" }.to_string(),
    ));
    params
}

async fn apply_notif_matcher_create<C: StateWriteView + ?Sized>(
    client: &C,
    change: &Change,
) -> Result<()> {
    let decl: NotificationMatcherDecl = decode(change.after.as_ref(), "notification matcher")?;
    let params = notif_matcher_params(&decl, true);
    client
        .create_notification_matcher_view(&borrow(&params))
        .await
}

async fn apply_notif_matcher_update<C: StateWriteView + ?Sized>(
    client: &C,
    change: &Change,
) -> Result<()> {
    let after: NotificationMatcherDecl = decode(change.after.as_ref(), "notification matcher")?;
    let mut params = notif_matcher_params(&after, false);
    // PVE keeps an optional field's old value unless explicitly told to
    // unset it. So any field the declared state leaves empty is sent in
    // `delete` — otherwise "clear all match-fields" would never converge
    // (the diff would show a perpetual Update). The matchers endpoint
    // wants `delete` as REPEATED keys (`delete=a&delete=b`), not a CSV —
    // a CSV is rejected as one malformed config-id (verified live).
    let mut del: Vec<&str> = Vec::new();
    if after.comment.is_empty() {
        del.push("comment");
    }
    if after.target.is_empty() {
        del.push("target");
    }
    if after.match_field.is_empty() {
        del.push("match-field");
    }
    if after.match_severity.is_empty() {
        del.push("match-severity");
    }
    if after.mode.is_empty() {
        del.push("mode");
    }
    for key in del {
        params.push(("delete".to_string(), key.to_string()));
    }
    client
        .update_notification_matcher_view(&after.name, &borrow(&params))
        .await
}

async fn apply_notif_matcher_delete<C: StateWriteView + ?Sized>(
    client: &C,
    change: &Change,
) -> Result<()> {
    let decl: NotificationMatcherDecl = decode(change.before.as_ref(), "notification matcher")?;
    client.delete_notification_matcher_view(&decl.name).await
}

/// Build the form-encoded params for `POST /cluster/ha/rules` and
/// `PUT /cluster/ha/rules/{rule}`. The wire shape is flat: `type` (PVE
/// requires this on BOTH create AND update — see below), `rule` (POST
/// only; PUT identifies via the URL), `resources` as a CSV, `nodes`
/// already-encoded with priority suffixes, `affinity` for
/// resource-affinity, plus the common `comment`/`disable`/`strict`.
///
/// PVE's params parser accepts `0`/`1` for booleans uniformly across
/// the API; we serialize that way (matches the notification matcher
/// pattern and avoids `true`/`false` edge cases on older PVE versions).
///
/// ## `type` on PUT — live-caught gotcha (v0.7.0 → v0.7.1)
///
/// Reading pve-ha-manager.git's `Rules.pm` made it look like `type` was
/// "immutable on PUT" (the API rejects type *changes*) — so v0.7.0's
/// original impl omitted `type` from PUT params. Live-tested against
/// PVE 9.1.1: that's wrong. PVE *requires* the `type` field on PUT and
/// 400s with `{"errors":{"type":"property is missing and it is not
/// optional"}}` if it's absent. "Immutable" means *you must send it
/// AND it must equal the existing value* — not "omit it". So we send
/// it on both verbs; the diff/apply layer (`apply_ha_rule_update`)
/// guards against actual type *changes* with a clear pre-call bail.
fn ha_rule_params(decl: &HaRuleDecl, include_rule_id: bool) -> Vec<(String, String)> {
    let mut params: Vec<(String, String)> = Vec::new();
    // `type` always emitted — PVE requires it on both POST and PUT.
    params.push(("type".to_string(), decl.rule_type.clone()));
    if include_rule_id {
        // `rule` is the URL last-segment on PUT; only sent in the body
        // on POST where there's no URL to read it from.
        params.push(("rule".to_string(), decl.rule.clone()));
    }
    // resources: rejoin the sorted Vec<String> into the wire CSV.
    if !decl.resources.is_empty() {
        params.push(("resources".to_string(), decl.resources.join(",")));
    }
    push_optional(&mut params, "comment", &decl.comment);
    params.push((
        "disable".to_string(),
        if decl.disable { "1" } else { "0" }.to_string(),
    ));
    // node-affinity-only fields. Sending these for a resource-affinity
    // rule is harmless — PVE's plugin layer drops fields not in the
    // active plugin's schema with a 400 only when an unknown KEY is
    // sent; `nodes`/`strict`/`affinity` are all *known* across both
    // plugins (just dropped by the irrelevant one). Test this with a
    // live cluster before relying on it; safer to filter by `rule_type`.
    if decl.rule_type == "node-affinity" {
        push_optional(&mut params, "nodes", &decl.nodes);
        params.push((
            "strict".to_string(),
            if decl.strict { "1" } else { "0" }.to_string(),
        ));
    }
    // resource-affinity-only field.
    if decl.rule_type == "resource-affinity" {
        push_optional(&mut params, "affinity", &decl.affinity);
    }
    params
}

async fn apply_ha_rule_create<C: StateWriteView + ?Sized>(
    client: &C,
    change: &Change,
) -> Result<()> {
    let decl: HaRuleDecl = decode(change.after.as_ref(), "HA rule")?;
    if decl.rule_type.is_empty() {
        anyhow::bail!(
            "HA rule '{}' missing `type`: must be 'node-affinity' or 'resource-affinity'",
            decl.rule
        );
    }
    let params = ha_rule_params(&decl, true);
    client.create_ha_rule_view(&borrow(&params)).await
}

async fn apply_ha_rule_update<C: StateWriteView + ?Sized>(
    client: &C,
    change: &Change,
) -> Result<()> {
    let after: HaRuleDecl = decode(change.after.as_ref(), "HA rule")?;
    // PUT cannot change `type` — PVE rejects with `type is immutable`.
    // Detect a type change against `before` and surface an actionable
    // error rather than letting PVE produce the cryptic one.
    if let Some(before_val) = change.before.as_ref() {
        let before: HaRuleDecl = decode(Some(before_val), "HA rule (before)")?;
        if !before.rule_type.is_empty()
            && !after.rule_type.is_empty()
            && before.rule_type != after.rule_type
        {
            anyhow::bail!(
                "HA rule '{}' type change ({} -> {}) is not supported by PVE: \
                 delete + re-create the rule with the new type",
                after.rule,
                before.rule_type,
                after.rule_type
            );
        }
    }
    let mut params = ha_rule_params(&after, false);
    // PVE keeps unspecified fields at their old values (same trap the
    // notification matcher hit). Send `delete=<key>` for fields that are
    // now empty so the cluster converges. Per the matcher live-caught
    // lesson, `delete` must be REPEATED keys (one per cleared field),
    // never a CSV.
    let mut del: Vec<&str> = Vec::new();
    if after.comment.is_empty() {
        del.push("comment");
    }
    if after.resources.is_empty() {
        del.push("resources");
    }
    if after.rule_type == "node-affinity" && after.nodes.is_empty() {
        del.push("nodes");
    }
    if after.rule_type == "resource-affinity" && after.affinity.is_empty() {
        del.push("affinity");
    }
    for key in del {
        params.push(("delete".to_string(), key.to_string()));
    }
    client
        .update_ha_rule_view(&after.rule, &borrow(&params))
        .await
}

async fn apply_ha_rule_delete<C: StateWriteView + ?Sized>(
    client: &C,
    change: &Change,
) -> Result<()> {
    let decl: HaRuleDecl = decode(change.before.as_ref(), "HA rule")?;
    // 404 tolerance: deleting an HA resource via the resources family
    // (with PVE's default `purge=1`) auto-removes the SID from any
    // referencing rules — deleting a rule entirely if it had only that
    // resource. By the time the rule-delete change runs (HaRules comes
    // after HaResources in diff order), the rule may already be gone.
    // Treat 404 as a successful idempotent delete (the desired
    // end-state is "rule is absent" and we got there).
    match client.delete_ha_rule_view(&decl.rule).await {
        Ok(()) => Ok(()),
        Err(e) => {
            if let Some(crate::api::ApiError::NotFound(_)) = e.downcast_ref() {
                tracing::debug!(
                    rule = %decl.rule,
                    "HA rule already absent: auto-purged by resource delete or external action; treating as success"
                );
                Ok(())
            } else {
                Err(e)
            }
        }
    }
}

/// Build the form-encoded params for `POST /cluster/ha/resources` and
/// `PUT /cluster/ha/resources/{sid}`. PVE 9 schema:
///
/// * `sid` — POST only (PUT identifies via URL); `<type>:<vmid>`.
/// * `type` — required on BOTH POST and PUT (the same lesson as HA
///   rules — "immutable" means *value must match*, not *omit*).
///   Auto-derived from the SID prefix (`vm:100` → `type=vm`).
/// * `state` — optional enum (`started` | `enabled` | `stopped` |
///   `disabled` | `ignored`). Empty = PVE default (`started`).
/// * `max_restart` / `max_relocate` — int, 0 = PVE default. Emitted
///   only when > 0.
/// * `failback` / `auto-rebalance` — bool. PVE defaults both true.
///   We emit `0` only when the declared value is `false` (operator
///   explicitly opting out); we emit `1` explicitly on the create
///   path so the PVE-side default is locked in regardless of any
///   future server-side default flip.
/// * `comment` — optional free text.
/// * `group` — **NEVER SENT**. PVE 9 rejects it with `invalid
///   parameter 'group': ha groups have been migrated to rules`.
fn ha_resource_params(decl: &HaResourceDecl, include_sid: bool) -> Vec<(String, String)> {
    let mut params: Vec<(String, String)> = Vec::new();
    // type is REQUIRED on both POST and PUT — derive from sid prefix.
    let resource_type = decl.sid.split_once(':').map_or("", |(k, _)| k);
    params.push(("type".to_string(), resource_type.to_string()));
    if include_sid {
        // sid is the URL last-segment on PUT; emit in body only on POST.
        params.push(("sid".to_string(), decl.sid.clone()));
    }
    push_optional(&mut params, "state", &decl.state);
    if decl.max_restart > 0 {
        params.push(("max_restart".to_string(), decl.max_restart.to_string()));
    }
    if decl.max_relocate > 0 {
        params.push(("max_relocate".to_string(), decl.max_relocate.to_string()));
    }
    // `failback` and `auto-rebalance` — PVE 9-era HA-resource knobs.
    // **Live-caught (v0.7.3 sprint)**: PVE 9.1.1's `/cluster/ha/resources`
    // schema rejects `auto-rebalance` with HTTP 400 `"property is not
    // defined in schema and the schema does not allow additional
    // properties"` — the field exists in pve-ha-manager.git HEAD but
    // isn't yet shipped in the 9.1.x stable line. We err on the side
    // of compatibility: emit each bool ONLY when it diverges from PVE's
    // server-side default (`true`). On clusters where the field is in
    // the schema, this still works (PVE applies its `true` default
    // when we omit). On clusters where it isn't (PVE 9.1.x at the
    // moment), the omission keeps the POST clean.
    //
    // Operators who explicitly write `failback = false` or
    // `auto_rebalance = false` in TOML will see proxxx try to send
    // the `0` — if the cluster still rejects, the operator gets a
    // clean error with the PVE field name, not silent fallback.
    if !decl.failback {
        params.push(("failback".to_string(), "0".to_string()));
    }
    if !decl.auto_rebalance {
        params.push(("auto-rebalance".to_string(), "0".to_string()));
    }
    push_optional(&mut params, "comment", &decl.comment);
    params
}

async fn apply_ha_resource_create<C: StateWriteView + ?Sized>(
    client: &C,
    change: &Change,
) -> Result<()> {
    let decl: HaResourceDecl = decode(change.after.as_ref(), "HA resource")?;
    if decl.sid.is_empty() || !decl.sid.contains(':') {
        anyhow::bail!(
            "HA resource missing or malformed `sid`: expected `vm:<vmid>` or `ct:<vmid>`, got {:?}",
            decl.sid
        );
    }
    let params = ha_resource_params(&decl, true);
    client.create_ha_resource_view(&borrow(&params)).await
}

async fn apply_ha_resource_update<C: StateWriteView + ?Sized>(
    client: &C,
    change: &Change,
) -> Result<()> {
    let after: HaResourceDecl = decode(change.after.as_ref(), "HA resource")?;
    let mut params = ha_resource_params(&after, false);
    // PVE keeps unspecified fields at their old values; an empty
    // `comment` (or any field we want to clear) goes via repeated
    // `delete=<key>`. Same matcher lesson — never CSV.
    let mut del: Vec<&str> = Vec::new();
    if after.state.is_empty() {
        del.push("state");
    }
    if after.comment.is_empty() {
        del.push("comment");
    }
    if after.max_restart == 0 {
        del.push("max_restart");
    }
    if after.max_relocate == 0 {
        del.push("max_relocate");
    }
    for key in del {
        params.push(("delete".to_string(), key.to_string()));
    }
    client
        .update_ha_resource_view(&after.sid, &borrow(&params))
        .await
}

async fn apply_ha_resource_delete<C: StateWriteView + ?Sized>(
    client: &C,
    change: &Change,
) -> Result<()> {
    let decl: HaResourceDecl = decode(change.before.as_ref(), "HA resource")?;
    // 404 tolerance for the same reason as `apply_ha_rule_delete`:
    // external action may have removed the resource between diff +
    // apply; the desired end-state ("resource is absent") is already
    // satisfied. PVE's purge=1 default on this endpoint also cleans
    // up referencing rules — see the diff-order doc on Resource::HaResources.
    match client.delete_ha_resource_view(&decl.sid).await {
        Ok(()) => Ok(()),
        Err(e) => {
            if let Some(crate::api::ApiError::NotFound(_)) = e.downcast_ref() {
                tracing::debug!(
                    sid = %decl.sid,
                    "HA resource already absent: treating as successful idempotent delete"
                );
                Ok(())
            } else {
                Err(e)
            }
        }
    }
}

fn push_optional(params: &mut Vec<(String, String)>, key: &str, value: &str) {
    if !value.is_empty() {
        params.push((key.to_string(), value.to_string()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::diff::ChangeKind;
    use crate::state::test_support::RecordingClient;

    #[test]
    fn split_pool_members_partitions_qemu_lxc_storage() {
        let m = vec![
            "qemu/100".to_string(),
            "lxc/200".to_string(),
            "storage/local".to_string(),
            "qemu/101".to_string(),
        ];
        let (vms, storage) = split_pool_members(&m);
        assert_eq!(vms, "100,200,101");
        assert_eq!(storage, "local");
    }

    #[test]
    fn split_pool_members_drops_unknown_prefixes() {
        // SDN / future kinds — defensive: we don't crash.
        let m = vec!["qemu/100".to_string(), "sdn/dev-net".to_string()];
        let (vms, storage) = split_pool_members(&m);
        assert_eq!(vms, "100");
        assert!(storage.is_empty());
    }

    #[test]
    fn members_diff_set_semantics() {
        let a = vec!["qemu/100".to_string(), "qemu/101".to_string()];
        let b = vec!["qemu/100".to_string()];
        assert_eq!(members_diff(&a, &b), vec!["qemu/101".to_string()]);
        assert!(members_diff(&b, &a).is_empty());
    }

    fn pool_create_change(poolid: &str, members: Vec<&str>) -> Change {
        let decl = PoolDecl {
            poolid: poolid.into(),
            comment: "test pool".into(),
            members: members.into_iter().map(String::from).collect(),
        };
        Change {
            kind: ChangeKind::Create,
            resource: "pool",
            identity: poolid.into(),
            before: None,
            after: serde_json::to_value(&decl).ok(),
        }
    }

    fn pool_delete_change(poolid: &str) -> Change {
        let decl = PoolDecl {
            poolid: poolid.into(),
            comment: String::new(),
            members: vec![],
        };
        Change {
            kind: ChangeKind::Delete,
            resource: "pool",
            identity: poolid.into(),
            before: serde_json::to_value(&decl).ok(),
            after: None,
        }
    }

    #[tokio::test]
    async fn dry_run_skips_every_change() {
        let c = RecordingClient::default();
        let changes = vec![pool_create_change("p1", vec![])];
        let out = apply(
            &c,
            changes,
            ApplyOptions {
                dry_run: true,
                ..ApplyOptions::default()
            },
        )
        .await;
        assert_eq!(out.len(), 1);
        assert!(matches!(
            out[0].result,
            ApplyResult::Skipped {
                reason: SkipReason::DryRun
            }
        ));
        assert!(c.lines().await.is_empty(), "no PVE calls under dry-run");
    }

    #[tokio::test]
    async fn delete_skipped_without_prune() {
        let c = RecordingClient::default();
        let changes = vec![pool_delete_change("p1")];
        let out = apply(&c, changes, ApplyOptions::default()).await;
        assert_eq!(out.len(), 1);
        assert!(matches!(
            out[0].result,
            ApplyResult::Skipped {
                reason: SkipReason::PrunePolicy
            }
        ));
        assert!(c.lines().await.is_empty());
    }

    #[tokio::test]
    async fn delete_executed_with_prune() {
        let c = RecordingClient::default();
        let changes = vec![pool_delete_change("p1")];
        let out = apply(
            &c,
            changes,
            ApplyOptions {
                prune: true,
                ..ApplyOptions::default()
            },
        )
        .await;
        assert!(matches!(out[0].result, ApplyResult::Applied));
        let lines = c.lines().await;
        assert_eq!(lines.len(), 1);
        assert!(lines[0].starts_with("delete_pool(p1)"));
    }

    #[tokio::test]
    async fn pool_create_with_members_fires_create_then_update() {
        let c = RecordingClient::default();
        let changes = vec![pool_create_change("p1", vec!["qemu/100", "storage/local"])];
        let out = apply(&c, changes, ApplyOptions::default()).await;
        assert!(matches!(out[0].result, ApplyResult::Applied));
        let lines = c.lines().await;
        assert_eq!(lines.len(), 2, "expected create + member-add");
        assert!(lines[0].starts_with("create_pool"));
        assert!(lines[1].contains("update_pool(p1)"));
        assert!(lines[1].contains("vms"));
        assert!(lines[1].contains("storage"));
    }

    #[tokio::test]
    async fn fail_fast_aborts_remaining_changes() {
        let c = RecordingClient::failing_on("create_pool");
        let changes = vec![
            pool_create_change("p1", vec![]),
            pool_create_change("p2", vec![]),
            pool_create_change("p3", vec![]),
        ];
        let out = apply(&c, changes, ApplyOptions::default()).await;
        assert_eq!(out.len(), 3);
        assert!(matches!(out[0].result, ApplyResult::Failed { .. }));
        assert!(matches!(
            out[1].result,
            ApplyResult::Skipped {
                reason: SkipReason::AbortedByPrior
            }
        ));
        assert!(matches!(
            out[2].result,
            ApplyResult::Skipped {
                reason: SkipReason::AbortedByPrior
            }
        ));
    }

    #[tokio::test]
    async fn continue_on_error_processes_every_change() {
        let c = RecordingClient::failing_on("\"poolid\", \"p2\"");
        let changes = vec![
            pool_create_change("p1", vec![]),
            pool_create_change("p2", vec![]),
            pool_create_change("p3", vec![]),
        ];
        let out = apply(
            &c,
            changes,
            ApplyOptions {
                continue_on_error: true,
                ..ApplyOptions::default()
            },
        )
        .await;
        assert!(matches!(out[0].result, ApplyResult::Applied));
        assert!(matches!(out[1].result, ApplyResult::Failed { .. }));
        assert!(matches!(out[2].result, ApplyResult::Applied));
    }

    fn backup_job_change(kind: ChangeKind, decl: &BackupJobDecl) -> Change {
        let v = serde_json::to_value(decl).ok();
        Change {
            kind,
            resource: "backup_job",
            identity: decl.id.clone(),
            before: if kind == ChangeKind::Delete {
                v.clone()
            } else {
                None
            },
            after: if kind == ChangeKind::Delete { None } else { v },
        }
    }

    #[test]
    fn backup_job_params_create_includes_id_update_omits_it() {
        let decl = BackupJobDecl {
            id: "nightly".into(),
            schedule: "*-*-* 02:00".into(),
            storage: "pbs".into(),
            ..BackupJobDecl::default()
        };
        let create = backup_job_params(&decl, true);
        assert!(create.iter().any(|(k, v)| k == "id" && v == "nightly"));
        let update = backup_job_params(&decl, false);
        assert!(
            !update.iter().any(|(k, _)| k == "id"),
            "id is the URL segment on update, never a body param"
        );
    }

    #[test]
    fn backup_job_params_always_sends_enabled_and_hyphenates_keys() {
        // `enabled` must always be present (0/1) so an Update that
        // disables a job actually takes effect. notes-template /
        // prune-backups must be hyphenated to match PVE's param names.
        let decl = BackupJobDecl {
            id: "j".into(),
            schedule: "daily".into(),
            storage: "local".into(),
            enabled: false,
            notes_template: "{{guestname}}".into(),
            prune_backups: "keep-last=3".into(),
            ..BackupJobDecl::default()
        };
        let p = backup_job_params(&decl, true);
        assert!(p.iter().any(|(k, v)| k == "enabled" && v == "0"));
        assert!(p
            .iter()
            .any(|(k, v)| k == "notes-template" && v == "{{guestname}}"));
        assert!(p
            .iter()
            .any(|(k, v)| k == "prune-backups" && v == "keep-last=3"));
        assert!(!p.iter().any(|(k, _)| k == "notes_template"));
    }

    #[test]
    fn backup_job_params_all_and_vmid_are_mutually_exclusive() {
        // `all = true` sends `all=1` and suppresses any vmid CSV.
        let all = BackupJobDecl {
            id: "j".into(),
            all: true,
            vmid: "100,200".into(),
            ..BackupJobDecl::default()
        };
        let p = backup_job_params(&all, true);
        assert!(p.iter().any(|(k, v)| k == "all" && v == "1"));
        assert!(
            !p.iter().any(|(k, _)| k == "vmid"),
            "vmid must be suppressed when all=true"
        );

        // all = false sends the explicit vmid list, no `all` key.
        let list = BackupJobDecl {
            id: "j".into(),
            all: false,
            vmid: "100,200".into(),
            ..BackupJobDecl::default()
        };
        let p2 = backup_job_params(&list, true);
        assert!(p2.iter().any(|(k, v)| k == "vmid" && v == "100,200"));
        assert!(!p2.iter().any(|(k, _)| k == "all"));
    }

    #[tokio::test]
    async fn backup_job_create_dispatches_to_create_view() {
        let c = RecordingClient::default();
        let decl = BackupJobDecl {
            id: "nightly".into(),
            schedule: "*-*-* 02:00".into(),
            storage: "pbs".into(),
            all: true,
            ..BackupJobDecl::default()
        };
        let out = apply(
            &c,
            vec![backup_job_change(ChangeKind::Create, &decl)],
            ApplyOptions::default(),
        )
        .await;
        assert!(matches!(out[0].result, ApplyResult::Applied));
        let lines = c.lines().await;
        assert_eq!(lines.len(), 1);
        assert!(lines[0].starts_with("create_backup_job"));
        assert!(lines[0].contains("\"id\", \"nightly\""));
    }

    #[tokio::test]
    async fn backup_job_delete_dispatches_only_with_prune() {
        let decl = BackupJobDecl {
            id: "old".into(),
            ..BackupJobDecl::default()
        };
        // Without prune: skipped.
        let c = RecordingClient::default();
        let out = apply(
            &c,
            vec![backup_job_change(ChangeKind::Delete, &decl)],
            ApplyOptions::default(),
        )
        .await;
        assert!(matches!(
            out[0].result,
            ApplyResult::Skipped {
                reason: SkipReason::PrunePolicy
            }
        ));
        assert!(c.lines().await.is_empty());

        // With prune: fires delete_backup_job(old).
        let c2 = RecordingClient::default();
        let out2 = apply(
            &c2,
            vec![backup_job_change(ChangeKind::Delete, &decl)],
            ApplyOptions {
                prune: true,
                ..ApplyOptions::default()
            },
        )
        .await;
        assert!(matches!(out2[0].result, ApplyResult::Applied));
        assert_eq!(c2.lines().await, vec!["delete_backup_job(old)".to_string()]);
    }

    // ── Cluster firewall ─────────────────────────────────

    fn fw_change(
        kind: ChangeKind,
        resource: &'static str,
        identity: &str,
        before: Option<serde_json::Value>,
        after: Option<serde_json::Value>,
    ) -> Change {
        Change {
            kind,
            resource,
            identity: identity.to_string(),
            before,
            after,
        }
    }

    /// #349: only the keys the declaration sets are sent. `ebtables` used
    /// to be sent on every update, as `0` when the file did not say `true`,
    /// which turned L2 filtering off.
    #[tokio::test]
    async fn fw_options_update_sends_only_declared_keys() {
        let after = FirewallOptionsDecl {
            enable: Some(true),
            policy_in: Some("DROP".into()),
            ..FirewallOptionsDecl::default()
        };
        let c = RecordingClient::default();
        let change = fw_change(
            ChangeKind::Update,
            "firewall_options",
            "cluster",
            Some(serde_json::json!({"enable": false})),
            Some(serde_json::to_value(&after).unwrap()),
        );
        let out = apply(&c, vec![change], ApplyOptions::default()).await;
        assert!(matches!(out[0].result, ApplyResult::Applied));
        let line = &c.lines().await[0];
        assert!(line.starts_with("update_fw_options"));
        assert!(line.contains("\"enable\", \"1\""));
        assert!(line.contains("\"policy_in\", \"DROP\""));
        assert!(
            !line.contains("ebtables"),
            "undeclared ebtables must not be sent: {line}"
        );
        assert!(!line.contains("policy_out"), "{line}");

        // Declared explicitly, it is sent.
        let after = FirewallOptionsDecl {
            ebtables: Some(false),
            ..FirewallOptionsDecl::default()
        };
        let c = RecordingClient::default();
        let change = fw_change(
            ChangeKind::Update,
            "firewall_options",
            "cluster",
            None,
            Some(serde_json::to_value(&after).unwrap()),
        );
        apply(&c, vec![change], ApplyOptions::default()).await;
        assert!(c.lines().await[0].contains("\"ebtables\", \"0\""));
    }

    #[tokio::test]
    async fn fw_alias_create_and_delete_dispatch() {
        let decl = FirewallAliasDecl {
            name: "web".into(),
            cidr: "10.0.0.0/8".into(),
            comment: "web tier".into(),
        };
        let c = RecordingClient::default();
        let create = fw_change(
            ChangeKind::Create,
            "firewall_alias",
            "web",
            None,
            Some(serde_json::to_value(&decl).unwrap()),
        );
        let out = apply(&c, vec![create], ApplyOptions::default()).await;
        assert!(matches!(out[0].result, ApplyResult::Applied));
        let line = &c.lines().await[0];
        assert!(line.starts_with("create_fw_alias"));
        assert!(line.contains("\"name\", \"web\"") && line.contains("\"cidr\", \"10.0.0.0/8\""));

        // delete requires prune
        let c2 = RecordingClient::default();
        let delete = fw_change(
            ChangeKind::Delete,
            "firewall_alias",
            "web",
            Some(serde_json::to_value(&decl).unwrap()),
            None,
        );
        let out2 = apply(
            &c2,
            vec![delete],
            ApplyOptions {
                prune: true,
                ..ApplyOptions::default()
            },
        )
        .await;
        assert!(matches!(out2[0].result, ApplyResult::Applied));
        assert_eq!(c2.lines().await, vec!["delete_fw_alias(web)".to_string()]);
    }

    #[tokio::test]
    async fn fw_ipset_create_fires_create_then_add_per_cidr() {
        let decl = FirewallIpsetDecl {
            name: "blocklist".into(),
            comment: "bad".into(),
            cidrs: vec![
                FirewallIpsetCidrDecl {
                    cidr: "1.2.3.0/24".into(),
                    ..Default::default()
                },
                FirewallIpsetCidrDecl {
                    cidr: "5.6.7.8".into(),
                    nomatch: true,
                    ..Default::default()
                },
            ],
        };
        let c = RecordingClient::default();
        let change = fw_change(
            ChangeKind::Create,
            "firewall_ipset",
            "blocklist",
            None,
            Some(serde_json::to_value(&decl).unwrap()),
        );
        let out = apply(&c, vec![change], ApplyOptions::default()).await;
        assert!(matches!(out[0].result, ApplyResult::Applied));
        let lines = c.lines().await;
        assert_eq!(lines.len(), 3, "create + 2 add_cidr");
        assert!(lines[0].starts_with("create_fw_ipset"));
        assert!(lines[1].starts_with("add_fw_cidr(blocklist)") && lines[1].contains("1.2.3.0/24"));
        assert!(lines[2].contains("5.6.7.8") && lines[2].contains("\"nomatch\", \"1\""));
    }

    #[tokio::test]
    async fn fw_ipset_delete_removes_cidrs_then_deletes() {
        let decl = FirewallIpsetDecl {
            name: "blocklist".into(),
            comment: String::new(),
            cidrs: vec![FirewallIpsetCidrDecl {
                cidr: "1.2.3.0/24".into(),
                ..Default::default()
            }],
        };
        let c = RecordingClient::default();
        let change = fw_change(
            ChangeKind::Delete,
            "firewall_ipset",
            "blocklist",
            Some(serde_json::to_value(&decl).unwrap()),
            None,
        );
        let out = apply(
            &c,
            vec![change],
            ApplyOptions {
                prune: true,
                ..ApplyOptions::default()
            },
        )
        .await;
        assert!(matches!(out[0].result, ApplyResult::Applied));
        assert_eq!(
            c.lines().await,
            vec![
                "remove_fw_cidr(blocklist, 1.2.3.0/24)".to_string(),
                "delete_fw_ipset(blocklist)".to_string(),
            ]
        );
    }

    #[tokio::test]
    async fn fw_ipset_update_comment_change_recreates_with_cidrs() {
        // A comment change has no PVE update endpoint → delete (members
        // first) + recreate + re-add all declared CIDRs.
        let cidr = FirewallIpsetCidrDecl {
            cidr: "1.2.3.0/24".into(),
            ..Default::default()
        };
        let before = FirewallIpsetDecl {
            name: "s".into(),
            comment: "old".into(),
            cidrs: vec![cidr.clone()],
        };
        let after = FirewallIpsetDecl {
            name: "s".into(),
            comment: "new".into(),
            cidrs: vec![cidr],
        };
        let c = RecordingClient::default();
        let change = fw_change(
            ChangeKind::Update,
            "firewall_ipset",
            "s",
            Some(serde_json::to_value(&before).unwrap()),
            Some(serde_json::to_value(&after).unwrap()),
        );
        let out = apply(&c, vec![change], ApplyOptions::default()).await;
        assert!(matches!(out[0].result, ApplyResult::Applied));
        let lines = c.lines().await;
        assert_eq!(
            lines,
            vec![
                "remove_fw_cidr(s, 1.2.3.0/24)".to_string(),
                "delete_fw_ipset(s)".to_string(),
                "create_fw_ipset [(\"name\", \"s\"), (\"comment\", \"new\")]".to_string(),
                "add_fw_cidr(s) [(\"cidr\", \"1.2.3.0/24\")]".to_string(),
            ]
        );
    }

    #[tokio::test]
    async fn fw_ipset_update_cidr_delta_is_minimal() {
        // Comment unchanged → only the CIDR delta is applied: add the
        // new one, remove the gone one, leave the unchanged one alone.
        let mk = |c: &str| FirewallIpsetCidrDecl {
            cidr: c.into(),
            ..Default::default()
        };
        let before = FirewallIpsetDecl {
            name: "s".into(),
            comment: "same".into(),
            cidrs: vec![mk("1.1.1.0/24"), mk("2.2.2.0/24")],
        };
        let after = FirewallIpsetDecl {
            name: "s".into(),
            comment: "same".into(),
            cidrs: vec![mk("1.1.1.0/24"), mk("3.3.3.0/24")],
        };
        let c = RecordingClient::default();
        let change = fw_change(
            ChangeKind::Update,
            "firewall_ipset",
            "s",
            Some(serde_json::to_value(&before).unwrap()),
            Some(serde_json::to_value(&after).unwrap()),
        );
        let out = apply(&c, vec![change], ApplyOptions::default()).await;
        assert!(matches!(out[0].result, ApplyResult::Applied));
        let lines = c.lines().await;
        // No delete_fw_ipset / create_fw_ipset — set stays put.
        assert!(!lines.iter().any(|l| l.contains("delete_fw_ipset")));
        assert!(lines.iter().any(|l| l == "remove_fw_cidr(s, 2.2.2.0/24)"));
        assert!(lines
            .iter()
            .any(|l| l.starts_with("add_fw_cidr(s)") && l.contains("3.3.3.0/24")));
        // 1.1.1.0/24 was unchanged → neither added nor removed.
        assert!(!lines.iter().any(|l| l.contains("1.1.1.0/24")));
    }

    #[tokio::test]
    async fn fw_group_create_and_delete_dispatch() {
        let decl = FirewallGroupDecl {
            group: "web-tier".into(),
            comment: "frontend".into(),
        };
        let c = RecordingClient::default();
        let create = fw_change(
            ChangeKind::Create,
            "firewall_group",
            "web-tier",
            None,
            Some(serde_json::to_value(&decl).unwrap()),
        );
        let out = apply(&c, vec![create], ApplyOptions::default()).await;
        assert!(matches!(out[0].result, ApplyResult::Applied));
        assert!(c.lines().await[0].starts_with("create_fw_group"));

        let c2 = RecordingClient::default();
        let delete = fw_change(
            ChangeKind::Delete,
            "firewall_group",
            "web-tier",
            Some(serde_json::to_value(&decl).unwrap()),
            None,
        );
        let out2 = apply(
            &c2,
            vec![delete],
            ApplyOptions {
                prune: true,
                ..ApplyOptions::default()
            },
        )
        .await;
        assert!(matches!(out2[0].result, ApplyResult::Applied));
        assert_eq!(
            c2.lines().await,
            vec!["delete_fw_group(web-tier)".to_string()]
        );
    }

    // ── Notification matchers ─────────────────────────────

    #[test]
    fn matcher_params_arrays_repeat_and_bools_always_sent() {
        let decl = NotificationMatcherDecl {
            name: "oncall".into(),
            target: vec!["gotify".into(), "email".into()],
            match_field: vec!["exact:type=vzdump".into()],
            match_severity: vec!["error".into(), "warning".into()],
            mode: "any".into(),
            invert_match: true,
            disable: false,
            ..NotificationMatcherDecl::default()
        };
        let p = notif_matcher_params(&decl, true);
        // name only on create
        assert!(p.iter().any(|(k, v)| k == "name" && v == "oncall"));
        // arrays as repeated keys
        assert_eq!(p.iter().filter(|(k, _)| k == "target").count(), 2);
        assert_eq!(p.iter().filter(|(k, _)| k == "match-severity").count(), 2);
        assert!(p
            .iter()
            .any(|(k, v)| k == "match-field" && v == "exact:type=vzdump"));
        assert!(p.iter().any(|(k, v)| k == "mode" && v == "any"));
        // bools always present
        assert!(p.iter().any(|(k, v)| k == "invert-match" && v == "1"));
        assert!(p.iter().any(|(k, v)| k == "disable" && v == "0"));
        // update omits name
        assert!(!notif_matcher_params(&decl, false)
            .iter()
            .any(|(k, _)| k == "name"));
    }

    #[tokio::test]
    async fn matcher_update_sends_delete_for_emptied_fields() {
        // A matcher stripped down to just a target must `delete` the
        // fields it no longer sets, or PVE keeps the stale values.
        let after = NotificationMatcherDecl {
            name: "m".into(),
            target: vec!["gotify".into()],
            // comment, match_field, match_severity, mode all empty
            ..NotificationMatcherDecl::default()
        };
        let c = RecordingClient::default();
        let change = Change {
            kind: ChangeKind::Update,
            resource: "notification_matcher",
            identity: "m".into(),
            before: Some(serde_json::json!({"name": "m", "match_severity": ["error"]})),
            after: Some(serde_json::to_value(&after).unwrap()),
        };
        let out = apply(&c, vec![change], ApplyOptions::default()).await;
        assert!(matches!(out[0].result, ApplyResult::Applied));
        let line = &c.lines().await[0];
        assert!(line.starts_with("update_matcher(m)"));
        assert!(line.contains("\"delete\""), "delete CSV present: {line}");
        assert!(
            line.contains("comment")
                && line.contains("match-field")
                && line.contains("match-severity")
                && line.contains("mode")
        );
    }

    #[tokio::test]
    async fn matcher_create_and_delete_dispatch() {
        let decl = NotificationMatcherDecl {
            name: "oncall".into(),
            target: vec!["gotify".into()],
            ..NotificationMatcherDecl::default()
        };
        let c = RecordingClient::default();
        let create = Change {
            kind: ChangeKind::Create,
            resource: "notification_matcher",
            identity: "oncall".into(),
            before: None,
            after: Some(serde_json::to_value(&decl).unwrap()),
        };
        let out = apply(&c, vec![create], ApplyOptions::default()).await;
        assert!(matches!(out[0].result, ApplyResult::Applied));
        assert!(c.lines().await[0].starts_with("create_matcher"));

        let c2 = RecordingClient::default();
        let delete = Change {
            kind: ChangeKind::Delete,
            resource: "notification_matcher",
            identity: "oncall".into(),
            before: Some(serde_json::to_value(&decl).unwrap()),
            after: None,
        };
        let out2 = apply(
            &c2,
            vec![delete],
            ApplyOptions {
                prune: true,
                ..ApplyOptions::default()
            },
        )
        .await;
        assert!(matches!(out2[0].result, ApplyResult::Applied));
        assert_eq!(c2.lines().await, vec!["delete_matcher(oncall)".to_string()]);
    }

    // ── HA rules (epic #74) ───────────────────────────────────────

    #[tokio::test]
    async fn ha_rule_create_node_affinity_dispatches_with_type_and_strict() {
        let decl = HaRuleDecl {
            rule: "pin-db".into(),
            rule_type: "node-affinity".into(),
            resources: vec!["vm:100".into(), "vm:101".into()],
            nodes: "pve1:5,pve2".into(),
            strict: true,
            ..HaRuleDecl::default()
        };
        let c = RecordingClient::default();
        let create = Change {
            kind: ChangeKind::Create,
            resource: "ha_rule",
            identity: "pin-db".into(),
            before: None,
            after: Some(serde_json::to_value(&decl).unwrap()),
        };
        let out = apply(&c, vec![create], ApplyOptions::default()).await;
        assert!(matches!(out[0].result, ApplyResult::Applied));
        let line = &c.lines().await[0];
        assert!(line.starts_with("create_ha_rule"));
        // Type, rule id, resources CSV, nodes, strict=1 all wired.
        assert!(line.contains("\"type\""));
        assert!(line.contains("\"node-affinity\""));
        assert!(line.contains("\"pin-db\""));
        assert!(line.contains("vm:100,vm:101"), "resources CSV: {line}");
        assert!(line.contains("\"nodes\""));
        assert!(line.contains("\"strict\""));
        assert!(line.contains("\"1\""), "strict serialised as 1: {line}");
        // `affinity` is resource-affinity-only — must not be sent for
        // a node-affinity rule.
        assert!(!line.contains("\"affinity\""), "leak: {line}");
    }

    #[tokio::test]
    async fn ha_rule_create_resource_affinity_omits_node_fields() {
        let decl = HaRuleDecl {
            rule: "web-spread".into(),
            rule_type: "resource-affinity".into(),
            resources: vec!["vm:200".into(), "vm:201".into()],
            affinity: "negative".into(),
            ..HaRuleDecl::default()
        };
        let c = RecordingClient::default();
        let change = Change {
            kind: ChangeKind::Create,
            resource: "ha_rule",
            identity: "web-spread".into(),
            before: None,
            after: Some(serde_json::to_value(&decl).unwrap()),
        };
        let out = apply(&c, vec![change], ApplyOptions::default()).await;
        assert!(matches!(out[0].result, ApplyResult::Applied));
        let line = &c.lines().await[0];
        assert!(line.starts_with("create_ha_rule"));
        assert!(line.contains("\"affinity\""));
        assert!(line.contains("\"negative\""));
        // node-affinity-only fields must NOT leak through for a
        // resource-affinity rule.
        assert!(!line.contains("\"nodes\""), "leak: {line}");
        assert!(!line.contains("\"strict\""), "leak: {line}");
    }

    #[tokio::test]
    async fn mapping_pci_create_emits_mdev_and_repeated_map_usb_omits_mdev() {
        // PCI create emits `mdev` + a REPEATED `map` key; USB create must NOT
        // emit `mdev` (the PCI-only field can't leak into a USB mapping).
        let pci = MappingPciDecl {
            id: "gpu".into(),
            description: "RTX".into(),
            mdev: true,
            map: vec![
                "node=n1,path=0000:01:00.0,id=10de:2684".into(),
                "node=n2,path=0000:02:00.0,id=10de:2684".into(),
            ],
        };
        let c = RecordingClient::default();
        let change = Change {
            kind: ChangeKind::Create,
            resource: "mapping_pci",
            identity: "gpu".into(),
            before: None,
            after: Some(serde_json::to_value(&pci).unwrap()),
        };
        let out = apply(&c, vec![change], ApplyOptions::default()).await;
        assert!(matches!(out[0].result, ApplyResult::Applied));
        let line = &c.lines().await[0];
        assert!(line.starts_with("create_mapping_pci"));
        assert!(line.contains("\"mdev\""), "PCI must emit mdev: {line}");
        assert!(
            line.contains("0000:01:00.0") && line.contains("0000:02:00.0"),
            "both map entries (repeated key) must be present: {line}"
        );

        let usb = MappingUsbDecl {
            id: "yk".into(),
            description: String::new(),
            map: vec!["node=n1,path=1-2,id=1050:0407".into()],
        };
        let c2 = RecordingClient::default();
        let change2 = Change {
            kind: ChangeKind::Create,
            resource: "mapping_usb",
            identity: "yk".into(),
            before: None,
            after: Some(serde_json::to_value(&usb).unwrap()),
        };
        let out2 = apply(&c2, vec![change2], ApplyOptions::default()).await;
        assert!(matches!(out2[0].result, ApplyResult::Applied));
        let line2 = &c2.lines().await[0];
        assert!(line2.starts_with("create_mapping_usb"));
        assert!(
            !line2.contains("\"mdev\""),
            "leak: USB must not emit mdev: {line2}"
        );
    }

    #[tokio::test]
    async fn ha_rule_update_clears_emptied_fields_via_repeated_delete_keys() {
        // PVE keeps old values unless explicitly told to unset them;
        // declaring an empty `comment` must send `delete=comment` as a
        // standalone key. Same matcher-lesson: repeated keys, never a
        // CSV list.
        let after = HaRuleDecl {
            rule: "pin-db".into(),
            rule_type: "node-affinity".into(),
            resources: vec!["vm:100".into()],
            // intentionally empty: comment cleared, nodes kept
            comment: String::new(),
            nodes: "pve1".into(),
            ..HaRuleDecl::default()
        };
        let before = HaRuleDecl {
            rule: "pin-db".into(),
            rule_type: "node-affinity".into(),
            resources: vec!["vm:100".into()],
            comment: "old".into(),
            nodes: "pve1".into(),
            ..HaRuleDecl::default()
        };
        let c = RecordingClient::default();
        let change = Change {
            kind: ChangeKind::Update,
            resource: "ha_rule",
            identity: "pin-db".into(),
            before: Some(serde_json::to_value(&before).unwrap()),
            after: Some(serde_json::to_value(&after).unwrap()),
        };
        let out = apply(&c, vec![change], ApplyOptions::default()).await;
        assert!(matches!(out[0].result, ApplyResult::Applied));
        let line = &c.lines().await[0];
        assert!(line.starts_with("update_ha_rule(pin-db)"));
        // `type` MUST be sent on Update — live PVE 9.1.1 rejects PUT
        // with HTTP 400 `{"errors":{"type":"property is missing and it
        // is not optional"}}` if absent. v0.7.0 omitted it (mis-read
        // of "type is immutable on PUT" — that means cannot CHANGE,
        // not must omit). v0.7.1 always sends it.
        assert!(line.contains("\"type\""), "type missing on PUT: {line}");
        assert!(
            line.contains("\"node-affinity\""),
            "type value should echo existing rule_type: {line}"
        );
        // `delete=comment` repeated key must be present.
        assert!(
            line.contains("\"delete\""),
            "delete keys absent for cleared comment: {line}"
        );
        assert!(line.contains("\"comment\""));
    }

    #[tokio::test]
    async fn ha_rule_update_rejects_type_change_with_actionable_error() {
        // Switching `rule_type` on the same identifier is rejected by
        // PVE with a cryptic message; we catch it upstream with a
        // human-readable bail.
        let before = HaRuleDecl {
            rule: "r1".into(),
            rule_type: "node-affinity".into(),
            ..HaRuleDecl::default()
        };
        let after = HaRuleDecl {
            rule: "r1".into(),
            rule_type: "resource-affinity".into(),
            affinity: "positive".into(),
            ..HaRuleDecl::default()
        };
        let c = RecordingClient::default();
        let change = Change {
            kind: ChangeKind::Update,
            resource: "ha_rule",
            identity: "r1".into(),
            before: Some(serde_json::to_value(&before).unwrap()),
            after: Some(serde_json::to_value(&after).unwrap()),
        };
        let out = apply(&c, vec![change], ApplyOptions::default()).await;
        match &out[0].result {
            ApplyResult::Failed { error, .. } => {
                assert!(
                    error.contains("type change") && error.contains("delete + re-create"),
                    "expected actionable type-change error, got: {error}"
                );
            }
            other => panic!("expected Failed, got {other:?}"),
        }
        // Apply should not have called the gateway at all for the
        // rejected change.
        assert!(c.lines().await.is_empty());
    }

    #[tokio::test]
    async fn ha_rule_delete_dispatches() {
        let decl = HaRuleDecl {
            rule: "pin-db".into(),
            rule_type: "node-affinity".into(),
            ..HaRuleDecl::default()
        };
        let c = RecordingClient::default();
        let change = Change {
            kind: ChangeKind::Delete,
            resource: "ha_rule",
            identity: "pin-db".into(),
            before: Some(serde_json::to_value(&decl).unwrap()),
            after: None,
        };
        let out = apply(
            &c,
            vec![change],
            ApplyOptions {
                prune: true,
                ..ApplyOptions::default()
            },
        )
        .await;
        assert!(matches!(out[0].result, ApplyResult::Applied));
        assert_eq!(c.lines().await, vec!["delete_ha_rule(pin-db)".to_string()]);
    }

    // ── HA resources (epic #74 epilogue, 7/6) ─────────────────────

    #[tokio::test]
    async fn ha_resource_create_dispatches_with_derived_type_and_sid() {
        let decl = HaResourceDecl {
            sid: "vm:8888".into(),
            state: "started".into(),
            max_restart: 3,
            max_relocate: 1,
            failback: true,
            auto_rebalance: true,
            comment: "live e2e fixture".into(),
        };
        let c = RecordingClient::default();
        let change = Change {
            kind: ChangeKind::Create,
            resource: "ha_resource",
            identity: "vm:8888".into(),
            before: None,
            after: Some(serde_json::to_value(&decl).unwrap()),
        };
        let out = apply(&c, vec![change], ApplyOptions::default()).await;
        assert!(matches!(out[0].result, ApplyResult::Applied));
        let line = &c.lines().await[0];
        assert!(line.starts_with("create_ha_resource"));
        // type derived from sid prefix.
        assert!(line.contains("\"type\""));
        assert!(
            line.contains("\"vm\""),
            "type=vm derived from vm:8888: {line}"
        );
        // sid in body (POST has no URL last-segment).
        assert!(line.contains("\"sid\""));
        assert!(line.contains("\"vm:8888\""));
        // state + max_restart + max_relocate emitted.
        assert!(line.contains("\"state\""));
        assert!(line.contains("\"started\""));
        assert!(line.contains("\"max_restart\""));
        assert!(line.contains("\"max_relocate\""));
        // failback + auto-rebalance: at PVE-default `true`, skipped on
        // the wire (v0.7.3 live-caught — PVE 9.1.x rejects auto-rebalance
        // outright; failback fate uncertain, so we apply the same skip
        // semantics for symmetry).
        assert!(!line.contains("\"failback\""));
        assert!(!line.contains("\"auto-rebalance\""));
        // PVE 9 rejects `group` — must NOT leak.
        assert!(
            !line.contains("\"group\""),
            "group leaked into POST: {line}"
        );
    }

    #[tokio::test]
    async fn ha_resource_create_emits_failback_only_when_explicitly_false() {
        // Symmetric to the "skipped on default" test above: when an
        // operator EXPLICITLY opts out (`failback = false`), proxxx
        // emits `failback=0` so PVE flips the bit. Same for
        // `auto_rebalance`. Live-caught regression guard: PVE 9.1.x
        // rejects `auto-rebalance` (any value) outright, but PVE 9.2+
        // accepts it — this test pins the wire contract for the
        // operator-opt-out path so the upgrade is seamless.
        let decl = HaResourceDecl {
            sid: "vm:100".into(),
            failback: false,
            auto_rebalance: false,
            ..HaResourceDecl::default()
        };
        let c = RecordingClient::default();
        let change = Change {
            kind: ChangeKind::Create,
            resource: "ha_resource",
            identity: "vm:100".into(),
            before: None,
            after: Some(serde_json::to_value(&decl).unwrap()),
        };
        let out = apply(&c, vec![change], ApplyOptions::default()).await;
        assert!(matches!(out[0].result, ApplyResult::Applied));
        let line = &c.lines().await[0];
        assert!(line.contains("\"failback\""));
        assert!(line.contains("\"auto-rebalance\""));
        // Both serialised as "0".
        let zero_count = line.matches("\"0\"").count();
        assert!(
            zero_count >= 2,
            "expected failback=0 + auto-rebalance=0 → at least two \"0\" tokens: {line}"
        );
    }

    #[tokio::test]
    async fn ha_resource_create_rejects_malformed_sid() {
        let decl = HaResourceDecl {
            sid: "not-a-valid-sid".into(),
            ..HaResourceDecl::default()
        };
        let c = RecordingClient::default();
        let change = Change {
            kind: ChangeKind::Create,
            resource: "ha_resource",
            identity: "not-a-valid-sid".into(),
            before: None,
            after: Some(serde_json::to_value(&decl).unwrap()),
        };
        let out = apply(&c, vec![change], ApplyOptions::default()).await;
        match &out[0].result {
            ApplyResult::Failed { error, .. } => {
                assert!(
                    error.contains("malformed `sid`") || error.contains("vm:<vmid>"),
                    "expected actionable error for malformed sid, got: {error}"
                );
            }
            other => panic!("expected Failed, got {other:?}"),
        }
        // Gateway never called for the invalid input.
        assert!(c.lines().await.is_empty());
    }

    #[tokio::test]
    async fn ha_resource_update_clears_emptied_fields_via_repeated_delete_keys() {
        let after = HaResourceDecl {
            sid: "ct:7777".into(),
            state: String::new(),   // cleared
            comment: String::new(), // cleared
            max_restart: 0,         // cleared (was 5)
            max_relocate: 1,        // kept
            failback: true,
            auto_rebalance: true,
        };
        let before = HaResourceDecl {
            sid: "ct:7777".into(),
            state: "started".into(),
            comment: "was set".into(),
            max_restart: 5,
            max_relocate: 1,
            failback: true,
            auto_rebalance: true,
        };
        let c = RecordingClient::default();
        let change = Change {
            kind: ChangeKind::Update,
            resource: "ha_resource",
            identity: "ct:7777".into(),
            before: Some(serde_json::to_value(&before).unwrap()),
            after: Some(serde_json::to_value(&after).unwrap()),
        };
        let out = apply(&c, vec![change], ApplyOptions::default()).await;
        assert!(matches!(out[0].result, ApplyResult::Applied));
        let line = &c.lines().await[0];
        assert!(line.starts_with("update_ha_resource(ct:7777)"));
        // `type` MUST be sent on PUT (same lesson as HA rules in v0.7.1).
        assert!(line.contains("\"type\""));
        assert!(line.contains("\"ct\""));
        // Cleared fields surface as `delete=<key>` repeated params.
        assert!(line.contains("\"delete\""));
        assert!(line.contains("\"state\""));
        assert!(line.contains("\"comment\""));
        assert!(line.contains("\"max_restart\""));
        // At least one `delete=` repeated key is present (coarse pin —
        // full structured-param introspection would be heavier than
        // this test merits).
        assert!(line.matches("\"delete\"").next().is_some());
    }

    #[tokio::test]
    async fn ha_resource_delete_dispatches() {
        let decl = HaResourceDecl {
            sid: "vm:8888".into(),
            ..HaResourceDecl::default()
        };
        let c = RecordingClient::default();
        let change = Change {
            kind: ChangeKind::Delete,
            resource: "ha_resource",
            identity: "vm:8888".into(),
            before: Some(serde_json::to_value(&decl).unwrap()),
            after: None,
        };
        let out = apply(
            &c,
            vec![change],
            ApplyOptions {
                prune: true,
                ..ApplyOptions::default()
            },
        )
        .await;
        assert!(matches!(out[0].result, ApplyResult::Applied));
        assert_eq!(
            c.lines().await,
            vec!["delete_ha_resource(vm:8888)".to_string()]
        );
    }
}

#[cfg(test)]
mod storage_update_tests {
    use super::*;
    use crate::state::diff::{diff, ChangeKind};
    use crate::state::model::ClusterState;
    use crate::state::test_support::RecordingClient;

    fn nfs() -> StorageDecl {
        StorageDecl {
            storage: "backups".into(),
            storage_type: "nfs".into(),
            content: "backup,iso".into(),
            nodes: "pve1,pve2".into(),
            server: "10.0.0.5".into(),
            export: "/srv/backups".into(),
            path: "/mnt/pve/backups".into(),
            ..StorageDecl::default()
        }
    }

    fn update(before: &StorageDecl, after: &StorageDecl) -> Change {
        Change {
            kind: ChangeKind::Update,
            resource: "storage",
            identity: after.storage.clone(),
            before: serde_json::to_value(before).ok(),
            after: serde_json::to_value(after).ok(),
        }
    }

    /// What PVE stores after `PUT /storage/{id}` with `params`: each
    /// named field is set, each field in `delete=` is cleared.
    fn pve_after_put(before: &StorageDecl, params: &[(String, String)]) -> StorageDecl {
        let mut s = before.clone();
        for (k, v) in params {
            let names: Vec<&str> = if k == "delete" {
                v.split(',').collect()
            } else {
                vec![k.as_str()]
            };
            for name in names {
                let val = if k == "delete" {
                    String::new()
                } else {
                    v.clone()
                };
                match name {
                    "content" => s.content = crate::state::export::normalize_csv(&val),
                    "nodes" => s.nodes = crate::state::export::normalize_csv(&val),
                    "pool" => s.pool = val,
                    "server" => s.server = val,
                    "fingerprint" => s.fingerprint = val,
                    "username" => s.username = val,
                    "disable" => s.disable = val == "1",
                    "shared" => s.shared = val == "1",
                    other => panic!("PUT /storage does not accept `{other}`"),
                }
            }
        }
        s
    }

    /// The issue's acceptance test: after applying the update, a re-diff
    /// against the declared state is empty, for every mutable field,
    /// including a cleared one.
    #[test]
    fn every_mutable_change_converges_on_re_diff() {
        let before = nfs();
        let cases: Vec<(&str, StorageDecl)> = vec![
            (
                "shared on",
                StorageDecl {
                    shared: true,
                    ..nfs()
                },
            ),
            (
                "disable on",
                StorageDecl {
                    disable: true,
                    ..nfs()
                },
            ),
            (
                "nodes cleared",
                StorageDecl {
                    nodes: String::new(),
                    ..nfs()
                },
            ),
            (
                "nodes changed",
                StorageDecl {
                    nodes: "pve3".into(),
                    ..nfs()
                },
            ),
            (
                "content changed",
                StorageDecl {
                    content: "images,backup".into(),
                    ..nfs()
                },
            ),
            (
                "server changed",
                StorageDecl {
                    server: "10.0.0.6".into(),
                    ..nfs()
                },
            ),
            (
                "fingerprint set",
                StorageDecl {
                    fingerprint: "aa:bb".into(),
                    ..nfs()
                },
            ),
        ];
        for (name, after) in cases {
            let params = storage_update_params(&before, &after)
                .unwrap()
                .unwrap_or_else(|| panic!("{name}: no params"));
            let live = ClusterState {
                storage: vec![pve_after_put(&before, &params)],
                ..ClusterState::default()
            };
            let declared = ClusterState {
                storage: vec![after.clone()],
                ..ClusterState::default()
            };
            let left = diff(&declared, &live);
            assert!(left.is_empty(), "{name}: params {params:?} leave {left:?}");
        }
        // And the reverse: turning flags off goes through delete=.
        let on = StorageDecl {
            shared: true,
            disable: true,
            ..nfs()
        };
        let params = storage_update_params(&on, &nfs()).unwrap().unwrap();
        assert_eq!(
            params,
            vec![("delete".to_string(), "disable,shared".to_string())]
        );
    }

    /// Only changed fields are sent: PVE refuses a body that names a
    /// parameter fixed for the type, even with its current value.
    #[test]
    fn unchanged_fields_are_not_sent() {
        let after = StorageDecl {
            shared: true,
            ..nfs()
        };
        let params = storage_update_params(&nfs(), &after).unwrap().unwrap();
        assert_eq!(params, vec![("shared".to_string(), "1".to_string())]);
    }

    #[test]
    fn content_in_another_order_is_not_a_change() {
        let after = StorageDecl {
            content: "iso,backup".into(),
            ..nfs()
        };
        assert!(storage_update_params(&nfs(), &after).unwrap().is_none());
        let declared = ClusterState {
            storage: vec![after],
            ..ClusterState::default()
        };
        let live = ClusterState {
            storage: vec![nfs()],
            ..ClusterState::default()
        };
        assert!(diff(&declared, &live).is_empty(), "CSV order is not drift");
    }

    #[tokio::test]
    async fn an_immutable_change_fails_without_a_request() {
        for (field, after) in [
            (
                "path",
                StorageDecl {
                    path: "/mnt/other".into(),
                    ..nfs()
                },
            ),
            (
                "export",
                StorageDecl {
                    export: "/srv/other".into(),
                    ..nfs()
                },
            ),
            (
                "type",
                StorageDecl {
                    storage_type: "cifs".into(),
                    ..nfs()
                },
            ),
        ] {
            let c = RecordingClient::default();
            let err = apply_storage_update(&c, &update(&nfs(), &after))
                .await
                .expect_err("an immutable field cannot be updated");
            let msg = format!("{err:#}");
            assert!(
                msg.contains(field) && msg.contains("recreate"),
                "{field}: {msg}"
            );
            assert!(
                c.lines().await.is_empty(),
                "{field}: no request may be sent"
            );
        }
    }

    #[tokio::test]
    async fn the_update_sends_the_changed_fields_and_delete() {
        let c = RecordingClient::default();
        let after = StorageDecl {
            nodes: String::new(),
            shared: true,
            ..nfs()
        };
        apply_storage_update(&c, &update(&nfs(), &after))
            .await
            .unwrap();
        let lines = c.lines().await;
        assert_eq!(
            lines,
            vec![r#"update_storage(backups) [("shared", "1"), ("delete", "nodes")]"#.to_string()]
        );
    }
}
