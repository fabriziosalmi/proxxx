#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! #355: `upgrade-check` checks the version of every node and does not
//! pass when it could not check. It read `/version` once, which answers
//! for the API node only, so a cluster with that node on 9.x and another
//! on 8.x passed `--target 9`; a target with no rules passed as well.

use serde_json::{json, Value};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

async fn get(server: &MockServer, p: &str, status: u16, body: Value) {
    Mock::given(method("GET"))
        .and(path(format!("/api2/json{p}")))
        .respond_with(ResponseTemplate::new(status).set_body_json(body))
        .mount(server)
        .await;
}

fn version(v: &str) -> Value {
    json!({"data": {"version": v, "release": "x", "repoid": "x"}})
}

/// The API node (`/version`) is on 9.1; pve2 is still on 8.4; pve3 cannot
/// be reached when `with_down_node`.
async fn cluster(with_down_node: bool) -> MockServer {
    let s = MockServer::start().await;
    let mut nodes = vec![
        json!({"node": "pve1", "status": "online"}),
        json!({"node": "pve2", "status": "online"}),
    ];
    if with_down_node {
        nodes.push(json!({"node": "pve3", "status": "offline"}));
        get(
            &s,
            "/nodes/pve3/version",
            595,
            json!({"data": null, "message": "no route to host"}),
        )
        .await;
    }
    get(&s, "/nodes", 200, json!({"data": nodes})).await;
    get(&s, "/version", 200, version("9.1.1")).await;
    get(&s, "/nodes/pve1/version", 200, version("9.1.1")).await;
    get(&s, "/nodes/pve2/version", 200, version("8.4.1")).await;
    s
}

fn run(server: &MockServer, target: &str) -> (Option<i32>, String, String) {
    run_as(server, target, "json")
}

fn run_as(server: &MockServer, target: &str, output: &str) -> (Option<i32>, String, String) {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("config.toml");
    std::fs::write(
        &cfg,
        format!(
            "url = \"{}\"\nuser = \"root@pam\"\ntoken_id = \"x\"\n\
             token_secret = \"00000000-0000-0000-0000-000000000000\"\nverify_tls = true\n",
            server.uri()
        ),
    )
    .unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_proxxx"))
        .args(["upgrade-check", "--target", target, "--output", output])
        .env("PROXXX_CONFIG", &cfg)
        .env("PROXXX_AUDIT_DIR", dir.path().join("audit"))
        .output()
        .unwrap();
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[tokio::test]
async fn a_node_behind_the_api_node_blocks() {
    let server = cluster(false).await;
    let (code, stdout, _) = run(&server, "9");
    let v: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(code, Some(1), "{v}");
    assert_eq!(v["result"], "block");
    let blocked: Vec<&str> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["severity"] == "block")
        .map(|f| f["node"].as_str().unwrap())
        .collect();
    assert_eq!(blocked, ["pve2"], "{v}");
}

#[tokio::test]
async fn a_node_that_cannot_be_read_makes_the_result_indeterminate() {
    let server = cluster(true).await;
    let (code, stdout, _) = run(&server, "9");
    let v: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(code, Some(1));
    assert_eq!(v["indeterminate"][0]["node"], "pve3", "{v}");
}

#[tokio::test]
async fn a_target_without_rules_is_a_usage_error() {
    let server = cluster(false).await;
    for t in ["banana", "10"] {
        let (code, stdout, stderr) = run(&server, t);
        assert_eq!(code, Some(2), "{t}: {stderr}");
        assert!(stdout.is_empty(), "{t}");
        assert!(stderr.contains("supported targets: 9"), "{t}: {stderr}");
    }
}

/// `installed` goes in `OldVersion`, the apt candidate in `Version`, as PVE
/// sends them.
fn apt_row(package: &str, installed: &str, candidate: &str) -> Value {
    json!({"Package": package, "Version": candidate, "OldVersion": installed,
           "CurrentState": "Installed", "Section": "admin", "Priority": "optional",
           "Origin": "Proxmox", "Arch": "all", "Title": package, "Description": package})
}

/// Both nodes on 9.1, so the upgrade check itself passes. pve1 still runs
/// pve-container 6.1.28 (PSA-2026-00124 is fixed in 6.1.29) although apt
/// already offers 6.1.29, as after `apt update` without an upgrade; pve2 is
/// patched, or answers 403 on its package list when `pve2_unreadable`.
async fn patched_cluster(pve2_unreadable: bool) -> MockServer {
    let s = MockServer::start().await;
    get(
        &s,
        "/nodes",
        200,
        json!({"data": [
            {"node": "pve1", "status": "online"},
            {"node": "pve2", "status": "online"},
        ]}),
    )
    .await;
    get(&s, "/version", 200, version("9.1.1")).await;
    get(&s, "/nodes/pve1/version", 200, version("9.1.1")).await;
    get(&s, "/nodes/pve2/version", 200, version("9.1.1")).await;
    get(
        &s,
        "/nodes/pve1/apt/versions",
        200,
        json!({"data": [
            apt_row("proxmox-ve", "9.1.0", "9.1.0"),
            apt_row("pve-container", "6.1.28", "6.1.29"),
            apt_row("libpve-access-control", "9.2.4", "9.2.4"),
        ]}),
    )
    .await;
    if pve2_unreadable {
        get(
            &s,
            "/nodes/pve2/apt/versions",
            403,
            json!({"data": null, "message": "Permission check failed (/nodes/pve2, Sys.Audit)"}),
        )
        .await;
    } else {
        get(
            &s,
            "/nodes/pve2/apt/versions",
            200,
            json!({"data": [
                apt_row("pve-container", "6.1.29", "6.1.29"),
            ]}),
        )
        .await;
    }
    s
}

#[tokio::test]
async fn an_unpatched_package_is_listed_but_does_not_change_the_result() {
    let server = patched_cluster(false).await;
    let (code, stdout, _) = run(&server, "9");
    let v: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(code, Some(0), "{v}");
    assert_eq!(v["result"], "pass", "{v}");
    let listed: Vec<(&str, &str, &str, &str)> = v["advisories"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| {
            (
                a["id"].as_str().unwrap(),
                a["node"].as_str().unwrap(),
                a["package"].as_str().unwrap(),
                a["installed"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        listed,
        [
            ("PSA-2026-00124-1", "pve1", "pve-container", "6.1.28"),
            ("PSA-2026-00125-1", "pve1", "pve-container", "6.1.28"),
        ],
        "{v}"
    );
    assert_eq!(v["advisories"][0]["fixed_version"], "6.1.29");
    assert_eq!(v["summary"]["advisories"], 2);
    assert_eq!(v["advisories_unchecked"], json!([]));
    // Additive: the findings and their counts are those of the upgrade check.
    assert_eq!(v["indeterminate"], json!([]));
    assert!(
        v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .all(|f| f["rule_id"].is_u64()),
        "{v}"
    );
}

#[tokio::test]
async fn a_package_list_that_cannot_be_read_is_unchecked_not_indeterminate() {
    let server = patched_cluster(true).await;
    let (code, stdout, _) = run(&server, "9");
    let v: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(code, Some(0), "{v}");
    assert_eq!(v["result"], "pass", "{v}");
    assert_eq!(v["indeterminate"], json!([]), "{v}");
    assert_eq!(v["advisories_unchecked"][0]["node"], "pve2", "{v}");
    assert_eq!(v["advisories"][0]["node"], "pve1", "{v}");
}

#[tokio::test]
async fn the_text_report_shows_advisories_apart_from_the_result() {
    let server = patched_cluster(true).await;
    let (code, stdout, stderr) = run_as(&server, "9", "text");
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    assert!(!stdout.contains("the result is not a pass"), "{stdout}");
    assert!(
        stdout.contains("security advisories (do not change the result)"),
        "{stdout}"
    );
    assert!(
        stdout.contains("pve-container 6.1.28 installed; fixed in 6.1.29"),
        "{stdout}"
    );
    assert!(
        stdout.contains("[security] PSA-2026-00124-1 on pve1"),
        "{stdout}"
    );
    assert!(stdout.contains("NOT CHECKED  on pve2"), "{stdout}");
}
