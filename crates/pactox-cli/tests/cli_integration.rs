//! End-to-end integration tests for the `pactox` CLI binary.

use std::fs;
use std::process::Command;

use serde_json::{Value, json};
use tempfile::tempdir;

fn pactox_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_pactox"))
}

fn clean_snapshot() -> Value {
    json!({
        "schema_version": "1",
        "server": {
            "name": "demo-mcp",
            "version": "1.0.0",
            "protocol_version": "2026-07-28"
        },
        "tools": [{
            "name": "search_docs",
            "description": "Search documentation entries",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": {"type": "string"}
                },
                "required": ["query"]
            },
            "annotations": {
                "readOnlyHint": true
            }
        }],
        "resources": [],
        "prompts": []
    })
}

#[test]
fn init_and_clean_check_succeed_with_grade_a() {
    let dir = tempdir().unwrap();
    let cfg = dir.path().join(".pactox.toml");
    let snap = dir.path().join("head.json");
    fs::write(
        &snap,
        serde_json::to_string_pretty(&clean_snapshot()).unwrap(),
    )
    .unwrap();

    let init_ok = pactox_bin()
        .current_dir(dir.path())
        .args(["init", "--config"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert!(init_ok.status.success());
    assert!(cfg.exists());

    let init_dup = pactox_bin()
        .current_dir(dir.path())
        .args(["init", "--config"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert_eq!(init_dup.status.code(), Some(2));

    let check_out = pactox_bin()
        .current_dir(dir.path())
        .args(["check", "--input"])
        .arg(&snap)
        .output()
        .unwrap();
    assert_eq!(check_out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&check_out.stdout);
    assert!(stdout.contains("Score: 100/100 (Grade A)"));
}

#[test]
fn snapshot_handles_utf8_bom_and_writes_canonical_output() {
    let dir = tempdir().unwrap();
    let raw = dir.path().join("raw.json");
    let out = dir.path().join("mcp.lock.json");
    let content = format!(
        "\u{feff}{}",
        serde_json::to_string(&clean_snapshot()).unwrap()
    );
    fs::write(&raw, content).unwrap();

    let res = pactox_bin()
        .current_dir(dir.path())
        .args(["snapshot", "--input"])
        .arg(&raw)
        .args(["--output"])
        .arg(&out)
        .output()
        .unwrap();
    assert_eq!(res.status.code(), Some(0));
    assert!(out.exists());
    let stdout = String::from_utf8_lossy(&res.stdout);
    assert!(stdout.contains("sha256:"));
}

#[test]
fn check_respects_fail_on_threshold_for_low_annotation_finding() {
    let dir = tempdir().unwrap();
    let snap = dir.path().join("mutating.json");
    let payload = json!({
        "schema_version": "1",
        "server": {"name": "srv", "version": "1.0.0", "protocol_version": "2026-07-28"},
        "tools": [{
            "name": "send_email",
            "description": "Send email",
            "inputSchema": {"type": "object", "properties": {}}
        }]
    });
    fs::write(&snap, serde_json::to_string(&payload).unwrap()).unwrap();

    let default_out = pactox_bin()
        .current_dir(dir.path())
        .args(["check", "--input"])
        .arg(&snap)
        .output()
        .unwrap();
    assert_eq!(default_out.status.code(), Some(0));

    let strict_out = pactox_bin()
        .current_dir(dir.path())
        .args(["check", "--input"])
        .arg(&snap)
        .args(["--fail-on", "low"])
        .output()
        .unwrap();
    assert_eq!(strict_out.status.code(), Some(13));
}

#[test]
fn compat_supports_openai_strict_opt_in_and_single_pass_reports() {
    let dir = tempdir().unwrap();
    let snap = dir.path().join("snap.json");
    let sarif = dir.path().join("out/pactox.sarif");
    let md = dir.path().join("out/summary.md");
    let mut payload = clean_snapshot();
    payload["tools"][0]["description"] = json!("Ping @alice <tag> | detail");
    fs::write(&snap, serde_json::to_string(&payload).unwrap()).unwrap();

    let compat_default = pactox_bin()
        .current_dir(dir.path())
        .args(["compat", "--input"])
        .arg(&snap)
        .output()
        .unwrap();
    assert_eq!(compat_default.status.code(), Some(0));

    let check_strict = pactox_bin()
        .current_dir(dir.path())
        .args([
            "check",
            "--input",
            "snap.json",
            "--providers",
            "openai-strict",
            "--sarif-out",
        ])
        .arg(&sarif)
        .args(["--markdown-out"])
        .arg(&md)
        .output()
        .unwrap();
    assert_eq!(check_strict.status.code(), Some(11));

    let sarif_json: Value = serde_json::from_str(&fs::read_to_string(&sarif).unwrap()).unwrap();
    assert_eq!(sarif_json["version"], "2.1.0");
    assert!(
        !sarif_json["runs"][0]["tool"]["driver"]["rules"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        sarif_json["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]
            ["uri"],
        "snap.json"
    );

    let md_text = fs::read_to_string(&md).unwrap();
    assert!(!md_text.contains('\u{200b}'));
    assert!(md_text.contains("PX-CMP-003"));
}

#[test]
fn diff_detects_removed_resource_and_baseline_mode_suppresses_existing() {
    let dir = tempdir().unwrap();
    let base = dir.path().join("base.json");
    let head = dir.path().join("head.json");

    let mut base_payload = clean_snapshot();
    base_payload["resources"] = json!([{"uri": "mem://cfg", "name": "cfg"}]);
    base_payload["tools"][0]["inputSchema"]["properties"]["bad"] = json!({"$ref": "#/$defs/x"});
    fs::write(&base, serde_json::to_string(&base_payload).unwrap()).unwrap();

    let mut head_payload = base_payload.clone();
    head_payload["resources"] = json!([]);
    fs::write(&head, serde_json::to_string(&head_payload).unwrap()).unwrap();

    let diff_out = pactox_bin()
        .current_dir(dir.path())
        .args(["diff", "--base"])
        .arg(&base)
        .args(["--head"])
        .arg(&head)
        .output()
        .unwrap();
    assert_eq!(diff_out.status.code(), Some(10));

    let mut same_res_head = base_payload.clone();
    same_res_head["tools"][0]["description"] = json!("Search documentation entries");
    fs::write(&head, serde_json::to_string(&same_res_head).unwrap()).unwrap();

    let baseline_out = pactox_bin()
        .current_dir(dir.path())
        .args(["check", "--input"])
        .arg(&head)
        .args(["--baseline"])
        .arg(&base)
        .args(["--baseline-mode"])
        .output()
        .unwrap();
    assert_eq!(baseline_out.status.code(), Some(0));
}

#[test]
fn smoke_selects_only_read_only_tools_by_default() {
    let dir = tempdir().unwrap();
    let snap = dir.path().join("snap.json");
    let mut payload = clean_snapshot();
    payload["tools"].as_array_mut().unwrap().push(json!({
        "name": "delete_docs",
        "description": "Delete docs",
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": {"readOnlyHint": false, "destructiveHint": true}
    }));
    fs::write(&snap, serde_json::to_string(&payload).unwrap()).unwrap();

    let out = pactox_bin()
        .current_dir(dir.path())
        .args(["smoke", "--input"])
        .arg(&snap)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("search_docs"));
    assert!(!stdout.contains("delete_docs"));
}

#[test]
fn init_github_workflow_creates_config_and_workflow() {
    let dir = tempdir().unwrap();
    let cfg = dir.path().join(".pactox.toml");
    let wf = dir.path().join(".github/workflows/pactox.yml");

    let out = pactox_bin()
        .current_dir(dir.path())
        .args(["init", "--github-workflow", "--config"])
        .arg(&cfg)
        .args(["--workflow-path"])
        .arg(&wf)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert!(cfg.exists());
    assert!(wf.exists());
    let wf_text = fs::read_to_string(&wf).unwrap();
    assert!(wf_text.contains("uses: jrsimog/pactox@v0.1.0"));
    assert!(wf_text.contains("stdio:"));
}

#[test]
fn check_rejects_missing_or_conflicting_sources_and_non_mcp_stdio() {
    let dir = tempdir().unwrap();
    let snap = dir.path().join("head.json");
    fs::write(&snap, serde_json::to_string(&clean_snapshot()).unwrap()).unwrap();

    let missing = pactox_bin()
        .current_dir(dir.path())
        .args(["check"])
        .output()
        .unwrap();
    assert_eq!(missing.status.code(), Some(2));

    let conflict = pactox_bin()
        .current_dir(dir.path())
        .args(["check", "--input"])
        .arg(&snap)
        .args(["--stdio", "echo hi"])
        .output()
        .unwrap();
    assert_eq!(conflict.status.code(), Some(2));

    let non_mcp_cmd = format!("\"{}\" --version", env!("CARGO_BIN_EXE_pactox"));
    let bad_stdio = pactox_bin()
        .current_dir(dir.path())
        .args(["check", "--stdio", &non_mcp_cmd, "--timeout", "2"])
        .output()
        .unwrap();
    assert_eq!(bad_stdio.status.code(), Some(2));
}

#[test]
fn baseline_mode_keeps_new_distinct_finding_on_same_tool() {
    let dir = tempdir().unwrap();
    let cfg = dir.path().join(".pactox.toml");
    let base = dir.path().join("base.json");
    let head = dir.path().join("head.json");
    fs::write(&cfg, "[diff]\nfail_on_breaking = false\n").unwrap();

    let mut base_payload = clean_snapshot();
    base_payload["tools"][0]["inputSchema"]["required"] = json!(["query", "missing_a"]);
    fs::write(&base, serde_json::to_string(&base_payload).unwrap()).unwrap();

    let mut head_payload = clean_snapshot();
    head_payload["tools"][0]["inputSchema"]["required"] =
        json!(["query", "missing_a", "missing_b"]);
    fs::write(&head, serde_json::to_string(&head_payload).unwrap()).unwrap();

    let out = pactox_bin()
        .current_dir(dir.path())
        .args(["check", "--config"])
        .arg(&cfg)
        .args(["--input"])
        .arg(&head)
        .args(["--baseline"])
        .arg(&base)
        .args(["--baseline-mode"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(11));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("missing_b"));
    assert!(!stdout.contains("missing_a"));
}

#[test]
fn diff_json_outputs_semver_bump_and_changes() {
    let dir = tempdir().unwrap();
    let base = dir.path().join("base.json");
    let head = dir.path().join("head.json");

    let base_payload = clean_snapshot();
    let mut head_payload = clean_snapshot();
    head_payload["tools"].as_array_mut().unwrap().push(json!({
        "name": "list_docs",
        "description": "List docs",
        "inputSchema": {"type": "object", "properties": {}}
    }));
    fs::write(&base, serde_json::to_string(&base_payload).unwrap()).unwrap();
    fs::write(&head, serde_json::to_string(&head_payload).unwrap()).unwrap();

    let out = pactox_bin()
        .current_dir(dir.path())
        .args(["diff", "--base"])
        .arg(&base)
        .args(["--head"])
        .arg(&head)
        .args(["--format", "json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let parsed: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(parsed["semver_bump"], "minor");
    assert_eq!(parsed["changes"].as_array().unwrap().len(), 1);
}
