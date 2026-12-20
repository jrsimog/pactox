//! Criterion hot-path benchmarks for `pactox-core`.

#![allow(missing_docs)]

use std::hint::black_box;

use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use pactox_core::{
    ContractSnapshot, PromptContract, Provider, ResourceContract, ServerIdentity, TokenBudget,
    ToolAnnotations, ToolContract, check_compatibility, compute_scorecard, diff_snapshots,
    evaluate_budget, render_sarif, scan_security,
};
use serde_json::json;

fn synthetic_snapshot(tool_count: usize, head_variant: bool) -> ContractSnapshot {
    let tools = (0..tool_count)
        .map(|i| {
            let description = if head_variant && i % 10 == 0 {
                format!("Updated description for MCP tool number {i} operating on records.")
            } else {
                format!("Perform operation number {i} against structured repository records.")
            };
            let mode_enum = if head_variant && i % 15 == 0 {
                json!(["fast"])
            } else {
                json!(["fast", "deep", "balanced"])
            };
            ToolContract {
                name: format!("tool_{i:03}_query"),
                description,
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "query": {"type": "string"},
                        "limit": {"type": "integer", "minimum": 1, "maximum": 100},
                        "options": {
                            "type": "object",
                            "properties": {
                                "mode": {"type": "string", "enum": mode_enum},
                                "includeMeta": {"type": "boolean"}
                            }
                        }
                    },
                    "required": ["query"]
                }),
                output_schema: Some(json!({
                    "type": "object",
                    "properties": {
                        "items": {"type": "array", "items": {"type": "string"}},
                        "total": {"type": "integer"}
                    },
                    "required": ["items", "total"]
                })),
                annotations: Some(ToolAnnotations {
                    read_only_hint: Some(i % 2 == 0),
                    destructive_hint: Some(i % 7 == 0),
                    idempotent_hint: Some(true),
                    open_world_hint: Some(false),
                }),
            }
        })
        .collect();

    let resources = (0..10)
        .map(|i| ResourceContract {
            uri: format!("mem://resource/{i}"),
            name: format!("resource_{i}"),
            description: Some(format!("Resource entry {i}")),
            mime_type: Some("application/json".to_string()),
        })
        .collect();

    let prompts = (0..5)
        .map(|i| PromptContract {
            name: format!("prompt_{i}"),
            description: Some(format!("Prompt template {i}")),
            required_arguments: vec!["subject".to_string()],
        })
        .collect();

    ContractSnapshot {
        schema_version: "1".to_string(),
        server: ServerIdentity {
            name: "bench-mcp".to_string(),
            version: "1.0.0".to_string(),
            protocol_version: "2026-07-28".to_string(),
        },
        tools,
        resources,
        prompts,
    }
}

fn bench_core_pipelines(c: &mut Criterion) {
    let budget = TokenBudget::default();
    let providers = Provider::default_profiles();
    let mut group = c.benchmark_group("pactox_core");

    for count in [50usize, 200usize] {
        let base = synthetic_snapshot(count, false);
        let head = synthetic_snapshot(count, true);

        group.bench_with_input(
            BenchmarkId::new("canonicalize_and_digest", count),
            &head,
            |b, snap| {
                b.iter(|| {
                    let digest = black_box(snap).compute_digest();
                    black_box(digest)
                });
            },
        );

        group.bench_with_input(
            BenchmarkId::new("diff_snapshots", count),
            &(&base, &head),
            |b, &(old, new)| {
                b.iter(|| black_box(diff_snapshots(black_box(old), black_box(new))));
            },
        );

        group.bench_with_input(
            BenchmarkId::new("check_compatibility", count),
            &head,
            |b, snap| {
                b.iter(|| black_box(check_compatibility(black_box(snap), black_box(providers))));
            },
        );

        group.bench_with_input(
            BenchmarkId::new("evaluate_budget", count),
            &(&base, &head),
            |b, &(old, new)| {
                b.iter(|| {
                    black_box(evaluate_budget(
                        black_box(new),
                        Some(black_box(old)),
                        black_box(&budget),
                    ))
                });
            },
        );

        group.bench_with_input(
            BenchmarkId::new("scan_security", count),
            &head,
            |b, snap| {
                b.iter(|| black_box(scan_security(black_box(snap))));
            },
        );

        group.bench_with_input(
            BenchmarkId::new("full_offline_audit", count),
            &(&base, &head),
            |b, &(old, new)| {
                b.iter(|| {
                    let mut findings = diff_snapshots(black_box(old), black_box(new)).findings;
                    findings.extend(check_compatibility(black_box(new), black_box(providers)));
                    let tokens = evaluate_budget(black_box(new), Some(black_box(old)), &budget);
                    findings.extend(tokens.findings.clone());
                    findings.extend(scan_security(black_box(new)));
                    let scorecard = compute_scorecard(&findings);
                    let sarif = render_sarif(&findings, "mcp.lock.json");
                    black_box((scorecard, sarif))
                });
            },
        );
    }

    group.finish();
}

criterion_group!(benches, bench_core_pipelines);
criterion_main!(benches);
