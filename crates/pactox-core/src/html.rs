//! Self-contained, offline, XSS-safe interactive HTML dashboard renderers.

use std::fmt::Write;

use crate::multi::MultiServerReport;
use crate::rules::{Finding, Severity};
use crate::score::Scorecard;
use crate::tokens::TokenReport;

const DASHBOARD_STYLE: &str = r#"
:root{--bg:#0b1316;--card:#121e22;--border:#24383d;--text:#f4ede1;--muted:#9fb0b3;--accent:#eb7a47;--pass:#3ec8a8;--warn:#e5a93c;--crit:#e05a52}
*{box-sizing:border-box}
body{margin:0;padding:24px;background:var(--bg);color:var(--text);font-family:ui-sans-serif,system-ui,-apple-system,sans-serif;line-height:1.5}
.wrap{max-width:1080px;margin:0 auto;display:grid;gap:20px}
.head{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:12px;border-bottom:1px solid var(--border);padding-bottom:16px}
.head h1{margin:0;font-size:1.5rem;letter-spacing:-0.01em}
.badge{display:inline-block;padding:4px 10px;border-radius:999px;font-size:.82rem;font-weight:700;background:#1a2b30;border:1px solid var(--border)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:14px}
.card{background:var(--card);border:1px solid var(--border);border-radius:10px;padding:16px}
.metric-label{font-size:.78rem;text-transform:uppercase;letter-spacing:.06em;color:var(--muted)}
.metric-val{font-size:clamp(1.25rem,2vw,1.6rem);font-weight:800;margin-top:4px;white-space:nowrap}
.filters{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:12px}
.btn{background:#17272c;color:var(--text);border:1px solid var(--border);border-radius:6px;padding:6px 12px;cursor:pointer;font-size:.82rem}
.btn[aria-pressed="true"]{background:var(--accent);color:#0b1316;border-color:var(--accent);font-weight:700}
table{width:100%;border-collapse:collapse;font-size:.9rem}
th,td{text-align:left;padding:10px 8px;border-bottom:1px solid var(--border);vertical-align:top}
th{color:var(--muted);font-size:.78rem;text-transform:uppercase;letter-spacing:.05em}
code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.85em;background:#0d171a;padding:2px 5px;border-radius:4px}
.sev{display:inline-block;padding:2px 8px;border-radius:4px;font-size:.75rem;font-weight:700;text-transform:uppercase;white-space:nowrap}
.nowrap{white-space:nowrap}
.sev-critical{background:#471d1d;color:#ff9b95}
.sev-high{background:#452719;color:#ffb488}
.sev-medium{background:#3d3217;color:#f5ce74}
.sev-low,.sev-info{background:#15362f;color:#7de3cb}
.bar-row{display:grid;grid-template-columns:minmax(140px,220px) 1fr 70px;gap:10px;align-items:center;margin:6px 0}
.bar-track{height:10px;background:#0d171a;border-radius:999px;overflow:hidden}
.bar-fill{height:100%;background:linear-gradient(90deg,var(--pass),var(--accent))}
.muted{color:var(--muted);font-size:.85rem}
"#;

const DASHBOARD_SCRIPT: &str = r#"
(function(){
  var buttons = document.querySelectorAll('[data-sev-filter]');
  var rows = document.querySelectorAll('tbody tr[data-sev]');
  buttons.forEach(function(btn){
    btn.addEventListener('click', function(){
      var target = btn.getAttribute('data-sev-filter');
      buttons.forEach(function(b){ b.setAttribute('aria-pressed', String(b === btn)); });
      rows.forEach(function(row){
        var show = target === 'all' || row.getAttribute('data-sev') === target;
        row.hidden = !show;
      });
    });
  });
})();
"#;

/// Renders a self-contained, offline interactive HTML dashboard for a single server audit.
#[must_use]
pub fn render_html(
    server_name: &str,
    scorecard: Scorecard,
    tokens: &TokenReport,
    findings: &[Finding],
) -> String {
    let mut out = String::new();
    let title = format!("pactox dashboard - {server_name}");
    write_head(&mut out, &title);

    let _ = writeln!(&mut out, "<div class=\"wrap\">");
    let _ = writeln!(
        &mut out,
        "<header class=\"head\"><h1>pactox audit: <code>{}</code></h1><span class=\"badge\">v{} · Offline HTML Report</span></header>",
        escape_html(server_name),
        env!("CARGO_PKG_VERSION")
    );

    let delta_text = match tokens.delta_tokens {
        Some(d) if d >= 0 => format!("+{d}"),
        Some(d) => d.to_string(),
        None => "n/a".to_string(),
    };
    let _ = writeln!(&mut out, "<section class=\"grid\">");
    write_metric(
        &mut out,
        "Score",
        &format!("{}/100 (Grade {})", scorecard.score, scorecard.grade),
    );
    write_metric(
        &mut out,
        "Tokens / Turn",
        &format!("~{}", tokens.total_tokens),
    );
    write_metric(&mut out, "Token Delta", &delta_text);
    write_metric(&mut out, "Findings", &findings.len().to_string());
    let _ = writeln!(&mut out, "</section>");

    if !tokens.per_tool.is_empty() {
        let mut sorted = tokens.per_tool.clone();
        sorted.sort_by(|a, b| b.tokens.cmp(&a.tokens).then_with(|| a.name.cmp(&b.name)));
        let max_tok = sorted.first().map_or(1, |t| t.tokens.max(1));
        let _ = writeln!(
            &mut out,
            "<section class=\"card\"><h2>Top Tools by Token Cost</h2>"
        );
        for tool in sorted.into_iter().take(12) {
            let pct = (tool.tokens.saturating_mul(100) / max_tok).max(2);
            let _ = writeln!(
                &mut out,
                "<div class=\"bar-row\"><code>{}</code><div class=\"bar-track\"><div class=\"bar-fill\" style=\"width:{}%\"></div></div><span class=\"muted\">~{}</span></div>",
                escape_html(&tool.name),
                pct,
                tool.tokens
            );
        }
        let _ = writeln!(&mut out, "</section>");
    }

    write_findings_section(&mut out, findings);
    let _ = writeln!(&mut out, "</div>");
    write_foot(&mut out);
    out
}

/// Renders a self-contained, offline interactive HTML dashboard for a multi-server scan.
#[must_use]
pub fn render_multi_html(report: &MultiServerReport) -> String {
    let mut out = String::new();
    write_head(&mut out, "pactox multi-server scan dashboard");

    let all_findings = report.all_findings();
    let _ = writeln!(&mut out, "<div class=\"wrap\">");
    let _ = writeln!(
        &mut out,
        "<header class=\"head\"><h1>pactox multi-server scan</h1><span class=\"badge\">v{} · Offline HTML Report</span></header>",
        env!("CARGO_PKG_VERSION")
    );

    let _ = writeln!(&mut out, "<section class=\"grid\">");
    write_metric(
        &mut out,
        "Overall Score",
        &format!(
            "{}/100 (Grade {})",
            report.overall_scorecard.score, report.overall_scorecard.grade
        ),
    );
    write_metric(&mut out, "Servers", &report.servers.len().to_string());
    write_metric(&mut out, "Total Tools", &report.total_tools.to_string());
    write_metric(
        &mut out,
        "Total Tokens / Turn",
        &format!("~{}", report.total_tokens),
    );
    let _ = writeln!(&mut out, "</section>");

    let _ = writeln!(
        &mut out,
        "<section class=\"card\"><h2>Configured Servers</h2><table><thead><tr><th>Server ID</th><th>Name</th><th>Tools</th><th>Tokens</th><th>Score</th><th>Findings</th></tr></thead><tbody>"
    );
    for s in &report.servers {
        let _ = writeln!(
            &mut out,
            "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>~{}</td><td>{}/100 ({})</td><td>{}</td></tr>",
            escape_html(&s.server_id),
            escape_html(&s.server_name),
            s.tool_count,
            s.total_tokens,
            s.scorecard.score,
            s.scorecard.grade,
            s.findings.len()
        );
    }
    let _ = writeln!(&mut out, "</tbody></table></section>");

    write_findings_section(&mut out, &all_findings);
    let _ = writeln!(&mut out, "</div>");
    write_foot(&mut out);
    out
}

fn write_head(out: &mut String, title: &str) {
    let _ = writeln!(out, "<!DOCTYPE html>");
    let _ = writeln!(out, "<html lang=\"en\"><head><meta charset=\"utf-8\">");
    let _ = writeln!(
        out,
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
    );
    let _ = writeln!(out, "<title>{}</title>", escape_html(title));
    let _ = writeln!(out, "<style>{DASHBOARD_STYLE}</style></head><body>");
}

fn write_foot(out: &mut String) {
    let _ = writeln!(out, "<script>{DASHBOARD_SCRIPT}</script></body></html>");
}

fn write_metric(out: &mut String, label: &str, value: &str) {
    let _ = writeln!(
        out,
        "<div class=\"card\"><div class=\"metric-label\">{}</div><div class=\"metric-val\">{}</div></div>",
        escape_html(label),
        escape_html(value)
    );
}

fn write_findings_section(out: &mut String, findings: &[Finding]) {
    let _ = writeln!(
        out,
        "<section class=\"card\"><h2>Findings ({})</h2>",
        findings.len()
    );
    if findings.is_empty() {
        let _ = writeln!(out, "<p class=\"muted\">No issues detected.</p></section>");
        return;
    }

    let _ = writeln!(
        out,
        "<div class=\"filters\" role=\"toolbar\" aria-label=\"Filter findings by severity\">"
    );
    let _ = writeln!(
        out,
        "<button type=\"button\" class=\"btn\" data-sev-filter=\"all\" aria-pressed=\"true\">All ({})</button>",
        findings.len()
    );
    for sev in [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
        Severity::Info,
    ] {
        let count = findings.iter().filter(|f| f.severity == sev).count();
        if count > 0 {
            let _ = writeln!(
                out,
                "<button type=\"button\" class=\"btn\" data-sev-filter=\"{sev}\" aria-pressed=\"false\">{sev} ({count})</button>"
            );
        }
    }
    let _ = writeln!(out, "</div>");

    let _ = writeln!(
        out,
        "<table><thead><tr><th>Severity</th><th>Rule</th><th>Category</th><th>Target</th><th>Message</th></tr></thead><tbody>"
    );
    for f in findings {
        let _ = writeln!(
            out,
            "<tr data-sev=\"{}\"><td class=\"nowrap\"><span class=\"sev sev-{}\">{}</span></td><td class=\"nowrap\"><code>{}</code></td><td>{}</td><td><code>{}</code></td><td>{}</td></tr>",
            f.severity,
            f.severity,
            f.severity,
            escape_html(&f.rule_id.0),
            f.category,
            escape_html(&f.target),
            escape_html(&f.message)
        );
    }
    let _ = writeln!(out, "</tbody></table></section>");
}

fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::find_rule;
    use crate::score::compute_scorecard;
    use crate::tokens::ToolTokenCount;

    #[test]
    fn html_dashboard_escapes_untrusted_xss_and_renders_token_bars() {
        let spec = find_rule("PX-SEC-004").unwrap();
        let findings = vec![Finding::from_spec(
            spec,
            "tool:<img src=x onerror=alert(1)>",
            "payload <script>alert(1)</script>",
        )];
        let tokens = TokenReport {
            total_tokens: 320,
            delta_tokens: Some(45),
            per_tool: vec![ToolTokenCount {
                name: "search<docs>".to_string(),
                tokens: 320,
            }],
            findings: vec![],
        };

        let html = render_html(
            "srv<script>",
            compute_scorecard(&findings),
            &tokens,
            &findings,
        );
        assert!(html.starts_with("<!DOCTYPE html>"));
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(!html.contains("srv<script>"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains("PX-SEC-004"));
        assert!(html.contains("Top Tools by Token Cost"));
    }

    #[test]
    fn multi_html_dashboard_renders_servers_and_escapes_names() {
        use crate::multi::ServerAuditSummary;

        let spec = find_rule("PX-SEC-005").unwrap();
        let finding = Finding::from_spec(spec, "tool:shared", "shadowed across servers");
        let report = MultiServerReport {
            servers: vec![ServerAuditSummary {
                server_id: "srv<a&b>".to_string(),
                server_name: "Alpha<1>".to_string(),
                tool_count: 2,
                total_tokens: 150,
                scorecard: compute_scorecard(&[]),
                findings: vec![],
            }],
            cross_server_findings: vec![finding.clone()],
            total_tools: 2,
            total_tokens: 150,
            overall_scorecard: compute_scorecard(&[finding]),
        };

        let html = render_multi_html(&report);
        assert!(html.starts_with("<!DOCTYPE html>"));
        assert!(html.contains("srv&lt;a&amp;b&gt;"));
        assert!(html.contains("Alpha&lt;1&gt;"));
        assert!(html.contains("PX-SEC-005"));
    }
}
