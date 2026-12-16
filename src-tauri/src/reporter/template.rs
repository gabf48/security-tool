use crate::types::{CheckStatus, ScanResult, Severity};

pub fn generate_report(scan: &ScanResult) -> (String, String) {
    let html = generate_html_report(scan);
    let text = generate_text_report(scan);
    (html, text)
}

fn generate_html_report(scan: &ScanResult) -> String {
    let mut checks_html = String::new();

    for check in &scan.checks {
        let (status_class, status_icon, status_text) = match check.status {
            CheckStatus::Passed => ("passed", "✅", "PASSED"),
            CheckStatus::Failed => ("failed", "❌", "FAILED"),
            CheckStatus::Warning => ("warning", "⚠️", "WARNING"),
            CheckStatus::Skipped => ("skipped", "⏭️", "SKIPPED"),
            CheckStatus::Error => ("error", "🔴", "ERROR"),
        };

        let severity_class = match check.severity {
            Severity::Critical => "critical",
            Severity::High => "high",
            Severity::Medium => "medium",
            Severity::Low => "low",
            Severity::Info => "info",
        };

        checks_html.push_str(&format!(r#"
        <div class="check {status_class}">
            <div class="check-header">
                <span class="check-icon">{status_icon}</span>
                <span class="check-name">{name}</span>
                <span class="check-status {status_class}">{status_text}</span>
                <span class="check-severity {severity_class}">{severity:?}</span>
            </div>
            <div class="check-details">{details}</div>
            {remediation}
        </div>
        "#,
            name = check.name,
            details = check.details,
            severity = check.severity,
            remediation = check.remediation.as_ref().map(|r| format!(
                r#"<div class="check-remediation"><strong>Remediation:</strong> {}</div>"#, r
            )).unwrap_or_default(),
        ));
    }

    let summary_cards = format!(r#"
        <div class="summary-grid">
            <div class="summary-card score"><span class="summary-value">{}</span><span class="summary-label">Security Score</span></div>
            <div class="summary-card total"><span class="summary-value">{}</span><span class="summary-label">Total Checks</span></div>
            <div class="summary-card passed"><span class="summary-value">{}</span><span class="summary-label">Passed</span></div>
            <div class="summary-card failed"><span class="summary-value">{}</span><span class="summary-label">Failed</span></div>
            <div class="summary-card warning"><span class="summary-value">{}</span><span class="summary-label">Warnings</span></div>
            <div class="summary-card critical"><span class="summary-value">{}</span><span class="summary-label">Critical</span></div>
            <div class="summary-card high"><span class="summary-value">{}</span><span class="summary-label">High</span></div>
            <div class="summary-card medium"><span class="summary-value">{}</span><span class="summary-label">Medium</span></div>
            <div class="summary-card low"><span class="summary-value">{}</span><span class="summary-label">Low</span></div>
        </div>
    "#,
        scan.summary.score,
        scan.summary.total,
        scan.summary.passed,
        scan.summary.failed,
        scan.summary.warnings,
        scan.summary.critical,
        scan.summary.high,
        scan.summary.medium,
        scan.summary.low
    );

    format!(r#"
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>Security Scan Report - {computer}</title>
    <style>
        * {{ box-sizing: border-box; margin: 0; padding: 0; }}
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; line-height: 1.6; color: #333; background: #f5f5f5; padding: 20px; }}
        .container {{ max-width: 800px; margin: 0 auto; background: white; border-radius: 8px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); overflow: hidden; }}
        .header {{ background: linear-gradient(135deg, #1e3a8a 0%, #3b82f6 100%); color: white; padding: 30px; }}
        .header h1 {{ font-size: 28px; font-weight: 600; margin-bottom: 10px; }}
        .header .meta {{ font-size: 14px; opacity: 0.9; }}
        .content {{ padding: 30px; }}
        .summary-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(100px, 1fr)); gap: 15px; margin-bottom: 30px; }}
        .summary-card {{ background: #f8fafc; border-radius: 8px; padding: 20px; text-align: center; border-left: 4px solid #3b82f6; }}
        .summary-card.score {{ border-color: #8b5cf6; }}
        .summary-card.total {{ border-color: #64748b; }}
        .summary-card.passed {{ border-color: #22c55e; }}
        .summary-card.failed {{ border-color: #ef4444; }}
        .summary-card.warning {{ border-color: #f59e0b; }}
        .summary-card.critical {{ border-color: #dc2626; }}
        .summary-card.high {{ border-color: #ea580c; }}
        .summary-card.medium {{ border-color: #f59e0b; }}
        .summary-card.low {{ border-color: #3b82f6; }}
        .summary-value {{ font-size: 32px; font-weight: 700; color: #1e293b; display: block; }}
        .summary-label {{ font-size: 12px; color: #64748b; text-transform: uppercase; letter-spacing: 0.5px; }}
        .check {{ border: 1px solid #e2e8f0; border-radius: 8px; margin-bottom: 15px; overflow: hidden; }}
        .check-header {{ display: flex; align-items: center; gap: 12px; padding: 15px 20px; background: #f8fafc; border-bottom: 1px solid #e2e8f0; flex-wrap: wrap; }}
        .check-icon {{ font-size: 20px; }}
        .check-name {{ font-weight: 600; font-size: 16px; flex: 1; min-width: 200px; }}
        .check-status {{ font-size: 12px; font-weight: 600; padding: 4px 10px; border-radius: 20px; text-transform: uppercase; }}
        .check-status.passed {{ background: #dcfce7; color: #166534; }}
        .check-status.failed {{ background: #fee2e2; color: #991b1b; }}
        .check-status.warning {{ background: #fef3c7; color: #92400e; }}
        .check-status.skipped {{ background: #e0e7ff; color: #3730a3; }}
        .check-status.error {{ background: #fecaca; color: #991b1b; }}
        .check-severity {{ font-size: 11px; font-weight: 600; padding: 3px 8px; border-radius: 12px; text-transform: uppercase; }}
        .check-severity.critical {{ background: #fee2e2; color: #991b1b; }}
        .check-severity.high {{ background: #fed7aa; color: #9a3412; }}
        .check-severity.medium {{ background: #fef3c7; color: #92400e; }}
        .check-severity.low {{ background: #dbeafe; color: #1e40af; }}
        .check-severity.info {{ background: #e0e7ff; color: #3730a3; }}
        .check-details {{ padding: 15px 20px; color: #475569; }}
        .check-remediation {{ padding: 12px 20px; background: #f0f9ff; border-top: 1px solid #e2e8f0; font-size: 14px; color: #0369a1; }}
        .footer {{ background: #f8fafc; padding: 20px 30px; border-top: 1px solid #e2e8f0; font-size: 12px; color: #64748b; text-align: center; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🛡️ Security Scan Report</h1>
            <div class="meta">
                <strong>Computer:</strong> {computer} |
                <strong>User:</strong> {user} |
                <strong>Date:</strong> {timestamp} |
                <strong>Tool Version:</strong> {version} |
                <strong>Duration:</strong> {duration}ms
            </div>
        </div>
        <div class="content">
            {summary_cards}
            <div class="checks">
                {checks_html}
            </div>
        </div>
        <div class="footer">
            Generated by Security Scanner v{version} | This is an automated report
        </div>
    </div>
</body>
</html>
    "#,
        computer = scan.computer_name,
        user = scan.user_name,
        timestamp = scan.timestamp,
        version = scan.tool_version,
        duration = scan.duration_ms,
        summary_cards = summary_cards,
        checks_html = checks_html
    )
}

fn generate_text_report(scan: &ScanResult) -> String {
    let mut report = String::new();

    report.push_str(&format!(r#"
╔════════════════════════════════════════════════════════════════════╗
║                    SECURITY SCAN REPORT                             ║
╠════════════════════════════════════════════════════════════════════╣
║ Computer:    {}                                                    ║
║ User:        {}                                                    ║
║ Scan Date:   {}                                                    ║
║ Tool Version:{}                                                    ║
║ Duration:    {}ms                                                  ║
╠════════════════════════════════════════════════════════════════════╣
║ SUMMARY: {} Issues Found ({} Critical, {} High, {} Medium)         ║
║ SECURITY SCORE: {} / 100                                           ║
╠════════════════════════════════════════════════════════════════════╣
"#,
        scan.computer_name,
        scan.user_name,
        scan.timestamp,
        scan.tool_version,
        scan.duration_ms,
        scan.summary.failed + scan.summary.warnings,
        scan.summary.critical,
        scan.summary.high,
        scan.summary.medium,
        scan.summary.score
    ));

    for check in &scan.checks {
        let status_str = match check.status {
            CheckStatus::Passed => "✅ PASSED",
            CheckStatus::Failed => "❌ FAILED",
            CheckStatus::Warning => "⚠️  WARNING",
            CheckStatus::Skipped => "⏭️  SKIPPED",
            CheckStatus::Error => "🔴 ERROR",
        };

        let severity_str = format!("{:?}", check.severity);

        report.push_str(&format!(r#"
{} {} [{}] - {}
{}

"#,
            status_str,
            check.name,
            severity_str,
            check.details,
            check.remediation.as_ref().map(|r| format!("   → Fix: {}", r)).unwrap_or_default()
        ));
    }

    report.push_str(&format!(r#"
╠════════════════════════════════════════════════════════════════════╣
║ ✅ PASSED CHECKS:                                                   ║
"#));

    for check in &scan.checks {
        if check.status == CheckStatus::Passed {
            report.push_str(&format!("║   - {}\n", check.name));
        }
    }

    report.push_str(r#"
╚════════════════════════════════════════════════════════════════════╝
Generated by Security Scanner - This is an automated report
"#);

    report
}