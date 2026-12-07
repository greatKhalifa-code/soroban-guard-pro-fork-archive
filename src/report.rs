use crate::model::{Finding, Severity};

fn counts(findings: &[Finding]) -> (usize, usize, usize) {
    let mut high = 0;
    let mut medium = 0;
    let mut low = 0;
    for finding in findings {
        match finding.severity {
            Severity::High => high += 1,
            Severity::Medium => medium += 1,
            Severity::Low => low += 1,
        }
    }
    (high, medium, low)
}

/// Human-readable report.
pub fn render_text(findings: &[Finding]) -> String {
    let mut out = String::new();

    for finding in findings {
        out.push_str(&format!(
            "{}:{}:{}  {:<6}  [{}] {}\n",
            sanitize(&finding.path),
            finding.line,
            finding.column,
            finding.severity.as_str(),
            finding.rule_id,
            sanitize(&finding.message)
        ));
        let snippet = sanitize(finding.snippet.trim());
        if !snippet.is_empty() {
            out.push_str(&format!("    | {snippet}\n"));
        }
    }

    let (high, medium, low) = counts(findings);
    out.push_str(&format!(
        "\n{} finding(s): {} high, {} medium, {} low\n",
        findings.len(),
        high,
        medium,
        low
    ));
    out
}

/// Machine-readable JSON report with a summary object.
pub fn render_json(findings: &[Finding]) -> String {
    let items: Vec<String> = findings
        .iter()
        .map(|finding| {
            let end_column = finding
                .snippet
                .trim_end()
                .chars()
                .count()
                .max(finding.column);
            format!(
                "{{\"rule\":\"{}\",\"title\":\"{}\",\"severity\":\"{}\",\"path\":\"{}\",\"line\":{},\"column\":{},\"end_column\":{},\"message\":\"{}\",\"snippet\":\"{}\"}}",
                escape(finding.rule_id),
                escape(finding.title),
                finding.severity.as_str(),
                escape(&finding.path),
                finding.line,
                finding.column,
                end_column,
                escape(&finding.message),
                escape(finding.snippet.trim())
            )
        })
        .collect();

    let (high, medium, low) = counts(findings);
    format!(
        "{{\"summary\":{{\"total\":{},\"high\":{},\"medium\":{},\"low\":{}}},\"version\":\"{}\",\"findings\":[{}]}}",
        findings.len(),
        high,
        medium,
        low,
        escape(env!("CARGO_PKG_VERSION")),
        items.join(",")
    )
}

const INFO_URI: &str = "https://github.com/Steller-Base/soroban-guard";

fn level_for(severity: Severity) -> &'static str {
    match severity {
        Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low => "note",
    }
}

/// SARIF 2.1.0 report for GitHub code scanning and other consumers.
pub fn render_sarif(findings: &[Finding]) -> String {
    use std::collections::BTreeMap;
    let mut rule_map: BTreeMap<&str, (&str, Severity)> = BTreeMap::new();
    for finding in findings {
        rule_map
            .entry(finding.rule_id)
            .or_insert((finding.title, finding.severity));
    }

    let rules: Vec<String> = rule_map
        .iter()
        .map(|(id, (title, severity))| {
            format!(
                "{{\"id\":\"{}\",\"name\":\"{}\",\"shortDescription\":{{\"text\":\"{}\"}},\"helpUri\":\"{}/blob/main/docs/RULES.md\",\"defaultConfiguration\":{{\"level\":\"{}\"}}}}",
                escape(id),
                escape(title),
                escape(title),
                INFO_URI,
                level_for(*severity)
            )
        })
        .collect();

    let results: Vec<String> = findings
        .iter()
        .map(|finding| {
            format!(
                "{{\"ruleId\":\"{}\",\"level\":\"{}\",\"message\":{{\"text\":\"{}\"}},\"locations\":[{{\"physicalLocation\":{{\"artifactLocation\":{{\"uri\":\"{}\",\"uriBaseId\":\"%SRCROOT%\"}},\"region\":{{\"startLine\":{},\"startColumn\":{}}}}}}}]}}",
                escape(finding.rule_id),
                level_for(finding.severity),
                escape(&finding.message),
                sarif_uri(&finding.path),
                finding.line,
                finding.column
            )
        })
        .collect();

    format!(
        "{{\"$schema\":\"https://json.schemastore.org/sarif-2.1.0.json\",\"version\":\"2.1.0\",\"runs\":[{{\"tool\":{{\"driver\":{{\"name\":\"soroban-guard\",\"informationUri\":\"{}\",\"version\":\"{}\",\"rules\":[{}]}}}},\"originalUriBaseIds\":{{\"%SRCROOT%\":{{\"uri\":\"file:///\"}}}},\"results\":[{}]}}]}}",
        INFO_URI,
        env!("CARGO_PKG_VERSION"),
        rules.join(","),
        results.join(",")
    )
}

/// Normalise a filesystem path into a SARIF-friendly, relative, forward-slash URI.
fn sarif_uri(path: &str) -> String {
    let normalised = path.replace('\\', "/");

    let relative = match std::env::current_dir() {
        Ok(cwd) => {
            let cwd = cwd.to_string_lossy().replace('\\', "/");
            let prefix = format!("{}/", cwd.trim_end_matches('/'));
            normalised
                .strip_prefix(&prefix)
                .map(str::to_string)
                .unwrap_or(normalised)
        }
        Err(_) => normalised,
    };

    percent_encode_uri_path(&relative)
}

fn percent_encode_uri_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for &byte in path.as_bytes() {
        let keep = byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'-' | b'.'
                    | b'_'
                    | b'~'
                    | b'/'
                    | b':'
                    | b'@'
                    | b'+'
                    | b','
                    | b'='
                    | b'!'
                    | b'$'
                    | b'&'
                    | b'\''
                    | b'('
                    | b')'
                    | b'*'
                    | b';'
            );
        if keep {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Replace control characters (notably ESC and the C1 ranges) so untrusted
/// source text cannot inject terminal escape sequences when a report is
/// printed. Tabs are preserved; everything else in the Unicode `Cc` category
/// becomes U+FFFD.
fn sanitize(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        if ch == '\t' {
            out.push(ch);
        } else if ch.is_control() {
            out.push('\u{FFFD}');
        } else {
            out.push(ch);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(snippet: &str, path: &str, message: &str) -> Finding {
        Finding {
            rule_id: "SG999",
            title: "test",
            severity: Severity::High,
            path: path.to_string(),
            line: 1,
            column: 1,
            message: message.to_string(),
            snippet: snippet.to_string(),
        }
    }

    #[test]
    fn text_output_strips_terminal_escape_sequences() {
        let rendered = render_text(&[finding(
            "abc\u{1b}[31mdef",
            "src/\u{1b}]0;pwned\u{7}.rs",
            "bad \u{9b}2J message",
        )]);
        assert!(!rendered.contains('\u{1b}'), "ESC leaked: {rendered:?}");
        assert!(!rendered.contains('\u{9b}'), "CSI leaked: {rendered:?}");
        assert!(!rendered.contains('\u{7}'), "BEL leaked: {rendered:?}");
        assert!(rendered.contains('\u{FFFD}'));
    }

    #[test]
    fn json_and_sarif_escape_c1_controls() {
        assert_eq!(escape("a\u{1b}b"), "a\\u001bb");
        assert_eq!(escape("a\u{9b}b"), "a\\u009bb");
        assert_eq!(escape("a\u{7f}b"), "a\\u007fb");
    }
}
