//! End-to-end tests that exercise the compiled `soroban-guard` binary.

use std::process::Command;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_soroban-guard"))
}

fn fixture_dir() -> String {
    format!("{}/tests/fixtures", env!("CARGO_MANIFEST_DIR"))
}

fn vulnerable_fixture() -> String {
    format!("{}/vulnerable_token.rs", fixture_dir())
}

fn temp_project(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("sg-config-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn list_rules_prints_all_rules() {
    let output = bin().arg("--list-rules").output().expect("run binary");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    for id in ["SG001", "SG007", "SG101", "SG106"] {
        assert!(stdout.contains(id), "missing {id} in --list-rules output");
    }
}

#[test]
fn sarif_output_has_expected_shape() {
    let output = bin()
        .args([
            vulnerable_fixture().as_str(),
            "--format",
            "sarif",
            "--fail-on",
            "none",
        ])
        .output()
        .expect("run binary");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("\"version\":\"2.1.0\""));
    assert!(stdout.contains("\"runs\":["));
    assert!(stdout.contains("\"results\":["));
    assert!(stdout.contains("soroban-guard"));
    assert!(stdout.ends_with("]}"));
}

#[test]
fn sarif_uses_relative_forward_slash_uris() {
    let output = bin()
        .args([
            vulnerable_fixture().as_str(),
            "--format",
            "sarif",
            "--fail-on",
            "none",
        ])
        .output()
        .expect("run binary");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("\"uriBaseId\":\"%SRCROOT%\""));
    assert!(stdout.contains("\"originalUriBaseIds\":{\"%SRCROOT%\""));
    assert!(
        stdout.contains("\"uri\":\"tests/fixtures/vulnerable_token.rs\""),
        "expected relative POSIX uri: {stdout}"
    );
    assert!(!stdout.contains("\\\\"), "backslash in SARIF uri: {stdout}");
    assert!(
        !stdout.contains("C:"),
        "drive letter in SARIF uri: {stdout}"
    );
}

#[test]
fn exclude_skips_matching_paths() {
    let output = bin()
        .args([
            fixture_dir().as_str(),
            "--exclude",
            "fixtures",
            "--format",
            "json",
            "--fail-on",
            "none",
        ])
        .output()
        .expect("run binary");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("\"total\":0"),
        "expected everything excluded: {stdout}"
    );
}

#[test]
fn baseline_roundtrip_suppresses_findings() {
    let baseline = std::env::temp_dir().join(format!("sg-baseline-{}.txt", std::process::id()));
    let baseline = baseline.to_string_lossy().to_string();

    let write = bin()
        .args([
            fixture_dir().as_str(),
            "--write-baseline",
            baseline.as_str(),
            "--fail-on",
            "none",
        ])
        .output()
        .expect("run binary");
    assert!(write.status.success());

    let scan = bin()
        .args([
            fixture_dir().as_str(),
            "--baseline",
            baseline.as_str(),
            "--format",
            "json",
        ])
        .output()
        .expect("run binary");
    let stdout = String::from_utf8_lossy(&scan.stdout);
    assert!(
        stdout.contains("\"total\":0"),
        "baseline should suppress all: {stdout}"
    );

    let _ = std::fs::remove_file(&baseline);
}

#[test]
fn default_fail_on_high_exits_nonzero() {
    let output = bin()
        .arg(vulnerable_fixture().as_str())
        .output()
        .expect("run binary");
    assert_eq!(output.status.code(), Some(1));
}

#[test]
fn non_utf8_file_is_skipped_unless_strict() {
    let dir = std::env::temp_dir().join(format!("sg-nonutf8-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    std::fs::write(dir.join("good.rs"), "pub fn f() { unsafe {} }\n").expect("write good.rs");
    std::fs::write(dir.join("bad.rs"), [0xFFu8, 0xFE, b'\n']).expect("write bad.rs");

    let dir_arg = dir.to_string_lossy().to_string();

    let relaxed = bin()
        .args([dir_arg.as_str(), "--format", "json", "--fail-on", "none"])
        .output()
        .expect("run binary");
    let stdout = String::from_utf8_lossy(&relaxed.stdout);
    let stderr = String::from_utf8_lossy(&relaxed.stderr);
    assert!(
        relaxed.status.success(),
        "scan should not abort on a non-UTF-8 file: {stderr}"
    );
    assert!(
        stdout.contains("good.rs") && stdout.contains("\"total\":1"),
        "good.rs should still be scanned: {stdout}"
    );
    assert!(
        stderr.contains("skipping") && stderr.contains("bad.rs"),
        "expected skip warning: {stderr}"
    );

    let strict = bin()
        .args([dir_arg.as_str(), "--strict", "--fail-on", "none"])
        .output()
        .expect("run binary");
    assert_eq!(
        strict.status.code(),
        Some(2),
        "--strict should fail with exit 2"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn oversized_file_is_skipped_unless_strict() {
    let dir = std::env::temp_dir().join(format!("sg-maxbytes-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    std::fs::write(dir.join("small.rs"), "pub fn f() { unsafe {} }\n").expect("write small.rs");
    let mut big = String::from("pub fn g() {}\n// ");
    big.push_str(&"x".repeat(4096));
    big.push('\n');
    std::fs::write(dir.join("big.rs"), big).expect("write big.rs");

    let dir_arg = dir.to_string_lossy().to_string();

    let relaxed = bin()
        .args([
            dir_arg.as_str(),
            "--max-file-bytes",
            "1024",
            "--format",
            "json",
            "--fail-on",
            "none",
        ])
        .output()
        .expect("run binary");
    let stdout = String::from_utf8_lossy(&relaxed.stdout);
    let stderr = String::from_utf8_lossy(&relaxed.stderr);
    assert!(
        relaxed.status.success(),
        "scan should skip the oversized file: {stderr}"
    );
    assert!(
        stdout.contains("small.rs") && stdout.contains("\"total\":1"),
        "small.rs should still be scanned: {stdout}"
    );
    assert!(
        stderr.contains("byte limit") && stderr.contains("big.rs"),
        "expected oversize warning: {stderr}"
    );

    let strict = bin()
        .args([
            dir_arg.as_str(),
            "--max-file-bytes",
            "1024",
            "--strict",
            "--fail-on",
            "none",
        ])
        .output()
        .expect("run binary");
    assert_eq!(
        strict.status.code(),
        Some(2),
        "--strict should fail on an oversized file"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn config_file_is_discovered() {
    let dir = temp_project("discover");
    std::fs::write(dir.join("code.rs"), "pub fn café() -> u32 { 1 }\n").expect("write code");
    std::fs::write(dir.join(".soroban-guard.toml"), "disabled = [\"SG105\"]\n")
        .expect("write config");

    let output = bin()
        .current_dir(&dir)
        .args(["code.rs", "--format", "json", "--fail-on", "none"])
        .output()
        .expect("run binary");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success());
    assert!(
        stdout.contains("\"total\":0"),
        "an auto-discovered config should disable SG105: {stdout}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn explicit_config_overrides_discovery() {
    let dir = temp_project("explicit");
    std::fs::write(dir.join("code.rs"), "pub fn café() -> u32 { 1 }\n").expect("write code");
    std::fs::write(dir.join(".soroban-guard.toml"), "disabled = [\"SG105\"]\n")
        .expect("write discovered config");
    std::fs::write(dir.join("other.toml"), "fail-on = \"none\"\n").expect("write explicit config");

    let output = bin()
        .current_dir(&dir)
        .args(["code.rs", "--config", "other.toml", "--format", "json"])
        .output()
        .expect("run binary");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("SG105"),
        "an explicit --config should take precedence over discovery: {stdout}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_flags_override_config_values() {
    let dir = temp_project("precedence");
    std::fs::write(dir.join("code.rs"), "pub fn café() -> u32 { todo!() }\n").expect("write code");
    std::fs::write(
        dir.join(".soroban-guard.toml"),
        "disabled = [\"SG105\"]\nfail-on = \"none\"\n",
    )
    .expect("write config");

    let output = bin()
        .current_dir(&dir)
        .args([
            "code.rs",
            "--disable",
            "SG007",
            "--fail-on",
            "high",
            "--format",
            "json",
        ])
        .output()
        .expect("run binary");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("SG105"),
        "CLI --disable should replace the file's disabled list: {stdout}"
    );
    assert!(
        !stdout.contains("SG007"),
        "CLI --disable SG007 should hide SG007: {stdout}"
    );
    assert!(
        output.status.success(),
        "no high finding, so CLI --fail-on high should pass"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_fail_on_overrides_config() {
    let dir = temp_project("failon");
    std::fs::write(dir.join("code.rs"), "pub fn café() -> u32 { 1 }\n").expect("write code");
    std::fs::write(dir.join(".soroban-guard.toml"), "fail-on = \"none\"\n").expect("write config");

    let from_config = bin()
        .current_dir(&dir)
        .arg("code.rs")
        .output()
        .expect("run binary");
    assert!(
        from_config.status.success(),
        "config fail-on none should not fail the run"
    );

    let from_cli = bin()
        .current_dir(&dir)
        .args(["code.rs", "--fail-on", "medium"])
        .output()
        .expect("run binary");
    assert_eq!(
        from_cli.status.code(),
        Some(1),
        "CLI --fail-on medium should override the config's fail-on none (SG105 is medium)"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn malformed_config_exits_two_with_location() {
    let dir = temp_project("malformed");
    std::fs::write(dir.join("code.rs"), "pub fn f() {}\n").expect("write code");
    std::fs::write(dir.join(".soroban-guard.toml"), "fail-on = \"banana\"\n")
        .expect("write config");

    let output = bin()
        .current_dir(&dir)
        .arg("code.rs")
        .output()
        .expect("run binary");
    assert_eq!(
        output.status.code(),
        Some(2),
        "a malformed config should exit with code 2"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(".soroban-guard.toml"),
        "error should name the config file: {stderr}"
    );
    assert!(
        stderr.contains(":1:"),
        "error should name the offending line: {stderr}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn severity_filters_displayed_findings() {
    let output = bin()
        .args([
            vulnerable_fixture().as_str(),
            "--severity",
            "high",
            "--format",
            "json",
            "--fail-on",
            "none",
        ])
        .output()
        .expect("run binary");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("\"severity\":\"HIGH\""),
        "expected high findings: {stdout}"
    );
    assert!(
        !stdout.contains("\"severity\":\"MEDIUM\""),
        "medium findings should be filtered out: {stdout}"
    );
    assert!(
        !stdout.contains("\"severity\":\"LOW\""),
        "low findings should be filtered out: {stdout}"
    );
    assert!(
        stdout.contains("\"medium\":0") && stdout.contains("\"low\":0"),
        "summary should reflect filtered findings: {stdout}"
    );
}

#[test]
fn severity_does_not_change_exit_code() {
    let dir = std::env::temp_dir().join(format!("sg-severity-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    std::fs::write(
        dir.join("medium.rs"),
        "pub fn f(x: Option<u32>) -> u32 { x.unwrap() }\n",
    )
    .expect("write medium.rs");
    let dir_arg = dir.to_string_lossy().to_string();

    let output = bin()
        .args([
            dir_arg.as_str(),
            "--severity",
            "high",
            "--format",
            "json",
            "--fail-on",
            "medium",
        ])
        .output()
        .expect("run binary");
    assert_eq!(
        output.status.code(),
        Some(1),
        "--fail-on should still consider hidden findings"
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("\"total\":0"),
        "the medium finding should be hidden from the report: {stdout}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn stdin_scans_soroban_source_and_enriches_json() {
    use std::io::Write;
    use std::process::Stdio;

    let mut child = bin()
        .args(["--stdin", "--format", "json", "--fail-on", "none"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn soroban-guard with --stdin");

    {
        let stdin = child.stdin.as_mut().expect("open stdin");
        stdin
            .write_all(b"pub fn transfer(env: Env, amount: i128) {\n    unsafe { }\n}\n")
            .expect("write stdin");
    }

    let output = child.wait_with_output().expect("wait for soroban-guard");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("\"version\":\""), "missing version: {stdout}");
    assert!(
        stdout.contains("\"path\":\"<stdin>\""),
        "expected <stdin> path: {stdout}"
    );
    assert!(
        stdout.contains("\"end_column\":"),
        "expected end_column in JSON finding: {stdout}"
    );
    assert!(
        stdout.contains("\"snippet\":\"unsafe { }\""),
        "expected source snippet in JSON finding: {stdout}"
    );
}

#[test]
fn output_flag_writes_report_to_file() {
    let dir = temp_project("output-flag");
    let out_file = dir.join("report.json");
    let out_str = out_file.to_string_lossy().to_string();

    let output = bin()
        .args([
            vulnerable_fixture().as_str(),
            "--format",
            "json",
            "--output",
            out_str.as_str(),
            "--fail-on",
            "none",
        ])
        .output()
        .expect("run binary");

    assert!(output.status.success());
    assert!(
        output.stdout.is_empty(),
        "stdout should be empty when --output is given"
    );
    let report = std::fs::read_to_string(&out_file).expect("read output report");
    assert!(report.contains("\"version\":\""));
    assert!(report.contains("\"findings\":["));
    assert!(report.contains("\"end_column\":"));
    assert!(report.contains("\"snippet\":"));

    let _ = std::fs::remove_dir_all(&dir);
}
