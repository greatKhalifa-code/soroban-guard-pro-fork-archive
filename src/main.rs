#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use soroban_guard::{
    config as guard_config, report, rules, scan_source, Config, Finding, Severity,
};

const DEFAULT_MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;

struct Options {
    paths: Vec<String>,
    use_stdin: bool,
    output_path: Option<String>,
    format: String,
    fail_on: Option<Severity>,
    fail_on_provided: bool,
    severity: Severity,
    disable: Vec<String>,
    exclude: Vec<String>,
    config: Option<String>,
    baseline: Option<String>,
    write_baseline: Option<String>,
    list_rules: bool,
    strict: bool,
    max_file_bytes: u64,
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(args) {
        Ok(code) => code,
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::from(2)
        }
    }
}

fn run(args: Vec<String>) -> Result<ExitCode, String> {
    let mut options = Options {
        paths: Vec::new(),
        use_stdin: false,
        output_path: None,
        format: "text".to_string(),
        fail_on: Some(Severity::High),
        fail_on_provided: false,
        severity: Severity::Low,
        disable: Vec::new(),
        exclude: Vec::new(),
        config: None,
        baseline: None,
        write_baseline: None,
        list_rules: false,
        strict: false,
        max_file_bytes: DEFAULT_MAX_FILE_BYTES,
    };

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "-h" | "--help" => {
                print_help();
                return Ok(ExitCode::SUCCESS);
            }
            "-V" | "--version" => {
                println!("soroban-guard {}", env!("CARGO_PKG_VERSION"));
                return Ok(ExitCode::SUCCESS);
            }
            "scan" => {}
            "--stdin" => options.use_stdin = true,
            "--output" => {
                i += 1;
                let value = args.get(i).ok_or("--output requires a value")?;
                options.output_path = Some(value.clone());
            }
            "--list-rules" => options.list_rules = true,
            "--format" => {
                i += 1;
                let value = args.get(i).ok_or("--format requires a value")?;
                if value != "text" && value != "json" && value != "sarif" {
                    return Err(format!(
                        "unknown format `{value}` (expected text, json, or sarif)"
                    ));
                }
                options.format = value.clone();
            }
            "--fail-on" => {
                i += 1;
                let value = args.get(i).ok_or("--fail-on requires a value")?;
                options.fail_on_provided = true;
                if value.eq_ignore_ascii_case("none") {
                    options.fail_on = None;
                } else {
                    options.fail_on = Some(
                        Severity::parse(value)
                            .ok_or_else(|| format!("invalid severity `{value}`"))?,
                    );
                }
            }
            "--severity" => {
                i += 1;
                let value = args.get(i).ok_or("--severity requires a value")?;
                options.severity =
                    Severity::parse(value).ok_or_else(|| format!("invalid severity `{value}`"))?;
            }
            "--disable" => {
                i += 1;
                let value = args.get(i).ok_or("--disable requires a value")?;
                for part in value.split(',') {
                    let trimmed = part.trim();
                    if !trimmed.is_empty() {
                        options.disable.push(trimmed.to_string());
                    }
                }
            }
            "--exclude" => {
                i += 1;
                let value = args.get(i).ok_or("--exclude requires a value")?;
                options.exclude.push(value.clone());
            }
            "--config" => {
                i += 1;
                let value = args.get(i).ok_or("--config requires a value")?;
                options.config = Some(value.clone());
            }
            "--baseline" => {
                i += 1;
                let value = args.get(i).ok_or("--baseline requires a value")?;
                options.baseline = Some(value.clone());
            }
            "--write-baseline" => {
                i += 1;
                let value = args.get(i).ok_or("--write-baseline requires a value")?;
                options.write_baseline = Some(value.clone());
            }
            "--strict" | "--fail-on-read-error" => options.strict = true,
            "--max-file-bytes" => {
                i += 1;
                let value = args.get(i).ok_or("--max-file-bytes requires a value")?;
                let bytes = value
                    .parse::<u64>()
                    .map_err(|_| format!("invalid byte count `{value}`"))?;
                if bytes == 0 {
                    return Err("--max-file-bytes must be greater than zero".to_string());
                }
                options.max_file_bytes = bytes;
            }
            other if other.starts_with("--") => {
                return Err(format!("unknown option `{other}` (try --help)"));
            }
            other => options.paths.push(other.to_string()),
        }
        i += 1;
    }

    if options.list_rules {
        print_rules();
        return Ok(ExitCode::SUCCESS);
    }

    if options.paths.is_empty() && !options.use_stdin {
        print_help();
        return Err("no input paths provided".to_string());
    }

    let config_path = match &options.config {
        Some(path) => Some(path.clone()),
        None => {
            let default = Path::new(".soroban-guard.toml");
            if default.is_file() {
                Some(default.to_string_lossy().to_string())
            } else {
                None
            }
        }
    };

    let file_config = match &config_path {
        Some(path) => {
            let text = std::fs::read_to_string(path)
                .map_err(|error| format!("failed to read config {path}: {error}"))?;
            guard_config::parse(&text)
                .map_err(|error| format!("{path}:{}: {}", error.line, error.message))?
        }
        None => guard_config::FileConfig::default(),
    };

    // Merge order: built-in defaults < config file < explicit CLI flags.
    let fail_on = if options.fail_on_provided {
        options.fail_on
    } else {
        match file_config.fail_on {
            Some(guard_config::FailOn::None) => None,
            Some(guard_config::FailOn::Level(level)) => Some(level),
            None => Some(Severity::High),
        }
    };

    let exclude = if options.exclude.is_empty() {
        file_config.exclude.unwrap_or_default()
    } else {
        options.exclude.clone()
    };

    let disabled = if options.disable.is_empty() {
        file_config.disabled.unwrap_or_default()
    } else {
        options.disable.clone()
    };

    let config = Config { disabled };

    let mut files: Vec<PathBuf> = Vec::new();
    for path in &options.paths {
        collect_files(Path::new(path), &exclude, &mut files, options.strict)?;
    }
    if files.is_empty() && !options.use_stdin {
        eprintln!("warning: no .rs files found in the provided paths");
    }

    let mut findings = Vec::new();
    if options.use_stdin {
        let mut bytes = Vec::new();
        std::io::stdin()
            .read_to_end(&mut bytes)
            .map_err(|error| format!("failed to read from stdin: {error}"))?;
        if bytes.len() as u64 > options.max_file_bytes {
            let message = format!(
                "skipping <stdin>: {} bytes exceeds the {} byte limit (raise --max-file-bytes to scan it)",
                bytes.len(),
                options.max_file_bytes
            );
            if options.strict {
                return Err(message);
            }
            eprintln!("warning: {message}");
        } else {
            match String::from_utf8(bytes) {
                Ok(source) => {
                    findings.append(&mut scan_source("<stdin>", &source, &config));
                }
                Err(error) => {
                    let message = format!("failed to read <stdin> as UTF-8: {error}");
                    if options.strict {
                        return Err(message);
                    }
                    eprintln!("warning: skipping <stdin>: {message}");
                }
            }
        }
    }
    for file in &files {
        let metadata = match std::fs::metadata(file) {
            Ok(metadata) => metadata,
            Err(error) if options.strict => {
                return Err(format!("failed to inspect {}: {error}", file.display()));
            }
            Err(error) => {
                eprintln!("warning: skipping {}: {error}", file.display());
                continue;
            }
        };
        if metadata.len() > options.max_file_bytes {
            let message = format!(
                "skipping {}: {} bytes exceeds the {} byte limit (raise --max-file-bytes to scan it)",
                file.display(),
                metadata.len(),
                options.max_file_bytes
            );
            if options.strict {
                return Err(message);
            }
            eprintln!("warning: {message}");
            continue;
        }
        let source = match std::fs::read_to_string(file) {
            Ok(source) => source,
            Err(error) if options.strict => {
                return Err(format!("failed to read {}: {error}", file.display()));
            }
            Err(error) => {
                eprintln!("warning: skipping {}: {error}", file.display());
                continue;
            }
        };
        let display = file.to_string_lossy().to_string();
        findings.append(&mut scan_source(&display, &source, &config));
    }

    findings.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then(a.line.cmp(&b.line))
            .then(a.column.cmp(&b.column))
    });

    if let Some(path) = &options.write_baseline {
        write_baseline_file(path, &findings)?;
    }

    if let Some(path) = &options.baseline {
        let known = load_baseline(path)?;
        findings.retain(|finding| !known.contains(&baseline_key(finding)));
    }

    let displayed: Vec<Finding> = findings
        .iter()
        .filter(|finding| finding.severity >= options.severity)
        .cloned()
        .collect();

    let output = match options.format.as_str() {
        "json" => report::render_json(&displayed),
        "sarif" => report::render_sarif(&displayed),
        _ => report::render_text(&displayed),
    };
    if let Some(out_path) = &options.output_path {
        std::fs::write(out_path, &output)
            .map_err(|error| format!("failed to write output {out_path}: {error}"))?;
    } else {
        print!("{output}");
        let _ = std::io::stdout().flush();
    }

    let failed = if options.write_baseline.is_some() {
        false
    } else {
        fail_on
            .map(|threshold| findings.iter().any(|finding| finding.severity >= threshold))
            .unwrap_or(false)
    };

    Ok(if failed {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

fn print_rules() {
    println!("ID     SEVERITY TITLE");
    for meta in rules::catalog() {
        println!("{:<6} {:<7} {}", meta.id, meta.severity, meta.title);
    }
}

fn normalize(path: &str) -> String {
    path.replace('\\', "/").trim_end_matches('/').to_string()
}

fn baseline_key(finding: &Finding) -> String {
    format!(
        "{}\t{}\t{}",
        finding.rule_id,
        normalize(&finding.path),
        finding.line
    )
}

fn load_baseline(path: &str) -> Result<HashSet<String>, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|error| format!("failed to read baseline {path}: {error}"))?;
    Ok(text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(normalize)
        .collect())
}

fn write_baseline_file(path: &str, findings: &[Finding]) -> Result<(), String> {
    let mut tokens: Vec<String> = findings.iter().map(baseline_key).collect();
    tokens.sort();
    tokens.dedup();
    let mut content = String::from("# soroban-guard baseline v1\n");
    for token in &tokens {
        content.push_str(token);
        content.push('\n');
    }
    std::fs::write(path, content)
        .map_err(|error| format!("failed to write baseline {path}: {error}"))?;
    eprintln!(
        "wrote {} baseline entr{} to {path}",
        tokens.len(),
        if tokens.len() == 1 { "y" } else { "ies" }
    );
    Ok(())
}

fn is_excluded(path: &Path, excludes: &[String]) -> bool {
    if excludes.is_empty() {
        return false;
    }
    let current = normalize(&path.to_string_lossy());
    excludes.iter().any(|exclude| {
        let exclude = normalize(exclude);
        !exclude.is_empty() && current.contains(&exclude)
    })
}

/// Walk `path` iteratively, skipping symlinks and already-visited directories.
///
/// Symlinks are not followed: this prevents directory cycles (infinite loops)
/// and stops a scan from reaching outside the tree the user asked for. An
/// explicit stack avoids call-stack exhaustion on deeply nested trees.
fn collect_files(
    path: &Path,
    excludes: &[String],
    out: &mut Vec<PathBuf>,
    strict: bool,
) -> Result<(), String> {
    let mut stack: Vec<PathBuf> = vec![path.to_path_buf()];
    let mut visited: HashSet<PathBuf> = HashSet::new();

    while let Some(current) = stack.pop() {
        if is_excluded(&current, excludes) {
            continue;
        }

        let metadata = match std::fs::symlink_metadata(&current) {
            Ok(metadata) => metadata,
            Err(error) => {
                let message = format!("failed to inspect {}: {error}", current.display());
                if strict {
                    return Err(message);
                }
                eprintln!("warning: {message}");
                continue;
            }
        };

        let file_type = metadata.file_type();
        if file_type.is_symlink() {
            eprintln!("warning: skipping symlink {}", current.display());
        } else if file_type.is_dir() {
            let canonical = std::fs::canonicalize(&current).unwrap_or_else(|_| current.clone());
            if !visited.insert(canonical) {
                continue;
            }
            let entries = match std::fs::read_dir(&current) {
                Ok(entries) => entries,
                Err(error) => {
                    let message =
                        format!("failed to read directory {}: {error}", current.display());
                    if strict {
                        return Err(message);
                    }
                    eprintln!("warning: {message}");
                    continue;
                }
            };
            let mut children: Vec<PathBuf> = entries
                .filter_map(|entry| entry.ok())
                .map(|entry| entry.path())
                .collect();
            children.sort();
            for child in children.into_iter().rev() {
                stack.push(child);
            }
        } else if current.extension().and_then(|ext| ext.to_str()) == Some("rs") {
            out.push(current);
        }
    }
    Ok(())
}

fn print_help() {
    println!(
        "soroban-guard {version} - static security linter for Soroban contracts

USAGE:
    soroban-guard [scan] <PATH>... [OPTIONS]
    soroban-guard [scan] --stdin [OPTIONS]
    soroban-guard --list-rules

ARGS:
    <PATH>...              Files or directories to scan (directories are searched recursively)

OPTIONS:
    --stdin                Read Soroban contract Rust source from standard input
    --output <file>        Write the rendered report to <file> instead of stdout
    --format <fmt>         Output format: text, json, or sarif (default: text)
    --fail-on <level>      Exit non-zero when a finding at or above this level is present.
                           Levels: low, medium, high, none (default: high)
    --severity <level>     Only display findings at or above this level. Does not change
                           the exit code, which is still driven by --fail-on.
                           Levels: low, medium, high (default: low)
    --disable <IDs>        Comma-separated rule identifiers to skip, e.g. SG001,SG005
    --exclude <path>       Skip any path containing this substring (repeatable)
    --config <file>        Load settings from a TOML file
                           (default: ./.soroban-guard.toml when present)
    --baseline <file>      Suppress findings listed in a baseline file
    --write-baseline <file> Write the current findings to a baseline file and exit 0
    --max-file-bytes <n>   Skip files larger than n bytes (default: 2097152 = 2 MiB)
    --strict               Fail (exit 2) on unreadable, oversized, or non-UTF-8 files
    --list-rules           Print all rules with their default severity and exit
    -h, --help             Print this help
    -V, --version          Print the version

EXAMPLES:
    soroban-guard contracts/
    soroban-guard contracts/lib.rs --format json --fail-on medium
    soroban-guard contracts/ --exclude target --exclude tests
    soroban-guard contracts/ --write-baseline .soroban-guard-baseline.txt
    soroban-guard contracts/ --baseline .soroban-guard-baseline.txt
    soroban-guard contracts/ --config examples/soroban-guard.toml
    soroban-guard contracts/ --format sarif > results.sarif",
        version = env!("CARGO_PKG_VERSION")
    );
}
