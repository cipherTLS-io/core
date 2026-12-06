//! M6.2 — Host binary probe, PEM/private-key pre-check, bounded shell-free bridge, and plan validation.

use std::env;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use ciphertls_schema::sha256::{sha256_file, sha256_hex};
use ciphertls_schema::{
    compute_plan_sha256, CompanionPlan, CompanionResult, ExecutionInfo, ExpiryObservation,
    HostProbe, Limits, Provenance, ReferenceStatus, SCHEMA_COMPANION_PLAN, SCHEMA_COMPANION_RESULT,
    SCHEMA_HOST_PROBE,
};

use crate::reference::ReferenceStore;

pub const TASK_CERTIFICATE_EXPIRY: &str = "certificate.expiry";

/// Collect names (NEVER values) of any `OPENSSL_*` environment overrides in the current process.
pub fn collect_openssl_env_override_names() -> Vec<String> {
    let mut names: Vec<String> = env::vars_os()
        .filter_map(|(k, _)| {
            let s = k.to_string_lossy();
            if s.starts_with("OPENSSL_") {
                Some(s.into_owned())
            } else {
                None
            }
        })
        .collect();
    names.sort();
    names.dedup();
    names
}

pub(crate) struct BoundedOutput {
    pub(crate) exit_code: i32,
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: Vec<u8>,
    pub(crate) timed_out: bool,
    pub(crate) stdout_truncated: bool,
    pub(crate) stderr_truncated: bool,
}

fn read_bounded<R: Read>(mut reader: R, limit: usize) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let mut buf = [0u8; 2048];
    let mut truncated = false;
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if out.len() < limit {
                    let take = (limit - out.len()).min(n);
                    out.extend_from_slice(&buf[..take]);
                    if take < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
            Err(_) => break,
        }
    }
    (out, truncated)
}

/// Spawn a binary directly with argv (no shell), scrubbed environment, bounded output, and timeout.
pub(crate) fn run_bounded_argv(
    binary: &Path,
    args: &[&str],
    limits: &Limits,
) -> Result<BoundedOutput, String> {
    let mut cmd = Command::new(binary);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_clear();

    // Pass only minimal deterministic environment (never OPENSSL_CONF / OPENSSL_MODULES / OPENSSL_ENGINES).
    if let Ok(path) = env::var("PATH") {
        cmd.env("PATH", path);
    }
    if let Ok(home) = env::var("HOME") {
        cmd.env("HOME", home);
    }
    cmd.env("LC_ALL", "C");

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("spawn {}: {e}", binary.display()))?;

    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| "failed to capture stdout".to_string())?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| "failed to capture stderr".to_string())?;

    let max_out = limits.max_stdout_bytes as usize;
    let max_err = limits.max_stderr_bytes as usize;

    let out_handle = thread::spawn(move || read_bounded(stdout_pipe, max_out));
    let err_handle = thread::spawn(move || read_bounded(stderr_pipe, max_err));

    let deadline = Instant::now() + Duration::from_millis(limits.exec_timeout_ms);
    let mut timed_out = false;
    let exit_code = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.code().unwrap_or(-1),
            Ok(None) => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break -1;
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("wait on {}: {e}", binary.display()));
            }
        }
    };

    let (stdout, stdout_truncated) = out_handle.join().unwrap_or_else(|_| (Vec::new(), false));
    let (stderr, stderr_truncated) = err_handle.join().unwrap_or_else(|_| (Vec::new(), false));

    Ok(BoundedOutput {
        exit_code,
        stdout,
        stderr,
        timed_out,
        stdout_truncated,
        stderr_truncated,
    })
}

/// Parse the first line of `openssl version -a` into `(implementation, version)`.
pub fn parse_openssl_version_line(first_line: &str) -> (String, String) {
    let trimmed = first_line.trim();
    let mut parts = trimmed.split_whitespace();
    let Some(impl_tok) = parts.next() else {
        return ("unknown".to_string(), "unknown".to_string());
    };
    let Some(ver_tok) = parts.next() else {
        return ("unknown".to_string(), "unknown".to_string());
    };
    if (impl_tok == "OpenSSL" || impl_tok == "LibreSSL") && is_semver_like(ver_tok) {
        (impl_tok.to_string(), ver_tok.to_string())
    } else {
        ("unknown".to_string(), "unknown".to_string())
    }
}

fn is_semver_like(tok: &str) -> bool {
    let parts: Vec<&str> = tok.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

/// Probe an explicitly selected OpenSSL executable and check it against `store`.
pub fn probe_binary(binary_path: &Path, store: &ReferenceStore, limits: &Limits) -> HostProbe {
    let env_overrides = collect_openssl_env_override_names();
    let display_path = binary_path.to_string_lossy().into_owned();

    let resolved = match fs::canonicalize(binary_path) {
        Ok(p) => p,
        Err(e) => {
            return HostProbe {
                schema: SCHEMA_HOST_PROBE.to_string(),
                binary_path: display_path,
                binary_sha256: String::new(),
                implementation: "unknown".to_string(),
                version: "unknown".to_string(),
                raw_first_line: String::new(),
                supported: false,
                env_overrides,
                error: format!("binary not accessible: {e}"),
            };
        }
    };

    let meta = match fs::metadata(&resolved) {
        Ok(m) if m.is_file() => m,
        Ok(_) => {
            return HostProbe {
                schema: SCHEMA_HOST_PROBE.to_string(),
                binary_path: display_path,
                binary_sha256: String::new(),
                implementation: "unknown".to_string(),
                version: "unknown".to_string(),
                raw_first_line: String::new(),
                supported: false,
                env_overrides,
                error: "selected binary path is not a regular file".to_string(),
            };
        }
        Err(e) => {
            return HostProbe {
                schema: SCHEMA_HOST_PROBE.to_string(),
                binary_path: display_path,
                binary_sha256: String::new(),
                implementation: "unknown".to_string(),
                version: "unknown".to_string(),
                raw_first_line: String::new(),
                supported: false,
                env_overrides,
                error: format!("stat binary failed: {e}"),
            };
        }
    };
    let _ = meta;

    let binary_sha256 = match sha256_file(&resolved) {
        Ok(h) => h,
        Err(e) => {
            return HostProbe {
                schema: SCHEMA_HOST_PROBE.to_string(),
                binary_path: display_path,
                binary_sha256: String::new(),
                implementation: "unknown".to_string(),
                version: "unknown".to_string(),
                raw_first_line: String::new(),
                supported: false,
                env_overrides,
                error: format!("hash binary failed: {e}"),
            };
        }
    };

    let out = match run_bounded_argv(&resolved, &["version", "-a"], limits) {
        Ok(o) => o,
        Err(e) => {
            return HostProbe {
                schema: SCHEMA_HOST_PROBE.to_string(),
                binary_path: display_path,
                binary_sha256,
                implementation: "unknown".to_string(),
                version: "unknown".to_string(),
                raw_first_line: String::new(),
                supported: false,
                env_overrides,
                error: e,
            };
        }
    };

    if out.timed_out {
        return HostProbe {
            schema: SCHEMA_HOST_PROBE.to_string(),
            binary_path: display_path,
            binary_sha256,
            implementation: "unknown".to_string(),
            version: "unknown".to_string(),
            raw_first_line: String::new(),
            supported: false,
            env_overrides,
            error: "binary probe timed out".to_string(),
        };
    }

    let text = String::from_utf8_lossy(&out.stdout);
    let first_line = text.lines().next().unwrap_or("").trim().to_string();
    let (implementation, version) = parse_openssl_version_line(&first_line);

    let supported = out.exit_code == 0 && store.supports(&implementation, &version);
    let error = if out.exit_code != 0 {
        format!("version probe exited with code {}", out.exit_code)
    } else if !supported {
        format!(
            "unsupported implementation/version: {} {} (fail-closed)",
            implementation, version
        )
    } else {
        String::new()
    };

    HostProbe {
        schema: SCHEMA_HOST_PROBE.to_string(),
        binary_path: display_path,
        binary_sha256,
        implementation,
        version,
        raw_first_line: first_line,
        supported,
        env_overrides,
        error,
    }
}

#[derive(Debug, Clone)]
pub(crate) struct InputCheck {
    pub(crate) sha256: String,
}

#[derive(Debug, Clone)]
pub(crate) struct InputError {
    pub(crate) kind: &'static str,
    pub(crate) diagnostic: String,
}

pub(crate) fn precheck_cert_input(
    cert_path: &Path,
    limits: &Limits,
) -> Result<InputCheck, InputError> {
    let meta = fs::metadata(cert_path).map_err(|e| {
        let kind = if e.kind() == std::io::ErrorKind::NotFound {
            "missing_input"
        } else {
            "invalid_input"
        };
        InputError {
            kind,
            diagnostic: format!("certificate input unavailable: {}", e.kind()),
        }
    })?;

    if !meta.is_file() {
        return Err(InputError {
            kind: "invalid_input",
            diagnostic: "certificate input must be a regular local file".to_string(),
        });
    }

    if meta.len() > limits.max_input_bytes {
        return Err(InputError {
            kind: "input_too_large",
            diagnostic: format!(
                "input exceeds max_input_bytes ({} > {})",
                meta.len(),
                limits.max_input_bytes
            ),
        });
    }

    let bytes = fs::read(cert_path).map_err(|e| InputError {
        kind: "invalid_input",
        diagnostic: format!("failed to read input file: {}", e.kind()),
    })?;

    if bytes.len() as u64 > limits.max_input_bytes {
        return Err(InputError {
            kind: "input_too_large",
            diagnostic: format!(
                "input exceeds max_input_bytes ({} > {})",
                bytes.len(),
                limits.max_input_bytes
            ),
        });
    }

    // Pre-check PEM headers BEFORE spawning OpenSSL: reject private keys without echoing bytes.
    let text = String::from_utf8_lossy(&bytes);
    if contains_private_key_marker(&text) {
        return Err(InputError {
            kind: "private_key_rejected",
            diagnostic:
                "private key PEM material rejected before execution; certificate PEM required"
                    .to_string(),
        });
    }

    if !text.contains("-----BEGIN CERTIFICATE-----") {
        return Err(InputError {
            kind: "invalid_input",
            diagnostic: "input does not contain a PEM CERTIFICATE header".to_string(),
        });
    }

    Ok(InputCheck {
        sha256: sha256_hex(&bytes),
    })
}

fn contains_private_key_marker(text: &str) -> bool {
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("-----BEGIN ") && trimmed.contains("PRIVATE KEY-----") {
            return true;
        }
    }
    false
}

/// Parse OpenSSL `notAfter=<Mon> <d|dd> <HH:MM:SS> <YYYY> <GMT|UTC>` into `(raw, RFC3339 UTC)`.
///
/// Explicitly handles OpenSSL's leading-space single-digit day (e.g. `Jan  1 00:00:00 2021 GMT`).
pub fn parse_not_after_stdout(stdout: &str) -> Result<(String, String), String> {
    let trimmed = stdout.trim();
    let Some(raw_val) = trimmed.strip_prefix("notAfter=") else {
        return Err(
            "unrecognized openssl x509 -enddate output (missing notAfter= prefix)".to_string(),
        );
    };
    let raw_val = raw_val.trim();
    let tokens: Vec<&str> = raw_val.split_whitespace().collect();
    if tokens.len() != 5 {
        return Err("unrecognized notAfter timestamp field count".to_string());
    }
    let month = match tokens[0] {
        "Jan" => 1u32,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return Err("unrecognized month in notAfter timestamp".to_string()),
    };
    let day: u32 = tokens[1]
        .parse()
        .map_err(|_| "invalid day in notAfter timestamp".to_string())?;
    let time_parts: Vec<&str> = tokens[2].split(':').collect();
    if time_parts.len() != 3 {
        return Err("invalid HH:MM:SS in notAfter timestamp".to_string());
    }
    let hour: u32 = time_parts[0]
        .parse()
        .map_err(|_| "invalid hour in notAfter timestamp".to_string())?;
    let minute: u32 = time_parts[1]
        .parse()
        .map_err(|_| "invalid minute in notAfter timestamp".to_string())?;
    let second: u32 = time_parts[2]
        .parse()
        .map_err(|_| "invalid second in notAfter timestamp".to_string())?;
    let year: u32 = tokens[3]
        .parse()
        .map_err(|_| "invalid year in notAfter timestamp".to_string())?;
    let tz = tokens[4];
    if tz != "GMT" && tz != "UTC" {
        return Err(format!("unsupported timezone '{tz}' in notAfter timestamp"));
    }

    let max_day = days_in_month(year, month);
    if !(1950..=9999).contains(&year)
        || day < 1
        || day > max_day
        || hour > 23
        || minute > 59
        || second > 59
    {
        return Err("out-of-range calendar field in notAfter timestamp".to_string());
    }

    let iso = format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z");
    Ok((raw_val.to_string(), iso))
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Sanitize OpenSSL stderr so no PEM base64 lines or private-key bytes can ever appear in diagnostics.
pub(crate) fn sanitize_stderr(stderr_bytes: &[u8]) -> String {
    let raw = String::from_utf8_lossy(stderr_bytes);
    let mut kept = Vec::new();
    for line in raw.lines().take(6) {
        let t = line.trim();
        if t.is_empty()
            || t.contains("PRIVATE KEY")
            || t.contains("BEGIN CERTIFICATE")
            || (t.len() >= 40
                && t.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')))
        {
            continue;
        }
        kept.push(t);
    }
    let joined = kept.join(" | ");
    if joined.len() > 240 {
        format!("{}...", &joined[..240])
    } else {
        joined
    }
}

/// Prepare a deterministic execution plan for `certificate.expiry` without running OpenSSL x509.
pub fn plan_expiry(
    binary_path: &Path,
    cert_path: &Path,
    store: &ReferenceStore,
    limits: &Limits,
) -> (CompanionPlan, Option<&'static str>) {
    let probe = probe_binary(binary_path, store, limits);
    let cert_str = cert_path.to_string_lossy().into_owned();
    let argv = vec![
        probe.binary_path.clone(),
        "x509".to_string(),
        "-in".to_string(),
        cert_str.clone(),
        "-noout".to_string(),
        "-enddate".to_string(),
    ];

    let mut prov = Provenance {
        task_id: TASK_CERTIFICATE_EXPIRY.to_string(),
        binary_path: probe.binary_path.clone(),
        binary_sha256: probe.binary_sha256.clone(),
        implementation: probe.implementation.clone(),
        version: probe.version.clone(),
        argv,
        input_path: cert_str,
        input_sha256: String::new(),
        plan_sha256: String::new(),
        env_overrides: probe.env_overrides.clone(),
    };

    if !probe.supported {
        return (
            CompanionPlan {
                schema: SCHEMA_COMPANION_PLAN.to_string(),
                task_id: TASK_CERTIFICATE_EXPIRY.to_string(),
                plan_sha256: String::new(),
                provenance: prov,
                reference_status: ReferenceStatus {
                    supported: false,
                    offline: true,
                    ..ReferenceStatus::default()
                },
                limits: limits.clone(),
                error: probe.error,
            },
            Some("unsupported_build"),
        );
    }

    let lookup = store.resolve_reference(&probe.implementation, &probe.version, "x509", "-enddate");
    if !lookup.supported {
        return (
            CompanionPlan {
                schema: SCHEMA_COMPANION_PLAN.to_string(),
                task_id: TASK_CERTIFICATE_EXPIRY.to_string(),
                plan_sha256: String::new(),
                provenance: prov,
                reference_status: lookup.reference_status,
                limits: limits.clone(),
                error: lookup.error,
            },
            Some("reference_missing"),
        );
    }

    match precheck_cert_input(cert_path, limits) {
        Err(err) => (
            CompanionPlan {
                schema: SCHEMA_COMPANION_PLAN.to_string(),
                task_id: TASK_CERTIFICATE_EXPIRY.to_string(),
                plan_sha256: String::new(),
                provenance: prov,
                reference_status: lookup.reference_status,
                limits: limits.clone(),
                error: err.diagnostic,
            },
            Some(err.kind),
        ),
        Ok(input) => {
            prov.input_sha256 = input.sha256;
            let plan_sha256 = compute_plan_sha256(&prov, &lookup.reference_status, limits);
            prov.plan_sha256 = plan_sha256.clone();
            (
                CompanionPlan {
                    schema: SCHEMA_COMPANION_PLAN.to_string(),
                    task_id: TASK_CERTIFICATE_EXPIRY.to_string(),
                    plan_sha256,
                    provenance: prov,
                    reference_status: lookup.reference_status,
                    limits: limits.clone(),
                    error: String::new(),
                },
                None,
            )
        }
    }
}

/// Execute `certificate.expiry` through the bounded shell-free bridge and return `companion-result/v1`.
///
/// If `expected_plan_sha256` is provided and does not match the freshly computed plan hash (because
/// the certificate file, OpenSSL binary, or reference snapshot changed), refuses execution with
/// `execution.status = "not_run"` and `execution.error_kind = "stale_plan"`.
pub fn run_expiry(
    binary_path: &Path,
    cert_path: &Path,
    store: &ReferenceStore,
    limits: &Limits,
    expected_plan_sha256: Option<&str>,
) -> CompanionResult {
    let (plan, err_kind) = plan_expiry(binary_path, cert_path, store, limits);

    if let Some(kind) = err_kind {
        let status = if kind == "unsupported_build" || kind == "reference_missing" {
            "not_run"
        } else {
            "error"
        };
        return CompanionResult {
            schema: SCHEMA_COMPANION_RESULT.to_string(),
            execution: ExecutionInfo {
                status: status.to_string(),
                exit_code: -1,
                error_kind: kind.to_string(),
                diagnostic: plan.error,
            },
            observation: None,
            assertion: "none".to_string(),
            provenance: plan.provenance,
            reference_status: plan.reference_status,
        };
    }

    if let Some(expected) = expected_plan_sha256 {
        if expected != plan.plan_sha256 {
            return CompanionResult {
                schema: SCHEMA_COMPANION_RESULT.to_string(),
                execution: ExecutionInfo {
                    status: "not_run".to_string(),
                    exit_code: -1,
                    error_kind: "stale_plan".to_string(),
                    diagnostic: format!(
                        "plan invalidated: expected {}, current {}",
                        expected, plan.plan_sha256
                    ),
                },
                observation: None,
                assertion: "none".to_string(),
                provenance: plan.provenance,
                reference_status: plan.reference_status,
            };
        }
    }

    let resolved_bin = PathBuf::from(&plan.provenance.binary_path);
    let cert_arg = cert_path.to_string_lossy().into_owned();
    let out = match run_bounded_argv(
        &resolved_bin,
        &["x509", "-in", &cert_arg, "-noout", "-enddate"],
        limits,
    ) {
        Ok(o) => o,
        Err(e) => {
            return CompanionResult {
                schema: SCHEMA_COMPANION_RESULT.to_string(),
                execution: ExecutionInfo {
                    status: "error".to_string(),
                    exit_code: -1,
                    error_kind: "exec_failed".to_string(),
                    diagnostic: e,
                },
                observation: None,
                assertion: "none".to_string(),
                provenance: plan.provenance,
                reference_status: plan.reference_status,
            };
        }
    };

    if out.timed_out {
        return CompanionResult {
            schema: SCHEMA_COMPANION_RESULT.to_string(),
            execution: ExecutionInfo {
                status: "error".to_string(),
                exit_code: -1,
                error_kind: "exec_timeout".to_string(),
                diagnostic: format!(
                    "openssl execution timed out after {}ms",
                    limits.exec_timeout_ms
                ),
            },
            observation: None,
            assertion: "none".to_string(),
            provenance: plan.provenance,
            reference_status: plan.reference_status,
        };
    }

    if out.stdout_truncated || out.stderr_truncated {
        return CompanionResult {
            schema: SCHEMA_COMPANION_RESULT.to_string(),
            execution: ExecutionInfo {
                status: "error".to_string(),
                exit_code: out.exit_code,
                error_kind: "output_too_large".to_string(),
                diagnostic: "openssl output exceeded frozen M6 byte limits".to_string(),
            },
            observation: None,
            assertion: "none".to_string(),
            provenance: plan.provenance,
            reference_status: plan.reference_status,
        };
    }

    if out.exit_code != 0 {
        let diag = sanitize_stderr(&out.stderr);
        return CompanionResult {
            schema: SCHEMA_COMPANION_RESULT.to_string(),
            execution: ExecutionInfo {
                status: "error".to_string(),
                exit_code: out.exit_code,
                error_kind: "exec_failed".to_string(),
                diagnostic: if diag.is_empty() {
                    format!("openssl exited with code {}", out.exit_code)
                } else {
                    diag
                },
            },
            observation: None,
            assertion: "none".to_string(),
            provenance: plan.provenance,
            reference_status: plan.reference_status,
        };
    }

    let stdout_str = String::from_utf8_lossy(&out.stdout);
    match parse_not_after_stdout(&stdout_str) {
        Err(e) => CompanionResult {
            schema: SCHEMA_COMPANION_RESULT.to_string(),
            execution: ExecutionInfo {
                status: "error".to_string(),
                exit_code: 0,
                error_kind: "parse_error".to_string(),
                diagnostic: e,
            },
            observation: None,
            assertion: "none".to_string(),
            provenance: plan.provenance,
            reference_status: plan.reference_status,
        },
        Ok((raw_not_after, not_after_utc)) => CompanionResult {
            schema: SCHEMA_COMPANION_RESULT.to_string(),
            execution: ExecutionInfo {
                status: "completed".to_string(),
                exit_code: 0,
                error_kind: String::new(),
                diagnostic: String::new(),
            },
            observation: Some(ExpiryObservation {
                kind: "certificate_expiry".to_string(),
                raw_not_after,
                not_after_utc,
            }),
            assertion: "none".to_string(),
            provenance: plan.provenance,
            reference_status: plan.reference_status,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_standard_and_space_padded_not_after() {
        let (raw1, iso1) =
            parse_not_after_stdout("notAfter=Dec 31 23:59:59 2027 GMT\n").expect("valid");
        assert_eq!(raw1, "Dec 31 23:59:59 2027 GMT");
        assert_eq!(iso1, "2027-12-31T23:59:59Z");

        let (raw2, iso2) =
            parse_not_after_stdout("notAfter=Jan  1 00:00:00 2021 GMT\n").expect("padded");
        assert_eq!(raw2, "Jan  1 00:00:00 2021 GMT");
        assert_eq!(iso2, "2021-01-01T00:00:00Z");

        assert!(parse_not_after_stdout("notAfter=Feb 29 00:00:00 2025 GMT").is_err());
        assert!(parse_not_after_stdout("notAfter=Feb 29 12:00:00 2024 GMT").is_ok());
        assert!(parse_not_after_stdout("notAfter=Jan 1 00:00:00 2021 PST").is_err());
        assert!(parse_not_after_stdout("garbage").is_err());
    }

    #[test]
    fn detects_private_key_markers() {
        assert!(contains_private_key_marker(
            "-----BEGIN PRIVATE KEY-----\nABC\n"
        ));
        assert!(contains_private_key_marker(
            "-----BEGIN EC PRIVATE KEY-----\nABC\n"
        ));
        assert!(contains_private_key_marker(
            "-----BEGIN RSA PRIVATE KEY-----\nABC\n"
        ));
        assert!(!contains_private_key_marker(
            "-----BEGIN CERTIFICATE-----\nABC\n"
        ));
    }

    #[test]
    fn parses_version_lines() {
        assert_eq!(
            parse_openssl_version_line("OpenSSL 4.1.0 23 Oct 2026 (Library: OpenSSL 4.1.0)"),
            ("OpenSSL".to_string(), "4.1.0".to_string())
        );
        assert_eq!(
            parse_openssl_version_line("LibreSSL 3.3.6"),
            ("LibreSSL".to_string(), "3.3.6".to_string())
        );
        assert_eq!(
            parse_openssl_version_line("BoringSSL custom"),
            ("unknown".to_string(), "unknown".to_string())
        );
    }
}
