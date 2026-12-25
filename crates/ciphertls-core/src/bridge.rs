//! M6.2 — Host binary probe, PEM/private-key pre-check, bounded shell-free bridge, and plan validation.

use std::env;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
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

/// Collect names (NEVER values) of any OpenSSL environment overrides (`openssl-env(7)`)
/// active in the current process.
pub fn collect_openssl_env_override_names() -> Vec<String> {
    let mut names: Vec<String> = env::vars_os()
        .filter_map(|(k, _)| {
            let s = k.to_string_lossy();
            if s.starts_with("OPENSSL_")
                || matches!(
                    s.as_ref(),
                    "SSL_CERT_FILE" | "SSL_CERT_DIR" | "RANDFILE" | "CTLOG_FILE"
                )
            {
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

/// Spawn a binary directly with argv (no shell), scrubbed environment (no HOME, no OPENSSL_*),
/// bounded output, and timeout.
pub(crate) fn run_bounded_argv(
    binary: &Path,
    args: &[&str],
    limits: &Limits,
) -> Result<BoundedOutput, String> {
    run_bounded_argv_opts(binary, args, limits, &[], None)
}

/// Spawn a binary with bounded output and timeout while forwarding only an explicit allowlist
/// of environment variable names (e.g., `DOCKER_HOST` for docker CLI, or `OPENSSL_CONF` for host probe).
pub(crate) fn run_bounded_argv_allow_env(
    binary: &Path,
    args: &[&str],
    limits: &Limits,
    allowed_env: &[&str],
) -> Result<BoundedOutput, String> {
    run_bounded_argv_opts(binary, args, limits, allowed_env, None)
}

fn run_bounded_argv_opts(
    binary: &Path,
    args: &[&str],
    limits: &Limits,
    allowed_env: &[&str],
    stdin_bytes: Option<&[u8]>,
) -> Result<BoundedOutput, String> {
    let mut cmd = Command::new(binary);
    cmd.args(args)
        .stdin(if stdin_bytes.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_clear();

    // Pass minimal deterministic environment (never host HOME or OPENSSL_* unless explicitly allowlisted).
    if let Ok(path) = env::var("PATH") {
        cmd.env("PATH", path);
    }
    for key in allowed_env {
        if let Ok(val) = env::var(key) {
            cmd.env(key, val);
        }
    }
    cmd.env("LC_ALL", "C");

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("spawn {}: {e}", binary.display()))?;

    if let Some(bytes) = stdin_bytes {
        if let Some(mut stdin_pipe) = child.stdin.take() {
            let owned = bytes.to_vec();
            thread::spawn(move || {
                let _ = stdin_pipe.write_all(&owned);
            });
        }
    }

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

    // If timed out, do not block forever if a grandchild inherited stdout/stderr pipes.
    let (stdout, stdout_truncated, stderr, stderr_truncated) = if timed_out {
        (Vec::new(), false, Vec::new(), false)
    } else {
        let (o, ot) = out_handle.join().unwrap_or_else(|_| (Vec::new(), false));
        let (e, et) = err_handle.join().unwrap_or_else(|_| (Vec::new(), false));
        (o, ot, e, et)
    };

    Ok(BoundedOutput {
        exit_code,
        stdout,
        stderr,
        timed_out,
        stdout_truncated,
        stderr_truncated,
    })
}

static STAGE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Create a private `0700` temporary staging directory to eliminate file TOCTOU,
/// `-flag` injection, and `OSSL_STORE` `:` URI confusion.
pub(crate) fn create_private_stage_dir(prefix: &str) -> Result<PathBuf, String> {
    let n = STAGE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = env::temp_dir().join(format!("ciphertls-{prefix}-{}-{n}", std::process::id()));
    fs::create_dir_all(&dir).map_err(|e| format!("create stage dir: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    }
    Ok(dir)
}

/// Parse the first line of `openssl version -a` into `(implementation, version)`.
///
/// Accepts official OpenSSL 3.x/4.x releases, pre-releases (`-dev`, `-alpha1`, `-beta1`, `-rc1`),
/// distro/FIPS/QUIC tags (`-fips`, `+quic`), and legacy `1.1.1w` patch letters.
pub fn parse_openssl_version_line(first_line: &str) -> (String, String) {
    let trimmed = first_line.trim();
    let mut parts = trimmed.split_whitespace();
    let Some(impl_tok) = parts.next() else {
        return ("unknown".to_string(), "unknown".to_string());
    };
    let Some(ver_tok) = parts.next() else {
        return ("unknown".to_string(), "unknown".to_string());
    };
    if (impl_tok == "OpenSSL" || impl_tok == "LibreSSL") && is_openssl_version_token(ver_tok) {
        (impl_tok.to_string(), ver_tok.to_string())
    } else {
        ("unknown".to_string(), "unknown".to_string())
    }
}

/// Parse `(Library: OpenSSL <version> ...)` from `openssl version -a` line 1 when present.
pub fn parse_openssl_library_version(first_line: &str) -> Option<(String, String)> {
    let idx = first_line.find("(Library:")?;
    let after = first_line[idx + "(Library:".len()..].trim_start();
    let inner = after.split(')').next()?.trim();
    let (imp, ver) = parse_openssl_version_line(inner);
    if imp == "unknown" {
        None
    } else {
        Some((imp, ver))
    }
}

fn is_openssl_version_token(tok: &str) -> bool {
    // Strip optional suffix after '-' or '+' (e.g. -fips, -dev, -alpha1, +quic)
    let base = tok.split(['-', '+']).next().unwrap_or("");
    let parts: Vec<&str> = base.split('.').collect();
    if parts.len() != 3 {
        return false;
    }
    let p0_ok = !parts[0].is_empty() && parts[0].bytes().all(|b| b.is_ascii_digit());
    let p1_ok = !parts[1].is_empty() && parts[1].bytes().all(|b| b.is_ascii_digit());
    // Allow trailing ASCII letter for 1.1.1w / 1.0.2u legacy versions
    let p2_digits = parts[2].trim_end_matches(|c: char| c.is_ascii_lowercase());
    let p2_ok = !p2_digits.is_empty() && p2_digits.bytes().all(|b| b.is_ascii_digit());
    let suffix_ok = tok
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+' | b'_'));
    p0_ok && p1_ok && p2_ok && suffix_ok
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
    pub(crate) bytes: Vec<u8>,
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

    if !has_cert_pem_header(&text) {
        return Err(InputError {
            kind: "invalid_input",
            diagnostic: "input does not contain a PEM CERTIFICATE header".to_string(),
        });
    }

    let sha256 = sha256_hex(&bytes);
    Ok(InputCheck { sha256, bytes })
}

fn has_cert_pem_header(text: &str) -> bool {
    text.contains("-----BEGIN CERTIFICATE-----")
        || text.contains("-----BEGIN TRUSTED CERTIFICATE-----")
        || text.contains("-----BEGIN X509 CERTIFICATE-----")
}

fn contains_private_key_marker(text: &str) -> bool {
    for line in text.lines() {
        let trimmed = line.trim();
        if (trimmed.starts_with("-----BEGIN ") || trimmed.starts_with("---- BEGIN "))
            && trimmed.contains("PRIVATE KEY")
        {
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
/// Uses UTF-8 character-boundary-safe truncation so accented/CJK Subject DNs never panic.
pub(crate) fn sanitize_stderr(stderr_bytes: &[u8]) -> String {
    let raw = String::from_utf8_lossy(stderr_bytes);
    let mut kept = Vec::new();
    for line in raw.lines().take(12) {
        let t = line.trim();
        if t.is_empty()
            || t.contains("PRIVATE KEY")
            || t.contains("BEGIN CERTIFICATE")
            || t.contains("BEGIN TRUSTED CERTIFICATE")
            || t.contains("BEGIN X509 CERTIFICATE")
            || (t.len() >= 16
                && !t.contains(' ')
                && t.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')))
        {
            continue;
        }
        kept.push(t);
    }
    let joined = kept.join(" | ");
    truncate_utf8_bytes(&joined, 240)
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &s[..end])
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

    let resolved_bin = match fs::canonicalize(binary_path) {
        Ok(p) => p,
        Err(e) => {
            return CompanionResult {
                schema: SCHEMA_COMPANION_RESULT.to_string(),
                execution: ExecutionInfo {
                    status: "error".to_string(),
                    exit_code: -1,
                    error_kind: "exec_failed".to_string(),
                    diagnostic: format!("canonicalize binary: {e}"),
                },
                observation: None,
                assertion: "none".to_string(),
                provenance: plan.provenance,
                reference_status: plan.reference_status,
            };
        }
    };
    // Re-read validated bytes and verify hash matches plan before staging into private 0700 dir (zero TOCTOU).
    let input = match precheck_cert_input(cert_path, limits) {
        Ok(inp) if inp.sha256 == plan.provenance.input_sha256 => inp,
        Ok(_) => {
            return CompanionResult {
                schema: SCHEMA_COMPANION_RESULT.to_string(),
                execution: ExecutionInfo {
                    status: "not_run".to_string(),
                    exit_code: -1,
                    error_kind: "stale_plan".to_string(),
                    diagnostic: "certificate content changed between precheck and execution"
                        .to_string(),
                },
                observation: None,
                assertion: "none".to_string(),
                provenance: plan.provenance,
                reference_status: plan.reference_status,
            };
        }
        Err(err) => {
            return CompanionResult {
                schema: SCHEMA_COMPANION_RESULT.to_string(),
                execution: ExecutionInfo {
                    status: "error".to_string(),
                    exit_code: -1,
                    error_kind: err.kind.to_string(),
                    diagnostic: err.diagnostic,
                },
                observation: None,
                assertion: "none".to_string(),
                provenance: plan.provenance,
                reference_status: plan.reference_status,
            };
        }
    };
    let stage_dir = match create_private_stage_dir("expiry") {
        Ok(d) => d,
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
    let staged_cert = stage_dir.join("cert.pem");
    if let Err(e) = fs::write(&staged_cert, &input.bytes) {
        let _ = fs::remove_dir_all(&stage_dir);
        return CompanionResult {
            schema: SCHEMA_COMPANION_RESULT.to_string(),
            execution: ExecutionInfo {
                status: "error".to_string(),
                exit_code: -1,
                error_kind: "exec_failed".to_string(),
                diagnostic: format!("stage cert failed: {e}"),
            },
            observation: None,
            assertion: "none".to_string(),
            provenance: plan.provenance,
            reference_status: plan.reference_status,
        };
    }
    let cert_arg = staged_cert.to_string_lossy().into_owned();
    let out_res = run_bounded_argv(
        &resolved_bin,
        &["x509", "-in", &cert_arg, "-noout", "-enddate"],
        limits,
    );
    let _ = fs::remove_dir_all(&stage_dir);
    let out = match out_res {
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
