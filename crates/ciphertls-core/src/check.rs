//! M0.3 — Real `openssl verify` certificate chain verification (`check-result/v1`)
//! and release-bound explanation (`explain-result/v1`) per `docs/design/evidence-contract.md`
//! and `rules/correctness/chain.yaml`.
//!
//! Strictly separates:
//! 1. `execution` (`completed` | `error` | `not_run`) — infrastructure/input errors NEVER pass assertions
//! 2. `observation` (`valid` | `invalid` | `unknown`) — never inferred from arbitrary nonzero exit alone
//! 3. `assertion` (`met` | `unmet` | `not_evaluated`) — evaluated only when `execution.status == "completed"`
//! 4. `provenance` — exact execution identity, input hashes, trust inputs, zero private-key bytes
//! 5. `citations` — pinned to the executed OpenSSL release in `corpus/<release>/doc/man1/`

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use ciphertls_schema::json::{parse_json, JsonValue};
use ciphertls_schema::sha256::sha256_file;
use ciphertls_schema::{Limits, SCHEMA_CHECK_RESULT, SCHEMA_EXPLAIN_RESULT};

use crate::bridge::{
    collect_openssl_env_override_names, parse_openssl_version_line, precheck_cert_input,
    run_bounded_argv, sanitize_stderr,
};
use crate::corpus::{lookup_corpus_option, CorpusCitation};

pub const RULE_CORRECTNESS_CHAIN: &str = "correctness/chain";
pub const CHECK_SUPPLIED_INTERMEDIATE: &str = "supplied-intermediate";
pub const CHECK_OMITTED_INTERMEDIATE: &str = "omitted-intermediate";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainTarget {
    HostBinary(PathBuf),
    ContainerImage(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainCheckRequest {
    pub target: ChainTarget,
    pub root: PathBuf,
    pub untrusted: Option<PathBuf>,
    pub leaf: PathBuf,
    pub expect_outcome: Option<String>,
    pub expect_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckExecution {
    pub status: String,
    pub exit_code: Option<i32>,
    pub error_kind: String,
    pub diagnostic: String,
}

impl CheckExecution {
    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("status".to_string(), JsonValue::String(self.status.clone()));
        m.insert(
            "exit_code".to_string(),
            match self.exit_code {
                Some(code) => JsonValue::Int(code as i64),
                None => JsonValue::Null,
            },
        );
        m.insert(
            "error_kind".to_string(),
            JsonValue::String(self.error_kind.clone()),
        );
        m.insert(
            "diagnostic".to_string(),
            JsonValue::String(self.diagnostic.clone()),
        );
        JsonValue::Object(m)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckObservation {
    pub outcome: String,
    pub reason: String,
    pub raw_diagnostic: String,
    pub verified_subject: String,
}

impl CheckObservation {
    pub fn unknown() -> Self {
        Self {
            outcome: "unknown".to_string(),
            reason: "unknown".to_string(),
            raw_diagnostic: String::new(),
            verified_subject: String::new(),
        }
    }

    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "outcome".to_string(),
            JsonValue::String(self.outcome.clone()),
        );
        m.insert("reason".to_string(), JsonValue::String(self.reason.clone()));
        m.insert(
            "raw_diagnostic".to_string(),
            JsonValue::String(self.raw_diagnostic.clone()),
        );
        m.insert(
            "verified_subject".to_string(),
            JsonValue::String(self.verified_subject.clone()),
        );
        JsonValue::Object(m)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckAssertion {
    pub status: String,
    pub expected_outcome: String,
    pub expected_reason: String,
}

impl CheckAssertion {
    pub fn not_evaluated(expected_outcome: Option<&str>, expected_reason: Option<&str>) -> Self {
        Self {
            status: "not_evaluated".to_string(),
            expected_outcome: expected_outcome.unwrap_or("").to_string(),
            expected_reason: expected_reason.unwrap_or("").to_string(),
        }
    }

    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("status".to_string(), JsonValue::String(self.status.clone()));
        m.insert(
            "expected_outcome".to_string(),
            JsonValue::String(self.expected_outcome.clone()),
        );
        m.insert(
            "expected_reason".to_string(),
            JsonValue::String(self.expected_reason.clone()),
        );
        JsonValue::Object(m)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TrustInputs {
    pub ca_file: String,
    pub untrusted: String,
    pub default_ca_disabled: bool,
}

impl TrustInputs {
    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "ca_file".to_string(),
            JsonValue::String(self.ca_file.clone()),
        );
        m.insert(
            "untrusted".to_string(),
            JsonValue::String(self.untrusted.clone()),
        );
        m.insert(
            "default_ca_disabled".to_string(),
            JsonValue::Bool(self.default_ca_disabled),
        );
        JsonValue::Object(m)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CheckProvenance {
    pub rule_id: String,
    pub check_id: String,
    pub execution_mode: String,
    pub implementation: String,
    pub version: String,
    pub release_series: String,
    pub binary_path: String,
    pub binary_sha256: String,
    pub image_ref: String,
    pub image_digest: String,
    pub argv: Vec<String>,
    pub input_hashes: BTreeMap<String, String>,
    pub trust_inputs: TrustInputs,
    pub env_overrides: Vec<String>,
}

impl CheckProvenance {
    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "rule_id".to_string(),
            JsonValue::String(self.rule_id.clone()),
        );
        m.insert(
            "check_id".to_string(),
            JsonValue::String(self.check_id.clone()),
        );
        m.insert(
            "execution_mode".to_string(),
            JsonValue::String(self.execution_mode.clone()),
        );
        m.insert(
            "implementation".to_string(),
            JsonValue::String(self.implementation.clone()),
        );
        m.insert(
            "version".to_string(),
            JsonValue::String(self.version.clone()),
        );
        m.insert(
            "release_series".to_string(),
            JsonValue::String(self.release_series.clone()),
        );
        m.insert(
            "binary_path".to_string(),
            JsonValue::String(self.binary_path.clone()),
        );
        m.insert(
            "binary_sha256".to_string(),
            JsonValue::String(self.binary_sha256.clone()),
        );
        m.insert(
            "image_ref".to_string(),
            JsonValue::String(self.image_ref.clone()),
        );
        m.insert(
            "image_digest".to_string(),
            JsonValue::String(self.image_digest.clone()),
        );
        m.insert(
            "argv".to_string(),
            JsonValue::Array(
                self.argv
                    .iter()
                    .map(|s| JsonValue::String(s.clone()))
                    .collect(),
            ),
        );
        let mut hashes = BTreeMap::new();
        for (k, v) in &self.input_hashes {
            hashes.insert(k.clone(), JsonValue::String(v.clone()));
        }
        m.insert("input_hashes".to_string(), JsonValue::Object(hashes));
        m.insert(
            "trust_inputs".to_string(),
            self.trust_inputs.to_json_value(),
        );
        m.insert(
            "env_overrides".to_string(),
            JsonValue::Array(
                self.env_overrides
                    .iter()
                    .map(|s| JsonValue::String(s.clone()))
                    .collect(),
            ),
        );
        JsonValue::Object(m)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckResult {
    pub schema: String,
    pub rule_id: String,
    pub check_id: String,
    pub execution: CheckExecution,
    pub observation: CheckObservation,
    pub assertion: CheckAssertion,
    pub provenance: CheckProvenance,
    pub citations: Vec<CorpusCitation>,
}

impl CheckResult {
    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("schema".to_string(), JsonValue::String(self.schema.clone()));
        m.insert(
            "rule_id".to_string(),
            JsonValue::String(self.rule_id.clone()),
        );
        m.insert(
            "check_id".to_string(),
            JsonValue::String(self.check_id.clone()),
        );
        m.insert("execution".to_string(), self.execution.to_json_value());
        m.insert("observation".to_string(), self.observation.to_json_value());
        m.insert("assertion".to_string(), self.assertion.to_json_value());
        m.insert("provenance".to_string(), self.provenance.to_json_value());
        m.insert(
            "citations".to_string(),
            JsonValue::Array(
                self.citations
                    .iter()
                    .map(CorpusCitation::to_json_value)
                    .collect(),
            ),
        );
        JsonValue::Object(m)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExplainResult {
    pub schema: String,
    pub supported: bool,
    pub context_source: String,
    pub implementation: String,
    pub version: String,
    pub release: String,
    pub citation: Option<CorpusCitation>,
    pub error: String,
}

impl ExplainResult {
    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("schema".to_string(), JsonValue::String(self.schema.clone()));
        m.insert("supported".to_string(), JsonValue::Bool(self.supported));
        m.insert(
            "context_source".to_string(),
            JsonValue::String(self.context_source.clone()),
        );
        m.insert(
            "implementation".to_string(),
            JsonValue::String(self.implementation.clone()),
        );
        m.insert(
            "version".to_string(),
            JsonValue::String(self.version.clone()),
        );
        m.insert(
            "release".to_string(),
            JsonValue::String(self.release.clone()),
        );
        m.insert(
            "citation".to_string(),
            match &self.citation {
                Some(c) => c.to_json_value(),
                None => JsonValue::Null,
            },
        );
        m.insert("error".to_string(), JsonValue::String(self.error.clone()));
        JsonValue::Object(m)
    }
}

/// Derive a two-component OpenSSL release series (e.g. `"4.1.1"` -> `"4.1"`, `"3.5.9"` -> `"3.5"`).
pub fn release_series_from_version(version: &str) -> Option<String> {
    let mut parts = version.split('.');
    let major = parts.next()?;
    let minor = parts.next()?;
    if major.is_empty()
        || minor.is_empty()
        || !major.bytes().all(|b| b.is_ascii_digit())
        || !minor.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    Some(format!("{major}.{minor}"))
}

/// Parse `openssl verify` stdout/stderr strictly.
///
/// Returns `None` if OpenSSL did not produce a recognized verification verdict (ensuring
/// infrastructure/CLI errors are never misclassified as `observation.outcome = "invalid"`).
pub fn parse_verify_output(
    exit_code: i32,
    stdout: &[u8],
    stderr: &[u8],
) -> Option<CheckObservation> {
    let out_str = String::from_utf8_lossy(stdout);
    let err_str = String::from_utf8_lossy(stderr);

    if exit_code == 0 {
        for line in out_str.lines() {
            let trimmed = line.trim();
            if trimmed.ends_with(": OK") {
                return Some(CheckObservation {
                    outcome: "valid".to_string(),
                    reason: "ok".to_string(),
                    raw_diagnostic: trimmed.to_string(),
                    verified_subject: String::new(),
                });
            }
        }
        return None;
    }

    // Search both stderr (OpenSSL 3.x/4.x) and stdout (older layouts) for explicit verify error lines.
    let combined = format!("{err_str}\n{out_str}");
    let mut last_subject = String::new();
    for line in combined.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((code, msg)) = parse_depth_lookup_error(trimmed) {
            let reason = normalize_verify_error_reason(code, msg);
            return Some(CheckObservation {
                outcome: "invalid".to_string(),
                reason,
                raw_diagnostic: sanitize_diagnostic_line(trimmed),
                verified_subject: last_subject,
            });
        }
        // OpenSSL prints the failing certificate subject right before `error <N> at <D> depth lookup:`.
        if !trimmed.starts_with("error ")
            && !trimmed.starts_with("usage:")
            && (trimmed.contains("CN=")
                || trimmed.contains("O=")
                || trimmed.contains("C=")
                || trimmed.contains("OU="))
        {
            last_subject = sanitize_diagnostic_line(trimmed);
        }
    }

    None
}

fn parse_depth_lookup_error(line: &str) -> Option<(u32, &str)> {
    // Format: "error 20 at 0 depth lookup: unable to get local issuer certificate"
    let rest = line.strip_prefix("error ")?;
    let (code_tok, after_code) = rest.split_once(" at ")?;
    let code: u32 = code_tok.trim().parse().ok()?;
    let (_, msg) = after_code.split_once("depth lookup:")?;
    Some((code, msg.trim()))
}

fn normalize_verify_error_reason(code: u32, msg: &str) -> String {
    let lower = msg.to_ascii_lowercase();
    match code {
        20 => "unable_to_get_local_issuer".to_string(),
        2 => "unable_to_get_issuer".to_string(),
        10 => "certificate_expired".to_string(),
        9 => "certificate_not_yet_valid".to_string(),
        18 => "self_signed_cert".to_string(),
        19 => "self_signed_cert_in_chain".to_string(),
        7 => "cert_signature_failure".to_string(),
        21 => "unable_to_verify_first_cert".to_string(),
        24 => "invalid_ca_cert".to_string(),
        26 => "unsuitable_cert_purpose".to_string(),
        27 => "cert_not_trusted".to_string(),
        _ if lower.contains("unable to get local issuer") => {
            "unable_to_get_local_issuer".to_string()
        }
        _ if lower.contains("certificate has expired") => "certificate_expired".to_string(),
        _ => format!("verify_error_{code}"),
    }
}

fn sanitize_diagnostic_line(line: &str) -> String {
    let cleaned = sanitize_stderr(line.as_bytes());
    if cleaned.is_empty() {
        "redacted".to_string()
    } else {
        cleaned
    }
}

fn evaluate_assertion(
    observation: &CheckObservation,
    expected_outcome: Option<&str>,
    expected_reason: Option<&str>,
) -> CheckAssertion {
    let exp_out = expected_outcome.unwrap_or("").trim();
    let exp_rsn = expected_reason.unwrap_or("").trim();
    if exp_out.is_empty() && exp_rsn.is_empty() {
        return CheckAssertion::not_evaluated(None, None);
    }
    let outcome_ok = exp_out.is_empty() || observation.outcome == exp_out;
    let reason_ok = exp_rsn.is_empty() || observation.reason == exp_rsn;
    CheckAssertion {
        status: if outcome_ok && reason_ok {
            "met".to_string()
        } else {
            "unmet".to_string()
        },
        expected_outcome: exp_out.to_string(),
        expected_reason: exp_rsn.to_string(),
    }
}

fn collect_chain_citations(corpus_root: &Path, release_series: &str) -> Vec<CorpusCitation> {
    let mut out = Vec::new();
    for flag in ["-untrusted", "-CAfile"] {
        if let Ok(cit) = lookup_corpus_option(corpus_root, release_series, "openssl-verify", flag) {
            out.push(cit);
        }
    }
    out
}

fn find_docker_binary() -> Option<PathBuf> {
    if let Ok(path_var) = env::var("PATH") {
        for dir in env::split_paths(&path_var) {
            let cand = dir.join("docker");
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    for cand in ["/usr/local/bin/docker", "/opt/homebrew/bin/docker"] {
        let p = PathBuf::from(cand);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

/// Run the `correctness/chain` verification check via an explicit host OpenSSL binary or pinned container image.
pub fn run_chain_check(
    req: &ChainCheckRequest,
    corpus_root: &Path,
    limits: &Limits,
) -> CheckResult {
    let check_id = if req.untrusted.is_some() {
        CHECK_SUPPLIED_INTERMEDIATE
    } else {
        CHECK_OMITTED_INTERMEDIATE
    };
    let env_overrides = collect_openssl_env_override_names();

    let mut prov = CheckProvenance {
        rule_id: RULE_CORRECTNESS_CHAIN.to_string(),
        check_id: check_id.to_string(),
        execution_mode: match &req.target {
            ChainTarget::HostBinary(_) => "host_binary".to_string(),
            ChainTarget::ContainerImage(_) => "container".to_string(),
        },
        implementation: "unknown".to_string(),
        version: "unknown".to_string(),
        release_series: String::new(),
        binary_path: match &req.target {
            ChainTarget::HostBinary(p) => p.to_string_lossy().into_owned(),
            ChainTarget::ContainerImage(_) => String::new(),
        },
        binary_sha256: String::new(),
        image_ref: match &req.target {
            ChainTarget::HostBinary(_) => String::new(),
            ChainTarget::ContainerImage(img) => img.clone(),
        },
        image_digest: String::new(),
        argv: Vec::new(),
        input_hashes: BTreeMap::new(),
        trust_inputs: TrustInputs {
            ca_file: req.root.to_string_lossy().into_owned(),
            untrusted: req
                .untrusted
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default(),
            default_ca_disabled: true,
        },
        env_overrides,
    };

    let make_error = |status: &str,
                      exit_code: Option<i32>,
                      error_kind: &str,
                      diagnostic: String,
                      prov: CheckProvenance,
                      citations: Vec<CorpusCitation>| {
        CheckResult {
            schema: SCHEMA_CHECK_RESULT.to_string(),
            rule_id: RULE_CORRECTNESS_CHAIN.to_string(),
            check_id: check_id.to_string(),
            execution: CheckExecution {
                status: status.to_string(),
                exit_code,
                error_kind: error_kind.to_string(),
                diagnostic,
            },
            observation: CheckObservation::unknown(),
            assertion: CheckAssertion::not_evaluated(
                req.expect_outcome.as_deref(),
                req.expect_reason.as_deref(),
            ),
            provenance: prov,
            citations,
        }
    };

    // 1. Pre-check EVERY bound artifact before execution (rejects missing files, >64KiB, and private keys).
    for (label, path) in [
        ("root", Some(&req.root)),
        ("untrusted", req.untrusted.as_ref()),
        ("leaf", Some(&req.leaf)),
    ] {
        let Some(p) = path else {
            continue;
        };
        match precheck_cert_input(p, limits) {
            Ok(chk) => {
                prov.input_hashes.insert(label.to_string(), chk.sha256);
            }
            Err(err) => {
                return make_error(
                    "error",
                    None,
                    err.kind,
                    format!("{label}: {}", err.diagnostic),
                    prov,
                    Vec::new(),
                );
            }
        }
    }

    // 2. Execute against either an explicit host binary or an isolated read-only container image.
    let (out, citations) = match &req.target {
        ChainTarget::HostBinary(bin_path) => {
            let resolved = match fs::canonicalize(bin_path) {
                Ok(p) => p,
                Err(e) => {
                    return make_error(
                        "error",
                        None,
                        "binary_unavailable",
                        format!("binary not accessible: {e}"),
                        prov,
                        Vec::new(),
                    );
                }
            };
            prov.binary_sha256 = match sha256_file(&resolved) {
                Ok(h) => h,
                Err(e) => {
                    return make_error(
                        "error",
                        None,
                        "binary_unavailable",
                        format!("hash binary failed: {e}"),
                        prov,
                        Vec::new(),
                    );
                }
            };
            let ver_out = match run_bounded_argv(&resolved, &["version", "-a"], limits) {
                Ok(o) if !o.timed_out && o.exit_code == 0 => o,
                Ok(o) if o.timed_out => {
                    return make_error(
                        "error",
                        None,
                        "exec_timeout",
                        "openssl version probe timed out".to_string(),
                        prov,
                        Vec::new(),
                    );
                }
                Ok(o) => {
                    return make_error(
                        "error",
                        Some(o.exit_code),
                        "probe_failed",
                        format!("version probe exited with code {}", o.exit_code),
                        prov,
                        Vec::new(),
                    );
                }
                Err(e) => {
                    return make_error("error", None, "exec_failed", e, prov, Vec::new());
                }
            };
            let first_line = String::from_utf8_lossy(&ver_out.stdout)
                .lines()
                .next()
                .unwrap_or("")
                .trim()
                .to_string();
            let (imp, ver) = parse_openssl_version_line(&first_line);
            prov.implementation = imp.clone();
            prov.version = ver.clone();

            // Fail closed on non-OpenSSL implementations (e.g. LibreSSL) — never substitute another binary.
            if imp != "OpenSSL" {
                return make_error(
                    "not_run",
                    None,
                    "unsupported_build",
                    format!(
                        "unsupported implementation '{imp} {ver}' for correctness/chain; OpenSSL required"
                    ),
                    prov,
                    Vec::new(),
                );
            }
            let Some(series) = release_series_from_version(&ver) else {
                return make_error(
                    "not_run",
                    None,
                    "unsupported_build",
                    format!("unrecognized OpenSSL version '{ver}'"),
                    prov,
                    Vec::new(),
                );
            };
            prov.release_series = series.clone();
            let citations = collect_chain_citations(corpus_root, &series);
            if citations.is_empty() {
                return make_error(
                    "not_run",
                    None,
                    "corpus_missing",
                    format!(
                        "no pinned corpus snapshot for OpenSSL {series} under {}",
                        corpus_root.display()
                    ),
                    prov,
                    Vec::new(),
                );
            }

            let root_s = req.root.to_string_lossy().into_owned();
            let leaf_s = req.leaf.to_string_lossy().into_owned();
            let untrusted_s = req
                .untrusted
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned());

            let mut argv_owned: Vec<String> = vec![
                "verify".to_string(),
                "-CAfile".to_string(),
                root_s,
                "-no-CApath".to_string(),
                "-no-CAstore".to_string(),
            ];
            if let Some(u) = untrusted_s {
                argv_owned.push("-untrusted".to_string());
                argv_owned.push(u);
            }
            argv_owned.push(leaf_s);

            prov.argv = std::iter::once(prov.binary_path.clone())
                .chain(argv_owned.iter().cloned())
                .collect();

            let arg_refs: Vec<&str> = argv_owned.iter().map(String::as_str).collect();
            let out = match run_bounded_argv(&resolved, &arg_refs, limits) {
                Ok(o) => o,
                Err(e) => {
                    return make_error("error", None, "exec_failed", e, prov, citations);
                }
            };
            (out, citations)
        }
        ChainTarget::ContainerImage(image_ref) => {
            let Some(docker_bin) = find_docker_binary() else {
                return make_error(
                    "error",
                    None,
                    "container_runtime_unavailable",
                    "docker CLI not found on PATH".to_string(),
                    prov,
                    Vec::new(),
                );
            };
            let inspect_out = match run_bounded_argv(
                &docker_bin,
                &["image", "inspect", "--format", "{{.Id}}", image_ref],
                limits,
            ) {
                Ok(o) if !o.timed_out && o.exit_code == 0 => o,
                Ok(o) => {
                    let diag = sanitize_stderr(&o.stderr);
                    return make_error(
                        "error",
                        Some(o.exit_code),
                        "container_error",
                        if diag.is_empty() {
                            format!("docker image inspect failed (exit {})", o.exit_code)
                        } else {
                            diag
                        },
                        prov,
                        Vec::new(),
                    );
                }
                Err(e) => {
                    return make_error("error", None, "container_error", e, prov, Vec::new());
                }
            };
            prov.image_digest = String::from_utf8_lossy(&inspect_out.stdout)
                .trim()
                .to_string();

            let ver_out = match run_bounded_argv(
                &docker_bin,
                &[
                    "run",
                    "--rm",
                    "--network=none",
                    "--read-only",
                    "--cap-drop=ALL",
                    image_ref,
                    "version",
                    "-a",
                ],
                limits,
            ) {
                Ok(o) if !o.timed_out && o.exit_code == 0 => o,
                Ok(o) => {
                    let diag = sanitize_stderr(&o.stderr);
                    return make_error(
                        "error",
                        Some(o.exit_code),
                        "container_error",
                        if diag.is_empty() {
                            format!("container version probe failed (exit {})", o.exit_code)
                        } else {
                            diag
                        },
                        prov,
                        Vec::new(),
                    );
                }
                Err(e) => {
                    return make_error("error", None, "container_error", e, prov, Vec::new());
                }
            };
            let first_line = String::from_utf8_lossy(&ver_out.stdout)
                .lines()
                .next()
                .unwrap_or("")
                .trim()
                .to_string();
            let (imp, ver) = parse_openssl_version_line(&first_line);
            prov.implementation = imp.clone();
            prov.version = ver.clone();
            let Some(series) = release_series_from_version(&ver) else {
                return make_error(
                    "error",
                    None,
                    "unsupported_build",
                    format!("unrecognized container OpenSSL version '{imp} {ver}'"),
                    prov,
                    Vec::new(),
                );
            };
            prov.release_series = series.clone();
            let citations = collect_chain_citations(corpus_root, &series);

            let abs_root = match fs::canonicalize(&req.root) {
                Ok(p) => p,
                Err(e) => {
                    return make_error(
                        "error",
                        None,
                        "missing_input",
                        format!("canonicalize root: {e}"),
                        prov,
                        citations,
                    );
                }
            };
            let abs_leaf = match fs::canonicalize(&req.leaf) {
                Ok(p) => p,
                Err(e) => {
                    return make_error(
                        "error",
                        None,
                        "missing_input",
                        format!("canonicalize leaf: {e}"),
                        prov,
                        citations,
                    );
                }
            };
            let mut docker_args: Vec<String> = vec![
                "run".to_string(),
                "--rm".to_string(),
                "--network=none".to_string(),
                "--read-only".to_string(),
                "--cap-drop=ALL".to_string(),
                "-v".to_string(),
                format!("{}:/work/root.pem:ro", abs_root.display()),
                "-v".to_string(),
                format!("{}:/work/leaf.pem:ro", abs_leaf.display()),
            ];
            let has_untrusted = if let Some(u) = &req.untrusted {
                let abs_u = match fs::canonicalize(u) {
                    Ok(p) => p,
                    Err(e) => {
                        return make_error(
                            "error",
                            None,
                            "missing_input",
                            format!("canonicalize untrusted: {e}"),
                            prov,
                            citations,
                        );
                    }
                };
                docker_args.push("-v".to_string());
                docker_args.push(format!("{}:/work/int.pem:ro", abs_u.display()));
                true
            } else {
                false
            };
            docker_args.push(image_ref.clone());
            docker_args.extend([
                "verify".to_string(),
                "-CAfile".to_string(),
                "/work/root.pem".to_string(),
                "-no-CApath".to_string(),
                "-no-CAstore".to_string(),
            ]);
            if has_untrusted {
                docker_args.push("-untrusted".to_string());
                docker_args.push("/work/int.pem".to_string());
            }
            docker_args.push("/work/leaf.pem".to_string());

            prov.argv = std::iter::once("docker".to_string())
                .chain(docker_args.iter().cloned())
                .collect();
            let arg_refs: Vec<&str> = docker_args.iter().map(String::as_str).collect();
            let out = match run_bounded_argv(&docker_bin, &arg_refs, limits) {
                Ok(o) => o,
                Err(e) => {
                    return make_error("error", None, "container_error", e, prov, citations);
                }
            };
            (out, citations)
        }
    };

    if out.timed_out {
        return make_error(
            "error",
            None,
            "exec_timeout",
            format!("verify timed out after {}ms", limits.exec_timeout_ms),
            prov,
            citations,
        );
    }

    if out.stdout_truncated || out.stderr_truncated {
        return make_error(
            "error",
            Some(out.exit_code),
            "output_too_large",
            "verify output exceeded frozen byte limits".to_string(),
            prov,
            citations,
        );
    }

    match parse_verify_output(out.exit_code, &out.stdout, &out.stderr) {
        None => {
            let diag = sanitize_stderr(&out.stderr);
            make_error(
                "error",
                Some(out.exit_code),
                "unrecognized_verify_error",
                if diag.is_empty() {
                    format!(
                        "openssl verify exited with code {} without a recognized verification diagnostic",
                        out.exit_code
                    )
                } else {
                    diag
                },
                prov,
                citations,
            )
        }
        Some(observation) => {
            let assertion = evaluate_assertion(
                &observation,
                req.expect_outcome.as_deref(),
                req.expect_reason.as_deref(),
            );
            CheckResult {
                schema: SCHEMA_CHECK_RESULT.to_string(),
                rule_id: RULE_CORRECTNESS_CHAIN.to_string(),
                check_id: check_id.to_string(),
                execution: CheckExecution {
                    status: "completed".to_string(),
                    exit_code: Some(out.exit_code),
                    error_kind: String::new(),
                    diagnostic: String::new(),
                },
                observation,
                assertion,
                provenance: prov,
                citations,
            }
        }
    }
}

/// Explain an OpenSSL option against an explicit release snapshot in `corpus/<release>/`.
pub fn explain_option_for_release(
    corpus_root: &Path,
    implementation: &str,
    release: &str,
    page: &str,
    option: &str,
) -> ExplainResult {
    if !implementation.eq_ignore_ascii_case("OpenSSL") {
        return ExplainResult {
            schema: SCHEMA_EXPLAIN_RESULT.to_string(),
            supported: false,
            context_source: "explicit_release".to_string(),
            implementation: implementation.to_string(),
            version: release.to_string(),
            release: release.to_string(),
            citation: None,
            error: format!(
                "unsupported implementation '{implementation}'; do not substitute OpenSSL docs for another TLS stack"
            ),
        };
    }

    let series = release_series_from_version(release).unwrap_or_else(|| release.to_string());
    match lookup_corpus_option(corpus_root, &series, page, option) {
        Ok(cit) => ExplainResult {
            schema: SCHEMA_EXPLAIN_RESULT.to_string(),
            supported: true,
            context_source: "explicit_release".to_string(),
            implementation: "OpenSSL".to_string(),
            version: cit.source_tag.clone(),
            release: series,
            citation: Some(cit),
            error: String::new(),
        },
        Err(e) => ExplainResult {
            schema: SCHEMA_EXPLAIN_RESULT.to_string(),
            supported: false,
            context_source: "explicit_release".to_string(),
            implementation: "OpenSSL".to_string(),
            version: release.to_string(),
            release: series,
            citation: None,
            error: e,
        },
    }
}

/// Explain a finding from a recorded `check-result/v1` JSON document, keeping the explanation
/// pinned to the result's execution release even when the current host runs a different release.
pub fn explain_from_check_result_json(
    result_json: &str,
    corpus_root: &Path,
    option_override: Option<&str>,
) -> ExplainResult {
    let val = match parse_json(result_json) {
        Ok(v) => v,
        Err(e) => {
            return ExplainResult {
                schema: SCHEMA_EXPLAIN_RESULT.to_string(),
                supported: false,
                context_source: "check_result".to_string(),
                implementation: "unknown".to_string(),
                version: "unknown".to_string(),
                release: String::new(),
                citation: None,
                error: format!("invalid check-result JSON: {e}"),
            };
        }
    };
    let Some(obj) = val.as_object() else {
        return ExplainResult {
            schema: SCHEMA_EXPLAIN_RESULT.to_string(),
            supported: false,
            context_source: "check_result".to_string(),
            implementation: "unknown".to_string(),
            version: "unknown".to_string(),
            release: String::new(),
            citation: None,
            error: "check-result root must be a JSON object".to_string(),
        };
    };
    let schema = obj.get("schema").and_then(JsonValue::as_str).unwrap_or("");
    if schema != SCHEMA_CHECK_RESULT {
        return ExplainResult {
            schema: SCHEMA_EXPLAIN_RESULT.to_string(),
            supported: false,
            context_source: "check_result".to_string(),
            implementation: "unknown".to_string(),
            version: "unknown".to_string(),
            release: String::new(),
            citation: None,
            error: format!("unsupported schema '{schema}' (expected '{SCHEMA_CHECK_RESULT}')"),
        };
    }

    let prov = obj.get("provenance").and_then(JsonValue::as_object);
    let imp = prov
        .and_then(|p| p.get("implementation"))
        .and_then(JsonValue::as_str)
        .unwrap_or("unknown")
        .to_string();
    let ver = prov
        .and_then(|p| p.get("version"))
        .and_then(JsonValue::as_str)
        .unwrap_or("unknown")
        .to_string();
    let series = prov
        .and_then(|p| p.get("release_series"))
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .or_else(|| release_series_from_version(&ver))
        .unwrap_or_default();

    if imp != "OpenSSL" || series.is_empty() {
        return ExplainResult {
            schema: SCHEMA_EXPLAIN_RESULT.to_string(),
            supported: false,
            context_source: "check_result".to_string(),
            implementation: imp,
            version: ver,
            release: series,
            citation: None,
            error: "recorded result does not carry a supported OpenSSL execution release"
                .to_string(),
        };
    }

    let target_opt = option_override.unwrap_or("-untrusted");
    let target_norm = if target_opt.starts_with('-') {
        target_opt.to_string()
    } else {
        format!("-{target_opt}")
    };

    // First prefer an embedded citation already recorded in the check result for that option.
    if let Some(cits) = obj.get("citations").and_then(JsonValue::as_array) {
        for cv in cits {
            if let Some(co) = cv.as_object() {
                let opt = co.get("option").and_then(JsonValue::as_str).unwrap_or("");
                if opt == target_norm {
                    let lines_arr = co.get("lines").and_then(JsonValue::as_array);
                    let start = lines_arr
                        .and_then(|a| a.first())
                        .and_then(|v| match v {
                            JsonValue::Int(n) => Some(*n as usize),
                            _ => None,
                        })
                        .unwrap_or(0);
                    let end = lines_arr
                        .and_then(|a| a.get(1))
                        .and_then(|v| match v {
                            JsonValue::Int(n) => Some(*n as usize),
                            _ => None,
                        })
                        .unwrap_or(0);
                    return ExplainResult {
                        schema: SCHEMA_EXPLAIN_RESULT.to_string(),
                        supported: true,
                        context_source: "check_result".to_string(),
                        implementation: imp,
                        version: ver,
                        release: series,
                        citation: Some(CorpusCitation {
                            page: co
                                .get("page")
                                .and_then(JsonValue::as_str)
                                .unwrap_or("openssl-verify")
                                .to_string(),
                            section: co
                                .get("section")
                                .and_then(JsonValue::as_str)
                                .unwrap_or("OPTIONS")
                                .to_string(),
                            option: opt.to_string(),
                            release: co
                                .get("release")
                                .and_then(JsonValue::as_str)
                                .unwrap_or("")
                                .to_string(),
                            source_tag: co
                                .get("source_tag")
                                .and_then(JsonValue::as_str)
                                .unwrap_or("")
                                .to_string(),
                            source_commit: co
                                .get("source_commit")
                                .and_then(JsonValue::as_str)
                                .unwrap_or("")
                                .to_string(),
                            canonical_sha256: co
                                .get("canonical_sha256")
                                .and_then(JsonValue::as_str)
                                .unwrap_or("")
                                .to_string(),
                            lines: (start, end),
                            text: co
                                .get("text")
                                .and_then(JsonValue::as_str)
                                .unwrap_or("")
                                .to_string(),
                        }),
                        error: String::new(),
                    };
                }
            }
        }
    }

    // Fall back to the exact execution release recorded in provenance (never host release!).
    match lookup_corpus_option(corpus_root, &series, "openssl-verify", &target_norm) {
        Ok(cit) => ExplainResult {
            schema: SCHEMA_EXPLAIN_RESULT.to_string(),
            supported: true,
            context_source: "check_result".to_string(),
            implementation: imp,
            version: ver,
            release: series,
            citation: Some(cit),
            error: String::new(),
        },
        Err(e) => ExplainResult {
            schema: SCHEMA_EXPLAIN_RESULT.to_string(),
            supported: false,
            context_source: "check_result".to_string(),
            implementation: imp,
            version: ver,
            release: series,
            citation: None,
            error: e,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn repo_corpus_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join("corpus")
    }

    #[test]
    fn parses_valid_and_invalid_verify_outputs_strictly() {
        let ok = parse_verify_output(0, b"/tmp/leaf.pem: OK\n", b"").expect("ok");
        assert_eq!(ok.outcome, "valid");
        assert_eq!(ok.reason, "ok");

        let missing_int = parse_verify_output(
            2,
            b"",
            b"CN=leaf.example.test\nerror 20 at 0 depth lookup: unable to get local issuer certificate\nerror /tmp/leaf.pem: verification failed\n",
        )
        .expect("missing intermediate");
        assert_eq!(missing_int.outcome, "invalid");
        assert_eq!(missing_int.reason, "unable_to_get_local_issuer");
        assert_eq!(missing_int.verified_subject, "CN=leaf.example.test");

        // Arbitrary nonzero exit without verify diagnostic MUST NOT produce an invalid verdict.
        assert!(parse_verify_output(2, b"", b"verify: Unrecognized flag -bogus\n").is_none());
        assert!(parse_verify_output(1, b"", b"Error loading file missing.pem\n").is_none());
        assert!(parse_verify_output(0, b"unexpected stdout\n", b"").is_none());
    }

    #[test]
    fn missing_input_and_private_key_cannot_satisfy_negative_assertion() {
        let corpus = repo_corpus_root();
        let limits = Limits::m6_frozen();

        // Missing file with negative assertion -> execution=error, assertion=not_evaluated!
        let missing_req = ChainCheckRequest {
            target: ChainTarget::HostBinary(PathBuf::from("/opt/homebrew/bin/openssl")),
            root: PathBuf::from("/nonexistent-root-ciphertls.pem"),
            untrusted: None,
            leaf: PathBuf::from("/nonexistent-leaf-ciphertls.pem"),
            expect_outcome: Some("invalid".to_string()),
            expect_reason: Some("unable_to_get_local_issuer".to_string()),
        };
        let res = run_chain_check(&missing_req, &corpus, &limits);
        assert_eq!(res.execution.status, "error");
        assert_eq!(res.execution.exit_code, None);
        assert_eq!(res.execution.error_kind, "missing_input");
        assert_eq!(res.observation.outcome, "unknown");
        assert_eq!(res.assertion.status, "not_evaluated");

        // Private key rejected with zero secret bytes leaked and negative assertion not satisfied.
        let tmp = env::temp_dir().join(format!("ciphertls-check-key-{}", std::process::id()));
        let _ = fs::create_dir_all(&tmp);
        let secret_marker = "SUPERSECRETPRIVATEKEYMARKER1234567890";
        let key_path = tmp.join("priv.key");
        let cert_path = tmp.join("cert.pem");
        fs::write(
            &key_path,
            format!("-----BEGIN PRIVATE KEY-----\n{secret_marker}\n-----END PRIVATE KEY-----\n"),
        )
        .unwrap();
        fs::write(
            &cert_path,
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        )
        .unwrap();

        let key_req = ChainCheckRequest {
            target: ChainTarget::HostBinary(PathBuf::from("/opt/homebrew/bin/openssl")),
            root: cert_path,
            untrusted: None,
            leaf: key_path,
            expect_outcome: Some("invalid".to_string()),
            expect_reason: Some("unable_to_get_local_issuer".to_string()),
        };
        let key_res = run_chain_check(&key_req, &corpus, &limits);
        let serialized = key_res.to_json_value().to_canonical_string();
        let _ = fs::remove_dir_all(&tmp);

        assert_eq!(key_res.execution.status, "error");
        assert_eq!(key_res.execution.error_kind, "private_key_rejected");
        assert_eq!(key_res.assertion.status, "not_evaluated");
        assert!(
            !serialized.contains(secret_marker),
            "private key bytes leaked into check-result JSON"
        );
    }

    #[test]
    fn explain_stays_pinned_to_result_execution_release_even_when_host_differs() {
        let corpus = repo_corpus_root();
        // Simulated check-result recorded under OpenSSL 3.5.9 while this host runs 4.1.1.
        let result_35 = r#"{
            "schema": "check-result/v1",
            "rule_id": "correctness/chain",
            "check_id": "omitted-intermediate",
            "provenance": {
                "implementation": "OpenSSL",
                "version": "3.5.9",
                "release_series": "3.5"
            },
            "citations": []
        }"#;
        let exp = explain_from_check_result_json(result_35, &corpus, Some("-untrusted"));
        assert!(exp.supported, "explain failed: {}", exp.error);
        assert_eq!(exp.context_source, "check_result");
        assert_eq!(exp.release, "3.5");
        let cit = exp.citation.expect("citation");
        assert_eq!(cit.source_tag, "openssl-3.5.9");
        assert_eq!(
            cit.source_commit,
            "45e844fa2a14ec92d146bd8f5778ac130b6625fb"
        );
        assert_eq!(cit.option, "-untrusted");

        // Unsupported implementation fails closed (never substitutes OpenSSL docs for LibreSSL).
        let libressl =
            explain_option_for_release(&corpus, "LibreSSL", "3.3", "openssl-verify", "-untrusted");
        assert!(!libressl.supported);
        assert!(libressl.error.contains("LibreSSL"));
    }
}
