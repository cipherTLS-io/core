//! M0.3 — Real `openssl verify` certificate chain verification (`check-result/v1`)
//! and release-bound explanation (`explain-result/v1`) per `docs/design/evidence-contract.md`
//! and `rules/correctness/chain.yaml`.
//!
//! Strictly separates:
//! 1. `execution` (`completed` | `error` | `not_run`) — infrastructure/input errors NEVER pass assertions
//! 2. `observation` (`valid` | `invalid` | `unknown`) — never inferred from arbitrary nonzero exit alone
//! 3. `assertion` (`met` | `unmet` | `not_evaluated`) — evaluated only when `execution.status == "completed"`
//! 4. `provenance` — exact execution identity, verified timestamp, input hashes, trust inputs, zero key bytes
//! 5. `citations` — pinned to the executed OpenSSL release in `corpus/<release>/doc/man1/`

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use ciphertls_schema::json::{parse_json, JsonValue};
use ciphertls_schema::sha256::sha256_file;
use ciphertls_schema::{Limits, SCHEMA_CHECK_RESULT, SCHEMA_EXPLAIN_RESULT};

use crate::bridge::{
    collect_openssl_env_override_names, create_private_stage_dir, parse_openssl_version_line,
    precheck_cert_input, run_bounded_argv, run_bounded_argv_allow_env, sanitize_stderr,
};
use crate::corpus::{lookup_corpus_option, CorpusCitation};

const CHAIN_RULE_YAML: &str = include_str!("../../../rules/correctness/chain.yaml");

pub const RULE_CORRECTNESS_CHAIN: &str = "correctness/chain";
pub const CHECK_SUPPLIED_INTERMEDIATE: &str = "supplied-intermediate";
pub const CHECK_OMITTED_INTERMEDIATE: &str = "omitted-intermediate";

const DOCKER_ALLOW_ENV: &[&str] = &[
    "DOCKER_HOST",
    "DOCKER_CONTEXT",
    "DOCKER_CONFIG",
    "XDG_RUNTIME_DIR",
    "HOME",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainRuleMetadata {
    pub id: String,
    pub versions: Vec<String>,
    pub check_ids: Vec<String>,
}

/// Parse rule ID, supported release series, and check IDs from `rules/correctness/chain.yaml`.
pub fn load_chain_rule_metadata() -> ChainRuleMetadata {
    let mut id = RULE_CORRECTNESS_CHAIN.to_string();
    let mut versions = Vec::new();
    let mut check_ids = Vec::new();
    for line in CHAIN_RULE_YAML.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("id:") {
            id = rest.trim().trim_matches('"').to_string();
        } else if let Some(rest) = trimmed.strip_prefix("versions:") {
            let inner = rest.trim().trim_start_matches('[').trim_end_matches(']');
            for tok in inner.split(',') {
                let v = tok.trim().trim_matches('"').trim_matches('\'');
                if !v.is_empty() {
                    versions.push(v.to_string());
                }
            }
        } else if let Some(rest) = trimmed.strip_prefix("- id:") {
            let cid = rest.trim().trim_matches('"');
            if !cid.is_empty() {
                check_ids.push(cid.to_string());
            }
        }
    }
    ChainRuleMetadata {
        id,
        versions,
        check_ids,
    }
}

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
    pub attime_unix: Option<i64>,
    pub purpose: Option<String>,
    pub x509_strict: bool,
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
pub struct VerifyErrorEntry {
    pub code: u32,
    pub depth: i32,
    pub reason: String,
    pub subject: String,
    pub raw_diagnostic: String,
}

impl VerifyErrorEntry {
    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("code".to_string(), JsonValue::Int(self.code as i64));
        m.insert("depth".to_string(), JsonValue::Int(self.depth as i64));
        m.insert("reason".to_string(), JsonValue::String(self.reason.clone()));
        m.insert(
            "subject".to_string(),
            JsonValue::String(self.subject.clone()),
        );
        m.insert(
            "raw_diagnostic".to_string(),
            JsonValue::String(self.raw_diagnostic.clone()),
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
    pub error_depth: Option<i32>,
    pub errors: Vec<VerifyErrorEntry>,
}

impl CheckObservation {
    pub fn unknown() -> Self {
        Self {
            outcome: "unknown".to_string(),
            reason: "unknown".to_string(),
            raw_diagnostic: String::new(),
            verified_subject: String::new(),
            error_depth: None,
            errors: Vec::new(),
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
        m.insert(
            "error_depth".to_string(),
            match self.error_depth {
                Some(d) => JsonValue::Int(d as i64),
                None => JsonValue::Null,
            },
        );
        m.insert(
            "errors".to_string(),
            JsonValue::Array(
                self.errors
                    .iter()
                    .map(VerifyErrorEntry::to_json_value)
                    .collect(),
            ),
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
    pub purpose: String,
    pub x509_strict: bool,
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
        m.insert(
            "purpose".to_string(),
            JsonValue::String(self.purpose.clone()),
        );
        m.insert("x509_strict".to_string(), JsonValue::Bool(self.x509_strict));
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
    pub source_match: String,
    pub verified_at_unix: i64,
    pub attime_explicit: bool,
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
            "source_match".to_string(),
            JsonValue::String(self.source_match.clone()),
        );
        m.insert(
            "verified_at_unix".to_string(),
            JsonValue::Int(self.verified_at_unix),
        );
        m.insert(
            "attime_explicit".to_string(),
            JsonValue::Bool(self.attime_explicit),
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

/// Derive a two-component OpenSSL release series (e.g. `"4.1.1"` -> `"4.1"`, `"3.0.13-fips"` -> `"3.0"`).
pub fn release_series_from_version(version: &str) -> Option<String> {
    let base = version.split(['-', '+']).next()?;
    let mut parts = base.split('.');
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

/// Parse `openssl verify` stdout/stderr strictly, preserving ALL verify error entries with
/// depth, code, normalized reason, and subject (including empty/DC=/L=/ST= subjects).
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
                    error_depth: None,
                    errors: Vec::new(),
                });
            }
        }
        return None;
    }

    // Search stderr (OpenSSL 3.x/4.x) and stdout for ALL `error <N> at <D> depth lookup:` lines.
    let combined = format!("{err_str}\n{out_str}");
    let mut errors = Vec::new();
    let mut prev_candidate_subject = String::new();
    for line in combined.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((code, depth, msg)) = parse_depth_lookup_error(trimmed) {
            let reason = normalize_verify_error_reason(code, msg);
            errors.push(VerifyErrorEntry {
                code,
                depth,
                reason,
                subject: prev_candidate_subject.clone(),
                raw_diagnostic: sanitize_diagnostic_line(trimmed),
            });
            continue;
        }
        if !trimmed.starts_with("error ")
            && !trimmed.starts_with("usage:")
            && (trimmed.contains('=') || trimmed == "<empty>")
        {
            prev_candidate_subject = sanitize_diagnostic_line(trimmed);
        }
    }

    let first = errors.first()?.clone();
    Some(CheckObservation {
        outcome: "invalid".to_string(),
        reason: first.reason,
        raw_diagnostic: first.raw_diagnostic,
        verified_subject: first.subject,
        error_depth: Some(first.depth),
        errors,
    })
}

fn parse_depth_lookup_error(line: &str) -> Option<(u32, i32, &str)> {
    // Format: "error 20 at 0 depth lookup: unable to get local issuer certificate"
    let rest = line.strip_prefix("error ")?;
    let (code_tok, after_code) = rest.split_once(" at ")?;
    let code: u32 = code_tok.trim().parse().ok()?;
    let (depth_tok, msg) = after_code.split_once(" depth lookup:")?;
    let depth: i32 = depth_tok.trim().parse().ok()?;
    Some((code, depth, msg.trim()))
}

fn normalize_verify_error_reason(code: u32, msg: &str) -> String {
    let lower = msg.to_ascii_lowercase();
    match code {
        2 => "unable_to_get_issuer".to_string(),
        7 => "cert_signature_failure".to_string(),
        9 => "certificate_not_yet_valid".to_string(),
        10 => "certificate_expired".to_string(),
        18 => "self_signed_cert".to_string(),
        19 => "self_signed_cert_in_chain".to_string(),
        20 => "unable_to_get_local_issuer".to_string(),
        21 => "unable_to_verify_first_cert".to_string(),
        23 => "certificate_revoked".to_string(),
        24 => "invalid_ca_cert".to_string(),
        25 => "path_length_exceeded".to_string(),
        26 => "unsuitable_cert_purpose".to_string(),
        27 => "cert_not_trusted".to_string(),
        32 => "missing_key_cert_sign".to_string(),
        62 => "hostname_mismatch".to_string(),
        63 => "email_mismatch".to_string(),
        64 => "ip_mismatch".to_string(),
        66 => "ee_key_too_small".to_string(),
        67 => "ca_key_too_small".to_string(),
        68 => "ca_md_too_weak".to_string(),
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

fn collect_citations_for_reason(
    corpus_root: &Path,
    release_series: &str,
    reason: &str,
) -> Vec<CorpusCitation> {
    let targets: &[(&str, &str)] = match reason {
        "ok" | "unable_to_get_local_issuer" | "unable_to_get_issuer" => &[
            ("openssl-verify", "-untrusted"),
            ("openssl-verify", "-CAfile"),
        ],
        "certificate_expired" | "certificate_not_yet_valid" => &[
            ("openssl-verification-options", "-attime"),
            ("openssl-verify", "-CAfile"),
        ],
        "unsuitable_cert_purpose" => &[
            ("openssl-verification-options", "-purpose"),
            ("openssl-verify", "-CAfile"),
        ],
        "self_signed_cert" | "self_signed_cert_in_chain" | "cert_not_trusted" => {
            &[("openssl-verify", "-CAfile")]
        }
        _ => &[("openssl-verify", "-CAfile")],
    };
    let mut out = Vec::new();
    for (page, flag) in targets {
        if let Ok(cit) = lookup_corpus_option(corpus_root, release_series, page, flag) {
            out.push(cit);
        }
    }
    out
}

fn now_unix_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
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
    let rule_meta = load_chain_rule_metadata();
    let check_id = if req.untrusted.is_some() {
        CHECK_SUPPLIED_INTERMEDIATE
    } else {
        CHECK_OMITTED_INTERMEDIATE
    };
    let env_overrides = collect_openssl_env_override_names();
    let verified_at_unix = req.attime_unix.unwrap_or_else(now_unix_seconds);

    let mut prov = CheckProvenance {
        rule_id: rule_meta.id.clone(),
        check_id: check_id.to_string(),
        execution_mode: match &req.target {
            ChainTarget::HostBinary(_) => "host_binary".to_string(),
            ChainTarget::ContainerImage(_) => "container".to_string(),
        },
        implementation: "unknown".to_string(),
        version: "unknown".to_string(),
        release_series: String::new(),
        source_match: String::new(),
        verified_at_unix,
        attime_explicit: req.attime_unix.is_some(),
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
            purpose: req
                .purpose
                .clone()
                .unwrap_or_else(|| "unspecified".to_string()),
            x509_strict: req.x509_strict,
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
            rule_id: rule_meta.id.clone(),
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

    // Validate optional purpose token (alphanumeric/underscore/hyphen only, never starts with '-')
    if let Some(ref p) = req.purpose {
        if p.is_empty()
            || p.starts_with('-')
            || !p
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            return make_error(
                "error",
                None,
                "invalid_input",
                format!("invalid --purpose value '{p}'"),
                prov,
                Vec::new(),
            );
        }
    }

    // 1. Pre-check EVERY bound artifact before execution (rejects missing files, >limit, and private keys).
    let mut staged_bytes: BTreeMap<&'static str, Vec<u8>> = BTreeMap::new();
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
                staged_bytes.insert(label, chk.bytes);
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

    // 2. Stage validated bytes into a private 0700 temp directory to eliminate TOCTOU,
    //    `-flag` filename injection, and OpenSSL OSSL_STORE `:` URI confusion.
    let stage_dir = match create_private_stage_dir("chain") {
        Ok(d) => d,
        Err(e) => return make_error("error", None, "exec_failed", e, prov, Vec::new()),
    };
    let stage_root = stage_dir.join("root.pem");
    let stage_leaf = stage_dir.join("leaf.pem");
    let stage_int = stage_dir.join("int.pem");
    if let Err(e) = fs::write(&stage_root, &staged_bytes["root"])
        .and_then(|_| fs::write(&stage_leaf, &staged_bytes["leaf"]))
        .and_then(|_| {
            if let Some(u) = staged_bytes.get("untrusted") {
                fs::write(&stage_int, u)
            } else {
                Ok(())
            }
        })
    {
        let _ = fs::remove_dir_all(&stage_dir);
        return make_error(
            "error",
            None,
            "exec_failed",
            format!("stage validated inputs: {e}"),
            prov,
            Vec::new(),
        );
    }

    // 3. Execute against either an explicit host binary or an isolated read-only container image.
    let exec_res = match &req.target {
        ChainTarget::HostBinary(bin_path) => {
            let resolved = match fs::canonicalize(bin_path) {
                Ok(p) => p,
                Err(e) => {
                    let _ = fs::remove_dir_all(&stage_dir);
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
                    let _ = fs::remove_dir_all(&stage_dir);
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
                    let _ = fs::remove_dir_all(&stage_dir);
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
                    let _ = fs::remove_dir_all(&stage_dir);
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
                    let _ = fs::remove_dir_all(&stage_dir);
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

            if imp != "OpenSSL" {
                let _ = fs::remove_dir_all(&stage_dir);
                return make_error(
                    "not_run",
                    None,
                    "unsupported_build",
                    format!(
                        "unsupported implementation '{imp} {ver}' for {}; OpenSSL required",
                        rule_meta.id
                    ),
                    prov,
                    Vec::new(),
                );
            }
            let Some(series) = release_series_from_version(&ver) else {
                let _ = fs::remove_dir_all(&stage_dir);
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
            let base_cits = collect_citations_for_reason(corpus_root, &series, "ok");
            if base_cits.is_empty() {
                let _ = fs::remove_dir_all(&stage_dir);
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
            prov.source_match = if base_cits[0].source_tag == format!("openssl-{ver}") {
                "exact_patch".to_string()
            } else {
                format!("series_snapshot:{}", base_cits[0].source_tag)
            };

            let mut argv_owned: Vec<String> = vec![
                "verify".to_string(),
                "-CAfile".to_string(),
                stage_root.to_string_lossy().into_owned(),
                "-no-CApath".to_string(),
                "-no-CAstore".to_string(),
            ];
            if staged_bytes.contains_key("untrusted") {
                argv_owned.push("-untrusted".to_string());
                argv_owned.push(stage_int.to_string_lossy().into_owned());
            }
            if let Some(at) = req.attime_unix {
                argv_owned.push("-attime".to_string());
                argv_owned.push(at.to_string());
            }
            if let Some(ref p) = req.purpose {
                argv_owned.push("-purpose".to_string());
                argv_owned.push(p.clone());
            }
            if req.x509_strict {
                argv_owned.push("-x509_strict".to_string());
            }
            argv_owned.push("--".to_string());
            argv_owned.push(stage_leaf.to_string_lossy().into_owned());

            // Record logical argv using user-supplied paths (never leaking ephemeral stage dir paths).
            let mut logical_argv = vec![
                prov.binary_path.clone(),
                "verify".to_string(),
                "-CAfile".to_string(),
                req.root.to_string_lossy().into_owned(),
                "-no-CApath".to_string(),
                "-no-CAstore".to_string(),
            ];
            if let Some(ref u) = req.untrusted {
                logical_argv.push("-untrusted".to_string());
                logical_argv.push(u.to_string_lossy().into_owned());
            }
            if let Some(at) = req.attime_unix {
                logical_argv.push("-attime".to_string());
                logical_argv.push(at.to_string());
            }
            if let Some(ref p) = req.purpose {
                logical_argv.push("-purpose".to_string());
                logical_argv.push(p.clone());
            }
            if req.x509_strict {
                logical_argv.push("-x509_strict".to_string());
            }
            logical_argv.push("--".to_string());
            logical_argv.push(req.leaf.to_string_lossy().into_owned());
            prov.argv = logical_argv;

            let arg_refs: Vec<&str> = argv_owned.iter().map(String::as_str).collect();
            let res = run_bounded_argv(&resolved, &arg_refs, limits);
            (res, series)
        }
        ChainTarget::ContainerImage(image_ref) => {
            if image_ref.is_empty()
                || image_ref.starts_with('-')
                || image_ref.chars().any(char::is_whitespace)
            {
                let _ = fs::remove_dir_all(&stage_dir);
                return make_error(
                    "error",
                    None,
                    "invalid_input",
                    format!("invalid container image reference '{image_ref}'"),
                    prov,
                    Vec::new(),
                );
            }
            let Some(docker_bin) = find_docker_binary() else {
                let _ = fs::remove_dir_all(&stage_dir);
                return make_error(
                    "error",
                    None,
                    "container_runtime_unavailable",
                    "docker CLI not found on PATH".to_string(),
                    prov,
                    Vec::new(),
                );
            };
            let inspect_out = match run_bounded_argv_allow_env(
                &docker_bin,
                &["image", "inspect", "--format", "{{.Id}}", image_ref],
                limits,
                DOCKER_ALLOW_ENV,
            ) {
                Ok(o) if !o.timed_out && o.exit_code == 0 => o,
                Ok(o) => {
                    let diag = sanitize_stderr(&o.stderr);
                    let _ = fs::remove_dir_all(&stage_dir);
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
                    let _ = fs::remove_dir_all(&stage_dir);
                    return make_error("error", None, "container_error", e, prov, Vec::new());
                }
            };
            let resolved_digest = String::from_utf8_lossy(&inspect_out.stdout)
                .trim()
                .to_string();
            if resolved_digest.is_empty() || resolved_digest.starts_with('-') {
                let _ = fs::remove_dir_all(&stage_dir);
                return make_error(
                    "error",
                    None,
                    "container_error",
                    "docker image inspect returned empty or invalid image digest".to_string(),
                    prov,
                    Vec::new(),
                );
            }
            prov.image_digest = resolved_digest.clone();

            // Probe exact OpenSSL build inside the digest-pinned container (no tag TOCTOU).
            let probe_name = format!(
                "ciphertls-probe-{}-{}",
                std::process::id(),
                verified_at_unix
            );
            let ver_out = match run_bounded_argv_allow_env(
                &docker_bin,
                &[
                    "run",
                    "--rm",
                    "--name",
                    &probe_name,
                    "--network=none",
                    "--read-only",
                    "--cap-drop=ALL",
                    "--security-opt=no-new-privileges:true",
                    "--user",
                    "10001:10001",
                    "--pids-limit=64",
                    "--memory=128m",
                    "--cpus=1",
                    &resolved_digest,
                    "version",
                    "-a",
                ],
                limits,
                DOCKER_ALLOW_ENV,
            ) {
                Ok(o) if !o.timed_out && o.exit_code == 0 => o,
                Ok(o) => {
                    if o.timed_out {
                        let _ = run_bounded_argv_allow_env(
                            &docker_bin,
                            &["rm", "-f", &probe_name],
                            limits,
                            DOCKER_ALLOW_ENV,
                        );
                    }
                    let diag = sanitize_stderr(&o.stderr);
                    let _ = fs::remove_dir_all(&stage_dir);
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
                    let _ = fs::remove_dir_all(&stage_dir);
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
            // Fail-closed parity with host mode: reject non-OpenSSL container images.
            if imp != "OpenSSL" {
                let _ = fs::remove_dir_all(&stage_dir);
                return make_error(
                    "not_run",
                    None,
                    "unsupported_build",
                    format!("unsupported container implementation '{imp} {ver}'; OpenSSL required"),
                    prov,
                    Vec::new(),
                );
            }
            let Some(series) = release_series_from_version(&ver) else {
                let _ = fs::remove_dir_all(&stage_dir);
                return make_error(
                    "not_run",
                    None,
                    "unsupported_build",
                    format!("unrecognized container OpenSSL version '{ver}'"),
                    prov,
                    Vec::new(),
                );
            };
            prov.release_series = series.clone();
            let base_cits = collect_citations_for_reason(corpus_root, &series, "ok");
            if base_cits.is_empty() {
                let _ = fs::remove_dir_all(&stage_dir);
                return make_error(
                    "not_run",
                    None,
                    "corpus_missing",
                    format!("no pinned corpus snapshot for container OpenSSL {series}"),
                    prov,
                    Vec::new(),
                );
            }
            prov.source_match = if base_cits[0].source_tag == format!("openssl-{ver}") {
                "exact_patch".to_string()
            } else {
                format!("series_snapshot:{}", base_cits[0].source_tag)
            };

            let run_name = format!("ciphertls-run-{}-{}", std::process::id(), verified_at_unix);
            let mount_spec = format!(
                "type=bind,source={},target=/work,readonly",
                stage_dir.display()
            );
            let mut docker_args: Vec<String> = vec![
                "run".to_string(),
                "--rm".to_string(),
                "--name".to_string(),
                run_name.clone(),
                "--network=none".to_string(),
                "--read-only".to_string(),
                "--cap-drop=ALL".to_string(),
                "--security-opt=no-new-privileges:true".to_string(),
                "--user".to_string(),
                "10001:10001".to_string(),
                "--pids-limit=64".to_string(),
                "--memory=128m".to_string(),
                "--cpus=1".to_string(),
                "--mount".to_string(),
                mount_spec,
                resolved_digest,
                "verify".to_string(),
                "-CAfile".to_string(),
                "/work/root.pem".to_string(),
                "-no-CApath".to_string(),
                "-no-CAstore".to_string(),
            ];
            if staged_bytes.contains_key("untrusted") {
                docker_args.push("-untrusted".to_string());
                docker_args.push("/work/int.pem".to_string());
            }
            if let Some(at) = req.attime_unix {
                docker_args.push("-attime".to_string());
                docker_args.push(at.to_string());
            }
            if let Some(ref p) = req.purpose {
                docker_args.push("-purpose".to_string());
                docker_args.push(p.clone());
            }
            if req.x509_strict {
                docker_args.push("-x509_strict".to_string());
            }
            docker_args.push("--".to_string());
            docker_args.push("/work/leaf.pem".to_string());

            prov.argv = std::iter::once("docker".to_string())
                .chain(docker_args.iter().cloned())
                .collect();
            let arg_refs: Vec<&str> = docker_args.iter().map(String::as_str).collect();
            let res = run_bounded_argv_allow_env(&docker_bin, &arg_refs, limits, DOCKER_ALLOW_ENV);
            if let Ok(ref o) = res {
                if o.timed_out {
                    let _ = run_bounded_argv_allow_env(
                        &docker_bin,
                        &["rm", "-f", &run_name],
                        limits,
                        DOCKER_ALLOW_ENV,
                    );
                }
            }
            (res, series)
        }
    };

    let _ = fs::remove_dir_all(&stage_dir);
    let (out_res, series) = exec_res;
    let out = match out_res {
        Ok(o) => o,
        Err(e) => return make_error("error", None, "exec_failed", e, prov, Vec::new()),
    };

    if out.timed_out {
        return make_error(
            "error",
            None,
            "exec_timeout",
            format!("verify timed out after {}ms", limits.exec_timeout_ms),
            prov,
            Vec::new(),
        );
    }

    if out.stdout_truncated || out.stderr_truncated {
        return make_error(
            "error",
            Some(out.exit_code),
            "output_too_large",
            "verify output exceeded frozen byte limits".to_string(),
            prov,
            Vec::new(),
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
                Vec::new(),
            )
        }
        Some(observation) => {
            let citations = collect_citations_for_reason(corpus_root, &series, &observation.reason);
            let assertion = evaluate_assertion(
                &observation,
                req.expect_outcome.as_deref(),
                req.expect_reason.as_deref(),
            );
            CheckResult {
                schema: SCHEMA_CHECK_RESULT.to_string(),
                rule_id: rule_meta.id,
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
///
/// Always verifies against the pinned corpus snapshot rather than blindly trusting embedded text.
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

    // Choose target (page, option) from override, first recorded citation, or observation reason.
    let obs_reason = obj
        .get("observation")
        .and_then(JsonValue::as_object)
        .and_then(|o| o.get("reason"))
        .and_then(JsonValue::as_str)
        .unwrap_or("");

    let (default_page, default_opt) = match obs_reason {
        "certificate_expired" | "certificate_not_yet_valid" => {
            ("openssl-verification-options", "-attime")
        }
        "unsuitable_cert_purpose" => ("openssl-verification-options", "-purpose"),
        "self_signed_cert" | "self_signed_cert_in_chain" | "cert_not_trusted" => {
            ("openssl-verify", "-CAfile")
        }
        _ => ("openssl-verify", "-untrusted"),
    };

    let target_opt = option_override.unwrap_or(default_opt);
    let target_norm = if target_opt.starts_with('-') {
        target_opt.to_string()
    } else {
        format!("-{target_opt}")
    };

    // Resolve directly from the pinned corpus for `series` (never trusting tampered embedded text),
    // checking both the page referenced in recorded citations and standard verify option pages.
    let mut page_candidates = vec![default_page.to_string()];
    if let Some(cits) = obj.get("citations").and_then(JsonValue::as_array) {
        for cv in cits {
            if let Some(co) = cv.as_object() {
                if co.get("option").and_then(JsonValue::as_str) == Some(target_norm.as_str()) {
                    if let Some(pg) = co.get("page").and_then(JsonValue::as_str) {
                        if !page_candidates.iter().any(|p| p == pg) {
                            page_candidates.insert(0, pg.to_string());
                        }
                    }
                }
            }
        }
    }
    for fallback in ["openssl-verify", "openssl-verification-options"] {
        if !page_candidates.iter().any(|p| p == fallback) {
            page_candidates.push(fallback.to_string());
        }
    }

    let mut last_err = String::new();
    for pg in &page_candidates {
        match lookup_corpus_option(corpus_root, &series, pg, &target_norm) {
            Ok(cit) => {
                return ExplainResult {
                    schema: SCHEMA_EXPLAIN_RESULT.to_string(),
                    supported: true,
                    context_source: "check_result".to_string(),
                    implementation: imp,
                    version: ver,
                    release: series,
                    citation: Some(cit),
                    error: String::new(),
                };
            }
            Err(e) => last_err = e,
        }
    }

    ExplainResult {
        schema: SCHEMA_EXPLAIN_RESULT.to_string(),
        supported: false,
        context_source: "check_result".to_string(),
        implementation: imp,
        version: ver,
        release: series,
        citation: None,
        error: last_err,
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
    fn parses_valid_and_multi_error_verify_outputs_strictly() {
        let ok = parse_verify_output(0, b"/tmp/leaf.pem: OK\n", b"").expect("ok");
        assert_eq!(ok.outcome, "valid");
        assert_eq!(ok.reason, "ok");

        let multi = parse_verify_output(
            2,
            b"",
            b"DC=example, DC=com\nerror 20 at 1 depth lookup: unable to get local issuer certificate\nO=M\xc3\xbcnchen GmbH\nerror 10 at 0 depth lookup: certificate has expired\nerror /tmp/leaf.pem: verification failed\n",
        )
        .expect("multi error");
        assert_eq!(multi.outcome, "invalid");
        assert_eq!(multi.reason, "unable_to_get_local_issuer");
        assert_eq!(multi.error_depth, Some(1));
        assert_eq!(multi.verified_subject, "DC=example, DC=com");
        assert_eq!(multi.errors.len(), 2);
        assert_eq!(multi.errors[1].reason, "certificate_expired");
        assert_eq!(multi.errors[1].depth, 0);

        // Arbitrary nonzero exit without verify diagnostic MUST NOT produce an invalid verdict.
        assert!(parse_verify_output(2, b"", b"verify: Unrecognized flag -bogus\n").is_none());
        assert!(parse_verify_output(1, b"", b"Error loading file missing.pem\n").is_none());
        assert!(parse_verify_output(0, b"unexpected stdout\n", b"").is_none());
    }

    #[test]
    fn utf8_truncation_never_panics_on_multibyte_subjects() {
        let long_utf8 = "O=München ".repeat(40);
        let cleaned = sanitize_stderr(long_utf8.as_bytes());
        assert!(cleaned.ends_with("..."));
    }

    #[test]
    fn chain_rule_yaml_is_loaded_and_matches_constants() {
        let meta = load_chain_rule_metadata();
        assert_eq!(meta.id, RULE_CORRECTNESS_CHAIN);
        assert!(meta.versions.contains(&"3.0".to_string()));
        assert!(meta.versions.contains(&"3.5".to_string()));
        assert!(meta.versions.contains(&"4.1".to_string()));
        assert!(meta
            .check_ids
            .contains(&CHECK_SUPPLIED_INTERMEDIATE.to_string()));
        assert!(meta
            .check_ids
            .contains(&CHECK_OMITTED_INTERMEDIATE.to_string()));
    }

    #[test]
    fn missing_input_and_private_key_cannot_satisfy_negative_assertion() {
        let corpus = repo_corpus_root();
        let limits = Limits::m0_chain();

        let missing_req = ChainCheckRequest {
            target: ChainTarget::HostBinary(PathBuf::from("/usr/bin/openssl")),
            root: PathBuf::from("/nonexistent-root-ciphertls.pem"),
            untrusted: None,
            leaf: PathBuf::from("/nonexistent-leaf-ciphertls.pem"),
            expect_outcome: Some("invalid".to_string()),
            expect_reason: Some("unable_to_get_local_issuer".to_string()),
            attime_unix: None,
            purpose: None,
            x509_strict: false,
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
            target: ChainTarget::HostBinary(PathBuf::from("/usr/bin/openssl")),
            root: cert_path,
            untrusted: None,
            leaf: key_path,
            expect_outcome: Some("invalid".to_string()),
            expect_reason: Some("unable_to_get_local_issuer".to_string()),
            attime_unix: None,
            purpose: None,
            x509_strict: false,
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
    fn explain_stays_pinned_to_result_execution_release_and_ignores_tampered_embedded_text() {
        let corpus = repo_corpus_root();
        let result_35 = r#"{
            "schema": "check-result/v1",
            "rule_id": "correctness/chain",
            "check_id": "omitted-intermediate",
            "provenance": {
                "implementation": "OpenSSL",
                "version": "3.5.9",
                "release_series": "3.5"
            },
            "citations": [{
                "page": "openssl-verify",
                "section": "OPTIONS",
                "option": "-untrusted",
                "text": "TAMPERED POISONED TEXT"
            }]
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
        assert!(!cit.text.contains("TAMPERED"));

        let libressl =
            explain_option_for_release(&corpus, "LibreSSL", "3.3", "openssl-verify", "-untrusted");
        assert!(!libressl.supported);
        assert!(libressl.error.contains("LibreSSL"));
    }
}
