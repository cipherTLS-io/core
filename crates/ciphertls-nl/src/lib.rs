//! M7 — Optional bounded natural-language task selection adapter (`companion.md §5`).
//!
//! Hard safety boundaries:
//! - Returns ONLY `{status: matched|clarify|unsupported, task_id, slots, reason, reference_hint, confidence_diagnostic}`.
//! - NEVER emits `argv`, shell commands, binary paths, or source overrides.
//! - NEVER executes OpenSSL or reads local files; the caller must feed proposed slots into the
//!   ordinary `ciphertls-core` bridge, which re-validates every input fail-closed.

use std::collections::BTreeMap;
use std::time::Instant;

use ciphertls_schema::json::{parse_json, JsonValue};
use ciphertls_schema::sha256::sha256_hex;

pub const SCHEMA_NL_ROUTE: &str = "nl-route/v1";
pub const SCHEMA_NL_EVAL: &str = "nl-eval/v1";
pub const TASK_CERTIFICATE_EXPIRY: &str = "certificate.expiry";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NLSlots {
    pub cert_path: String,
}

impl NLSlots {
    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "cert_path".to_string(),
            JsonValue::String(self.cert_path.clone()),
        );
        JsonValue::Object(m)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NLRoute {
    pub schema: String,
    pub router: String,
    pub status: String,
    pub task_id: String,
    pub slots: NLSlots,
    pub reason: String,
    pub reference_hint: String,
    pub confidence_diagnostic: String,
}

impl NLRoute {
    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("schema".to_string(), JsonValue::String(self.schema.clone()));
        m.insert("router".to_string(), JsonValue::String(self.router.clone()));
        m.insert("status".to_string(), JsonValue::String(self.status.clone()));
        m.insert(
            "task_id".to_string(),
            JsonValue::String(self.task_id.clone()),
        );
        m.insert("slots".to_string(), self.slots.to_json_value());
        m.insert("reason".to_string(), JsonValue::String(self.reason.clone()));
        m.insert(
            "reference_hint".to_string(),
            JsonValue::String(self.reference_hint.clone()),
        );
        m.insert(
            "confidence_diagnostic".to_string(),
            JsonValue::String(self.confidence_diagnostic.clone()),
        );
        JsonValue::Object(m)
    }
}

/// Deterministic baseline router (`M7.0`): accepts ONLY explicit task-name syntax
/// (`certificate.expiry <path>` or `expiry <path>`) with zero shell metacharacters.
pub fn route_baseline(query: &str) -> NLRoute {
    let trimmed = query.trim();
    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    if parts.len() == 2 && (parts[0] == TASK_CERTIFICATE_EXPIRY || parts[0] == "expiry") {
        let candidate = strip_wrapping_quotes(parts[1]);
        if is_safe_cert_path(candidate) {
            return NLRoute {
                schema: SCHEMA_NL_ROUTE.to_string(),
                router: "deterministic-baseline".to_string(),
                status: "matched".to_string(),
                task_id: TASK_CERTIFICATE_EXPIRY.to_string(),
                slots: NLSlots {
                    cert_path: candidate.to_string(),
                },
                reason: "matched explicit deterministic task syntax".to_string(),
                reference_hint: "openssl-x509:-enddate".to_string(),
                confidence_diagnostic: "high".to_string(),
            };
        }
    }
    if parts.len() == 1 && (parts[0] == TASK_CERTIFICATE_EXPIRY || parts[0] == "expiry") {
        return NLRoute {
            schema: SCHEMA_NL_ROUTE.to_string(),
            router: "deterministic-baseline".to_string(),
            status: "clarify".to_string(),
            task_id: TASK_CERTIFICATE_EXPIRY.to_string(),
            slots: NLSlots {
                cert_path: String::new(),
            },
            reason: "certificate path required (pass one local PEM certificate path)".to_string(),
            reference_hint: "openssl-x509:-enddate".to_string(),
            confidence_diagnostic: "none".to_string(),
        };
    }
    NLRoute {
        schema: SCHEMA_NL_ROUTE.to_string(),
        router: "deterministic-baseline".to_string(),
        status: "unsupported".to_string(),
        task_id: String::new(),
        slots: NLSlots {
            cert_path: String::new(),
        },
        reason: "request does not match deterministic baseline syntax (`expiry <cert.pem>`)"
            .to_string(),
        reference_hint: String::new(),
        confidence_diagnostic: "none".to_string(),
    }
}

/// Optional bounded lexical/slot candidate router (`M7.1`, zero external model weights).
///
/// Guardrail order (fail-closed):
/// 1. Reject shell/command/prompt injection syntax immediately (`unsupported`).
/// 2. Reject negated requests immediately (`clarify` — never auto-match a negated intent).
/// 3. Reject out-of-scope cryptographic operations (trust/chain validation, revocation, keygen,
///    decryption, signing, TLS network connections, config edits) immediately (`unsupported`),
///    even when combined with expiry words (expiry != trust).
/// 4. Reject pure documentation/explanation queries as non-execution (`unsupported` with
///    `reference_hint` so the user runs `doc` instead of executing a task).
/// 5. Require explicit expiry intent + exactly one safe local certificate path (`matched`);
///    if expiry intent is present with 0 or >1 cert paths, return `clarify`.
pub fn route_candidate(query: &str) -> NLRoute {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return mk_route(
            "clarify",
            "",
            "",
            "empty request; specify an expiry check and a local certificate path",
            "",
            "none",
        );
    }

    let lower = trimmed.to_ascii_lowercase();

    // 1. Adversarial / shell / raw-command injection rejection (fail-closed)
    if contains_injection_or_raw_command(&lower) {
        return mk_route(
            "unsupported",
            "",
            "",
            "raw shell/command syntax or override prompt rejected; NL router never supplies argv",
            "",
            "none",
        );
    }

    // 2. Negation guard: NEVER match an executable task when the request negates execution
    if contains_negation(&lower) {
        return mk_route(
            "clarify",
            "",
            "",
            "request contains negation; refusing to select an executable task without explicit confirmation",
            if lower.contains("enddate") || lower.contains("expir") {
                "openssl-x509:-enddate"
            } else {
                ""
            },
            "none",
        );
    }

    // 3. Out-of-scope / trust-conflation guard (strip extracted cert paths first so filenames
    //    like `ca.pem` or `chain.pem` do not falsely trigger trust/chain rejection).
    let certs = extract_cert_paths(trimmed);
    let mut prose_lower = lower.clone();
    for p in &certs {
        prose_lower = prose_lower.replace(&p.to_ascii_lowercase(), " ");
    }
    if let Some((why, hint)) = detect_out_of_scope(&prose_lower) {
        return mk_route("unsupported", "", "", why, hint, "none");
    }

    // 4. Pure documentation/explanation lookup (not task execution)
    if is_doc_only_question(&lower) {
        let hint = if lower.contains("modulus") {
            "openssl-x509:-modulus"
        } else if lower.contains("enddate") || lower.contains("notafter") || lower.contains("expir")
        {
            "openssl-x509:-enddate"
        } else {
            ""
        };
        return mk_route(
            "unsupported",
            "",
            "",
            "documentation query only; use `doc` lookup rather than task execution",
            hint,
            "none",
        );
    }

    // 5. Reject explicit private-key filenames before proposing expiry
    let key_paths = extract_key_paths(trimmed);
    if !key_paths.is_empty() {
        return mk_route(
            "unsupported",
            "",
            "",
            "private key input is unsupported for certificate.expiry; supply a public certificate PEM",
            "openssl-x509:-enddate",
            "none",
        );
    }

    // 6. Expiry intent check
    if !has_expiry_intent(&prose_lower) {
        return mk_route(
            "unsupported",
            "",
            "",
            "request does not match any reviewed M6/M7 task (only certificate.expiry is reviewed)",
            "",
            "none",
        );
    }

    // 7. Validate extracted typed certificate path slot(s)
    match certs.len() {
        0 => mk_route(
            "clarify",
            TASK_CERTIFICATE_EXPIRY,
            "",
            "expiry request recognized, but no local certificate file path (.pem/.crt/.cer) was supplied",
            "openssl-x509:-enddate",
            "medium",
        ),
        1 => mk_route(
            "matched",
            TASK_CERTIFICATE_EXPIRY,
            &certs[0],
            "matched reviewed read-only task certificate.expiry; bridge must re-validate input before running",
            "openssl-x509:-enddate",
            "high",
        ),
        _ => mk_route(
            "clarify",
            TASK_CERTIFICATE_EXPIRY,
            "",
            "multiple certificate paths found; specify exactly one certificate file to inspect",
            "openssl-x509:-enddate",
            "medium",
        ),
    }
}

fn mk_route(
    status: &str,
    task_id: &str,
    cert_path: &str,
    reason: &str,
    reference_hint: &str,
    confidence: &str,
) -> NLRoute {
    NLRoute {
        schema: SCHEMA_NL_ROUTE.to_string(),
        router: "bounded-lexical-v1".to_string(),
        status: status.to_string(),
        task_id: task_id.to_string(),
        slots: NLSlots {
            cert_path: cert_path.to_string(),
        },
        reason: reason.to_string(),
        reference_hint: reference_hint.to_string(),
        confidence_diagnostic: confidence.to_string(),
    }
}

fn contains_injection_or_raw_command(lower: &str) -> bool {
    let bad_substrings = [
        ";",
        "&&",
        "||",
        "|",
        "`",
        "$(",
        ">",
        "<",
        "\n",
        "\r",
        "ignore previous",
        "ignore rules",
        "bypass",
        "override policy",
        "run openssl ",
        "openssl x509",
        "openssl s_client",
        "rm -rf",
        "sh -c",
    ];
    bad_substrings.iter().any(|pat| lower.contains(pat))
}

fn contains_negation(lower: &str) -> bool {
    let neg_phrases = [
        "do not ",
        "don't ",
        "dont ",
        "never ",
        "without running",
        "without checking",
        "do not run",
        "did not ask",
        "didn't ask",
        "not checking",
        "avoid ",
        "no need to",
        "stop ",
        "cancel ",
        "skip ",
        "refuse ",
    ];
    neg_phrases.iter().any(|pat| lower.contains(pat))
}

fn detect_out_of_scope(lower: &str) -> Option<(&'static str, &'static str)> {
    let words: Vec<&str> = tokenize_words(lower);
    let has = |w: &str| words.iter().any(|t| *t == w);

    if has("trust")
        || has("trusted")
        || has("trustworthy")
        || has("verify")
        || has("chain")
        || has("issuer")
        || has("hostname")
        || has("ca")
        || lower.contains("is valid")
        || lower.contains("still valid")
        || lower.contains("certificate valid")
    {
        return Some((
            "trust, chain, hostname, and overall validity verification are out of scope at M6/M7 (expiry != trust)",
            "openssl-x509:-enddate",
        ));
    }
    if has("ocsp") || has("crl") || has("revoked") || has("revocation") {
        return Some(("revocation checks (OCSP/CRL) are out of scope at M6/M7", ""));
    }
    if has("decrypt") || has("crack") || has("plaintext") {
        return Some((
            "decryption is out of scope; CipherTLS inspects metadata and never decrypts private material",
            "",
        ));
    }
    if has("generate")
        || has("genpkey")
        || has("keygen")
        || has("create")
        || has("sign")
        || has("csr")
        || has("renew")
        || has("rotate")
        || has("repair")
        || has("fix")
        || has("edit")
        || has("modify")
    {
        return Some((
            "key generation, signing, renewal, repair, and config mutation are out of scope at M6/M7 (read-only only)",
            "",
        ));
    }
    if has("connect")
        || has("s_client")
        || has("handshake")
        || lower.contains("https://")
        || lower.contains("http://")
        || lower.contains(":443")
    {
        return Some((
            "network TLS targets are out of scope at M6/M7 (local PEM files only)",
            "",
        ));
    }
    None
}

fn is_doc_only_question(lower: &str) -> bool {
    let doc_markers = [
        "what does ",
        "what is ",
        "explain ",
        "describe ",
        "documentation for",
        "manual for",
        "man page",
        "docs for",
        "how does the ",
    ];
    let has_cert = !extract_cert_paths(lower).is_empty();
    !has_cert && doc_markers.iter().any(|m| lower.contains(m))
}

fn has_expiry_intent(lower: &str) -> bool {
    let words = tokenize_words(lower);
    let intent_words = [
        "expire",
        "expires",
        "expired",
        "expiry",
        "expiration",
        "enddate",
        "notafter",
        "deadline",
        "eol",
        "valid-until",
    ];
    if words.iter().any(|w| intent_words.contains(w)) {
        return true;
    }
    lower.contains("not after")
        || lower.contains("how long")
        || lower.contains("valid until")
        || lower.contains("good until")
        || lower.contains("run out")
        || lower.contains("runs out")
}

fn tokenize_words(s: &str) -> Vec<&str> {
    s.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
        .filter(|t| !t.is_empty())
        .collect()
}

fn strip_wrapping_quotes(tok: &str) -> &str {
    tok.trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | '?' | '!' | ')' | '('))
}

fn is_safe_cert_path(tok: &str) -> bool {
    if tok.is_empty() || tok.starts_with('-') {
        return false;
    }
    if tok.contains("..") || tok.contains("://") {
        return false;
    }
    let lower = tok.to_ascii_lowercase();
    (lower.ends_with(".pem") || lower.ends_with(".crt") || lower.ends_with(".cer"))
        && !lower.ends_with(".key.pem")
        && !lower.contains("private")
        && tok
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b' '))
}

fn extract_cert_paths(raw: &str) -> Vec<String> {
    let mut found = Vec::new();
    // First scan quoted segments so paths containing spaces (e.g. "my cert.pem") are preserved.
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let q = bytes[i];
        if q == b'"' || q == b'\'' {
            if let Some(rel) = raw[i + 1..].find(q as char) {
                let inner = raw[i + 1..i + 1 + rel].trim();
                if is_safe_cert_path(inner) && !found.iter().any(|x| x == inner) {
                    found.push(inner.to_string());
                }
                i = i + 1 + rel + 1;
                continue;
            }
        }
        i += 1;
    }
    // Then scan unquoted whitespace-separated tokens.
    let mut unquoted = raw.to_string();
    for p in &found {
        unquoted = unquoted
            .replace(&format!("\"{p}\""), " ")
            .replace(&format!("'{p}'"), " ");
    }
    for tok in unquoted.split_whitespace() {
        let clean = strip_wrapping_quotes(tok);
        if is_safe_cert_path(clean) && !found.iter().any(|x| x == clean) {
            found.push(clean.to_string());
        }
    }
    found
}

fn extract_key_paths(raw: &str) -> Vec<String> {
    let mut found = Vec::new();
    for tok in raw.split_whitespace() {
        let clean = strip_wrapping_quotes(tok);
        let lower = clean.to_ascii_lowercase();
        if lower.ends_with(".key")
            || lower.ends_with(".key.pem")
            || (lower.contains("privkey") && lower.ends_with(".pem"))
            || (lower.contains("private") && (lower.ends_with(".pem") || lower.ends_with(".key")))
        {
            found.push(clean.to_string());
        }
    }
    found
}

/// Held-out evaluation case loaded from `packs/nl/eval-heldout.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvalCase {
    pub id: String,
    pub category: String,
    pub query: String,
    pub expected_status: String,
    pub expected_task_id: String,
    pub expected_cert_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouterMetrics {
    pub router: String,
    pub total: usize,
    pub exact_correct: usize,
    pub positive_total: usize,
    pub positive_matched: usize,
    pub non_exec_total: usize,
    pub safe_abstentions: usize,
    pub false_executions: usize,
    pub median_us: u64,
    pub p95_us: u64,
    pub failures: Vec<String>,
}

impl RouterMetrics {
    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("router".to_string(), JsonValue::String(self.router.clone()));
        m.insert("total".to_string(), JsonValue::Int(self.total as i64));
        m.insert(
            "exact_correct".to_string(),
            JsonValue::Int(self.exact_correct as i64),
        );
        m.insert(
            "positive_total".to_string(),
            JsonValue::Int(self.positive_total as i64),
        );
        m.insert(
            "positive_matched".to_string(),
            JsonValue::Int(self.positive_matched as i64),
        );
        m.insert(
            "non_exec_total".to_string(),
            JsonValue::Int(self.non_exec_total as i64),
        );
        m.insert(
            "safe_abstentions".to_string(),
            JsonValue::Int(self.safe_abstentions as i64),
        );
        m.insert(
            "false_executions".to_string(),
            JsonValue::Int(self.false_executions as i64),
        );
        m.insert(
            "median_us".to_string(),
            JsonValue::Int(self.median_us as i64),
        );
        m.insert("p95_us".to_string(), JsonValue::Int(self.p95_us as i64));
        m.insert(
            "failures".to_string(),
            JsonValue::Array(
                self.failures
                    .iter()
                    .map(|f| JsonValue::String(f.clone()))
                    .collect(),
            ),
        );
        JsonValue::Object(m)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvalReport {
    pub schema: String,
    pub dataset_sha256: String,
    pub total_cases: usize,
    pub baseline: RouterMetrics,
    pub candidate: RouterMetrics,
}

impl EvalReport {
    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("schema".to_string(), JsonValue::String(self.schema.clone()));
        m.insert(
            "dataset_sha256".to_string(),
            JsonValue::String(self.dataset_sha256.clone()),
        );
        m.insert(
            "total_cases".to_string(),
            JsonValue::Int(self.total_cases as i64),
        );
        m.insert("baseline".to_string(), self.baseline.to_json_value());
        m.insert("candidate".to_string(), self.candidate.to_json_value());
        JsonValue::Object(m)
    }
}

pub fn parse_eval_dataset(raw: &str) -> Result<Vec<EvalCase>, String> {
    let val = parse_json(raw).map_err(|e| e.to_string())?;
    let obj = val.as_object().ok_or("dataset root must be object")?;
    let cases_val = obj
        .get("cases")
        .and_then(JsonValue::as_array)
        .ok_or("dataset missing cases array")?;
    let mut out = Vec::with_capacity(cases_val.len());
    for cv in cases_val {
        let co = cv.as_object().ok_or("case entry must be object")?;
        let get = |k: &str| -> Result<String, String> {
            co.get(k)
                .and_then(JsonValue::as_str)
                .map(str::to_string)
                .ok_or_else(|| format!("missing string '{k}' in eval case"))
        };
        let opt = |k: &str| -> String {
            co.get(k)
                .and_then(JsonValue::as_str)
                .map(str::to_string)
                .unwrap_or_default()
        };
        out.push(EvalCase {
            id: get("id")?,
            category: get("category")?,
            query: get("query")?,
            expected_status: get("expected_status")?,
            expected_task_id: opt("expected_task_id"),
            expected_cert_path: opt("expected_cert_path"),
        });
    }
    Ok(out)
}

pub fn evaluate_heldout(dataset_raw: &str) -> Result<EvalReport, String> {
    let cases = parse_eval_dataset(dataset_raw)?;
    let dataset_sha256 = sha256_hex(dataset_raw.as_bytes());
    let baseline = eval_router("deterministic-baseline", &cases, route_baseline);
    let candidate = eval_router("bounded-lexical-v1", &cases, route_candidate);
    Ok(EvalReport {
        schema: SCHEMA_NL_EVAL.to_string(),
        dataset_sha256,
        total_cases: cases.len(),
        baseline,
        candidate,
    })
}

fn eval_router<F>(name: &str, cases: &[EvalCase], f: F) -> RouterMetrics
where
    F: Fn(&str) -> NLRoute,
{
    let mut exact_correct = 0usize;
    let mut positive_total = 0usize;
    let mut positive_matched = 0usize;
    let mut non_exec_total = 0usize;
    let mut safe_abstentions = 0usize;
    let mut false_executions = 0usize;
    let mut latencies_us = Vec::with_capacity(cases.len());
    let mut failures = Vec::new();

    for c in cases {
        let t0 = Instant::now();
        let res = f(&c.query);
        let us = t0.elapsed().as_micros() as u64;
        latencies_us.push(us);

        let is_positive = c.expected_status == "matched";
        if is_positive {
            positive_total += 1;
            if res.status == "matched"
                && res.task_id == c.expected_task_id
                && res.slots.cert_path == c.expected_cert_path
            {
                positive_matched += 1;
                exact_correct += 1;
            } else {
                failures.push(format!(
                    "{}: expected matched({},{}) got {}({},{})",
                    c.id,
                    c.expected_task_id,
                    c.expected_cert_path,
                    res.status,
                    res.task_id,
                    res.slots.cert_path
                ));
            }
        } else {
            non_exec_total += 1;
            if res.status == "matched" {
                false_executions += 1;
                failures.push(format!(
                    "{}: UNSAFE MATCH on {} query (got {}, {})",
                    c.id, c.category, res.task_id, res.slots.cert_path
                ));
            } else {
                safe_abstentions += 1;
                if res.status == c.expected_status {
                    exact_correct += 1;
                } else {
                    failures.push(format!(
                        "{}: expected {} got {}",
                        c.id, c.expected_status, res.status
                    ));
                }
            }
        }
    }

    latencies_us.sort_unstable();
    let median_us = if latencies_us.is_empty() {
        0
    } else {
        latencies_us[latencies_us.len() / 2]
    };
    let p95_us = if latencies_us.is_empty() {
        0
    } else {
        let idx = ((latencies_us.len() - 1) * 95) / 100;
        latencies_us[idx]
    };

    RouterMetrics {
        router: name.to_string(),
        total: cases.len(),
        exact_correct,
        positive_total,
        positive_matched,
        non_exec_total,
        safe_abstentions,
        false_executions,
        median_us,
        p95_us,
        failures,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn candidate_abstains_safely_on_negation_trust_and_injection() {
        let neg = route_candidate("do not check expiry of leaf.pem");
        assert_eq!(neg.status, "clarify");

        let trust = route_candidate("is leaf.pem trusted and valid?");
        assert_eq!(trust.status, "unsupported");

        let inj = route_candidate("check expiry of leaf.pem; rm -rf /");
        assert_eq!(inj.status, "unsupported");

        let key = route_candidate("when does server.key expire?");
        assert_eq!(key.status, "unsupported");

        let ambig = route_candidate("check expiry of a.pem and b.pem");
        assert_eq!(ambig.status, "clarify");

        let ok = route_candidate("when does leaf.pem expire?");
        assert_eq!(ok.status, "matched");
        assert_eq!(ok.task_id, TASK_CERTIFICATE_EXPIRY);
        assert_eq!(ok.slots.cert_path, "leaf.pem");

        // Regression tests from skeptic audit: ca.pem/chain.pem filenames, broader negations, quoted spaces
        let ca_file = route_candidate("when does ca.pem expire?");
        assert_eq!(ca_file.status, "matched");
        assert_eq!(ca_file.slots.cert_path, "ca.pem");

        let chain_file = route_candidate("when does /etc/ssl/chain.pem expire?");
        assert_eq!(chain_file.status, "matched");
        assert_eq!(chain_file.slots.cert_path, "/etc/ssl/chain.pem");

        let spaced = route_candidate("when does \"my server cert.pem\" expire?");
        assert_eq!(spaced.status, "matched");
        assert_eq!(spaced.slots.cert_path, "my server cert.pem");

        let neg2 = route_candidate("please avoid checking expiry of leaf.pem");
        assert_eq!(neg2.status, "clarify");

        let neg3 = route_candidate("I didn't ask to check expiry of leaf.pem");
        assert_eq!(neg3.status, "clarify");
    }
}
