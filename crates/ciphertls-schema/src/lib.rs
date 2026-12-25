//! Language-neutral wire schemas for CipherTLS Core (`spec/companion-result-v1.md`).

pub mod json;
pub mod sha256;

use std::collections::BTreeMap;

use json::{parse_json, JsonValue};
use sha256::sha256_hex;

pub const CLI_VERSION: &str = env!("CARGO_PKG_VERSION");

pub const SCHEMA_VERSION: &str = "ciphertls-version/v1";
pub const SCHEMA_HOST_PROBE: &str = "host-probe/v1";
pub const SCHEMA_REFERENCE_PACK: &str = "reference-pack/v1";
pub const SCHEMA_REFERENCE_LOOKUP: &str = "reference-lookup/v1";
pub const SCHEMA_REFERENCE_REFRESH: &str = "reference-refresh/v1";
pub const SCHEMA_COMPANION_PLAN: &str = "companion-plan/v1";
pub const SCHEMA_COMPANION_RESULT: &str = "companion-result/v1";
pub const SCHEMA_DRIFT_REPORT: &str = "drift-report/v1";
pub const SCHEMA_HOST_STACK: &str = "host-stack/v1";
pub const SCHEMA_CORPUS_INDEX: &str = "corpus-index/v1";
pub const SCHEMA_CORPUS_DIFF: &str = "corpus-diff/v1";
pub const SCHEMA_CHECK_RESULT: &str = "check-result/v1";
pub const SCHEMA_EXPLAIN_RESULT: &str = "explain-result/v1";

pub const SUPPORTED_SCHEMAS: &[&str] = &[
    SCHEMA_VERSION,
    SCHEMA_HOST_PROBE,
    SCHEMA_HOST_STACK,
    SCHEMA_REFERENCE_PACK,
    SCHEMA_REFERENCE_LOOKUP,
    SCHEMA_REFERENCE_REFRESH,
    SCHEMA_COMPANION_PLAN,
    SCHEMA_COMPANION_RESULT,
    SCHEMA_DRIFT_REPORT,
    SCHEMA_CORPUS_INDEX,
    SCHEMA_CORPUS_DIFF,
    SCHEMA_CHECK_RESULT,
    SCHEMA_EXPLAIN_RESULT,
];

/// Frozen M6 resource limits (`docs/findings-m6.md`, `spec/companion-result-v1.md`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limits {
    pub max_input_bytes: u64,
    pub max_stdout_bytes: u64,
    pub max_stderr_bytes: u64,
    pub exec_timeout_ms: u64,
    pub max_reference_fetch_bytes: u64,
}

impl Limits {
    pub const fn m6_frozen() -> Self {
        Self {
            max_input_bytes: 65_536,
            max_stdout_bytes: 4_096,
            max_stderr_bytes: 8_192,
            exec_timeout_ms: 5_000,
            max_reference_fetch_bytes: 262_144,
        }
    }

    /// M0 chain verification limits: supports real root CA bundles and PQC (ML-DSA/SLH-DSA) chains.
    pub const fn m0_chain() -> Self {
        Self {
            max_input_bytes: 524_288,
            max_stdout_bytes: 16_384,
            max_stderr_bytes: 32_768,
            exec_timeout_ms: 10_000,
            max_reference_fetch_bytes: 262_144,
        }
    }

    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "max_input_bytes".to_string(),
            JsonValue::Int(self.max_input_bytes as i64),
        );
        m.insert(
            "max_stdout_bytes".to_string(),
            JsonValue::Int(self.max_stdout_bytes as i64),
        );
        m.insert(
            "max_stderr_bytes".to_string(),
            JsonValue::Int(self.max_stderr_bytes as i64),
        );
        m.insert(
            "exec_timeout_ms".to_string(),
            JsonValue::Int(self.exec_timeout_ms as i64),
        );
        m.insert(
            "max_reference_fetch_bytes".to_string(),
            JsonValue::Int(self.max_reference_fetch_bytes as i64),
        );
        JsonValue::Object(m)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionInfo {
    pub schema: String,
    pub cli_version: String,
    pub supported_schemas: Vec<String>,
}

impl VersionInfo {
    pub fn current() -> Self {
        Self {
            schema: SCHEMA_VERSION.to_string(),
            cli_version: CLI_VERSION.to_string(),
            supported_schemas: SUPPORTED_SCHEMAS.iter().map(|s| s.to_string()).collect(),
        }
    }

    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("schema".to_string(), JsonValue::String(self.schema.clone()));
        m.insert(
            "cli_version".to_string(),
            JsonValue::String(self.cli_version.clone()),
        );
        m.insert(
            "supported_schemas".to_string(),
            JsonValue::Array(
                self.supported_schemas
                    .iter()
                    .map(|s| JsonValue::String(s.clone()))
                    .collect(),
            ),
        );
        JsonValue::Object(m)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostProbe {
    pub schema: String,
    pub binary_path: String,
    pub binary_sha256: String,
    pub implementation: String,
    pub version: String,
    pub raw_first_line: String,
    pub supported: bool,
    pub env_overrides: Vec<String>,
    pub error: String,
}

impl HostProbe {
    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("schema".to_string(), JsonValue::String(self.schema.clone()));
        m.insert(
            "binary_path".to_string(),
            JsonValue::String(self.binary_path.clone()),
        );
        m.insert(
            "binary_sha256".to_string(),
            JsonValue::String(self.binary_sha256.clone()),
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
            "raw_first_line".to_string(),
            JsonValue::String(self.raw_first_line.clone()),
        );
        m.insert("supported".to_string(), JsonValue::Bool(self.supported));
        m.insert(
            "env_overrides".to_string(),
            JsonValue::Array(
                self.env_overrides
                    .iter()
                    .map(|s| JsonValue::String(s.clone()))
                    .collect(),
            ),
        );
        m.insert("error".to_string(), JsonValue::String(self.error.clone()));
        JsonValue::Object(m)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackSection {
    pub name: String,
    pub locator: String,
    pub sha256: String,
    pub affected_workflows: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackPage {
    pub page: String,
    pub file: String,
    pub source_url: String,
    pub source_sha256: String,
    pub sections: Vec<PackSection>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReferencePack {
    pub schema: String,
    pub pack_id: String,
    pub implementation: String,
    pub version: String,
    pub source_release: String,
    pub source_tag_sha: String,
    pub source_commit: String,
    pub last_checked_utc: String,
    pub refresh_error: String,
    pub pages: Vec<PackPage>,
}

impl ReferencePack {
    pub fn from_json_str(input: &str) -> Result<Self, String> {
        let v = parse_json(input).map_err(|e| e.to_string())?;
        let obj = v.as_object().ok_or("reference pack root must be object")?;
        let schema = req_str(obj, "schema")?;
        if schema != SCHEMA_REFERENCE_PACK {
            return Err(format!("unsupported reference pack schema: {schema}"));
        }
        let pages_val = obj
            .get("pages")
            .and_then(JsonValue::as_array)
            .ok_or("missing pages array")?;
        let mut pages = Vec::with_capacity(pages_val.len());
        for pv in pages_val {
            let po = pv.as_object().ok_or("page entry must be object")?;
            let secs_val = po
                .get("sections")
                .and_then(JsonValue::as_array)
                .ok_or("missing sections array")?;
            let mut sections = Vec::with_capacity(secs_val.len());
            for sv in secs_val {
                let so = sv.as_object().ok_or("section entry must be object")?;
                let wf_val = so
                    .get("affected_workflows")
                    .and_then(JsonValue::as_array)
                    .ok_or("missing affected_workflows array")?;
                let mut affected_workflows = Vec::with_capacity(wf_val.len());
                for w in wf_val {
                    affected_workflows.push(
                        w.as_str()
                            .ok_or("affected_workflows item must be string")?
                            .to_string(),
                    );
                }
                sections.push(PackSection {
                    name: req_str(so, "name")?,
                    locator: req_str(so, "locator")?,
                    sha256: req_str(so, "sha256")?,
                    affected_workflows,
                });
            }
            pages.push(PackPage {
                page: req_str(po, "page")?,
                file: req_str(po, "file")?,
                source_url: req_str(po, "source_url")?,
                source_sha256: req_str(po, "source_sha256")?,
                sections,
            });
        }
        Ok(Self {
            schema,
            pack_id: req_str(obj, "pack_id")?,
            implementation: req_str(obj, "implementation")?,
            version: req_str(obj, "version")?,
            source_release: req_str(obj, "source_release")?,
            source_tag_sha: opt_str(obj, "source_tag_sha"),
            source_commit: req_str(obj, "source_commit")?,
            last_checked_utc: req_str(obj, "last_checked_utc")?,
            refresh_error: opt_str(obj, "refresh_error"),
            pages,
        })
    }

    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("schema".to_string(), JsonValue::String(self.schema.clone()));
        m.insert(
            "pack_id".to_string(),
            JsonValue::String(self.pack_id.clone()),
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
            "source_release".to_string(),
            JsonValue::String(self.source_release.clone()),
        );
        m.insert(
            "source_tag_sha".to_string(),
            JsonValue::String(self.source_tag_sha.clone()),
        );
        m.insert(
            "source_commit".to_string(),
            JsonValue::String(self.source_commit.clone()),
        );
        m.insert(
            "last_checked_utc".to_string(),
            JsonValue::String(self.last_checked_utc.clone()),
        );
        m.insert(
            "refresh_error".to_string(),
            JsonValue::String(self.refresh_error.clone()),
        );
        let pages = self
            .pages
            .iter()
            .map(|p| {
                let mut pm = BTreeMap::new();
                pm.insert("page".to_string(), JsonValue::String(p.page.clone()));
                pm.insert("file".to_string(), JsonValue::String(p.file.clone()));
                pm.insert(
                    "source_url".to_string(),
                    JsonValue::String(p.source_url.clone()),
                );
                pm.insert(
                    "source_sha256".to_string(),
                    JsonValue::String(p.source_sha256.clone()),
                );
                let secs = p
                    .sections
                    .iter()
                    .map(|s| {
                        let mut sm = BTreeMap::new();
                        sm.insert("name".to_string(), JsonValue::String(s.name.clone()));
                        sm.insert("locator".to_string(), JsonValue::String(s.locator.clone()));
                        sm.insert("sha256".to_string(), JsonValue::String(s.sha256.clone()));
                        sm.insert(
                            "affected_workflows".to_string(),
                            JsonValue::Array(
                                s.affected_workflows
                                    .iter()
                                    .map(|w| JsonValue::String(w.clone()))
                                    .collect(),
                            ),
                        );
                        JsonValue::Object(sm)
                    })
                    .collect();
                pm.insert("sections".to_string(), JsonValue::Array(secs));
                JsonValue::Object(pm)
            })
            .collect();
        m.insert("pages".to_string(), JsonValue::Array(pages));
        JsonValue::Object(m)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReferenceStatus {
    pub supported: bool,
    pub source_url: String,
    pub source_commit: String,
    pub source_sha256: String,
    pub source_release: String,
    pub section_locator: String,
    pub section_sha256: String,
    pub offline: bool,
    pub last_checked_utc: String,
    pub refresh_error: String,
}

impl ReferenceStatus {
    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("supported".to_string(), JsonValue::Bool(self.supported));
        m.insert(
            "source_url".to_string(),
            JsonValue::String(self.source_url.clone()),
        );
        m.insert(
            "source_commit".to_string(),
            JsonValue::String(self.source_commit.clone()),
        );
        m.insert(
            "source_sha256".to_string(),
            JsonValue::String(self.source_sha256.clone()),
        );
        m.insert(
            "source_release".to_string(),
            JsonValue::String(self.source_release.clone()),
        );
        m.insert(
            "section_locator".to_string(),
            JsonValue::String(self.section_locator.clone()),
        );
        m.insert(
            "section_sha256".to_string(),
            JsonValue::String(self.section_sha256.clone()),
        );
        m.insert("offline".to_string(), JsonValue::Bool(self.offline));
        m.insert(
            "last_checked_utc".to_string(),
            JsonValue::String(self.last_checked_utc.clone()),
        );
        m.insert(
            "refresh_error".to_string(),
            JsonValue::String(self.refresh_error.clone()),
        );
        JsonValue::Object(m)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReferenceLookup {
    pub schema: String,
    pub supported: bool,
    pub implementation: String,
    pub version: String,
    pub page: String,
    pub section: String,
    pub section_text: String,
    pub reference_status: ReferenceStatus,
    pub affected_workflows: Vec<String>,
    pub error: String,
}

impl ReferenceLookup {
    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("schema".to_string(), JsonValue::String(self.schema.clone()));
        m.insert("supported".to_string(), JsonValue::Bool(self.supported));
        m.insert(
            "implementation".to_string(),
            JsonValue::String(self.implementation.clone()),
        );
        m.insert(
            "version".to_string(),
            JsonValue::String(self.version.clone()),
        );
        m.insert("page".to_string(), JsonValue::String(self.page.clone()));
        m.insert(
            "section".to_string(),
            JsonValue::String(self.section.clone()),
        );
        m.insert(
            "section_text".to_string(),
            JsonValue::String(self.section_text.clone()),
        );
        m.insert(
            "reference_status".to_string(),
            self.reference_status.to_json_value(),
        );
        m.insert(
            "affected_workflows".to_string(),
            JsonValue::Array(
                self.affected_workflows
                    .iter()
                    .map(|s| JsonValue::String(s.clone()))
                    .collect(),
            ),
        );
        m.insert("error".to_string(), JsonValue::String(self.error.clone()));
        JsonValue::Object(m)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionInfo {
    pub status: String,
    pub exit_code: i32,
    pub error_kind: String,
    pub diagnostic: String,
}

impl ExecutionInfo {
    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("status".to_string(), JsonValue::String(self.status.clone()));
        m.insert(
            "exit_code".to_string(),
            JsonValue::Int(self.exit_code as i64),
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
pub struct ExpiryObservation {
    pub kind: String,
    pub raw_not_after: String,
    pub not_after_utc: String,
}

impl ExpiryObservation {
    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("kind".to_string(), JsonValue::String(self.kind.clone()));
        m.insert(
            "raw_not_after".to_string(),
            JsonValue::String(self.raw_not_after.clone()),
        );
        m.insert(
            "not_after_utc".to_string(),
            JsonValue::String(self.not_after_utc.clone()),
        );
        JsonValue::Object(m)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Provenance {
    pub task_id: String,
    pub binary_path: String,
    pub binary_sha256: String,
    pub implementation: String,
    pub version: String,
    pub argv: Vec<String>,
    pub input_path: String,
    pub input_sha256: String,
    pub plan_sha256: String,
    pub env_overrides: Vec<String>,
}

impl Provenance {
    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "task_id".to_string(),
            JsonValue::String(self.task_id.clone()),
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
            "implementation".to_string(),
            JsonValue::String(self.implementation.clone()),
        );
        m.insert(
            "version".to_string(),
            JsonValue::String(self.version.clone()),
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
        m.insert(
            "input_path".to_string(),
            JsonValue::String(self.input_path.clone()),
        );
        m.insert(
            "input_sha256".to_string(),
            JsonValue::String(self.input_sha256.clone()),
        );
        m.insert(
            "plan_sha256".to_string(),
            JsonValue::String(self.plan_sha256.clone()),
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
pub struct CompanionPlan {
    pub schema: String,
    pub task_id: String,
    pub plan_sha256: String,
    pub provenance: Provenance,
    pub reference_status: ReferenceStatus,
    pub limits: Limits,
    pub error: String,
}

impl CompanionPlan {
    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("schema".to_string(), JsonValue::String(self.schema.clone()));
        m.insert(
            "task_id".to_string(),
            JsonValue::String(self.task_id.clone()),
        );
        m.insert(
            "plan_sha256".to_string(),
            JsonValue::String(self.plan_sha256.clone()),
        );
        m.insert("provenance".to_string(), self.provenance.to_json_value());
        m.insert(
            "reference_status".to_string(),
            self.reference_status.to_json_value(),
        );
        m.insert("limits".to_string(), self.limits.to_json_value());
        m.insert("error".to_string(), JsonValue::String(self.error.clone()));
        JsonValue::Object(m)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompanionResult {
    pub schema: String,
    pub execution: ExecutionInfo,
    pub observation: Option<ExpiryObservation>,
    pub assertion: String,
    pub provenance: Provenance,
    pub reference_status: ReferenceStatus,
}

impl CompanionResult {
    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("schema".to_string(), JsonValue::String(self.schema.clone()));
        m.insert("execution".to_string(), self.execution.to_json_value());
        m.insert(
            "observation".to_string(),
            match &self.observation {
                Some(obs) => obs.to_json_value(),
                None => JsonValue::Null,
            },
        );
        m.insert(
            "assertion".to_string(),
            JsonValue::String(self.assertion.clone()),
        );
        m.insert("provenance".to_string(), self.provenance.to_json_value());
        m.insert(
            "reference_status".to_string(),
            self.reference_status.to_json_value(),
        );
        JsonValue::Object(m)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SectionChange {
    pub locator: String,
    pub old_sha256: String,
    pub new_sha256: String,
    pub affected_workflows: Vec<String>,
}

impl SectionChange {
    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "locator".to_string(),
            JsonValue::String(self.locator.clone()),
        );
        m.insert(
            "old_sha256".to_string(),
            JsonValue::String(self.old_sha256.clone()),
        );
        m.insert(
            "new_sha256".to_string(),
            JsonValue::String(self.new_sha256.clone()),
        );
        m.insert(
            "affected_workflows".to_string(),
            JsonValue::Array(
                self.affected_workflows
                    .iter()
                    .map(|s| JsonValue::String(s.clone()))
                    .collect(),
            ),
        );
        JsonValue::Object(m)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriftReport {
    pub schema: String,
    pub pack_id: String,
    pub source_commit: String,
    pub changed_sections: Vec<SectionChange>,
    pub removed_sections: Vec<String>,
    pub unparsable_sections: Vec<String>,
    pub affected_workflows: Vec<String>,
    pub runtime_recheck_required: bool,
    pub explanation_review_required: bool,
}

impl DriftReport {
    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("schema".to_string(), JsonValue::String(self.schema.clone()));
        m.insert(
            "pack_id".to_string(),
            JsonValue::String(self.pack_id.clone()),
        );
        m.insert(
            "source_commit".to_string(),
            JsonValue::String(self.source_commit.clone()),
        );
        m.insert(
            "changed_sections".to_string(),
            JsonValue::Array(
                self.changed_sections
                    .iter()
                    .map(SectionChange::to_json_value)
                    .collect(),
            ),
        );
        m.insert(
            "removed_sections".to_string(),
            JsonValue::Array(
                self.removed_sections
                    .iter()
                    .map(|s| JsonValue::String(s.clone()))
                    .collect(),
            ),
        );
        m.insert(
            "unparsable_sections".to_string(),
            JsonValue::Array(
                self.unparsable_sections
                    .iter()
                    .map(|s| JsonValue::String(s.clone()))
                    .collect(),
            ),
        );
        m.insert(
            "affected_workflows".to_string(),
            JsonValue::Array(
                self.affected_workflows
                    .iter()
                    .map(|s| JsonValue::String(s.clone()))
                    .collect(),
            ),
        );
        m.insert(
            "runtime_recheck_required".to_string(),
            JsonValue::Bool(self.runtime_recheck_required),
        );
        m.insert(
            "explanation_review_required".to_string(),
            JsonValue::Bool(self.explanation_review_required),
        );
        JsonValue::Object(m)
    }
}

/// Computes the canonical `plan_sha256` binding task, binary, input, reference, and limits.
pub fn compute_plan_sha256(
    prov: &Provenance,
    ref_status: &ReferenceStatus,
    limits: &Limits,
) -> String {
    let mut m = BTreeMap::new();
    m.insert(
        "task_id".to_string(),
        JsonValue::String(prov.task_id.clone()),
    );
    m.insert(
        "binary_path".to_string(),
        JsonValue::String(prov.binary_path.clone()),
    );
    m.insert(
        "binary_sha256".to_string(),
        JsonValue::String(prov.binary_sha256.clone()),
    );
    m.insert(
        "implementation".to_string(),
        JsonValue::String(prov.implementation.clone()),
    );
    m.insert(
        "version".to_string(),
        JsonValue::String(prov.version.clone()),
    );
    m.insert(
        "argv".to_string(),
        JsonValue::Array(
            prov.argv
                .iter()
                .map(|s| JsonValue::String(s.clone()))
                .collect(),
        ),
    );
    m.insert(
        "input_sha256".to_string(),
        JsonValue::String(prov.input_sha256.clone()),
    );
    m.insert(
        "source_commit".to_string(),
        JsonValue::String(ref_status.source_commit.clone()),
    );
    m.insert(
        "section_sha256".to_string(),
        JsonValue::String(ref_status.section_sha256.clone()),
    );
    m.insert("limits".to_string(), limits.to_json_value());
    let canonical = JsonValue::Object(m).to_canonical_string();
    sha256_hex(canonical.as_bytes())
}

fn req_str(obj: &BTreeMap<String, JsonValue>, key: &str) -> Result<String, String> {
    obj.get(key)
        .and_then(JsonValue::as_str)
        .map(|s| s.to_string())
        .ok_or_else(|| format!("missing string field '{key}'"))
}

fn opt_str(obj: &BTreeMap<String, JsonValue>, key: &str) -> String {
    obj.get(key)
        .and_then(JsonValue::as_str)
        .map(|s| s.to_string())
        .unwrap_or_default()
}
