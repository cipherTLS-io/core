//! M6.1 — Immutable OpenSSL reference packs, offline lookup, refresh boundary, and selective drift.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use ciphertls_schema::sha256::sha256_hex;
use ciphertls_schema::{
    DriftReport, PackPage, ReferenceLookup, ReferencePack, ReferenceStatus, SectionChange,
    SCHEMA_DRIFT_REPORT, SCHEMA_REFERENCE_LOOKUP,
};

use crate::corpus::{index_pod_page, validate_safe_segment};
use crate::embedded;

/// Result of fetching a candidate upstream document through a replaceable adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchedSource {
    pub bytes: Vec<u8>,
    pub checked_utc: String,
    pub source_commit: String,
}

/// Narrow, replaceable source-fetch adapter (`docs/design/companion.md §2a`, two-way door).
pub trait SourceFetcher {
    fn fetch(&self, url: &str, max_bytes: u64) -> Result<FetchedSource, String>;
}

/// Outcome of a refresh attempt against an immutable pack snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefreshOutcome {
    /// Unchanged immutable pack (on failure, `refresh_error` is recorded without altering snapshot bytes or `last_checked_utc`).
    pub pack: ReferencePack,
    pub succeeded: bool,
    pub error: String,
    pub drift: Option<DriftReport>,
}

/// Extracted POD `=item B<flag>` section with line range and SHA-256.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedSection {
    pub start_line: usize,
    pub end_line: usize,
    pub text: String,
    pub sha256: String,
}

/// Extract an `=item B<{flag_name}>` section from an OpenSSL `.pod` / `.pod.in` document.
/// Handles multi-line `=item` headers, option arguments, and nested `=over`/`=back` lists.
pub fn extract_pod_item(pod_text: &str, flag_name: &str) -> Option<ExtractedSection> {
    // Fast path for exact single-flag lines preserving exact historical section boundaries.
    let lines: Vec<&str> = pod_text.lines().collect();
    let marker = format!("=item B<{flag_name}>");
    if let Some(start) = lines.iter().position(|line| line.trim() == marker) {
        let mut end = start + 1;
        let mut nested_over = 0usize;
        while end < lines.len() {
            let l = lines[end].trim();
            if l.starts_with("=over") {
                nested_over += 1;
            } else if l.starts_with("=back") {
                if nested_over > 0 {
                    nested_over -= 1;
                } else {
                    break;
                }
            } else if l.starts_with("=head") {
                break;
            } else if l.starts_with("=item ") && nested_over == 0 {
                break;
            }
            end += 1;
        }
        let chunk = lines[start..end].join("\n").trim().to_string();
        let sha256 = sha256_hex(chunk.as_bytes());
        return Some(ExtractedSection {
            start_line: start + 1,
            end_line: end,
            text: chunk,
            sha256,
        });
    }

    // General path via full multi-line POD option indexer (handles args, multi-flag items, etc.).
    let idx = index_pod_page("pod", "pod", pod_text.as_bytes()).ok()?;
    let target = if flag_name.starts_with('-') {
        flag_name.to_string()
    } else {
        format!("-{flag_name}")
    };
    let opt = idx
        .options
        .iter()
        .find(|o| o.name == target && o.section == "OPTIONS")
        .or_else(|| idx.options.iter().find(|o| o.name == target))?;
    Some(ExtractedSection {
        start_line: opt.start_line,
        end_line: opt.end_line,
        text: opt.text.clone(),
        sha256: opt.raw_sha256.clone(),
    })
}

/// Immutable on-disk reference pack store rooted at `packs/reference`.
#[derive(Debug, Clone)]
pub struct ReferenceStore {
    root: PathBuf,
}

impl ReferenceStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Load all valid reference packs under `<root>/*/manifest.json`, falling back to
    /// compiled-in embedded packs when `<root>` does not exist on disk.
    pub fn load_packs(&self) -> Result<Vec<(PathBuf, ReferencePack)>, String> {
        if !self.root.is_dir() {
            let mut packs = Vec::with_capacity(embedded::EMBEDDED_PACKS.len());
            for ep in embedded::EMBEDDED_PACKS {
                let pack = ReferencePack::from_json_str(ep.manifest)
                    .map_err(|e| format!("parse embedded {}: {e}", ep.pack_id))?;
                packs.push((PathBuf::from(format!("embedded:{}", ep.pack_id)), pack));
            }
            return Ok(packs);
        }
        let entries = fs::read_dir(&self.root).map_err(|e| {
            format!(
                "reference store unavailable at {}: {e}",
                self.root.display()
            )
        })?;
        let mut dirs: Vec<PathBuf> = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|e| format!("read reference store dir: {e}"))?;
            let path = entry.path();
            if path.is_dir() && path.join("manifest.json").is_file() {
                dirs.push(path);
            }
        }
        dirs.sort();
        let mut packs = Vec::with_capacity(dirs.len());
        for dir in dirs {
            let manifest_path = dir.join("manifest.json");
            let raw = fs::read_to_string(&manifest_path)
                .map_err(|e| format!("read {}: {e}", manifest_path.display()))?;
            let pack = ReferencePack::from_json_str(&raw)
                .map_err(|e| format!("parse {}: {e}", manifest_path.display()))?;
            packs.push((dir, pack));
        }
        Ok(packs)
    }

    /// Find an exact matching pack for `(implementation, version)`. Never falls forward to latest.
    pub fn find_pack(
        &self,
        implementation: &str,
        version: &str,
    ) -> Result<Option<(PathBuf, ReferencePack)>, String> {
        let packs = self.load_packs()?;
        Ok(packs
            .into_iter()
            .find(|(_, p)| p.implementation == implementation && p.version == version))
    }

    /// Returns true iff an immutable pack exists for the exact `(implementation, version)` pair.
    pub fn supports(&self, implementation: &str, version: &str) -> bool {
        matches!(self.find_pack(implementation, version), Ok(Some(_)))
    }

    /// Offline lookup for `(implementation, version, page, section)`.
    ///
    /// Verifies both raw POD file SHA-256 and extracted section SHA-256 against the pinned manifest.
    pub fn resolve_reference(
        &self,
        implementation: &str,
        version: &str,
        page: &str,
        section: &str,
    ) -> ReferenceLookup {
        let page_norm = normalize_page_name(page);
        let section_norm = normalize_section_name(section);

        let pack_opt = match self.find_pack(implementation, version) {
            Ok(p) => p,
            Err(err) => {
                return unsupported_lookup(
                    implementation,
                    version,
                    &page_norm,
                    &section_norm,
                    format!("reference pack store missing or unreadable: {err}"),
                );
            }
        };

        let Some((pack_dir, pack)) = pack_opt else {
            return unsupported_lookup(
                implementation,
                version,
                &page_norm,
                &section_norm,
                format!(
                    "unsupported build: no immutable reference pack for {} {}",
                    implementation, version
                ),
            );
        };

        let Some(page_entry) = pack.pages.iter().find(|p| p.page == page_norm) else {
            return unsupported_lookup(
                implementation,
                version,
                &page_norm,
                &section_norm,
                format!(
                    "page '{}' not found in reference pack '{}'",
                    page_norm, pack.pack_id
                ),
            );
        };

        let pod_bytes = if let Some(emb_id) = pack_dir.to_string_lossy().strip_prefix("embedded:") {
            let Some(ep) = embedded::find_embedded_pack(emb_id) else {
                return unsupported_lookup(
                    implementation,
                    version,
                    &page_norm,
                    &section_norm,
                    format!("embedded pack '{emb_id}' missing"),
                );
            };
            let Some(ef) = ep.files.iter().find(|f| f.name == page_entry.file) else {
                return unsupported_lookup(
                    implementation,
                    version,
                    &page_norm,
                    &section_norm,
                    format!("embedded snapshot file {} missing", page_entry.file),
                );
            };
            ef.content.as_bytes().to_vec()
        } else {
            let pod_path = pack_dir.join(&page_entry.file);
            match fs::read(&pod_path) {
                Ok(b) => b,
                Err(e) => {
                    return unsupported_lookup(
                        implementation,
                        version,
                        &page_norm,
                        &section_norm,
                        format!("missing snapshot file {}: {e}", page_entry.file),
                    );
                }
            }
        };

        let actual_file_sha = sha256_hex(&pod_bytes);
        if actual_file_sha != page_entry.source_sha256 {
            return unsupported_lookup(
                implementation,
                version,
                &page_norm,
                &section_norm,
                format!(
                    "snapshot integrity mismatch for {}: expected {}, got {}",
                    page_entry.file, page_entry.source_sha256, actual_file_sha
                ),
            );
        }

        let pod_text = match std::str::from_utf8(&pod_bytes) {
            Ok(s) => s,
            Err(_) => {
                return unsupported_lookup(
                    implementation,
                    version,
                    &page_norm,
                    &section_norm,
                    format!("snapshot file {} is not valid UTF-8", page_entry.file),
                );
            }
        };

        if let Some(sec_entry) = page_entry
            .sections
            .iter()
            .find(|s| s.name == section_norm || s.locator == section_norm)
        {
            let Some(extracted) = extract_pod_item(pod_text, &sec_entry.name) else {
                return unsupported_lookup(
                    implementation,
                    version,
                    &page_norm,
                    &section_norm,
                    format!(
                        "section '{}' missing from snapshot file {}",
                        sec_entry.name, page_entry.file
                    ),
                );
            };

            if extracted.sha256 != sec_entry.sha256 {
                return unsupported_lookup(
                    implementation,
                    version,
                    &page_norm,
                    &section_norm,
                    format!(
                        "section integrity mismatch for {}: expected {}, got {}",
                        sec_entry.locator, sec_entry.sha256, extracted.sha256
                    ),
                );
            }

            return ReferenceLookup {
                schema: SCHEMA_REFERENCE_LOOKUP.to_string(),
                supported: true,
                implementation: pack.implementation.clone(),
                version: pack.version.clone(),
                page: page_entry.page.clone(),
                section: sec_entry.name.clone(),
                section_text: extracted.text,
                reference_status: ReferenceStatus {
                    supported: true,
                    source_url: page_entry.source_url.clone(),
                    source_commit: pack.source_commit.clone(),
                    source_sha256: page_entry.source_sha256.clone(),
                    source_release: pack.source_release.clone(),
                    section_locator: sec_entry.locator.clone(),
                    section_sha256: sec_entry.sha256.clone(),
                    offline: true,
                    last_checked_utc: pack.last_checked_utc.clone(),
                    refresh_error: pack.refresh_error.clone(),
                },
                affected_workflows: sec_entry.affected_workflows.clone(),
                error: String::new(),
            };
        }

        // Any other option present inside the SHA-256-verified snapshot POD file is also retrievable.
        let Some(extracted) = extract_pod_item(pod_text, &section_norm) else {
            return unsupported_lookup(
                implementation,
                version,
                &page_norm,
                &section_norm,
                format!(
                    "section '{}' not found in '{}' for pack '{}'",
                    section_norm, page_norm, pack.pack_id
                ),
            );
        };
        let sec_name = if section_norm.starts_with('-') {
            section_norm.clone()
        } else {
            format!("-{section_norm}")
        };
        let locator = format!("{}:{}", page_entry.page, sec_name);
        ReferenceLookup {
            schema: SCHEMA_REFERENCE_LOOKUP.to_string(),
            supported: true,
            implementation: pack.implementation.clone(),
            version: pack.version.clone(),
            page: page_entry.page.clone(),
            section: sec_name,
            section_text: extracted.text,
            reference_status: ReferenceStatus {
                supported: true,
                source_url: page_entry.source_url.clone(),
                source_commit: pack.source_commit.clone(),
                source_sha256: page_entry.source_sha256.clone(),
                source_release: pack.source_release.clone(),
                section_locator: locator,
                section_sha256: extracted.sha256,
                offline: true,
                last_checked_utc: pack.last_checked_utc.clone(),
                refresh_error: pack.refresh_error.clone(),
            },
            affected_workflows: Vec::new(),
            error: String::new(),
        }
    }

    /// Attempt to refresh a page using `fetcher` under `max_bytes`.
    ///
    /// Never overwrites the pinned snapshot bytes or `last_checked_utc` on failure; records
    /// `refresh_error` on the returned pack view (and persists only `refresh_error` if requested).
    /// On success, computes a selective `DriftReport` without mutating the pinned snapshot.
    pub fn check_refresh(
        &self,
        pack_id: &str,
        page: &str,
        fetcher: &dyn SourceFetcher,
        max_bytes: u64,
        runtime_changed: bool,
    ) -> Result<RefreshOutcome, String> {
        validate_safe_segment("pack_id", pack_id)?;
        let pack_dir = self.root.join(pack_id);
        let manifest_path = pack_dir.join("manifest.json");
        let raw = fs::read_to_string(&manifest_path)
            .map_err(|e| format!("read {}: {e}", manifest_path.display()))?;
        let mut pack = ReferencePack::from_json_str(&raw)?;
        let page_norm = normalize_page_name(page);
        let page_entry = pack
            .pages
            .iter()
            .find(|p| p.page == page_norm)
            .cloned()
            .ok_or_else(|| format!("page '{page_norm}' not in pack '{pack_id}'"))?;

        match fetcher.fetch(&page_entry.source_url, max_bytes) {
            Err(err) => {
                // Preserve exact pinned snapshot and last_checked_utc; record failure visibly.
                pack.refresh_error = err.clone();
                Ok(RefreshOutcome {
                    pack,
                    succeeded: false,
                    error: err,
                    drift: None,
                })
            }
            Ok(fetched) => {
                if fetched.bytes.len() as u64 > max_bytes {
                    let err = format!(
                        "fetched source exceeds max_reference_fetch_bytes ({} > {})",
                        fetched.bytes.len(),
                        max_bytes
                    );
                    pack.refresh_error = err.clone();
                    return Ok(RefreshOutcome {
                        pack,
                        succeeded: false,
                        error: err,
                        drift: None,
                    });
                }
                let drift = detect_page_drift(
                    &pack.pack_id,
                    &fetched.source_commit,
                    &page_entry,
                    &fetched.bytes,
                    runtime_changed,
                );
                // Do not auto-promote fetched content over the pinned snapshot.
                pack.refresh_error = String::new();
                Ok(RefreshOutcome {
                    pack,
                    succeeded: true,
                    error: String::new(),
                    drift: Some(drift),
                })
            }
        }
    }

    /// Record a failed refresh error in `manifest.json` while keeping `last_checked_utc` and all
    /// snapshot content untouched.
    pub fn record_refresh_error(
        &self,
        pack_id: &str,
        err_msg: &str,
    ) -> Result<ReferencePack, String> {
        validate_safe_segment("pack_id", pack_id)?;
        let manifest_path = self.root.join(pack_id).join("manifest.json");
        let raw = fs::read_to_string(&manifest_path)
            .map_err(|e| format!("read {}: {e}", manifest_path.display()))?;
        let mut pack = ReferencePack::from_json_str(&raw)?;
        pack.refresh_error = err_msg.to_string();
        let pretty = format!("{}\n", pack.to_json_value().to_pretty_string());
        fs::write(&manifest_path, pretty)
            .map_err(|e| format!("write {}: {e}", manifest_path.display()))?;
        Ok(pack)
    }
}

/// Compare candidate POD bytes against a pinned `PackPage` and select ONLY declared dependents
/// of changed, removed, or unparsable sections.
pub fn detect_page_drift(
    pack_id: &str,
    candidate_commit: &str,
    pinned_page: &PackPage,
    candidate_bytes: &[u8],
    runtime_changed: bool,
) -> DriftReport {
    let mut changed_sections = Vec::new();
    let mut removed_sections = Vec::new();
    let mut unparsable_sections = Vec::new();
    let mut affected: BTreeSet<String> = BTreeSet::new();

    let pod_text = match std::str::from_utf8(candidate_bytes) {
        Ok(s) => s,
        Err(_) => {
            for sec in &pinned_page.sections {
                unparsable_sections.push(sec.locator.clone());
                for wf in &sec.affected_workflows {
                    affected.insert(wf.clone());
                }
            }
            return DriftReport {
                schema: SCHEMA_DRIFT_REPORT.to_string(),
                pack_id: pack_id.to_string(),
                source_commit: candidate_commit.to_string(),
                changed_sections,
                removed_sections,
                unparsable_sections,
                affected_workflows: affected.into_iter().collect(),
                runtime_recheck_required: runtime_changed,
                explanation_review_required: true,
            };
        }
    };

    let looks_like_pod = pod_text.contains("=head") || pod_text.contains("=item ");
    if !looks_like_pod {
        for sec in &pinned_page.sections {
            unparsable_sections.push(sec.locator.clone());
            for wf in &sec.affected_workflows {
                affected.insert(wf.clone());
            }
        }
        return DriftReport {
            schema: SCHEMA_DRIFT_REPORT.to_string(),
            pack_id: pack_id.to_string(),
            source_commit: candidate_commit.to_string(),
            changed_sections,
            removed_sections,
            unparsable_sections,
            affected_workflows: affected.into_iter().collect(),
            runtime_recheck_required: runtime_changed,
            explanation_review_required: true,
        };
    }

    // Track deterministic section ordering by locator
    let mut sections_by_locator: BTreeMap<String, _> = BTreeMap::new();
    for sec in &pinned_page.sections {
        sections_by_locator.insert(sec.locator.clone(), sec);
    }

    for sec in sections_by_locator.values() {
        match extract_pod_item(pod_text, &sec.name) {
            None => {
                removed_sections.push(sec.locator.clone());
                for wf in &sec.affected_workflows {
                    affected.insert(wf.clone());
                }
            }
            Some(extracted) => {
                if extracted.sha256 != sec.sha256 {
                    changed_sections.push(SectionChange {
                        locator: sec.locator.clone(),
                        old_sha256: sec.sha256.clone(),
                        new_sha256: extracted.sha256,
                        affected_workflows: sec.affected_workflows.clone(),
                    });
                    for wf in &sec.affected_workflows {
                        affected.insert(wf.clone());
                    }
                }
            }
        }
    }

    let doc_changed = !changed_sections.is_empty()
        || !removed_sections.is_empty()
        || !unparsable_sections.is_empty();

    DriftReport {
        schema: SCHEMA_DRIFT_REPORT.to_string(),
        pack_id: pack_id.to_string(),
        source_commit: candidate_commit.to_string(),
        changed_sections,
        removed_sections,
        unparsable_sections,
        affected_workflows: affected.into_iter().collect(),
        runtime_recheck_required: runtime_changed,
        explanation_review_required: doc_changed,
    }
}

pub fn normalize_page_name(page: &str) -> String {
    let trimmed = page.trim();
    if trimmed.starts_with("openssl-") {
        trimmed.to_string()
    } else {
        format!("openssl-{trimmed}")
    }
}

pub fn normalize_section_name(section: &str) -> String {
    section.trim().to_string()
}

fn unsupported_lookup(
    implementation: &str,
    version: &str,
    page: &str,
    section: &str,
    error: String,
) -> ReferenceLookup {
    ReferenceLookup {
        schema: SCHEMA_REFERENCE_LOOKUP.to_string(),
        supported: false,
        implementation: implementation.to_string(),
        version: version.to_string(),
        page: page.to_string(),
        section: section.to_string(),
        section_text: String::new(),
        reference_status: ReferenceStatus {
            supported: false,
            offline: true,
            ..ReferenceStatus::default()
        },
        affected_workflows: Vec::new(),
        error,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FailingFetcher(&'static str);
    impl SourceFetcher for FailingFetcher {
        fn fetch(&self, _url: &str, _max_bytes: u64) -> Result<FetchedSource, String> {
            Err(self.0.to_string())
        }
    }

    fn repo_packs_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join("packs/reference")
    }

    #[test]
    fn offline_lookup_returns_pinned_enddate_snapshot() {
        let store = ReferenceStore::new(repo_packs_root());
        let res = store.resolve_reference("OpenSSL", "4.1.0", "x509", "-enddate");
        assert!(res.supported, "unexpected error: {}", res.error);
        assert_eq!(
            res.reference_status.source_commit,
            "2f4e3a5fec05394068cfa7379890ab552483a8a6"
        );
        assert_eq!(
            res.reference_status.source_sha256,
            "794aeccccb5b9b60fd36fd4a96b187ca7e24a9ae00714913eab27480efae950c"
        );
        assert_eq!(
            res.reference_status.section_sha256,
            "37a73615eb77f87df23c4b49e24cfea8bf29451cbd7ba4675b3c9c53ae9ae461"
        );
        assert!(res.reference_status.offline);
        assert!(res.section_text.contains("notAfter"));
        assert_eq!(res.affected_workflows, vec!["certificate.expiry"]);
    }

    #[test]
    fn wrong_implementation_and_release_never_fall_forward() {
        let store = ReferenceStore::new(repo_packs_root());
        let libre = store.resolve_reference("LibreSSL", "3.3.6", "x509", "-enddate");
        assert!(!libre.supported);
        assert!(libre.error.contains("unsupported build"));

        let older = store.resolve_reference("OpenSSL", "3.5.0", "x509", "-enddate");
        assert!(!older.supported);
        assert!(older.error.contains("unsupported build"));
    }

    #[test]
    fn failed_refresh_preserves_snapshot_and_records_error() {
        let store = ReferenceStore::new(repo_packs_root());
        let outcome = store
            .check_refresh(
                "openssl-4.1.0",
                "x509",
                &FailingFetcher("upstream 503 offline"),
                262_144,
                false,
            )
            .expect("refresh outcome");
        assert!(!outcome.succeeded);
        assert_eq!(outcome.error, "upstream 503 offline");
        assert_eq!(outcome.pack.refresh_error, "upstream 503 offline");
        assert_eq!(outcome.pack.last_checked_utc, "2026-11-24T00:00:00Z");
        assert!(outcome.drift.is_none());
    }

    #[test]
    fn drift_selects_only_declared_dependents() {
        let store = ReferenceStore::new(repo_packs_root());
        let (dir, pack) = store
            .find_pack("OpenSSL", "4.1.0")
            .expect("find")
            .expect("pack");
        let page = &pack.pages[0];
        let raw = fs::read_to_string(dir.join(&page.file)).expect("read pod");

        // Mutate ONLY -modulus (unrelated to certificate.expiry)
        let mutated_unrelated = raw.replace(
            "This option prints out the value of the modulus",
            "This option prints the public-key modulus (edited)",
        );
        let drift_u = detect_page_drift(
            &pack.pack_id,
            "candidate-commit-1",
            page,
            mutated_unrelated.as_bytes(),
            false,
        );
        assert_eq!(drift_u.affected_workflows, vec!["key.modulus_legacy"]);
        assert!(!drift_u
            .affected_workflows
            .contains(&"certificate.expiry".to_string()));
        assert!(!drift_u.runtime_recheck_required);
        assert!(drift_u.explanation_review_required);

        // Mutate ONLY -enddate (directly affects certificate.expiry)
        let mutated_related = raw.replace(
            "Prints out the expiry date of the certificate, that is the notAfter date.",
            "Prints the certificate notAfter timestamp in UTC.",
        );
        let drift_r = detect_page_drift(
            &pack.pack_id,
            "candidate-commit-2",
            page,
            mutated_related.as_bytes(),
            true,
        );
        assert_eq!(drift_r.affected_workflows, vec!["certificate.expiry"]);
        assert!(drift_r.runtime_recheck_required);
        assert!(drift_r.explanation_review_required);

        // Unparsable candidate marks all sections unparsable
        let drift_bad = detect_page_drift(&pack.pack_id, "bad", page, b"<html>404</html>", false);
        assert_eq!(drift_bad.unparsable_sections.len(), 2);
        assert!(drift_bad.explanation_review_required);
    }
}
