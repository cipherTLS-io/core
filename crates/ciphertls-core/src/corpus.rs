//! M0.2 — Unmodified OpenSSL POD corpus indexing and cross-release option diffing (`docs/DESIGN.md §5.1–§5.2`).
//!
//! Uses canonical whitespace-normalized operative hashing (inspired by semantic statutory diffing)
//! alongside raw SHA-256 so pure line-wrapping churn never creates false option-change alerts.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use ciphertls_schema::json::JsonValue;
use ciphertls_schema::sha256::sha256_hex;

use crate::reference::normalize_page_name;

pub const SCHEMA_CORPUS_INDEX: &str = "corpus-index/v1";
pub const SCHEMA_CORPUS_DIFF: &str = "corpus-diff/v1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorpusSource {
    pub repo: String,
    pub tag: String,
    pub commit: String,
    pub copied: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedOption {
    pub name: String,
    pub section: String,
    pub start_line: usize,
    pub end_line: usize,
    pub raw_sha256: String,
    pub canonical_sha256: String,
    pub text: String,
}

impl IndexedOption {
    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("name".to_string(), JsonValue::String(self.name.clone()));
        m.insert(
            "section".to_string(),
            JsonValue::String(self.section.clone()),
        );
        m.insert(
            "lines".to_string(),
            JsonValue::Array(vec![
                JsonValue::Int(self.start_line as i64),
                JsonValue::Int(self.end_line as i64),
            ]),
        );
        m.insert(
            "raw_sha256".to_string(),
            JsonValue::String(self.raw_sha256.clone()),
        );
        m.insert(
            "canonical_sha256".to_string(),
            JsonValue::String(self.canonical_sha256.clone()),
        );
        JsonValue::Object(m)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedPage {
    pub page: String,
    pub file: String,
    pub file_sha256: String,
    pub options: Vec<IndexedOption>,
}

impl IndexedPage {
    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("page".to_string(), JsonValue::String(self.page.clone()));
        m.insert("file".to_string(), JsonValue::String(self.file.clone()));
        m.insert(
            "file_sha256".to_string(),
            JsonValue::String(self.file_sha256.clone()),
        );
        m.insert(
            "option_count".to_string(),
            JsonValue::Int(self.options.len() as i64),
        );
        m.insert(
            "options".to_string(),
            JsonValue::Array(
                self.options
                    .iter()
                    .map(IndexedOption::to_json_value)
                    .collect(),
            ),
        );
        JsonValue::Object(m)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorpusIndex {
    pub schema: String,
    pub version: String,
    pub tag: String,
    pub commit: String,
    pub pages: Vec<IndexedPage>,
}

impl CorpusIndex {
    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("schema".to_string(), JsonValue::String(self.schema.clone()));
        m.insert(
            "version".to_string(),
            JsonValue::String(self.version.clone()),
        );
        m.insert("tag".to_string(), JsonValue::String(self.tag.clone()));
        m.insert("commit".to_string(), JsonValue::String(self.commit.clone()));
        m.insert(
            "pages".to_string(),
            JsonValue::Array(self.pages.iter().map(IndexedPage::to_json_value).collect()),
        );
        JsonValue::Object(m)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffOptionRef {
    pub name: String,
    pub section: String,
    pub lines: (usize, usize),
}

impl DiffOptionRef {
    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("name".to_string(), JsonValue::String(self.name.clone()));
        m.insert(
            "section".to_string(),
            JsonValue::String(self.section.clone()),
        );
        m.insert(
            "lines".to_string(),
            JsonValue::Array(vec![
                JsonValue::Int(self.lines.0 as i64),
                JsonValue::Int(self.lines.1 as i64),
            ]),
        );
        JsonValue::Object(m)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffOptionChange {
    pub name: String,
    pub section: String,
    pub from_lines: (usize, usize),
    pub to_lines: (usize, usize),
    pub from_sha256: String,
    pub to_sha256: String,
}

impl DiffOptionChange {
    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("name".to_string(), JsonValue::String(self.name.clone()));
        m.insert(
            "section".to_string(),
            JsonValue::String(self.section.clone()),
        );
        m.insert(
            "from_lines".to_string(),
            JsonValue::Array(vec![
                JsonValue::Int(self.from_lines.0 as i64),
                JsonValue::Int(self.from_lines.1 as i64),
            ]),
        );
        m.insert(
            "to_lines".to_string(),
            JsonValue::Array(vec![
                JsonValue::Int(self.to_lines.0 as i64),
                JsonValue::Int(self.to_lines.1 as i64),
            ]),
        );
        m.insert(
            "from_sha256".to_string(),
            JsonValue::String(self.from_sha256.clone()),
        );
        m.insert(
            "to_sha256".to_string(),
            JsonValue::String(self.to_sha256.clone()),
        );
        JsonValue::Object(m)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorpusDiff {
    pub schema: String,
    pub page: String,
    pub from_version: String,
    pub from_tag: String,
    pub from_commit: String,
    pub to_version: String,
    pub to_tag: String,
    pub to_commit: String,
    pub added: Vec<DiffOptionRef>,
    pub removed: Vec<DiffOptionRef>,
    pub changed: Vec<DiffOptionChange>,
    pub unchanged_count: usize,
}

impl CorpusDiff {
    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("schema".to_string(), JsonValue::String(self.schema.clone()));
        m.insert("page".to_string(), JsonValue::String(self.page.clone()));
        m.insert(
            "from".to_string(),
            JsonValue::String(self.from_version.clone()),
        );
        m.insert(
            "from_tag".to_string(),
            JsonValue::String(self.from_tag.clone()),
        );
        m.insert(
            "from_commit".to_string(),
            JsonValue::String(self.from_commit.clone()),
        );
        m.insert("to".to_string(), JsonValue::String(self.to_version.clone()));
        m.insert("to_tag".to_string(), JsonValue::String(self.to_tag.clone()));
        m.insert(
            "to_commit".to_string(),
            JsonValue::String(self.to_commit.clone()),
        );
        m.insert(
            "added".to_string(),
            JsonValue::Array(
                self.added
                    .iter()
                    .map(DiffOptionRef::to_json_value)
                    .collect(),
            ),
        );
        m.insert(
            "removed".to_string(),
            JsonValue::Array(
                self.removed
                    .iter()
                    .map(DiffOptionRef::to_json_value)
                    .collect(),
            ),
        );
        m.insert(
            "changed".to_string(),
            JsonValue::Array(
                self.changed
                    .iter()
                    .map(DiffOptionChange::to_json_value)
                    .collect(),
            ),
        );
        m.insert(
            "unchanged_count".to_string(),
            JsonValue::Int(self.unchanged_count as i64),
        );
        JsonValue::Object(m)
    }
}

/// Normalize layout whitespace so pure line-wrapping changes produce an identical operative hash.
pub fn canonicalize_pod_text(text: &str) -> String {
    text.split_whitespace().collect::<Vec<&str>>().join(" ")
}

/// Extract option names from a POD `=item` header line such as:
/// - `=item B<-enddate>`
/// - `=item B<-untrusted> I<file>`
/// - `=item B<-help>, B<-h>`
pub fn parse_pod_item_flags(line: &str) -> Vec<String> {
    let trimmed = line.trim();
    let Some(rest) = trimmed.strip_prefix("=item ") else {
        return Vec::new();
    };
    let mut flags = Vec::new();
    let mut cursor = rest;
    while let Some(idx) = cursor.find("B<") {
        let after = &cursor[idx + 2..];
        let Some(end) = after.find('>') else {
            break;
        };
        let inside = after[..end].trim();
        // Take only flag tokens starting with '-' (e.g. "-untrusted", "-CAfile", "-not_before")
        if inside.starts_with('-') && inside.len() >= 2 {
            let flag_tok = inside.split_whitespace().next().unwrap_or("");
            if !flag_tok.is_empty()
                && flag_tok
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
                && !flags.iter().any(|f| f == flag_tok)
            {
                flags.push(flag_tok.to_string());
            }
        }
        cursor = &after[end + 1..];
    }
    flags
}

/// Parse all `=item B<-flag>` entries in an OpenSSL POD file with section names and line ranges.
pub fn index_pod_page(
    page_name: &str,
    rel_file: &str,
    pod_bytes: &[u8],
) -> Result<IndexedPage, String> {
    let pod_text =
        std::str::from_utf8(pod_bytes).map_err(|_| format!("{rel_file} is not valid UTF-8"))?;
    let lines: Vec<&str> = pod_text.lines().collect();
    let mut current_section = "ROOT".to_string();
    let mut options = Vec::new();
    let mut i = 0usize;

    while i < lines.len() {
        let line = lines[i].trim();
        if let Some(h) = line.strip_prefix("=head1 ") {
            current_section = h.trim().to_string();
            i += 1;
            continue;
        }
        if line.starts_with("=item ") {
            let flags = parse_pod_item_flags(line);
            let start = i;
            let mut end = i + 1;
            while end < lines.len() {
                let l = lines[end];
                if l.starts_with("=item ") || l.starts_with("=back") || l.starts_with("=head") {
                    break;
                }
                end += 1;
            }
            if !flags.is_empty() {
                let chunk = lines[start..end].join("\n").trim().to_string();
                let raw_sha = sha256_hex(chunk.as_bytes());
                let canon_sha = sha256_hex(canonicalize_pod_text(&chunk).as_bytes());
                for flag in flags {
                    options.push(IndexedOption {
                        name: flag,
                        section: current_section.clone(),
                        start_line: start + 1,
                        end_line: end,
                        raw_sha256: raw_sha.clone(),
                        canonical_sha256: canon_sha.clone(),
                        text: chunk.clone(),
                    });
                }
            }
            i = end;
            continue;
        }
        i += 1;
    }

    Ok(IndexedPage {
        page: page_name.to_string(),
        file: rel_file.to_string(),
        file_sha256: sha256_hex(pod_bytes),
        options,
    })
}

pub fn read_corpus_source(version_dir: &Path) -> Result<CorpusSource, String> {
    let src_path = version_dir.join("SOURCE");
    let raw =
        fs::read_to_string(&src_path).map_err(|e| format!("read {}: {e}", src_path.display()))?;
    let mut repo = String::new();
    let mut tag = String::new();
    let mut commit = String::new();
    let mut copied = String::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let k = parts.next().unwrap_or("").trim();
        let v = parts.next().unwrap_or("").trim();
        match k {
            "repo" => repo = v.to_string(),
            "tag" => tag = v.to_string(),
            "commit" => commit = v.to_string(),
            "copied" => copied = v.to_string(),
            _ => {}
        }
    }
    if tag.is_empty() || commit.is_empty() {
        return Err(format!("{} missing tag or commit", src_path.display()));
    }
    Ok(CorpusSource {
        repo,
        tag,
        commit,
        copied,
    })
}

/// Build an index across all `doc/man1/*.pod.in` (and `*.pod`) files under `<corpus_root>/<version>`.
pub fn build_corpus_index(corpus_root: &Path, version: &str) -> Result<CorpusIndex, String> {
    let ver_dir = corpus_root.join(version);
    let src = read_corpus_source(&ver_dir)?;
    let man1 = ver_dir.join("doc/man1");
    let entries = fs::read_dir(&man1).map_err(|e| format!("read {}: {e}", man1.display()))?;
    let mut files: Vec<PathBuf> = Vec::new();
    for ent in entries {
        let ent = ent.map_err(|e| format!("read dir entry: {e}"))?;
        let p = ent.path();
        if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
            if name.ends_with(".pod.in") || name.ends_with(".pod") {
                files.push(p);
            }
        }
    }
    files.sort();
    let mut pages = Vec::with_capacity(files.len());
    for f in files {
        let fname = f
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("invalid filename")?;
        let page_name = fname
            .strip_suffix(".pod.in")
            .or_else(|| fname.strip_suffix(".pod"))
            .unwrap_or(fname);
        let rel = format!("doc/man1/{fname}");
        let bytes = fs::read(&f).map_err(|e| format!("read {}: {e}", f.display()))?;
        pages.push(index_pod_page(page_name, &rel, &bytes)?);
    }
    Ok(CorpusIndex {
        schema: SCHEMA_CORPUS_INDEX.to_string(),
        version: version.to_string(),
        tag: src.tag,
        commit: src.commit,
        pages,
    })
}

/// Diff options for a single man1 page between two corpus releases (e.g., `3.5` vs `4.1`).
pub fn diff_corpus_page(
    corpus_root: &Path,
    from_ver: &str,
    to_ver: &str,
    page: &str,
) -> Result<CorpusDiff, String> {
    let page_norm = normalize_page_name(page);
    let from_dir = corpus_root.join(from_ver);
    let to_dir = corpus_root.join(to_ver);
    let from_src = read_corpus_source(&from_dir)?;
    let to_src = read_corpus_source(&to_dir)?;

    let from_file = find_pod_file(&from_dir, &page_norm)?;
    let to_file = find_pod_file(&to_dir, &page_norm)?;

    let from_bytes =
        fs::read(&from_file).map_err(|e| format!("read {}: {e}", from_file.display()))?;
    let to_bytes = fs::read(&to_file).map_err(|e| format!("read {}: {e}", to_file.display()))?;

    let from_idx = index_pod_page(&page_norm, &from_file.to_string_lossy(), &from_bytes)?;
    let to_idx = index_pod_page(&page_norm, &to_file.to_string_lossy(), &to_bytes)?;

    // Index by option name (preferring OPTIONS section if duplicate appears in another section)
    let from_map = dedup_options(&from_idx.options);
    let to_map = dedup_options(&to_idx.options);

    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut changed = Vec::new();
    let mut unchanged_count = 0usize;

    for (name, to_opt) in &to_map {
        match from_map.get(name) {
            None => added.push(DiffOptionRef {
                name: name.clone(),
                section: to_opt.section.clone(),
                lines: (to_opt.start_line, to_opt.end_line),
            }),
            Some(from_opt) => {
                if from_opt.canonical_sha256 != to_opt.canonical_sha256 {
                    changed.push(DiffOptionChange {
                        name: name.clone(),
                        section: to_opt.section.clone(),
                        from_lines: (from_opt.start_line, from_opt.end_line),
                        to_lines: (to_opt.start_line, to_opt.end_line),
                        from_sha256: from_opt.canonical_sha256.clone(),
                        to_sha256: to_opt.canonical_sha256.clone(),
                    });
                } else {
                    unchanged_count += 1;
                }
            }
        }
    }

    for (name, from_opt) in &from_map {
        if !to_map.contains_key(name) {
            removed.push(DiffOptionRef {
                name: name.clone(),
                section: from_opt.section.clone(),
                lines: (from_opt.start_line, from_opt.end_line),
            });
        }
    }

    Ok(CorpusDiff {
        schema: SCHEMA_CORPUS_DIFF.to_string(),
        page: page_norm,
        from_version: from_ver.to_string(),
        from_tag: from_src.tag,
        from_commit: from_src.commit,
        to_version: to_ver.to_string(),
        to_tag: to_src.tag,
        to_commit: to_src.commit,
        added,
        removed,
        changed,
        unchanged_count,
    })
}

/// Resolved citation entry from a pinned corpus snapshot (`corpus/<release>/doc/man1/`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorpusCitation {
    pub page: String,
    pub section: String,
    pub option: String,
    pub release: String,
    pub source_tag: String,
    pub source_commit: String,
    pub canonical_sha256: String,
    pub lines: (usize, usize),
    pub text: String,
}

impl CorpusCitation {
    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("page".to_string(), JsonValue::String(self.page.clone()));
        m.insert(
            "section".to_string(),
            JsonValue::String(self.section.clone()),
        );
        m.insert("option".to_string(), JsonValue::String(self.option.clone()));
        m.insert(
            "release".to_string(),
            JsonValue::String(self.release.clone()),
        );
        m.insert(
            "source_tag".to_string(),
            JsonValue::String(self.source_tag.clone()),
        );
        m.insert(
            "source_commit".to_string(),
            JsonValue::String(self.source_commit.clone()),
        );
        m.insert(
            "canonical_sha256".to_string(),
            JsonValue::String(self.canonical_sha256.clone()),
        );
        m.insert(
            "lines".to_string(),
            JsonValue::Array(vec![
                JsonValue::Int(self.lines.0 as i64),
                JsonValue::Int(self.lines.1 as i64),
            ]),
        );
        m.insert("text".to_string(), JsonValue::String(self.text.clone()));
        JsonValue::Object(m)
    }
}

/// Look up a single option citation from `corpus/<release>/doc/man1/<page>.pod.in`.
pub fn lookup_corpus_option(
    corpus_root: &Path,
    release: &str,
    page: &str,
    option: &str,
) -> Result<CorpusCitation, String> {
    let page_norm = normalize_page_name(page);
    let ver_dir = corpus_root.join(release);
    let src = read_corpus_source(&ver_dir)?;
    let pod_file = find_pod_file(&ver_dir, &page_norm)?;
    let bytes = fs::read(&pod_file).map_err(|e| format!("read {}: {e}", pod_file.display()))?;
    let idx = index_pod_page(&page_norm, &pod_file.to_string_lossy(), &bytes)?;
    let map = dedup_options(&idx.options);
    let target = if option.starts_with('-') {
        option.to_string()
    } else {
        format!("-{option}")
    };
    let Some(opt) = map.get(&target) else {
        return Err(format!(
            "option '{target}' not found in {page_norm} ({})",
            src.tag
        ));
    };
    Ok(CorpusCitation {
        page: page_norm,
        section: opt.section.clone(),
        option: opt.name.clone(),
        release: release.to_string(),
        source_tag: src.tag,
        source_commit: src.commit,
        canonical_sha256: opt.canonical_sha256.clone(),
        lines: (opt.start_line, opt.end_line),
        text: opt.text.clone(),
    })
}

fn find_pod_file(version_dir: &Path, page_norm: &str) -> Result<PathBuf, String> {
    for ext in ["pod.in", "pod"] {
        let cand = version_dir
            .join("doc/man1")
            .join(format!("{page_norm}.{ext}"));
        if cand.is_file() {
            return Ok(cand);
        }
    }
    Err(format!(
        "page '{page_norm}' not found under {}/doc/man1/",
        version_dir.display()
    ))
}

fn dedup_options(opts: &[IndexedOption]) -> BTreeMap<String, &IndexedOption> {
    let mut map: BTreeMap<String, &IndexedOption> = BTreeMap::new();
    for o in opts {
        match map.get(&o.name) {
            None => {
                map.insert(o.name.clone(), o);
            }
            Some(existing) if existing.section != "OPTIONS" && o.section == "OPTIONS" => {
                map.insert(o.name.clone(), o);
            }
            _ => {}
        }
    }
    map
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
    fn canonical_hash_ignores_line_wrapping() {
        let a = "=item B<-enddate>\n\nPrints out the expiry\ndate of the certificate.";
        let b = "=item B<-enddate>\n\nPrints   out   the expiry date of   the certificate.";
        assert_eq!(canonicalize_pod_text(a), canonicalize_pod_text(b));
    }

    #[test]
    fn diffs_real_openssl_35_vs_41_pages() {
        let root = repo_corpus_root();
        let req_diff = diff_corpus_page(&root, "3.5", "4.1", "openssl-req").expect("req diff");
        assert_eq!(req_diff.from_tag, "openssl-3.5.9");
        assert_eq!(req_diff.to_tag, "openssl-4.1.1");
        // OpenSSL 4.x removed ENGINE support (-keygen_engine)
        assert!(
            req_diff.removed.iter().any(|r| r.name == "-keygen_engine"),
            "expected -keygen_engine removed in 4.1, got removed={:?}",
            req_diff.removed
        );

        let verify_diff =
            diff_corpus_page(&root, "3.5", "4.1", "openssl-verify").expect("verify diff");
        assert!(
            !verify_diff.removed.is_empty()
                || !verify_diff.added.is_empty()
                || !verify_diff.changed.is_empty(),
            "expected non-empty diff on openssl-verify between 3.5.9 and 4.1.1"
        );
    }
}
