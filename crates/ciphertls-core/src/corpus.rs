//! M0.2 — Unmodified OpenSSL POD corpus indexing and cross-release option diffing (`docs/DESIGN.md §5.1–§5.2`).
//!
//! Uses canonical whitespace-normalized operative hashing (inspired by semantic statutory diffing)
//! alongside raw SHA-256 so pure line-wrapping churn never creates false option-change alerts.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use ciphertls_schema::json::JsonValue;
use ciphertls_schema::sha256::sha256_hex;

use crate::embedded;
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

/// Reject path traversal or separator characters in release, page, or pack identifiers.
pub fn validate_safe_segment(label: &str, value: &str) -> Result<(), String> {
    if value.is_empty()
        || value == "."
        || value == ".."
        || value.contains('/')
        || value.contains('\\')
        || value.contains('\0')
        || value.contains("..")
    {
        return Err(format!("invalid {label}: '{value}'"));
    }
    Ok(())
}

/// Extract option names from a POD `=item` header block (single-line or multi-line), such as:
/// - `=item B<-enddate>`
/// - `=item B<-CAfile> I<file>, B<-no-CAfile>,\nB<-CAstore> I<uri>, B<-no-CAstore>`
/// - `=item B<< -help >>`
pub fn parse_pod_item_flags(header: &str) -> Vec<String> {
    let trimmed = header.trim();
    let rest = trimmed.strip_prefix("=item ").unwrap_or(trimmed);
    let mut flags = Vec::new();
    let bytes = rest.as_bytes();
    let mut i = 0usize;

    while i + 2 < bytes.len() {
        if bytes[i] == b'B' && bytes[i + 1] == b'<' {
            let (inside, next_i) = if i + 2 < bytes.len() && bytes[i + 2] == b'<' {
                // Double-angle POD syntax: B<< ... >>
                let start = i + 3;
                if let Some(rel) = rest[start..].find(">>") {
                    (&rest[start..start + rel], start + rel + 2)
                } else {
                    break;
                }
            } else {
                // Standard POD B<...> with nested <...> depth tracking (e.g. B<-I<digest>>)
                let start = i + 2;
                let mut depth = 1usize;
                let mut j = start;
                while j < bytes.len() && depth > 0 {
                    match bytes[j] {
                        b'<' => depth += 1,
                        b'>' => depth -= 1,
                        _ => {}
                    }
                    j += 1;
                }
                if depth != 0 {
                    break;
                }
                (&rest[start..j - 1], j)
            };

            let cleaned = inside.trim();
            if cleaned.starts_with('-') && cleaned.len() >= 2 && !cleaned.contains('<') {
                let flag_tok = cleaned.split_whitespace().next().unwrap_or("");
                if !flag_tok.is_empty()
                    && flag_tok
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
                    && !flags.iter().any(|f| f == flag_tok)
                {
                    flags.push(flag_tok.to_string());
                }
            }
            i = next_i;
            continue;
        }
        i += 1;
    }
    flags
}

/// Parse all `=item B<-flag>` entries in an OpenSSL POD file with multi-line headers,
/// nested `=over`/`=back` tracking, section names, and line ranges.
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
            let start = i;
            // Collect multi-line =item heading up to the first blank line or POD command.
            let mut hdr_end = i + 1;
            while hdr_end < lines.len() {
                let l = lines[hdr_end].trim();
                if l.is_empty()
                    || l.starts_with("=item ")
                    || l.starts_with("=back")
                    || l.starts_with("=over")
                    || l.starts_with("=head")
                {
                    break;
                }
                hdr_end += 1;
            }
            let header_block = lines[start..hdr_end].join(" ");
            let flags = parse_pod_item_flags(&header_block);

            let mut end = hdr_end;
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

pub fn parse_corpus_source_str(raw: &str, label: &str) -> Result<CorpusSource, String> {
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
        return Err(format!("{label} missing tag or commit"));
    }
    Ok(CorpusSource {
        repo,
        tag,
        commit,
        copied,
    })
}

pub fn read_corpus_source(version_dir: &Path) -> Result<CorpusSource, String> {
    let src_path = version_dir.join("SOURCE");
    let raw =
        fs::read_to_string(&src_path).map_err(|e| format!("read {}: {e}", src_path.display()))?;
    parse_corpus_source_str(&raw, &src_path.display().to_string())
}

fn load_release_source_and_page(
    corpus_root: &Path,
    version: &str,
    page_norm: &str,
) -> Result<(CorpusSource, String, Vec<u8>), String> {
    validate_safe_segment("release", version)?;
    validate_safe_segment("page", page_norm)?;

    let ver_dir = corpus_root.join(version);
    if ver_dir.join("SOURCE").is_file() {
        let src = read_corpus_source(&ver_dir)?;
        let pod_file = find_pod_file(&ver_dir, page_norm)?;
        let bytes = fs::read(&pod_file).map_err(|e| format!("read {}: {e}", pod_file.display()))?;
        return Ok((src, pod_file.to_string_lossy().into_owned(), bytes));
    }

    if let Some(emb) = embedded::find_embedded_corpus(version) {
        let src = parse_corpus_source_str(emb.source, &format!("embedded:{version}/SOURCE"))?;
        let Some(p) = emb.pages.iter().find(|p| p.page == page_norm) else {
            return Err(format!(
                "page '{page_norm}' not found in embedded corpus for {version}"
            ));
        };
        return Ok((
            src,
            format!("embedded:{version}/{}", p.rel_file),
            p.content.as_bytes().to_vec(),
        ));
    }

    Err(format!(
        "no corpus snapshot for OpenSSL {version} under {}",
        corpus_root.display()
    ))
}

/// Build an index across all `doc/man1/*.pod` (and `*.pod.in`) files under `<corpus_root>/<version>`
/// or the compiled-in embedded corpus snapshot.
pub fn build_corpus_index(corpus_root: &Path, version: &str) -> Result<CorpusIndex, String> {
    validate_safe_segment("release", version)?;
    let ver_dir = corpus_root.join(version);
    if ver_dir.join("SOURCE").is_file() {
        let src = read_corpus_source(&ver_dir)?;
        let man1 = ver_dir.join("doc/man1");
        let entries = fs::read_dir(&man1).map_err(|e| format!("read {}: {e}", man1.display()))?;
        let mut files: Vec<PathBuf> = Vec::new();
        for ent in entries {
            let ent = ent.map_err(|e| format!("read dir entry: {e}"))?;
            let p = ent.path();
            if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                if name.ends_with(".pod") || name.ends_with(".pod.in") {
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
        return Ok(CorpusIndex {
            schema: SCHEMA_CORPUS_INDEX.to_string(),
            version: version.to_string(),
            tag: src.tag,
            commit: src.commit,
            pages,
        });
    }

    if let Some(emb) = embedded::find_embedded_corpus(version) {
        let src = parse_corpus_source_str(emb.source, &format!("embedded:{version}/SOURCE"))?;
        let mut pages = Vec::with_capacity(emb.pages.len());
        for p in emb.pages {
            pages.push(index_pod_page(p.page, p.rel_file, p.content.as_bytes())?);
        }
        return Ok(CorpusIndex {
            schema: SCHEMA_CORPUS_INDEX.to_string(),
            version: version.to_string(),
            tag: src.tag,
            commit: src.commit,
            pages,
        });
    }

    Err(format!(
        "no corpus snapshot for OpenSSL {version} under {}",
        corpus_root.display()
    ))
}

/// Diff options for a single man1 page between two corpus releases (e.g., `3.5` vs `4.1`).
pub fn diff_corpus_page(
    corpus_root: &Path,
    from_ver: &str,
    to_ver: &str,
    page: &str,
) -> Result<CorpusDiff, String> {
    let page_norm = normalize_page_name(page);
    let (from_src, from_file, from_bytes) =
        load_release_source_and_page(corpus_root, from_ver, &page_norm)?;
    let (to_src, to_file, to_bytes) =
        load_release_source_and_page(corpus_root, to_ver, &page_norm)?;

    let from_idx = index_pod_page(&page_norm, &from_file, &from_bytes)?;
    let to_idx = index_pod_page(&page_norm, &to_file, &to_bytes)?;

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

/// Look up a single option citation from `corpus/<release>/doc/man1/<page>.pod` (or embedded corpus).
pub fn lookup_corpus_option(
    corpus_root: &Path,
    release: &str,
    page: &str,
    option: &str,
) -> Result<CorpusCitation, String> {
    let page_norm = normalize_page_name(page);
    let (src, pod_file, bytes) = load_release_source_and_page(corpus_root, release, &page_norm)?;
    let idx = index_pod_page(&page_norm, &pod_file, &bytes)?;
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
    for ext in ["pod", "pod.in"] {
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
        // OpenSSL 4.x removed ENGINE support (-engine, -keygen_engine)
        assert!(
            req_diff.removed.iter().any(|r| r.name == "-keygen_engine"),
            "expected -keygen_engine removed in 4.1, got removed={:?}",
            req_diff.removed
        );
        assert!(
            req_diff.removed.iter().any(|r| r.name == "-engine"),
            "expected -engine removed in 4.1, got removed={:?}",
            req_diff.removed
        );

        let verify_diff =
            diff_corpus_page(&root, "3.5", "4.1", "openssl-verify").expect("verify diff");
        // Expanded POD accurately catches -engine removal and does NOT falsely blame -vfyopt!
        assert!(
            verify_diff.removed.iter().any(|r| r.name == "-engine"),
            "expected -engine removed in openssl-verify 4.1, got removed={:?}",
            verify_diff.removed
        );
        assert!(
            !verify_diff.changed.iter().any(|c| c.name == "-vfyopt"),
            "false positive: -vfyopt is unchanged between 3.5.9 and 4.1.1"
        );

        // Multi-line =item headers expanded from perlvars.pm must index -CAfile, -no-CApath, -attime, -reqexts
        let cafile = lookup_corpus_option(&root, "4.1", "openssl-verify", "-CAfile")
            .expect("-CAfile must exist in expanded 4.1 openssl-verify.pod");
        assert_eq!(cafile.option, "-CAfile");
        assert!(lookup_corpus_option(&root, "4.1", "openssl-verify", "-no-CApath").is_ok());
        assert!(lookup_corpus_option(&root, "4.1", "openssl-verify", "-attime").is_ok());
        assert!(lookup_corpus_option(&root, "4.1", "openssl-req", "-reqexts").is_ok());
        assert!(lookup_corpus_option(&root, "3.0", "openssl-verify", "-CAfile").is_ok());

        // Path traversal rejected
        assert!(lookup_corpus_option(&root, "../etc", "openssl-verify", "-CAfile").is_err());
        assert!(lookup_corpus_option(&root, "4.1", "../passwd", "-CAfile").is_err());

        // Embedded corpus fallback works when on-disk directory does not exist
        let missing = Path::new("/nonexistent-ciphertls-corpus-dir");
        let emb_ca = lookup_corpus_option(missing, "4.1", "openssl-verify", "-CAfile")
            .expect("embedded fallback");
        assert_eq!(emb_ca.source_tag, "openssl-4.1.1");
    }
}
