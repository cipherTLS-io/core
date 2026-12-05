//! M0.4 — Multi-stack host TLS identity probe (`docs/DESIGN.md §5.0`).
//!
//! Probes every `openssl` binary on PATH (plus `/usr/bin/openssl`), `python3` (`ssl.OPENSSL_VERSION`),
//! `node` (`process.versions.openssl`), `curl` (`curl --version`), and active `OPENSSL_*` override
//! names (never values). Reports mismatches strictly as facts, never verdicts.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use ciphertls_schema::json::JsonValue;
use ciphertls_schema::sha256::sha256_file;
use ciphertls_schema::Limits;

use crate::bridge::{collect_openssl_env_override_names, parse_openssl_version_line};

pub const SCHEMA_HOST_STACK: &str = "host-stack/v1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostBinaryEntry {
    pub path: String,
    pub sha256: String,
    pub implementation: String,
    pub version: String,
    pub on_path_rank: usize,
    pub openssldir: String,
    pub modulesdir: String,
    pub providers: Vec<String>,
    pub raw_first_line: String,
}

impl HostBinaryEntry {
    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("path".to_string(), JsonValue::String(self.path.clone()));
        m.insert("sha256".to_string(), JsonValue::String(self.sha256.clone()));
        m.insert(
            "impl".to_string(),
            JsonValue::String(self.implementation.clone()),
        );
        m.insert(
            "version".to_string(),
            JsonValue::String(self.version.clone()),
        );
        m.insert(
            "on_path".to_string(),
            JsonValue::Int(self.on_path_rank as i64),
        );
        m.insert(
            "openssldir".to_string(),
            JsonValue::String(self.openssldir.clone()),
        );
        m.insert(
            "modulesdir".to_string(),
            JsonValue::String(self.modulesdir.clone()),
        );
        m.insert(
            "providers".to_string(),
            JsonValue::Array(
                self.providers
                    .iter()
                    .map(|p| JsonValue::String(p.clone()))
                    .collect(),
            ),
        );
        m.insert(
            "raw_first_line".to_string(),
            JsonValue::String(self.raw_first_line.clone()),
        );
        JsonValue::Object(m)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostConsumerEntry {
    pub name: String,
    pub path: String,
    pub implementation: String,
    pub version: String,
    pub how: String,
    pub raw: String,
}

impl HostConsumerEntry {
    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("name".to_string(), JsonValue::String(self.name.clone()));
        m.insert("path".to_string(), JsonValue::String(self.path.clone()));
        m.insert(
            "impl".to_string(),
            JsonValue::String(self.implementation.clone()),
        );
        m.insert(
            "version".to_string(),
            JsonValue::String(self.version.clone()),
        );
        m.insert("how".to_string(), JsonValue::String(self.how.clone()));
        m.insert("raw".to_string(), JsonValue::String(self.raw.clone()));
        JsonValue::Object(m)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StackMismatch {
    pub kind: String,
    pub detail: String,
}

impl StackMismatch {
    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("kind".to_string(), JsonValue::String(self.kind.clone()));
        m.insert("detail".to_string(), JsonValue::String(self.detail.clone()));
        JsonValue::Object(m)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostStack {
    pub schema: String,
    pub os_name: String,
    pub os_arch: String,
    pub binaries: Vec<HostBinaryEntry>,
    pub consumers: Vec<HostConsumerEntry>,
    pub env_overrides: Vec<String>,
    pub mismatches: Vec<StackMismatch>,
}

impl HostStack {
    pub fn to_json_value(&self) -> JsonValue {
        let mut os_map = BTreeMap::new();
        os_map.insert("name".to_string(), JsonValue::String(self.os_name.clone()));
        os_map.insert("arch".to_string(), JsonValue::String(self.os_arch.clone()));

        let mut m = BTreeMap::new();
        m.insert("schema".to_string(), JsonValue::String(self.schema.clone()));
        m.insert("os".to_string(), JsonValue::Object(os_map));
        m.insert(
            "binaries".to_string(),
            JsonValue::Array(
                self.binaries
                    .iter()
                    .map(HostBinaryEntry::to_json_value)
                    .collect(),
            ),
        );
        m.insert(
            "consumers".to_string(),
            JsonValue::Array(
                self.consumers
                    .iter()
                    .map(HostConsumerEntry::to_json_value)
                    .collect(),
            ),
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
        m.insert(
            "mismatches".to_string(),
            JsonValue::Array(
                self.mismatches
                    .iter()
                    .map(StackMismatch::to_json_value)
                    .collect(),
            ),
        );
        JsonValue::Object(m)
    }
}

/// Probe the host's complete TLS stack: every `openssl` on PATH, `/usr/bin/openssl`,
/// `python3`, `node`, `curl`, and `OPENSSL_*` environment variable names.
pub fn probe_host_stack(_limits: &Limits) -> HostStack {
    let env_overrides = collect_openssl_env_override_names();
    let binaries = probe_openssl_binaries();
    let consumers = probe_consumers();
    let mismatches = compute_mismatches(&binaries, &consumers, &env_overrides);

    HostStack {
        schema: SCHEMA_HOST_STACK.to_string(),
        os_name: env::consts::OS.to_string(),
        os_arch: env::consts::ARCH.to_string(),
        binaries,
        consumers,
        env_overrides,
        mismatches,
    }
}

fn probe_openssl_binaries() -> Vec<HostBinaryEntry> {
    let mut candidates: Vec<(PathBuf, usize)> = Vec::new();
    let mut seen: BTreeSet<PathBuf> = BTreeSet::new();

    if let Ok(path_env) = env::var("PATH") {
        let mut rank = 0usize;
        for dir in env::split_paths(&path_env) {
            let cand = dir.join("openssl");
            if is_exec_file(&cand) && seen.insert(cand.clone()) {
                rank += 1;
                candidates.push((cand, rank));
            }
        }
    }
    let sys_openssl = PathBuf::from("/usr/bin/openssl");
    if is_exec_file(&sys_openssl) && seen.insert(sys_openssl.clone()) {
        candidates.push((sys_openssl, 0));
    }

    let mut out = Vec::new();
    for (path, rank) in candidates {
        if let Some(entry) = probe_one_openssl(&path, rank) {
            out.push(entry);
        }
    }
    out
}

fn probe_one_openssl(path: &Path, rank: usize) -> Option<HostBinaryEntry> {
    let resolved = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let sha256 = sha256_file(&resolved).unwrap_or_default();
    let version_out = run_simple_stdout(path, &["version", "-a"])?;
    let first_line = version_out.lines().next().unwrap_or("").trim().to_string();
    let (impl_raw, version) = parse_openssl_version_line(&first_line);
    let implementation = impl_raw.to_ascii_lowercase();

    let openssldir = parse_quoted_kv(&version_out, "OPENSSLDIR:");
    let modulesdir = parse_quoted_kv(&version_out, "MODULESDIR:");

    let providers = if implementation == "openssl" {
        run_simple_stdout(path, &["list", "-providers"])
            .map(|txt| parse_providers(&txt))
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    Some(HostBinaryEntry {
        path: path.to_string_lossy().into_owned(),
        sha256,
        implementation,
        version,
        on_path_rank: rank,
        openssldir,
        modulesdir,
        providers,
        raw_first_line: first_line,
    })
}

fn probe_consumers() -> Vec<HostConsumerEntry> {
    let mut consumers = Vec::new();

    // 1. python3
    if let Some(py_path) = find_first_on_path("python3") {
        if let Some(raw) =
            run_simple_stdout(&py_path, &["-c", "import ssl; print(ssl.OPENSSL_VERSION)"])
        {
            let line = raw.lines().next().unwrap_or("").trim().to_string();
            let (imp, ver) = parse_openssl_version_line(&line);
            consumers.push(HostConsumerEntry {
                name: "python3".to_string(),
                path: py_path.to_string_lossy().into_owned(),
                implementation: imp.to_ascii_lowercase(),
                version: ver,
                how: "ssl.OPENSSL_VERSION".to_string(),
                raw: line,
            });
        }
    }

    // 2. node
    if let Some(node_path) = find_first_on_path("node") {
        if let Some(raw) = run_simple_stdout(&node_path, &["-p", "process.versions.openssl"]) {
            let line = raw.lines().next().unwrap_or("").trim().to_string();
            let ver = line
                .split(['+', '-'])
                .next()
                .unwrap_or(&line)
                .trim()
                .to_string();
            consumers.push(HostConsumerEntry {
                name: "node".to_string(),
                path: node_path.to_string_lossy().into_owned(),
                implementation: "openssl".to_string(),
                version: ver,
                how: "process.versions.openssl".to_string(),
                raw: line,
            });
        }
    }

    // 3. curl
    if let Some(curl_path) = find_first_on_path("curl") {
        if let Some(raw) = run_simple_stdout(&curl_path, &["--version"]) {
            let line = raw.lines().next().unwrap_or("").trim().to_string();
            let (imp, ver) = parse_curl_tls_line(&line);
            consumers.push(HostConsumerEntry {
                name: "curl".to_string(),
                path: curl_path.to_string_lossy().into_owned(),
                implementation: imp,
                version: ver,
                how: "curl --version".to_string(),
                raw: line,
            });
        }
    }

    consumers
}

/// Parse TLS implementation and version from `curl --version` first line.
pub fn parse_curl_tls_line(first_line: &str) -> (String, String) {
    let has_securetransport = first_line.contains("SecureTransport");
    for tok in first_line.split_whitespace() {
        let clean = tok.trim_matches(|c| c == '(' || c == ')');
        if let Some(ver) = clean.strip_prefix("LibreSSL/") {
            let imp = if has_securetransport {
                "securetransport+libressl"
            } else {
                "libressl"
            };
            return (imp.to_string(), ver.to_string());
        }
        if let Some(ver) = clean.strip_prefix("OpenSSL/") {
            let imp = if has_securetransport {
                "securetransport+openssl"
            } else {
                "openssl"
            };
            return (imp.to_string(), ver.to_string());
        }
        if let Some(ver) = clean.strip_prefix("BoringSSL") {
            return (
                "boringssl".to_string(),
                ver.trim_start_matches('/').to_string(),
            );
        }
    }
    if has_securetransport {
        return ("securetransport".to_string(), "unknown".to_string());
    }
    ("unknown".to_string(), "unknown".to_string())
}

pub fn compute_mismatches(
    binaries: &[HostBinaryEntry],
    consumers: &[HostConsumerEntry],
    env_overrides: &[String],
) -> Vec<StackMismatch> {
    let mut out = Vec::new();
    let primary = binaries.iter().find(|b| b.on_path_rank == 1);

    for bin in binaries {
        if bin.implementation != "openssl" {
            out.push(StackMismatch {
                kind: "impl".to_string(),
                detail: format!(
                    "{} is {} {}; OpenSSL manuals cover OpenSSL only",
                    bin.path, bin.implementation, bin.version
                ),
            });
        } else if let Some(p) = primary {
            if bin.path != p.path
                && (bin.implementation != p.implementation || bin.version != p.version)
            {
                out.push(StackMismatch {
                    kind: "multi-binary".to_string(),
                    detail: format!(
                        "{} is {} {}; primary openssl on PATH ({}) is {} {}",
                        bin.path,
                        bin.implementation,
                        bin.version,
                        p.path,
                        p.implementation,
                        p.version
                    ),
                });
            }
        }
    }

    if let Some(p) = primary {
        for c in consumers {
            if c.implementation != p.implementation || c.version != p.version {
                out.push(StackMismatch {
                    kind: "path-vs-consumer".to_string(),
                    detail: format!(
                        "{} links {} {}; openssl on PATH ({}) is {} {}",
                        c.name, c.implementation, c.version, p.path, p.implementation, p.version
                    ),
                });
            }
        }
    }

    if !env_overrides.is_empty() {
        out.push(StackMismatch {
            kind: "env-override".to_string(),
            detail: format!(
                "environment overrides active: {} (values omitted)",
                env_overrides.join(", ")
            ),
        });
    }

    out
}

fn parse_quoted_kv(text: &str, key: &str) -> String {
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(key) {
            return rest.trim().trim_matches('"').to_string();
        }
    }
    String::new()
}

pub fn parse_providers(text: &str) -> Vec<String> {
    let mut providers = Vec::new();
    let mut in_providers = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed == "Providers:" {
            in_providers = true;
            continue;
        }
        if !in_providers {
            continue;
        }
        // Top-level provider headers are indented 2 spaces with no ':'
        if line.starts_with("  ")
            && !line.starts_with("    ")
            && !trimmed.is_empty()
            && !trimmed.contains(':')
        {
            providers.push(trimmed.to_string());
        }
    }
    providers
}

fn run_simple_stdout(bin: &Path, args: &[&str]) -> Option<String> {
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .env_clear();
    if let Ok(path) = env::var("PATH") {
        cmd.env("PATH", path);
    }
    if let Ok(home) = env::var("HOME") {
        cmd.env("HOME", home);
    }
    cmd.env("LC_ALL", "C");
    let out = cmd.output().ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn find_first_on_path(name: &str) -> Option<PathBuf> {
    let path_env = env::var_os("PATH")?;
    for dir in env::split_paths(&path_env) {
        let cand = dir.join(name);
        if is_exec_file(&cand) {
            return Some(cand);
        }
    }
    None
}

fn is_exec_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_curl_tls_variants() {
        assert_eq!(
            parse_curl_tls_line("curl 8.7.1 (x86_64-apple-darwin25.0) libcurl/8.7.1 (SecureTransport) LibreSSL/3.3.6 zlib/1.2.12"),
            ("securetransport+libressl".to_string(), "3.3.6".to_string())
        );
        assert_eq!(
            parse_curl_tls_line("curl 8.10.0 (x86_64-pc-linux-gnu) libcurl/8.10.0 OpenSSL/3.5.9"),
            ("openssl".to_string(), "3.5.9".to_string())
        );
    }

    #[test]
    fn parses_provider_list() {
        let sample = "Providers:\n  default\n    name: OpenSSL Default Provider\n    version: 4.1.1\n  fips\n    name: OpenSSL FIPS Provider\n";
        assert_eq!(parse_providers(sample), vec!["default", "fips"]);
    }

    #[test]
    fn detects_path_vs_consumer_and_impl_mismatches() {
        let bins = vec![
            HostBinaryEntry {
                path: "/opt/homebrew/bin/openssl".to_string(),
                sha256: "aaa".to_string(),
                implementation: "openssl".to_string(),
                version: "4.1.1".to_string(),
                on_path_rank: 1,
                openssldir: String::new(),
                modulesdir: String::new(),
                providers: vec!["default".to_string()],
                raw_first_line: String::new(),
            },
            HostBinaryEntry {
                path: "/usr/bin/openssl".to_string(),
                sha256: "bbb".to_string(),
                implementation: "libressl".to_string(),
                version: "3.3.6".to_string(),
                on_path_rank: 2,
                openssldir: String::new(),
                modulesdir: String::new(),
                providers: vec![],
                raw_first_line: String::new(),
            },
        ];
        let cons = vec![HostConsumerEntry {
            name: "python3".to_string(),
            path: "/opt/homebrew/bin/python3".to_string(),
            implementation: "openssl".to_string(),
            version: "3.6.4".to_string(),
            how: "ssl.OPENSSL_VERSION".to_string(),
            raw: "OpenSSL 3.6.4".to_string(),
        }];
        let mm = compute_mismatches(&bins, &cons, &[]);
        assert_eq!(mm.len(), 2);
        assert_eq!(mm[0].kind, "impl");
        assert_eq!(mm[1].kind, "path-vs-consumer");
    }
}
