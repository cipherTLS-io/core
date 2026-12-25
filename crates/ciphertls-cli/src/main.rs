//! Standalone `ciphertls-core` CLI (`DR-010`, `spec/companion-result-v1.md`).

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use ciphertls_core::bridge::{plan_expiry, probe_binary, run_expiry, TASK_CERTIFICATE_EXPIRY};
use ciphertls_core::check::{
    explain_from_check_result_json, explain_option_for_release, run_chain_check, ChainCheckRequest,
    ChainTarget,
};
use ciphertls_core::corpus::{build_corpus_index, diff_corpus_page};
use ciphertls_core::host::probe_host_stack;
use ciphertls_core::reference::{
    detect_page_drift, normalize_page_name, FetchedSource, ReferenceStore, SourceFetcher,
};
use ciphertls_schema::{
    CompanionResult, ExecutionInfo, Limits, Provenance, ReferenceStatus, VersionInfo,
    SCHEMA_COMPANION_RESULT,
};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        print_usage();
        return ExitCode::SUCCESS;
    }

    match args[0].as_str() {
        "version" => cmd_version(&args[1..]),
        "host" => cmd_host(&args[1..]),
        "doc" => cmd_doc(&args[1..]),
        "task" => cmd_task(&args[1..]),
        "drift" => cmd_drift(&args[1..]),
        "corpus" => cmd_corpus(&args[1..]),
        "check" => cmd_check(&args[1..]),
        "explain" => cmd_explain(&args[1..]),
        "reference" => cmd_reference(&args[1..]),
        "nl" => cmd_nl(&args[1..]),
        other => {
            eprintln!("ciphertls-core: unknown command '{other}'");
            print_usage();
            ExitCode::from(2)
        }
    }
}

fn print_usage() {
    eprintln!(
        "ciphertls-core — CipherTLS ground-truth OpenSSL engine\n\
         \n\
         Usage:\n\
           ciphertls-core version [--json]\n\
           ciphertls-core host probe [--binary <path> | --all] [--packs <dir>] [--json]\n\
           ciphertls-core corpus index <version> [--corpus <dir>] [--json]\n\
           ciphertls-core corpus diff <from-ver> <to-ver> <page> [--corpus <dir>] [--json]\n\
           ciphertls-core check chain --root <pem> [--untrusted <pem>] --leaf <pem> (--binary <path> | --image <ref>) [--attime <unix>] [--purpose <name>] [--x509-strict] [--expect-outcome valid|invalid] [--expect-reason <reason>] [--corpus <dir>] [--json]\n\
           ciphertls-core explain (--from-result <file.json> [--option <flag>] | --release <ver> [--impl <name>] [--page <page>] --option <flag>) [--corpus <dir>] [--json]\n\
           ciphertls-core doc (--binary <path> | --impl <name> --version <ver>) [--packs <dir>] <page> <section> [--json]\n\
           ciphertls-core task plan certificate.expiry --binary <path> --cert <path> [--packs <dir>] [--json]\n\
           ciphertls-core task run certificate.expiry --binary <path> --cert <path> [--plan-sha256 <sha>] [--packs <dir>] [--json]\n\
           ciphertls-core drift check --pack <id> --page <page> --candidate <file> [--commit <sha>] [--runtime-changed] [--packs <dir>] [--json]\n\
           ciphertls-core reference refresh --pack <id> --page <page> [--candidate <file> | --simulate-error <msg>] [--persist-error] [--packs <dir>] [--json]\n\
           ciphertls-core nl route --enable-nl [--router baseline|candidate] --query <text> [--json]\n\
           ciphertls-core nl eval --enable-nl --dataset <eval-heldout.json> [--json]"
    );
}

fn resolve_packs_dir(explicit: Option<String>) -> PathBuf {
    if let Some(p) = explicit {
        return PathBuf::from(p);
    }
    if let Ok(env_dir) = env::var("CIPHERTLS_PACKS_DIR") {
        if !env_dir.trim().is_empty() {
            return PathBuf::from(env_dir);
        }
    }
    let cwd_packs = PathBuf::from("packs/reference");
    if cwd_packs.is_dir() {
        return cwd_packs;
    }
    if let Ok(exe) = env::current_exe() {
        let mut cur = exe.parent().map(Path::to_path_buf);
        for _ in 0..5 {
            if let Some(dir) = cur {
                let candidate = dir.join("packs/reference");
                if candidate.is_dir() {
                    return candidate;
                }
                cur = dir.parent().map(Path::to_path_buf);
            } else {
                break;
            }
        }
    }
    cwd_packs
}

fn cmd_version(args: &[String]) -> ExitCode {
    let json_mode = args.iter().any(|a| a == "--json");
    let info = VersionInfo::current();
    if json_mode {
        println!("{}", info.to_json_value().to_canonical_string());
    } else {
        println!("ciphertls-core {}", info.cli_version);
    }
    ExitCode::SUCCESS
}

fn cmd_host(args: &[String]) -> ExitCode {
    if args.first().map(String::as_str) != Some("probe") {
        eprintln!("ciphertls-core host: expected 'probe'");
        return ExitCode::from(2);
    }
    let mut binary: Option<String> = None;
    let mut packs: Option<String> = None;
    let mut all_mode = false;
    let mut json_mode = false;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--binary" => {
                i += 1;
                binary = args.get(i).cloned();
            }
            "--packs" => {
                i += 1;
                packs = args.get(i).cloned();
            }
            "--all" => all_mode = true,
            "--json" => json_mode = true,
            other => {
                eprintln!("ciphertls-core host probe: unknown flag '{other}'");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    if all_mode || binary.is_none() {
        let stack = probe_host_stack(&Limits::m6_frozen());
        if json_mode {
            println!("{}", stack.to_json_value().to_canonical_string());
        } else {
            println!("os:         {}/{}", stack.os_name, stack.os_arch);
            println!("binaries:");
            for b in &stack.binaries {
                println!(
                    "  [path#{}] {} -> {} {} (providers: {:?})",
                    b.on_path_rank, b.path, b.implementation, b.version, b.providers
                );
            }
            println!("consumers:");
            for c in &stack.consumers {
                println!(
                    "  {} -> {} {} (via {})",
                    c.name, c.implementation, c.version, c.how
                );
            }
            if !stack.env_overrides.is_empty() {
                println!("env_overrides: {}", stack.env_overrides.join(", "));
            }
            if stack.mismatches.is_empty() {
                println!("mismatches: none");
            } else {
                println!("mismatches ({}):", stack.mismatches.len());
                for mm in &stack.mismatches {
                    println!("  [{}] {}", mm.kind, mm.detail);
                }
            }
        }
        return ExitCode::SUCCESS;
    }

    let bin_path = binary.expect("checked");
    let store = ReferenceStore::new(resolve_packs_dir(packs));
    let probe = probe_binary(Path::new(&bin_path), &store, &Limits::m6_frozen());
    if json_mode {
        println!("{}", probe.to_json_value().to_canonical_string());
    } else {
        println!(
            "{}: {} {} (supported={})",
            probe.binary_path, probe.implementation, probe.version, probe.supported
        );
        if !probe.error.is_empty() {
            eprintln!("error: {}", probe.error);
        }
    }
    if probe.supported {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn resolve_corpus_dir(explicit: Option<String>) -> PathBuf {
    if let Some(p) = explicit {
        return PathBuf::from(p);
    }
    if let Ok(env_dir) = env::var("CIPHERTLS_CORPUS_DIR") {
        if !env_dir.trim().is_empty() {
            return PathBuf::from(env_dir);
        }
    }
    let cwd_corpus = PathBuf::from("corpus");
    if cwd_corpus.is_dir() {
        return cwd_corpus;
    }
    if let Ok(exe) = env::current_exe() {
        let mut cur = exe.parent().map(Path::to_path_buf);
        for _ in 0..5 {
            if let Some(dir) = cur {
                let candidate = dir.join("corpus");
                if candidate.is_dir() {
                    return candidate;
                }
                cur = dir.parent().map(Path::to_path_buf);
            } else {
                break;
            }
        }
    }
    cwd_corpus
}

fn cmd_corpus(args: &[String]) -> ExitCode {
    let Some(sub) = args.first().map(String::as_str) else {
        eprintln!("ciphertls-core corpus: expected 'index' or 'diff'");
        return ExitCode::from(2);
    };
    let mut corpus_dir: Option<String> = None;
    let mut json_mode = false;
    let mut positional: Vec<String> = Vec::new();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--corpus" => {
                i += 1;
                corpus_dir = args.get(i).cloned();
            }
            "--json" => json_mode = true,
            other => {
                if other.starts_with("--") {
                    eprintln!("ciphertls-core corpus {sub}: unknown flag '{other}'");
                    return ExitCode::from(2);
                }
                positional.push(other.to_string());
            }
        }
        i += 1;
    }
    let root = resolve_corpus_dir(corpus_dir);
    match sub {
        "index" => {
            if positional.len() != 1 {
                eprintln!("ciphertls-core corpus index: expected <version> (e.g. 4.1)");
                return ExitCode::from(2);
            }
            match build_corpus_index(&root, &positional[0]) {
                Err(e) => {
                    eprintln!("ciphertls-core corpus index: {e}");
                    ExitCode::from(1)
                }
                Ok(idx) => {
                    if json_mode {
                        println!("{}", idx.to_json_value().to_canonical_string());
                    } else {
                        println!(
                            "corpus {} ({} @ {}):",
                            idx.version,
                            idx.tag,
                            &idx.commit[..8.min(idx.commit.len())]
                        );
                        for p in &idx.pages {
                            println!("  {} ({} options)", p.page, p.options.len());
                        }
                    }
                    ExitCode::SUCCESS
                }
            }
        }
        "diff" => {
            if positional.len() != 3 {
                eprintln!("ciphertls-core corpus diff: expected <from-ver> <to-ver> <page> (e.g. 3.5 4.1 openssl-req)");
                return ExitCode::from(2);
            }
            match diff_corpus_page(&root, &positional[0], &positional[1], &positional[2]) {
                Err(e) => {
                    eprintln!("ciphertls-core corpus diff: {e}");
                    ExitCode::from(1)
                }
                Ok(diff) => {
                    if json_mode {
                        println!("{}", diff.to_json_value().to_canonical_string());
                    } else {
                        println!(
                            "{}: {} ({}) -> {} ({})",
                            diff.page,
                            diff.from_tag,
                            &diff.from_commit[..8.min(diff.from_commit.len())],
                            diff.to_tag,
                            &diff.to_commit[..8.min(diff.to_commit.len())]
                        );
                        println!(
                            "  added ({}):   {}",
                            diff.added.len(),
                            diff.added
                                .iter()
                                .map(|o| o.name.as_str())
                                .collect::<Vec<_>>()
                                .join(", ")
                        );
                        println!(
                            "  removed ({}): {}",
                            diff.removed.len(),
                            diff.removed
                                .iter()
                                .map(|o| o.name.as_str())
                                .collect::<Vec<_>>()
                                .join(", ")
                        );
                        println!(
                            "  changed ({}): {}",
                            diff.changed.len(),
                            diff.changed
                                .iter()
                                .map(|o| o.name.as_str())
                                .collect::<Vec<_>>()
                                .join(", ")
                        );
                        println!("  unchanged:    {}", diff.unchanged_count);
                    }
                    ExitCode::SUCCESS
                }
            }
        }
        other => {
            eprintln!("ciphertls-core corpus: unknown subcommand '{other}'");
            ExitCode::from(2)
        }
    }
}

fn cmd_doc(args: &[String]) -> ExitCode {
    let mut binary: Option<String> = None;
    let mut impl_name: Option<String> = None;
    let mut version: Option<String> = None;
    let mut packs: Option<String> = None;
    let mut json_mode = false;
    let mut positional: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--binary" => {
                i += 1;
                binary = args.get(i).cloned();
            }
            "--impl" => {
                i += 1;
                impl_name = args.get(i).cloned();
            }
            "--version" => {
                i += 1;
                version = args.get(i).cloned();
            }
            "--packs" => {
                i += 1;
                packs = args.get(i).cloned();
            }
            "--json" => json_mode = true,
            other => {
                if other.starts_with("--") {
                    eprintln!("ciphertls-core doc: unknown flag '{other}'");
                    return ExitCode::from(2);
                }
                positional.push(other.to_string());
            }
        }
        i += 1;
    }

    if positional.len() != 2 {
        eprintln!("ciphertls-core doc: expected <page> <section> (e.g. x509 -enddate)");
        return ExitCode::from(2);
    }

    let store = ReferenceStore::new(resolve_packs_dir(packs));
    let (imp, ver) = if let Some(bin_path) = binary {
        let probe = probe_binary(Path::new(&bin_path), &store, &Limits::m6_frozen());
        (probe.implementation, probe.version)
    } else if let (Some(im), Some(ve)) = (impl_name, version) {
        (im, ve)
    } else {
        eprintln!(
            "ciphertls-core doc: specify either --binary <path> or --impl <name> --version <ver>"
        );
        return ExitCode::from(2);
    };

    let lookup = store.resolve_reference(&imp, &ver, &positional[0], &positional[1]);
    if json_mode {
        println!("{}", lookup.to_json_value().to_canonical_string());
    } else if lookup.supported {
        println!(
            "source:   {}@{} ({})\nsection:  {} (sha256: {})\nchecked:  {} (offline={})\n\n{}",
            lookup.reference_status.source_release,
            &lookup.reference_status.source_commit
                [..8.min(lookup.reference_status.source_commit.len())],
            lookup.page,
            lookup.reference_status.section_locator,
            lookup.reference_status.section_sha256,
            lookup.reference_status.last_checked_utc,
            lookup.reference_status.offline,
            lookup.section_text
        );
    } else {
        eprintln!("error: {}", lookup.error);
    }

    if lookup.supported {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn cmd_task(args: &[String]) -> ExitCode {
    let Some(sub) = args.first().map(String::as_str) else {
        eprintln!("ciphertls-core task: expected 'plan' or 'run'");
        return ExitCode::from(2);
    };
    if sub != "plan" && sub != "run" {
        eprintln!("ciphertls-core task: expected 'plan' or 'run', got '{sub}'");
        return ExitCode::from(2);
    }
    let Some(task_id) = args.get(1).map(String::as_str) else {
        eprintln!("ciphertls-core task {sub}: expected task id (e.g. certificate.expiry)");
        return ExitCode::from(2);
    };

    let mut binary: Option<String> = None;
    let mut cert: Option<String> = None;
    let mut plan_sha256: Option<String> = None;
    let mut packs: Option<String> = None;
    let mut json_mode = false;
    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--binary" => {
                i += 1;
                binary = args.get(i).cloned();
            }
            "--cert" => {
                i += 1;
                cert = args.get(i).cloned();
            }
            "--plan-sha256" => {
                i += 1;
                plan_sha256 = args.get(i).cloned();
            }
            "--packs" => {
                i += 1;
                packs = args.get(i).cloned();
            }
            "--json" => json_mode = true,
            other => {
                eprintln!("ciphertls-core task {sub}: unknown flag '{other}'");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    if task_id != TASK_CERTIFICATE_EXPIRY {
        let res = CompanionResult {
            schema: SCHEMA_COMPANION_RESULT.to_string(),
            execution: ExecutionInfo {
                status: "not_run".to_string(),
                exit_code: -1,
                error_kind: "unsupported_task".to_string(),
                diagnostic: format!(
                    "unsupported task '{task_id}'; only '{TASK_CERTIFICATE_EXPIRY}' is reviewed at M6"
                ),
            },
            observation: None,
            assertion: "none".to_string(),
            provenance: Provenance {
                task_id: task_id.to_string(),
                ..Provenance::default()
            },
            reference_status: ReferenceStatus::default(),
        };
        if json_mode {
            println!("{}", res.to_json_value().to_canonical_string());
        } else {
            eprintln!("error: {}", res.execution.diagnostic);
        }
        return ExitCode::from(1);
    }

    let (Some(bin_path), Some(cert_path)) = (binary, cert) else {
        eprintln!("ciphertls-core task {sub}: --binary <path> and --cert <path> are required");
        return ExitCode::from(2);
    };

    let store = ReferenceStore::new(resolve_packs_dir(packs));
    let limits = Limits::m6_frozen();

    if sub == "plan" {
        let (plan, err_kind) =
            plan_expiry(Path::new(&bin_path), Path::new(&cert_path), &store, &limits);
        if json_mode {
            println!("{}", plan.to_json_value().to_canonical_string());
        } else if err_kind.is_none() {
            println!("plan_sha256: {}", plan.plan_sha256);
            println!("argv:        {:?}", plan.provenance.argv);
        } else {
            eprintln!("error: {}", plan.error);
        }
        return if err_kind.is_none() {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(1)
        };
    }

    let res = run_expiry(
        Path::new(&bin_path),
        Path::new(&cert_path),
        &store,
        &limits,
        plan_sha256.as_deref(),
    );
    if json_mode {
        println!("{}", res.to_json_value().to_canonical_string());
    } else if res.execution.status == "completed" {
        let obs = res.observation.as_ref().expect("completed observation");
        println!("status:   completed (exit 0)");
        println!(
            "observed: notAfter={} ({})",
            obs.raw_not_after, obs.not_after_utc
        );
        println!("verdict:  none (expiry observation only; not trust, hostname, or revocation validation)");
    } else {
        eprintln!(
            "status: {} ({}) — {}",
            res.execution.status, res.execution.error_kind, res.execution.diagnostic
        );
    }
    if res.execution.status == "completed" {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn cmd_drift(args: &[String]) -> ExitCode {
    if args.first().map(String::as_str) != Some("check") {
        eprintln!("ciphertls-core drift: expected 'check'");
        return ExitCode::from(2);
    }
    let mut pack_id: Option<String> = None;
    let mut page: Option<String> = None;
    let mut candidate: Option<String> = None;
    let mut commit = "candidate".to_string();
    let mut runtime_changed = false;
    let mut packs: Option<String> = None;
    let mut json_mode = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--pack" => {
                i += 1;
                pack_id = args.get(i).cloned();
            }
            "--page" => {
                i += 1;
                page = args.get(i).cloned();
            }
            "--candidate" => {
                i += 1;
                candidate = args.get(i).cloned();
            }
            "--commit" => {
                i += 1;
                if let Some(c) = args.get(i) {
                    commit = c.clone();
                }
            }
            "--runtime-changed" => runtime_changed = true,
            "--packs" => {
                i += 1;
                packs = args.get(i).cloned();
            }
            "--json" => json_mode = true,
            other => {
                eprintln!("ciphertls-core drift check: unknown flag '{other}'");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let (Some(pack_id), Some(page), Some(candidate)) = (pack_id, page, candidate) else {
        eprintln!("ciphertls-core drift check: --pack, --page, and --candidate are required");
        return ExitCode::from(2);
    };

    let store = ReferenceStore::new(resolve_packs_dir(packs));
    let packs_loaded = match store.load_packs() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("ciphertls-core drift check: {e}");
            return ExitCode::from(2);
        }
    };
    let Some((_, pack)) = packs_loaded.into_iter().find(|(_, p)| p.pack_id == pack_id) else {
        eprintln!("ciphertls-core drift check: pack '{pack_id}' not found");
        return ExitCode::from(2);
    };
    let page_norm = normalize_page_name(&page);
    let Some(page_entry) = pack.pages.iter().find(|p| p.page == page_norm) else {
        eprintln!("ciphertls-core drift check: page '{page_norm}' not in pack '{pack_id}'");
        return ExitCode::from(2);
    };
    let bytes = match fs::read(&candidate) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("ciphertls-core drift check: read {candidate}: {e}");
            return ExitCode::from(2);
        }
    };

    let report = detect_page_drift(&pack.pack_id, &commit, page_entry, &bytes, runtime_changed);
    if json_mode {
        println!("{}", report.to_json_value().to_canonical_string());
    } else {
        println!(
            "pack={} affected_workflows={:?} runtime_recheck={} explanation_review={}",
            report.pack_id,
            report.affected_workflows,
            report.runtime_recheck_required,
            report.explanation_review_required
        );
    }
    ExitCode::SUCCESS
}

struct LocalOrErrorFetcher {
    candidate: Option<PathBuf>,
    error: Option<String>,
}

impl SourceFetcher for LocalOrErrorFetcher {
    fn fetch(&self, _url: &str, max_bytes: u64) -> Result<FetchedSource, String> {
        if let Some(err) = &self.error {
            return Err(err.clone());
        }
        let path = self
            .candidate
            .as_ref()
            .ok_or_else(|| "offline: no network fetch configured".to_string())?;
        let meta = fs::metadata(path).map_err(|e| format!("stat candidate: {e}"))?;
        if meta.len() > max_bytes {
            return Err(format!(
                "candidate exceeds max_reference_fetch_bytes ({} > {})",
                meta.len(),
                max_bytes
            ));
        }
        let bytes = fs::read(path).map_err(|e| format!("read candidate: {e}"))?;
        Ok(FetchedSource {
            bytes,
            checked_utc: "2026-12-04T00:00:00Z".to_string(),
            source_commit: "candidate-local".to_string(),
        })
    }
}

fn cmd_reference(args: &[String]) -> ExitCode {
    if args.first().map(String::as_str) != Some("refresh") {
        eprintln!("ciphertls-core reference: expected 'refresh'");
        return ExitCode::from(2);
    }
    let mut pack_id: Option<String> = None;
    let mut page: Option<String> = None;
    let mut candidate: Option<PathBuf> = None;
    let mut simulate_error: Option<String> = None;
    let mut persist_error = false;
    let mut packs: Option<String> = None;
    let mut json_mode = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--pack" => {
                i += 1;
                pack_id = args.get(i).cloned();
            }
            "--page" => {
                i += 1;
                page = args.get(i).cloned();
            }
            "--candidate" => {
                i += 1;
                candidate = args.get(i).map(PathBuf::from);
            }
            "--simulate-error" => {
                i += 1;
                simulate_error = args.get(i).cloned();
            }
            "--persist-error" => persist_error = true,
            "--packs" => {
                i += 1;
                packs = args.get(i).cloned();
            }
            "--json" => json_mode = true,
            other => {
                eprintln!("ciphertls-core reference refresh: unknown flag '{other}'");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let (Some(pack_id), Some(page)) = (pack_id, page) else {
        eprintln!("ciphertls-core reference refresh: --pack and --page are required");
        return ExitCode::from(2);
    };

    let store = ReferenceStore::new(resolve_packs_dir(packs));
    let fetcher = LocalOrErrorFetcher {
        candidate,
        error: simulate_error,
    };
    let limits = Limits::m6_frozen();
    match store.check_refresh(
        &pack_id,
        &page,
        &fetcher,
        limits.max_reference_fetch_bytes,
        false,
    ) {
        Err(e) => {
            eprintln!("ciphertls-core reference refresh: {e}");
            ExitCode::from(2)
        }
        Ok(outcome) => {
            if !outcome.succeeded && persist_error {
                if let Err(e) = store.record_refresh_error(&pack_id, &outcome.error) {
                    eprintln!("ciphertls-core reference refresh: {e}");
                    return ExitCode::from(2);
                }
            }
            if json_mode {
                let mut m = std::collections::BTreeMap::new();
                m.insert(
                    "schema".to_string(),
                    ciphertls_schema::json::JsonValue::String("reference-refresh/v1".to_string()),
                );
                m.insert(
                    "succeeded".to_string(),
                    ciphertls_schema::json::JsonValue::Bool(outcome.succeeded),
                );
                m.insert(
                    "error".to_string(),
                    ciphertls_schema::json::JsonValue::String(outcome.error.clone()),
                );
                m.insert("pack".to_string(), outcome.pack.to_json_value());
                m.insert(
                    "drift".to_string(),
                    match outcome.drift {
                        Some(d) => d.to_json_value(),
                        None => ciphertls_schema::json::JsonValue::Null,
                    },
                );
                println!(
                    "{}",
                    ciphertls_schema::json::JsonValue::Object(m).to_canonical_string()
                );
            } else if outcome.succeeded {
                println!("refresh checked (pinned snapshot unchanged)");
            } else {
                eprintln!(
                    "refresh failed (pinned snapshot preserved): {}",
                    outcome.error
                );
            }
            if outcome.succeeded {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
    }
}

#[cfg(feature = "nl")]
fn cmd_nl(args: &[String]) -> ExitCode {
    let Some(sub) = args.first().map(String::as_str) else {
        eprintln!("ciphertls-core nl: expected 'route' or 'eval'");
        return ExitCode::from(2);
    };
    let mut enable_nl = false;
    let mut router = "candidate".to_string();
    let mut query: Option<String> = None;
    let mut dataset: Option<String> = None;
    let mut json_mode = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--enable-nl" => enable_nl = true,
            "--router" => {
                i += 1;
                if let Some(r) = args.get(i) {
                    router = r.clone();
                }
            }
            "--query" => {
                i += 1;
                query = args.get(i).cloned();
            }
            "--dataset" => {
                i += 1;
                dataset = args.get(i).cloned();
            }
            "--json" => json_mode = true,
            other => {
                eprintln!("ciphertls-core nl {sub}: unknown flag '{other}'");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    if !enable_nl {
        eprintln!("ciphertls-core nl: optional NL adapter requires explicit --enable-nl opt-in");
        return ExitCode::from(2);
    }

    match sub {
        "route" => {
            let Some(q) = query else {
                eprintln!("ciphertls-core nl route: --query <text> is required");
                return ExitCode::from(2);
            };
            let res = match router.as_str() {
                "baseline" => ciphertls_nl::route_baseline(&q),
                "candidate" => ciphertls_nl::route_candidate(&q),
                other => {
                    eprintln!("ciphertls-core nl route: unknown router '{other}' (use baseline|candidate)");
                    return ExitCode::from(2);
                }
            };
            if json_mode {
                println!("{}", res.to_json_value().to_canonical_string());
            } else {
                println!(
                    "status={} task={} cert_path={} reason={}",
                    res.status, res.task_id, res.slots.cert_path, res.reason
                );
            }
            ExitCode::SUCCESS
        }
        "eval" => {
            let Some(ds_path) = dataset else {
                eprintln!("ciphertls-core nl eval: --dataset <path> is required");
                return ExitCode::from(2);
            };
            let raw = match fs::read_to_string(&ds_path) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("ciphertls-core nl eval: read {ds_path}: {e}");
                    return ExitCode::from(2);
                }
            };
            match ciphertls_nl::evaluate_heldout(&raw) {
                Err(e) => {
                    eprintln!("ciphertls-core nl eval: {e}");
                    ExitCode::from(2)
                }
                Ok(report) => {
                    if json_mode {
                        println!("{}", report.to_json_value().to_canonical_string());
                    } else {
                        println!(
                            "baseline:  {}/{} exact, {}/{} pos, {} false_exec (median {}us)",
                            report.baseline.exact_correct,
                            report.baseline.total,
                            report.baseline.positive_matched,
                            report.baseline.positive_total,
                            report.baseline.false_executions,
                            report.baseline.median_us
                        );
                        println!(
                            "candidate: {}/{} exact, {}/{} pos, {} false_exec (median {}us)",
                            report.candidate.exact_correct,
                            report.candidate.total,
                            report.candidate.positive_matched,
                            report.candidate.positive_total,
                            report.candidate.false_executions,
                            report.candidate.median_us
                        );
                    }
                    ExitCode::SUCCESS
                }
            }
        }
        other => {
            eprintln!("ciphertls-core nl: unknown subcommand '{other}'");
            ExitCode::from(2)
        }
    }
}

#[cfg(not(feature = "nl"))]
fn cmd_nl(_args: &[String]) -> ExitCode {
    eprintln!("ciphertls-core nl: built without optional 'nl' feature; ordinary M6 commands remain available");
    ExitCode::from(2)
}

fn cmd_check(args: &[String]) -> ExitCode {
    if args.first().map(String::as_str) != Some("chain") {
        eprintln!("ciphertls-core check: expected 'chain'");
        return ExitCode::from(2);
    }
    let mut root: Option<PathBuf> = None;
    let mut untrusted: Option<PathBuf> = None;
    let mut leaf: Option<PathBuf> = None;
    let mut binary: Option<PathBuf> = None;
    let mut image: Option<String> = None;
    let mut expect_outcome: Option<String> = None;
    let mut expect_reason: Option<String> = None;
    let mut attime_unix: Option<i64> = None;
    let mut purpose: Option<String> = None;
    let mut x509_strict = false;
    let mut corpus_dir: Option<String> = None;
    let mut json_mode = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--root" => {
                i += 1;
                root = args.get(i).map(PathBuf::from);
            }
            "--untrusted" => {
                i += 1;
                untrusted = args.get(i).map(PathBuf::from);
            }
            "--leaf" => {
                i += 1;
                leaf = args.get(i).map(PathBuf::from);
            }
            "--binary" => {
                i += 1;
                binary = args.get(i).map(PathBuf::from);
            }
            "--image" => {
                i += 1;
                image = args.get(i).cloned();
            }
            "--expect-outcome" => {
                i += 1;
                expect_outcome = args.get(i).cloned();
            }
            "--expect-reason" => {
                i += 1;
                expect_reason = args.get(i).cloned();
            }
            "--attime" => {
                i += 1;
                match args.get(i).and_then(|s| s.parse::<i64>().ok()) {
                    Some(ts) => attime_unix = Some(ts),
                    None => {
                        eprintln!(
                            "ciphertls-core check chain: --attime requires integer Unix epoch seconds"
                        );
                        return ExitCode::from(2);
                    }
                }
            }
            "--purpose" => {
                i += 1;
                purpose = args.get(i).cloned();
            }
            "--x509-strict" => x509_strict = true,
            "--corpus" => {
                i += 1;
                corpus_dir = args.get(i).cloned();
            }
            "--json" => json_mode = true,
            other => {
                eprintln!("ciphertls-core check chain: unknown flag '{other}'");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let (Some(root), Some(leaf)) = (root, leaf) else {
        eprintln!("ciphertls-core check chain: --root <pem> and --leaf <pem> are required");
        return ExitCode::from(2);
    };

    let target = match (binary, image) {
        (Some(b), None) => ChainTarget::HostBinary(b),
        (None, Some(img)) => ChainTarget::ContainerImage(img),
        (Some(_), Some(_)) => {
            eprintln!("ciphertls-core check chain: specify either --binary or --image, not both");
            return ExitCode::from(2);
        }
        (None, None) => {
            eprintln!(
                "ciphertls-core check chain: specify either --binary <path> or --image <ref>"
            );
            return ExitCode::from(2);
        }
    };

    let req = ChainCheckRequest {
        target,
        root,
        untrusted,
        leaf,
        expect_outcome,
        expect_reason,
        attime_unix,
        purpose,
        x509_strict,
    };
    let res = run_chain_check(&req, &resolve_corpus_dir(corpus_dir), &Limits::m0_chain());

    if json_mode {
        println!("{}", res.to_json_value().to_canonical_string());
    } else {
        println!("rule:        {} ({})", res.rule_id, res.check_id);
        println!(
            "execution:   {} (exit_code={:?})",
            res.execution.status, res.execution.exit_code
        );
        println!(
            "observation: {} ({})",
            res.observation.outcome, res.observation.reason
        );
        println!("assertion:   {}", res.assertion.status);
        if !res.execution.diagnostic.is_empty() {
            eprintln!("diagnostic:  {}", res.execution.diagnostic);
        }
        if !res.observation.raw_diagnostic.is_empty() {
            println!("detail:      {}", res.observation.raw_diagnostic);
        }
        for cit in &res.citations {
            println!(
                "citation:    {} {} {} ({}@{} lines {}-{})",
                cit.page,
                cit.section,
                cit.option,
                cit.source_tag,
                &cit.source_commit[..8.min(cit.source_commit.len())],
                cit.lines.0,
                cit.lines.1
            );
        }
    }

    let ok = res.execution.status == "completed"
        && (res.assertion.status == "met"
            || (res.assertion.status == "not_evaluated" && res.observation.outcome == "valid"));
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn cmd_explain(args: &[String]) -> ExitCode {
    let mut from_result: Option<PathBuf> = None;
    let mut release: Option<String> = None;
    let mut impl_name = "OpenSSL".to_string();
    let mut page = "openssl-verify".to_string();
    let mut option: Option<String> = None;
    let mut corpus_dir: Option<String> = None;
    let mut json_mode = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--from-result" => {
                i += 1;
                from_result = args.get(i).map(PathBuf::from);
            }
            "--release" => {
                i += 1;
                release = args.get(i).cloned();
            }
            "--impl" => {
                i += 1;
                if let Some(im) = args.get(i) {
                    impl_name = im.clone();
                }
            }
            "--page" => {
                i += 1;
                if let Some(p) = args.get(i) {
                    page = p.clone();
                }
            }
            "--option" => {
                i += 1;
                option = args.get(i).cloned();
            }
            "--corpus" => {
                i += 1;
                corpus_dir = args.get(i).cloned();
            }
            "--json" => json_mode = true,
            other => {
                eprintln!("ciphertls-core explain: unknown flag '{other}'");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let corpus_root = resolve_corpus_dir(corpus_dir);
    let res = if let Some(path) = from_result {
        let raw = match fs::read_to_string(&path) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("ciphertls-core explain: read {}: {e}", path.display());
                return ExitCode::from(2);
            }
        };
        explain_from_check_result_json(&raw, &corpus_root, option.as_deref())
    } else if let (Some(rel), Some(opt)) = (release, option) {
        explain_option_for_release(&corpus_root, &impl_name, &rel, &page, &opt)
    } else {
        eprintln!(
            "ciphertls-core explain: specify --from-result <file.json> or --release <ver> --option <flag>"
        );
        return ExitCode::from(2);
    };

    if json_mode {
        println!("{}", res.to_json_value().to_canonical_string());
    } else if res.supported {
        if let Some(cit) = &res.citation {
            println!(
                "{} {} ({}) · {} · {} {} [lines {}-{}]",
                res.implementation,
                res.version,
                res.context_source,
                cit.page,
                cit.section,
                cit.option,
                cit.lines.0,
                cit.lines.1
            );
            println!("{}", cit.text);
        }
    } else {
        eprintln!("unsupported: {}", res.error);
    }

    if res.supported {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}
