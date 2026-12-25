// Package ciphertls provides a stdlib-only, CGO_ENABLED=0 Go SDK for the
// standalone Rust ciphertls-core CLI (`spec/companion-result-v1.md`).
package ciphertls

import (
	"encoding/json"
	"fmt"
)

const (
	SchemaVersion          = "ciphertls-version/v1"
	SchemaHostProbe        = "host-probe/v1"
	SchemaReferencePack    = "reference-pack/v1"
	SchemaReferenceLookup  = "reference-lookup/v1"
	SchemaReferenceRefresh = "reference-refresh/v1"
	SchemaCompanionPlan    = "companion-plan/v1"
	SchemaCompanionResult  = "companion-result/v1"
	SchemaDriftReport      = "drift-report/v1"
	SchemaNLRoute          = "nl-route/v1"
	SchemaNLEval           = "nl-eval/v1"
	SchemaHostStack        = "host-stack/v1"
	SchemaCorpusDiff       = "corpus-diff/v1"
	SchemaCheckResult      = "check-result/v1"
	SchemaExplainResult    = "explain-result/v1"
)

// Limits records the frozen M6 execution and fetch bounds.
type Limits struct {
	MaxInputBytes          int64 `json:"max_input_bytes"`
	MaxStdoutBytes         int64 `json:"max_stdout_bytes"`
	MaxStderrBytes         int64 `json:"max_stderr_bytes"`
	ExecTimeoutMS          int64 `json:"exec_timeout_ms"`
	MaxReferenceFetchBytes int64 `json:"max_reference_fetch_bytes"`
}

// VersionInfo is returned by `ciphertls-core version --json`.
type VersionInfo struct {
	Schema           string   `json:"schema"`
	CLIVersion       string   `json:"cli_version"`
	SupportedSchemas []string `json:"supported_schemas"`
}

// HostProbe is returned by `ciphertls-core host probe --json`.
type HostProbe struct {
	Schema         string   `json:"schema"`
	BinaryPath     string   `json:"binary_path"`
	BinarySHA256   string   `json:"binary_sha256"`
	Implementation string   `json:"implementation"`
	Version        string   `json:"version"`
	RawFirstLine   string   `json:"raw_first_line"`
	Supported      bool     `json:"supported"`
	EnvOverrides   []string `json:"env_overrides"`
	Error          string   `json:"error"`
}

// ReferenceStatus carries immutable source provenance for a lookup or task run.
type ReferenceStatus struct {
	Supported      bool   `json:"supported"`
	SourceURL      string `json:"source_url"`
	SourceCommit   string `json:"source_commit"`
	SourceSHA256   string `json:"source_sha256"`
	SourceRelease  string `json:"source_release"`
	SectionLocator string `json:"section_locator"`
	SectionSHA256  string `json:"section_sha256"`
	Offline        bool   `json:"offline"`
	LastCheckedUTC string `json:"last_checked_utc"`
	RefreshError   string `json:"refresh_error"`
}

// ReferenceLookup is returned by `ciphertls-core doc ... --json`.
type ReferenceLookup struct {
	Schema            string          `json:"schema"`
	Supported         bool            `json:"supported"`
	Implementation    string          `json:"implementation"`
	Version           string          `json:"version"`
	Page              string          `json:"page"`
	Section           string          `json:"section"`
	SectionText       string          `json:"section_text"`
	ReferenceStatus   ReferenceStatus `json:"reference_status"`
	AffectedWorkflows []string        `json:"affected_workflows"`
	Error             string          `json:"error"`
}

// ExecutionInfo separates process/precheck status from cryptographic observations.
type ExecutionInfo struct {
	Status     string `json:"status"`
	ExitCode   int    `json:"exit_code"`
	ErrorKind  string `json:"error_kind"`
	Diagnostic string `json:"diagnostic"`
}

// ExpiryObservation carries a parsed certificate notAfter observation (never a trust verdict).
type ExpiryObservation struct {
	Kind        string `json:"kind"`
	RawNotAfter string `json:"raw_not_after"`
	NotAfterUTC string `json:"not_after_utc"`
}

// Provenance binds task, exact binary, argv, input hash, and plan hash.
type Provenance struct {
	TaskID         string   `json:"task_id"`
	BinaryPath     string   `json:"binary_path"`
	BinarySHA256   string   `json:"binary_sha256"`
	Implementation string   `json:"implementation"`
	Version        string   `json:"version"`
	Argv           []string `json:"argv"`
	InputPath      string   `json:"input_path"`
	InputSHA256    string   `json:"input_sha256"`
	PlanSHA256     string   `json:"plan_sha256"`
	EnvOverrides   []string `json:"env_overrides"`
}

// CompanionPlan is returned by `ciphertls-core task plan ... --json`.
type CompanionPlan struct {
	Schema          string          `json:"schema"`
	TaskID          string          `json:"task_id"`
	PlanSHA256      string          `json:"plan_sha256"`
	Provenance      Provenance      `json:"provenance"`
	ReferenceStatus ReferenceStatus `json:"reference_status"`
	Limits          Limits          `json:"limits"`
	Error           string          `json:"error"`
}

// CompanionResult is the frozen `companion-result/v1` contract.
type CompanionResult struct {
	Schema          string             `json:"schema"`
	Execution       ExecutionInfo      `json:"execution"`
	Observation     *ExpiryObservation `json:"observation"`
	Assertion       string             `json:"assertion"`
	Provenance      Provenance         `json:"provenance"`
	ReferenceStatus ReferenceStatus    `json:"reference_status"`
}

// SectionChange describes a single changed manual section and its declared consumers.
type SectionChange struct {
	Locator           string   `json:"locator"`
	OldSHA256         string   `json:"old_sha256"`
	NewSHA256         string   `json:"new_sha256"`
	AffectedWorkflows []string `json:"affected_workflows"`
}

// DriftReport is returned by `ciphertls-core drift check ... --json`.
type DriftReport struct {
	Schema                    string          `json:"schema"`
	PackID                    string          `json:"pack_id"`
	SourceCommit              string          `json:"source_commit"`
	ChangedSections           []SectionChange `json:"changed_sections"`
	RemovedSections           []string        `json:"removed_sections"`
	UnparsableSections        []string        `json:"unparsable_sections"`
	AffectedWorkflows         []string        `json:"affected_workflows"`
	RuntimeRecheckRequired    bool            `json:"runtime_recheck_required"`
	ExplanationReviewRequired bool            `json:"explanation_review_required"`
}

// PackSummary captures top-level reference pack metadata returned by refresh checks.
type PackSummary struct {
	Schema         string `json:"schema"`
	PackID         string `json:"pack_id"`
	Implementation string `json:"implementation"`
	Version        string `json:"version"`
	SourceRelease  string `json:"source_release"`
	SourceCommit   string `json:"source_commit"`
	LastCheckedUTC string `json:"last_checked_utc"`
	RefreshError   string `json:"refresh_error"`
}

// RefreshResult is returned by `ciphertls-core reference refresh ... --json`.
type RefreshResult struct {
	Schema    string       `json:"schema"`
	Succeeded bool         `json:"succeeded"`
	Error     string       `json:"error"`
	Pack      PackSummary  `json:"pack"`
	Drift     *DriftReport `json:"drift"`
}

// NLSlots holds typed task arguments proposed by the optional M7 NL router (never raw argv).
type NLSlots struct {
	CertPath string `json:"cert_path"`
}

// NLRoute is returned by `ciphertls-core nl route --enable-nl ... --json`.
type NLRoute struct {
	Schema               string  `json:"schema"`
	Router               string  `json:"router"`
	Status               string  `json:"status"`
	TaskID               string  `json:"task_id"`
	Slots                NLSlots `json:"slots"`
	Reason               string  `json:"reason"`
	ReferenceHint        string  `json:"reference_hint"`
	ConfidenceDiagnostic string  `json:"confidence_diagnostic"`
}

// NLRouterMetrics summarizes held-out evaluation counts and latencies for one router.
type NLRouterMetrics struct {
	Router          string   `json:"router"`
	Total           int      `json:"total"`
	ExactCorrect    int      `json:"exact_correct"`
	PositiveTotal   int      `json:"positive_total"`
	PositiveMatched int      `json:"positive_matched"`
	NonExecTotal    int      `json:"non_exec_total"`
	SafeAbstentions int      `json:"safe_abstentions"`
	FalseExecutions int      `json:"false_executions"`
	MedianUS        int64    `json:"median_us"`
	P95US           int64    `json:"p95_us"`
	Failures        []string `json:"failures"`
}

// NLEvalReport is returned by `ciphertls-core nl eval --enable-nl ... --json`.
type NLEvalReport struct {
	Schema        string          `json:"schema"`
	DatasetSHA256 string          `json:"dataset_sha256"`
	TotalCases    int             `json:"total_cases"`
	Baseline      NLRouterMetrics `json:"baseline"`
	Candidate     NLRouterMetrics `json:"candidate"`
}

// HostOS identifies the host operating system and architecture.
type HostOS struct {
	Name string `json:"name"`
	Arch string `json:"arch"`
}

// HostBinaryEntry describes one discovered openssl/libressl binary on the host.
type HostBinaryEntry struct {
	Path         string   `json:"path"`
	SHA256       string   `json:"sha256"`
	Impl         string   `json:"impl"`
	Version      string   `json:"version"`
	OnPath       int      `json:"on_path"`
	OpenSSLDir   string   `json:"openssldir"`
	ModulesDir   string   `json:"modulesdir"`
	Providers    []string `json:"providers"`
	RawFirstLine string   `json:"raw_first_line"`
}

// HostConsumerEntry describes how an installed runtime reports its TLS library.
type HostConsumerEntry struct {
	Name    string `json:"name"`
	Path    string `json:"path"`
	Impl    string `json:"impl"`
	Version string `json:"version"`
	How     string `json:"how"`
	Raw     string `json:"raw"`
}

// StackMismatch is a factual difference between discovered host TLS stacks.
type StackMismatch struct {
	Kind   string `json:"kind"`
	Detail string `json:"detail"`
}

// HostStack is returned by `ciphertls-core host probe --all --json` (`M0.4`).
type HostStack struct {
	Schema       string              `json:"schema"`
	OS           HostOS              `json:"os"`
	Binaries     []HostBinaryEntry   `json:"binaries"`
	Consumers    []HostConsumerEntry `json:"consumers"`
	EnvOverrides []string            `json:"env_overrides"`
	Mismatches   []StackMismatch     `json:"mismatches"`
}

// DiffOptionRef names an added or removed OpenSSL manual option with line bounds.
type DiffOptionRef struct {
	Name    string `json:"name"`
	Section string `json:"section"`
	Lines   []int  `json:"lines"`
}

// DiffOptionChange records a canonical operative change to an existing manual option.
type DiffOptionChange struct {
	Name       string `json:"name"`
	Section    string `json:"section"`
	FromLines  []int  `json:"from_lines"`
	ToLines    []int  `json:"to_lines"`
	FromSHA256 string `json:"from_sha256"`
	ToSHA256   string `json:"to_sha256"`
}

// CorpusDiff is returned by `ciphertls-core corpus diff <from> <to> <page> --json` (`M0.2`).
type CorpusDiff struct {
	Schema         string             `json:"schema"`
	Page           string             `json:"page"`
	From           string             `json:"from"`
	FromTag        string             `json:"from_tag"`
	FromCommit     string             `json:"from_commit"`
	To             string             `json:"to"`
	ToTag          string             `json:"to_tag"`
	ToCommit       string             `json:"to_commit"`
	Added          []DiffOptionRef    `json:"added"`
	Removed        []DiffOptionRef    `json:"removed"`
	Changed        []DiffOptionChange `json:"changed"`
	UnchangedCount int                `json:"unchanged_count"`
}

type schemaEnvelope struct {
	Schema string `json:"schema"`
}

// ValidateSchema checks that raw JSON carries the exact expected schema version.
func ValidateSchema(raw []byte, expected string) error {
	var env schemaEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("ciphertls: decode schema envelope: %w", err)
	}
	if env.Schema != expected {
		return fmt.Errorf("ciphertls: unsupported schema %q (expected %q)", env.Schema, expected)
	}
	return nil
}

// DecodeCompanionResult decodes raw JSON into a CompanionResult, rejecting unsupported schemas fail-closed.
func DecodeCompanionResult(raw []byte) (*CompanionResult, error) {
	if err := ValidateSchema(raw, SchemaCompanionResult); err != nil {
		return nil, err
	}
	var out CompanionResult
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("ciphertls: decode companion-result/v1: %w", err)
	}
	return &out, nil
}

// CheckExecution separates process/precheck/container status from certificate verification verdicts.
type CheckExecution struct {
	Status     string `json:"status"`
	ExitCode   *int   `json:"exit_code"`
	ErrorKind  string `json:"error_kind"`
	Diagnostic string `json:"diagnostic"`
}

// VerifyErrorEntry records a single OpenSSL verify depth/code diagnostic line.
type VerifyErrorEntry struct {
	Code          int    `json:"code"`
	Depth         int    `json:"depth"`
	Reason        string `json:"reason"`
	Subject       string `json:"subject"`
	RawDiagnostic string `json:"raw_diagnostic"`
}

// CheckObservation holds the normalized certificate verification outcome and all diagnostics.
type CheckObservation struct {
	Outcome         string             `json:"outcome"`
	Reason          string             `json:"reason"`
	RawDiagnostic   string             `json:"raw_diagnostic"`
	VerifiedSubject string             `json:"verified_subject"`
	ErrorDepth      *int               `json:"error_depth"`
	Errors          []VerifyErrorEntry `json:"errors"`
}

// CheckAssertion evaluates an observation against an explicit expected outcome/reason.
type CheckAssertion struct {
	Status          string `json:"status"`
	ExpectedOutcome string `json:"expected_outcome"`
	ExpectedReason  string `json:"expected_reason"`
}

// TrustInputs records explicit CA/untrusted arguments and default-store isolation.
type TrustInputs struct {
	CAFile            string `json:"ca_file"`
	Untrusted         string `json:"untrusted"`
	DefaultCADisabled bool   `json:"default_ca_disabled"`
	Purpose           string `json:"purpose"`
	X509Strict        bool   `json:"x509_strict"`
}

// CheckProvenance binds execution context, verification timestamp, hashes, and argv without key bytes.
type CheckProvenance struct {
	RuleID         string            `json:"rule_id"`
	CheckID        string            `json:"check_id"`
	ExecutionMode  string            `json:"execution_mode"`
	Impl           string            `json:"implementation"`
	Version        string            `json:"version"`
	ReleaseSeries  string            `json:"release_series"`
	SourceMatch    string            `json:"source_match"`
	VerifiedAtUnix int64             `json:"verified_at_unix"`
	AttimeExplicit bool              `json:"attime_explicit"`
	BinaryPath     string            `json:"binary_path"`
	BinarySHA256   string            `json:"binary_sha256"`
	ImageRef       string            `json:"image_ref"`
	ImageDigest    string            `json:"image_digest"`
	Argv           []string          `json:"argv"`
	InputHashes    map[string]string `json:"input_hashes"`
	TrustInputs    TrustInputs       `json:"trust_inputs"`
	EnvOverrides   []string          `json:"env_overrides"`
}

// CorpusCitation ties an explanation or check finding to an immutable manual snapshot.
type CorpusCitation struct {
	Page            string `json:"page"`
	Section         string `json:"section"`
	Option          string `json:"option"`
	Release         string `json:"release"`
	SourceTag       string `json:"source_tag"`
	SourceCommit    string `json:"source_commit"`
	CanonicalSHA256 string `json:"canonical_sha256"`
	Lines           []int  `json:"lines"`
	Text            string `json:"text"`
}

// CheckResult is the `check-result/v1` contract (`docs/design/evidence-contract.md`).
type CheckResult struct {
	Schema      string           `json:"schema"`
	RuleID      string           `json:"rule_id"`
	CheckID     string           `json:"check_id"`
	Execution   CheckExecution   `json:"execution"`
	Observation CheckObservation `json:"observation"`
	Assertion   CheckAssertion   `json:"assertion"`
	Provenance  CheckProvenance  `json:"provenance"`
	Citations   []CorpusCitation `json:"citations"`
}

// ExplainResult is returned by `ciphertls-core explain ... --json` (`M0.3`).
type ExplainResult struct {
	Schema        string          `json:"schema"`
	Supported     bool            `json:"supported"`
	ContextSource string          `json:"context_source"`
	Impl          string          `json:"implementation"`
	Version       string          `json:"version"`
	Release       string          `json:"release"`
	Citation      *CorpusCitation `json:"citation"`
	Error         string          `json:"error"`
}

// ChainCheckRequest configures `Client.CheckChain`.
type ChainCheckRequest struct {
	Binary        string
	Image         string
	RootPath      string
	UntrustedPath string
	LeafPath      string
	ExpectOutcome string
	ExpectReason  string
	AttimeUnix    *int64
	Purpose       string
	X509Strict    bool
	CorpusDir     string
}

// DecodeCheckResult decodes raw JSON into a CheckResult, rejecting unsupported schemas and
// enforcing mandatory `spec/check-result-v1.md` execution/observation/assertion invariants fail-closed.
func DecodeCheckResult(raw []byte) (*CheckResult, error) {
	if err := ValidateSchema(raw, SchemaCheckResult); err != nil {
		return nil, err
	}
	var out CheckResult
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("ciphertls: decode check-result/v1: %w", err)
	}
	if out.Execution.Status != "completed" {
		if out.Observation.Outcome != "unknown" {
			return nil, fmt.Errorf("ciphertls: check-result/v1 invariant violation: execution=%q requires observation.outcome=\"unknown\", got %q", out.Execution.Status, out.Observation.Outcome)
		}
		if out.Assertion.Status != "not_evaluated" {
			return nil, fmt.Errorf("ciphertls: check-result/v1 invariant violation: execution=%q requires assertion.status=\"not_evaluated\", got %q", out.Execution.Status, out.Assertion.Status)
		}
	}
	return &out, nil
}
