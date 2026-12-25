package ciphertls

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// Client invokes the standalone Rust ciphertls-core CLI over canonical JSON
// with zero external dependencies and CGO_ENABLED=0.
type Client struct {
	binary   string
	packsDir string
	env      []string
}

// ClientOption configures a Client created by NewClient.
type ClientOption func(*clientConfig)

type clientConfig struct {
	binary   string
	packsDir string
	env      []string
}

// WithBinary overrides binary discovery with an explicit path to ciphertls-core.
func WithBinary(path string) ClientOption {
	return func(c *clientConfig) { c.binary = path }
}

// WithPacksDir overrides the reference pack directory passed via --packs.
func WithPacksDir(dir string) ClientOption {
	return func(c *clientConfig) { c.packsDir = dir }
}

// WithEnv appends additional KEY=VALUE environment entries for subprocess calls.
func WithEnv(env []string) ClientOption {
	return func(c *clientConfig) { c.env = append(c.env, env...) }
}

// NewClient locates the ciphertls-core CLI binary and returns a ready Client.
//
// Resolution order:
//  1. WithBinary(path)
//  2. CIPHERTLS_CORE_BIN environment variable
//  3. Local checkout target/{release,debug}/ciphertls-core (newest build wins; release on tie)
//  4. PATH lookup ("ciphertls-core")
func NewClient(opts ...ClientOption) (*Client, error) {
	var cfg clientConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	bin, err := resolveBinary(cfg.binary)
	if err != nil {
		return nil, err
	}
	return &Client{binary: bin, packsDir: cfg.packsDir, env: cfg.env}, nil
}

// Binary returns the resolved path to the ciphertls-core executable.
func (c *Client) Binary() string {
	return c.binary
}

func resolveBinary(explicit string) (string, error) {
	if explicit != "" {
		return resolveExplicitBinary(explicit, "binary")
	}
	if envBin := strings.TrimSpace(os.Getenv("CIPHERTLS_CORE_BIN")); envBin != "" {
		return resolveExplicitBinary(envBin, "CIPHERTLS_CORE_BIN")
	}

	exeName := "ciphertls-core"
	if runtime.GOOS == "windows" {
		exeName = "ciphertls-core.exe"
	}

	var searchRoots []string
	if wd, err := os.Getwd(); err == nil {
		searchRoots = append(searchRoots, wd)
	}
	if _, file, _, ok := runtime.Caller(0); ok {
		searchRoots = append(searchRoots, filepath.Dir(file))
	}
	for _, start := range searchRoots {
		if found := findWorkspaceBinary(start, exeName); found != "" {
			return found, nil
		}
	}
	if pathBin, err := exec.LookPath(exeName); err == nil {
		return pathBin, nil
	}
	return "", fmt.Errorf("ciphertls: could not locate %q (set CIPHERTLS_CORE_BIN, pass WithBinary, or build with cargo build -p ciphertls-cli)", exeName)
}

func resolveExplicitBinary(raw, source string) (string, error) {
	if filepath.Base(raw) == raw {
		found, err := exec.LookPath(raw)
		if err != nil {
			return "", fmt.Errorf("ciphertls: %s %q: %w", source, raw, err)
		}
		return found, nil
	}
	abs, err := filepath.Abs(raw)
	if err != nil {
		return "", fmt.Errorf("ciphertls: %s %q: %w", source, raw, err)
	}
	if !isExecutableFile(abs) {
		return "", fmt.Errorf("ciphertls: %s %q not found or not executable", source, raw)
	}
	return abs, nil
}

func findWorkspaceBinary(startDir, exeName string) string {
	dir := startDir
	for i := 0; i < 6; i++ {
		rel := filepath.Join(dir, "target", "release", exeName)
		dbg := filepath.Join(dir, "target", "debug", exeName)
		relOK := isExecutableFile(rel)
		dbgOK := isExecutableFile(dbg)
		if relOK && dbgOK {
			relInfo, relErr := os.Stat(rel)
			dbgInfo, dbgErr := os.Stat(dbg)
			if relErr == nil && dbgErr == nil && !relInfo.ModTime().Before(dbgInfo.ModTime()) {
				return rel
			}
			return dbg
		}
		if relOK {
			return rel
		}
		if dbgOK {
			return dbg
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return ""
}

func isExecutableFile(path string) bool {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return false
	}
	if runtime.GOOS == "windows" {
		return true
	}
	return info.Mode()&0o111 != 0
}

func (c *Client) appendPacks(args []string) []string {
	if c.packsDir != "" {
		return append(args, "--packs", c.packsDir)
	}
	return args
}

func (c *Client) runJSON(ctx context.Context, args []string, expectedSchema string, allowExit1 bool, dst any) ([]byte, error) {
	cmd := exec.CommandContext(ctx, c.binary, args...)
	if len(c.env) > 0 {
		cmd.Env = append(os.Environ(), c.env...)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	if err != nil {
		var exitErr *exec.ExitError
		if !(allowExit1 && errors.As(err, &exitErr) && exitErr.ExitCode() == 1 && stdout.Len() > 0) {
			return nil, fmt.Errorf("ciphertls: %s failed: %w (stderr: %s)", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
		}
	}

	raw := bytes.TrimSpace(stdout.Bytes())
	if err := ValidateSchema(raw, expectedSchema); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return nil, fmt.Errorf("ciphertls: decode %s: %w", expectedSchema, err)
	}
	return raw, nil
}

// Version queries CLI version and supported wire schemas.
func (c *Client) Version(ctx context.Context) (*VersionInfo, error) {
	var out VersionInfo
	if _, err := c.runJSON(ctx, []string{"version", "--json"}, SchemaVersion, false, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ProbeHost probes an explicitly selected OpenSSL/LibreSSL binary.
func (c *Client) ProbeHost(ctx context.Context, binaryPath string) (*HostProbe, error) {
	args := c.appendPacks([]string{"host", "probe", "--binary", binaryPath, "--json"})
	var out HostProbe
	if _, err := c.runJSON(ctx, args, SchemaHostProbe, true, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// LookupDoc resolves an immutable manual section for the build reported by binaryPath.
func (c *Client) LookupDoc(ctx context.Context, binaryPath, page, section string) (*ReferenceLookup, error) {
	args := c.appendPacks([]string{"doc", "--binary", binaryPath, page, section, "--json"})
	var out ReferenceLookup
	if _, err := c.runJSON(ctx, args, SchemaReferenceLookup, true, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// LookupDocByBuild resolves an immutable manual section for an explicit (implementation, version) pair.
func (c *Client) LookupDocByBuild(ctx context.Context, impl, version, page, section string) (*ReferenceLookup, error) {
	args := c.appendPacks([]string{"doc", "--impl", impl, "--version", version, page, section, "--json"})
	var out ReferenceLookup
	if _, err := c.runJSON(ctx, args, SchemaReferenceLookup, true, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// PlanExpiry prepares a deterministic plan for `certificate.expiry` without running OpenSSL x509.
func (c *Client) PlanExpiry(ctx context.Context, binaryPath, certPath string) (*CompanionPlan, error) {
	args := c.appendPacks([]string{"task", "plan", "certificate.expiry", "--binary", binaryPath, "--cert", certPath, "--json"})
	var out CompanionPlan
	if _, err := c.runJSON(ctx, args, SchemaCompanionPlan, true, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// RunTask executes a named task (`certificate.expiry` at M6) with optional plan hash verification.
func (c *Client) RunTask(ctx context.Context, taskID, binaryPath, certPath, expectedPlanSHA256 string) (*CompanionResult, []byte, error) {
	args := []string{"task", "run", taskID, "--binary", binaryPath, "--cert", certPath}
	if expectedPlanSHA256 != "" {
		args = append(args, "--plan-sha256", expectedPlanSHA256)
	}
	args = c.appendPacks(append(args, "--json"))
	var out CompanionResult
	raw, err := c.runJSON(ctx, args, SchemaCompanionResult, true, &out)
	if err != nil {
		return nil, nil, err
	}
	return &out, raw, nil
}

// RunExpiry executes `certificate.expiry` through the bounded shell-free bridge.
func (c *Client) RunExpiry(ctx context.Context, binaryPath, certPath, expectedPlanSHA256 string) (*CompanionResult, error) {
	res, _, err := c.RunTask(ctx, "certificate.expiry", binaryPath, certPath, expectedPlanSHA256)
	return res, err
}

// CheckDrift compares candidate POD file bytes against a pinned reference pack page.
func (c *Client) CheckDrift(ctx context.Context, packID, page, candidatePath, commit string, runtimeChanged bool) (*DriftReport, error) {
	args := []string{"drift", "check", "--pack", packID, "--page", page, "--candidate", candidatePath}
	if commit != "" {
		args = append(args, "--commit", commit)
	}
	if runtimeChanged {
		args = append(args, "--runtime-changed")
	}
	args = c.appendPacks(append(args, "--json"))
	var out DriftReport
	if _, err := c.runJSON(ctx, args, SchemaDriftReport, false, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// SimulateFailedRefresh runs a failed refresh check and optionally persists refresh_error
// without mutating immutable snapshot bytes or last_checked_utc.
func (c *Client) SimulateFailedRefresh(ctx context.Context, packID, page, reason string, persistError bool) (*RefreshResult, error) {
	args := []string{"reference", "refresh", "--pack", packID, "--page", page, "--simulate-error", reason}
	if persistError {
		args = append(args, "--persist-error")
	}
	args = c.appendPacks(append(args, "--json"))
	var out RefreshResult
	if _, err := c.runJSON(ctx, args, SchemaReferenceRefresh, true, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// RouteNL invokes the opt-in M7 natural-language task selector (`--enable-nl`).
// It returns only a task ID and typed slots (never argv) and never executes OpenSSL.
func (c *Client) RouteNL(ctx context.Context, query, router string) (*NLRoute, []byte, error) {
	args := []string{"nl", "route", "--enable-nl", "--query", query}
	if router != "" {
		args = append(args, "--router", router)
	}
	args = append(args, "--json")
	var out NLRoute
	raw, err := c.runJSON(ctx, args, SchemaNLRoute, false, &out)
	if err != nil {
		return nil, nil, err
	}
	return &out, raw, nil
}

// EvalNL evaluates deterministic baseline vs. candidate NL router over a held-out dataset.
func (c *Client) EvalNL(ctx context.Context, datasetPath string) (*NLEvalReport, error) {
	args := []string{"nl", "eval", "--enable-nl", "--dataset", datasetPath, "--json"}
	var out NLEvalReport
	if _, err := c.runJSON(ctx, args, SchemaNLEval, false, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ProbeStack probes all host TLS stacks (openssl binaries on PATH, python3, node, curl) and reports factual mismatches.
func (c *Client) ProbeStack(ctx context.Context) (*HostStack, error) {
	var out HostStack
	if _, err := c.runJSON(ctx, []string{"host", "probe", "--all", "--json"}, SchemaHostStack, false, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// CorpusDiff diffs manual options for a page between two corpus releases (e.g., "3.5" -> "4.1", "openssl-req").
func (c *Client) CorpusDiff(ctx context.Context, fromVer, toVer, page, corpusDir string) (*CorpusDiff, error) {
	args := []string{"corpus", "diff", fromVer, toVer, page}
	if corpusDir != "" {
		args = append(args, "--corpus", corpusDir)
	}
	args = append(args, "--json")
	var out CorpusDiff
	if _, err := c.runJSON(ctx, args, SchemaCorpusDiff, false, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// CheckChain runs `correctness/chain` (`openssl verify`) through core and returns `check-result/v1`.
func (c *Client) CheckChain(ctx context.Context, req ChainCheckRequest) (*CheckResult, []byte, error) {
	args := []string{"check", "chain", "--root", req.RootPath, "--leaf", req.LeafPath}
	if req.UntrustedPath != "" {
		args = append(args, "--untrusted", req.UntrustedPath)
	}
	if req.Binary != "" {
		args = append(args, "--binary", req.Binary)
	}
	if req.Image != "" {
		args = append(args, "--image", req.Image)
	}
	if req.ExpectOutcome != "" {
		args = append(args, "--expect-outcome", req.ExpectOutcome)
	}
	if req.ExpectReason != "" {
		args = append(args, "--expect-reason", req.ExpectReason)
	}
	if req.AttimeUnix != nil {
		args = append(args, "--attime", strconv.FormatInt(*req.AttimeUnix, 10))
	}
	if req.Purpose != "" {
		args = append(args, "--purpose", req.Purpose)
	}
	if req.X509Strict {
		args = append(args, "--x509-strict")
	}
	if req.CorpusDir != "" {
		args = append(args, "--corpus", req.CorpusDir)
	}
	args = append(args, "--json")
	var out CheckResult
	raw, err := c.runJSON(ctx, args, SchemaCheckResult, true, &out)
	if err != nil {
		return nil, nil, err
	}
	return &out, raw, nil
}

// ExplainOption resolves a release-pinned manual option explanation from the corpus.
func (c *Client) ExplainOption(ctx context.Context, impl, release, page, option, corpusDir string) (*ExplainResult, error) {
	args := []string{"explain", "--release", release, "--option", option}
	if impl != "" {
		args = append(args, "--impl", impl)
	}
	if page != "" {
		args = append(args, "--page", page)
	}
	if corpusDir != "" {
		args = append(args, "--corpus", corpusDir)
	}
	args = append(args, "--json")
	var out ExplainResult
	if _, err := c.runJSON(ctx, args, SchemaExplainResult, true, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ExplainFromResult explains a finding pinned to a recorded `check-result/v1` JSON file's execution release.
func (c *Client) ExplainFromResult(ctx context.Context, resultPath, option, corpusDir string) (*ExplainResult, error) {
	args := []string{"explain", "--from-result", resultPath}
	if option != "" {
		args = append(args, "--option", option)
	}
	if corpusDir != "" {
		args = append(args, "--corpus", corpusDir)
	}
	args = append(args, "--json")
	var out ExplainResult
	if _, err := c.runJSON(ctx, args, SchemaExplainResult, true, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
