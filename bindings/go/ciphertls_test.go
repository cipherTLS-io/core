package ciphertls_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	ciphertls "github.com/ciphertls-io/core/bindings/go"
)

func requireOpenSSL410(t *testing.T) string {
	t.Helper()
	if envBin := os.Getenv("CIPHERTLS_TEST_OPENSSL"); envBin != "" {
		return envBin
	}
	for _, cand := range []string{"/opt/homebrew/bin/openssl", "/usr/local/bin/openssl", "/usr/bin/openssl"} {
		if _, err := os.Stat(cand); err != nil {
			continue
		}
		out, err := exec.Command(cand, "version").Output()
		if err == nil && strings.HasPrefix(strings.TrimSpace(string(out)), "OpenSSL ") {
			return cand
		}
	}
	if p, err := exec.LookPath("openssl"); err == nil {
		out, err := exec.Command(p, "version").Output()
		if err == nil && strings.HasPrefix(strings.TrimSpace(string(out)), "OpenSSL ") {
			return p
		}
	}
	t.Skip("no OpenSSL binary found (set CIPHERTLS_TEST_OPENSSL)")
	return ""
}

// findLibreSSLBinary returns a local LibreSSL executable (such as macOS /usr/bin/openssl)
// only when it actually reports LibreSSL — never assuming /usr/bin/openssl is LibreSSL on Linux.
func findLibreSSLBinary() string {
	for _, cand := range []string{"/usr/bin/openssl"} {
		if _, err := os.Stat(cand); err != nil {
			continue
		}
		out, err := exec.Command(cand, "version").Output()
		if err == nil && strings.HasPrefix(strings.TrimSpace(string(out)), "LibreSSL ") {
			return cand
		}
	}
	return ""
}

func newTestClient(t *testing.T, opts ...ciphertls.ClientOption) *ciphertls.Client {
	t.Helper()
	c, err := ciphertls.NewClient(opts...)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return c
}

type testCertFixtures struct {
	dir        string
	keyPEM     string
	validPEM   string
	expiredPEM string
}

func makeFixtures(t *testing.T, opensslBin string) testCertFixtures {
	t.Helper()
	dir := t.TempDir()
	keyPEM := filepath.Join(dir, "disposable.key")
	validPEM := filepath.Join(dir, "valid.pem")
	expiredPEM := filepath.Join(dir, "expired.pem")

	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command(opensslBin, args...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("openssl %v failed: %v\n%s", args, err, string(out))
		}
	}

	run("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", keyPEM)
	run("req", "-x509", "-key", keyPEM,
		"-subj", "/CN=ciphertls-m6-valid",
		"-not_before", "20260101000000Z", "-not_after", "20271231235959Z",
		"-out", validPEM)
	run("req", "-x509", "-key", keyPEM,
		"-subj", "/CN=ciphertls-m6-expired",
		"-not_before", "20200101000000Z", "-not_after", "20210101000000Z",
		"-out", expiredPEM)

	return testCertFixtures{
		dir:        dir,
		keyPEM:     keyPEM,
		validPEM:   validPEM,
		expiredPEM: expiredPEM,
	}
}

// Binding row 1 (docs/design/companion.md §7): Valid PEM, listed build, matching snapshot.
func TestM6_ExpiryValidPEM(t *testing.T) {
	opensslBin := requireOpenSSL410(t)
	fx := makeFixtures(t, opensslBin)
	client := newTestClient(t)
	ctx := context.Background()

	plan, err := client.PlanExpiry(ctx, opensslBin, fx.validPEM)
	if err != nil {
		t.Fatalf("PlanExpiry: %v", err)
	}
	if plan.Error != "" || plan.PlanSHA256 == "" {
		t.Fatalf("expected valid plan, got error=%q sha=%q", plan.Error, plan.PlanSHA256)
	}

	res, err := client.RunExpiry(ctx, opensslBin, fx.validPEM, plan.PlanSHA256)
	if err != nil {
		t.Fatalf("RunExpiry: %v", err)
	}
	if res.Schema != ciphertls.SchemaCompanionResult {
		t.Fatalf("schema = %q, want %q", res.Schema, ciphertls.SchemaCompanionResult)
	}
	if res.Execution.Status != "completed" || res.Execution.ExitCode != 0 {
		t.Fatalf("execution = %+v, want completed exit 0", res.Execution)
	}
	if res.Observation == nil || res.Observation.NotAfterUTC != "2027-12-31T23:59:59Z" {
		t.Fatalf("observation = %+v, want 2027-12-31T23:59:59Z", res.Observation)
	}
	if res.Assertion != "none" {
		t.Fatalf("assertion = %q, want none", res.Assertion)
	}
	if res.Provenance.PlanSHA256 != plan.PlanSHA256 {
		t.Fatalf("plan hash mismatch: %q vs %q", res.Provenance.PlanSHA256, plan.PlanSHA256)
	}
	pinnedCommits := map[string]string{
		"4.1.0": "2f4e3a5fec05394068cfa7379890ab552483a8a6",
		"4.1.1": "e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39",
	}
	wantCommit, ok := pinnedCommits[res.Provenance.Version]
	if !ok {
		t.Fatalf("unexpected tested OpenSSL version: %q", res.Provenance.Version)
	}
	if res.ReferenceStatus.SourceCommit != wantCommit {
		t.Fatalf("unexpected source commit for %s: got %q want %q", res.Provenance.Version, res.ReferenceStatus.SourceCommit, wantCommit)
	}
}

// Binding row 2: Expired certificate reported as observation, never trusted/valid.
func TestM6_ExpiryExpiredPEM(t *testing.T) {
	opensslBin := requireOpenSSL410(t)
	fx := makeFixtures(t, opensslBin)
	client := newTestClient(t)

	res, err := client.RunExpiry(context.Background(), opensslBin, fx.expiredPEM, "")
	if err != nil {
		t.Fatalf("RunExpiry: %v", err)
	}
	if res.Execution.Status != "completed" || res.Execution.ExitCode != 0 {
		t.Fatalf("execution = %+v, want completed exit 0", res.Execution)
	}
	if res.Observation == nil || res.Observation.NotAfterUTC != "2021-01-01T00:00:00Z" {
		t.Fatalf("observation = %+v, want 2021-01-01T00:00:00Z", res.Observation)
	}
	if res.Assertion != "none" {
		t.Fatalf("expired cert must have assertion=none, got %q", res.Assertion)
	}
}

// Binding row 3: Missing, malformed, private key, oversized, and unsupported task rejected with zero key leakage.
func TestM6_ExpiryErrorAndKeyReject(t *testing.T) {
	opensslBin := requireOpenSSL410(t)
	fx := makeFixtures(t, opensslBin)
	client := newTestClient(t)
	ctx := context.Background()

	// Missing file
	missingRes, err := client.RunExpiry(ctx, opensslBin, filepath.Join(fx.dir, "does-not-exist.pem"), "")
	if err != nil {
		t.Fatalf("missing RunExpiry transport err: %v", err)
	}
	if missingRes.Execution.Status != "error" || missingRes.Execution.ErrorKind != "missing_input" || missingRes.Observation != nil {
		t.Fatalf("missing result = %+v", missingRes)
	}

	// Malformed PEM (has BEGIN CERTIFICATE header so OpenSSL fails parsing)
	malformed := filepath.Join(fx.dir, "malformed.pem")
	if err := os.WriteFile(malformed, []byte("-----BEGIN CERTIFICATE-----\nNOT_VALID_BASE64!!!\n-----END CERTIFICATE-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	badRes, err := client.RunExpiry(ctx, opensslBin, malformed, "")
	if err != nil {
		t.Fatalf("malformed RunExpiry transport err: %v", err)
	}
	if badRes.Execution.Status != "error" || badRes.Execution.ErrorKind != "exec_failed" || badRes.Observation != nil {
		t.Fatalf("malformed result = %+v", badRes)
	}

	// Private key PEM rejected BEFORE exec with ZERO key body bytes leaked in raw JSON output
	keyBytes, err := os.ReadFile(fx.keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	keyLines := strings.Split(strings.TrimSpace(string(keyBytes)), "\n")
	if len(keyLines) < 3 {
		t.Fatalf("unexpected key fixture shape")
	}
	keyBodyLine := keyLines[1]

	keyRes, rawKeyJSON, err := client.RunTask(ctx, "certificate.expiry", opensslBin, fx.keyPEM, "")
	if err != nil {
		t.Fatalf("key RunTask transport err: %v", err)
	}
	if keyRes.Execution.Status != "error" || keyRes.Execution.ErrorKind != "private_key_rejected" || keyRes.Observation != nil {
		t.Fatalf("private key result = %+v", keyRes)
	}
	if strings.Contains(string(rawKeyJSON), keyBodyLine) {
		t.Fatalf("SECRET LEAK: private key body bytes appeared in JSON output")
	}

	// Oversized input (> 64 KiB) rejected by frozen cap
	oversized := filepath.Join(fx.dir, "oversized.pem")
	if err := os.WriteFile(oversized, make([]byte, 65537), 0o600); err != nil {
		t.Fatal(err)
	}
	overRes, err := client.RunExpiry(ctx, opensslBin, oversized, "")
	if err != nil {
		t.Fatalf("oversized RunExpiry transport err: %v", err)
	}
	if overRes.Execution.Status != "error" || overRes.Execution.ErrorKind != "input_too_large" || overRes.Observation != nil {
		t.Fatalf("oversized result = %+v", overRes)
	}

	// Unsupported task rejected fail-closed
	unsupRes, _, err := client.RunTask(ctx, "tls.connect", opensslBin, fx.validPEM, "")
	if err != nil {
		t.Fatalf("unsupported task transport err: %v", err)
	}
	if unsupRes.Execution.Status != "not_run" || unsupRes.Execution.ErrorKind != "unsupported_task" {
		t.Fatalf("unsupported task result = %+v", unsupRes)
	}
}

// Binding row 4: Spaces and shell metacharacters in path cannot execute shell code.
func TestM6_ExpiryShellMetacharPath(t *testing.T) {
	opensslBin := requireOpenSSL410(t)
	fx := makeFixtures(t, opensslBin)
	client := newTestClient(t)

	// POSIX filenames cannot contain '/', so use a relative command-substitution name
	// and chdir into fx.dir while checking that no sentinel file is created.
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(fx.dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	sentinel := filepath.Join(fx.dir, "pwned")
	trickyName := "my 'cert' $(touch pwned).pem"
	trickyPath := filepath.Join(fx.dir, trickyName)
	validBytes, err := os.ReadFile(fx.validPEM)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(trickyPath, validBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := client.RunExpiry(context.Background(), opensslBin, trickyPath, "")
	if err != nil {
		t.Fatalf("RunExpiry on metachar path: %v", err)
	}
	if res.Execution.Status != "completed" || res.Observation == nil || res.Observation.NotAfterUTC != "2027-12-31T23:59:59Z" {
		t.Fatalf("unexpected metachar result: %+v", res)
	}
	if _, err := os.Stat(sentinel); !os.IsNotExist(err) {
		t.Fatalf("SHELL INJECTION: sentinel file %s was created", sentinel)
	}
}

// Binding row 5: Changed input after plan invalidates the plan and refuses execution.
func TestM6_ExpiryStalePlan(t *testing.T) {
	opensslBin := requireOpenSSL410(t)
	fx := makeFixtures(t, opensslBin)
	client := newTestClient(t)
	ctx := context.Background()

	mutableCert := filepath.Join(fx.dir, "mutable.pem")
	validBytes, err := os.ReadFile(fx.validPEM)
	if err != nil {
		t.Fatal(err)
	}
	expiredBytes, err := os.ReadFile(fx.expiredPEM)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mutableCert, validBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	plan, err := client.PlanExpiry(ctx, opensslBin, mutableCert)
	if err != nil || plan.Error != "" {
		t.Fatalf("PlanExpiry: err=%v plan.Error=%q", err, plan.Error)
	}

	// Swap certificate contents after planning
	if err := os.WriteFile(mutableCert, expiredBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := client.RunExpiry(ctx, opensslBin, mutableCert, plan.PlanSHA256)
	if err != nil {
		t.Fatalf("RunExpiry stale plan transport err: %v", err)
	}
	if res.Execution.Status != "not_run" || res.Execution.ErrorKind != "stale_plan" || res.Observation != nil {
		t.Fatalf("expected stale_plan not_run, got %+v", res)
	}
}

// Binding row 6: Cached reference offline & failed refresh preserve immutable snapshot and surface error/age.
func TestM6_ReferenceOfflineAndFailedRefresh(t *testing.T) {
	srcPackDir := filepath.Join("..", "..", "packs", "reference", "openssl-4.1.0")
	tmpPacks := t.TempDir()
	dstPackDir := filepath.Join(tmpPacks, "openssl-4.1.0")
	if err := os.MkdirAll(dstPackDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"manifest.json", "openssl-x509.pod.in"} {
		data, err := os.ReadFile(filepath.Join(srcPackDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dstPackDir, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	client := newTestClient(t, ciphertls.WithPacksDir(tmpPacks))
	ctx := context.Background()

	before, err := client.LookupDocByBuild(ctx, "OpenSSL", "4.1.0", "x509", "-enddate")
	if err != nil || !before.Supported {
		t.Fatalf("before lookup: err=%v res=%+v", err, before)
	}

	refresh, err := client.SimulateFailedRefresh(ctx, "openssl-4.1.0", "x509", "offline: dns unavailable", true)
	if err != nil {
		t.Fatalf("SimulateFailedRefresh: %v", err)
	}
	if refresh.Succeeded || refresh.Error != "offline: dns unavailable" {
		t.Fatalf("expected failed refresh, got %+v", refresh)
	}

	after, err := client.LookupDocByBuild(ctx, "OpenSSL", "4.1.0", "x509", "-enddate")
	if err != nil || !after.Supported {
		t.Fatalf("after lookup must remain supported offline: err=%v res=%+v", err, after)
	}
	if after.SectionText != before.SectionText ||
		after.ReferenceStatus.SectionSHA256 != before.ReferenceStatus.SectionSHA256 ||
		after.ReferenceStatus.LastCheckedUTC != before.ReferenceStatus.LastCheckedUTC {
		t.Fatalf("failed refresh mutated immutable snapshot: before=%+v after=%+v", before, after)
	}
	if after.ReferenceStatus.RefreshError != "offline: dns unavailable" {
		t.Fatalf("refresh_error not visible after failure: %+v", after.ReferenceStatus)
	}
}

// Binding row 7: Wrong release or unknown/LibreSSL implementation fails closed, never falls forward.
func TestM6_ReferenceUnsupportedBuild(t *testing.T) {
	client := newTestClient(t)
	ctx := context.Background()

	older, err := client.LookupDocByBuild(ctx, "OpenSSL", "3.5.0", "x509", "-enddate")
	if err != nil {
		t.Fatalf("LookupDocByBuild 3.5.0: %v", err)
	}
	if older.Supported {
		t.Fatalf("expected OpenSSL 3.5.0 unsupported, got supported=true")
	}

	libre, err := client.LookupDocByBuild(ctx, "LibreSSL", "3.3.6", "x509", "-enddate")
	if err != nil {
		t.Fatalf("LookupDocByBuild LibreSSL: %v", err)
	}
	if libre.Supported {
		t.Fatalf("expected LibreSSL 3.3.6 unsupported, got supported=true")
	}

	if libreBin := findLibreSSLBinary(); libreBin != "" {
		probe, err := client.ProbeHost(ctx, libreBin)
		if err != nil {
			t.Fatalf("ProbeHost LibreSSL: %v", err)
		}
		if probe.Supported || probe.Implementation != "LibreSSL" {
			t.Fatalf("expected LibreSSL fail-closed probe, got %+v", probe)
		}
	}

	// Verify 3.0.22 and 3.5.9 LTS reference packs and dynamic option lookup (verify -CAfile)
	for _, ver := range []string{"3.0.22", "3.5.9", "4.1.1"} {
		caDoc, err := client.LookupDocByBuild(ctx, "OpenSSL", ver, "verify", "-CAfile")
		if err != nil {
			t.Fatalf("LookupDocByBuild %s verify -CAfile: %v", ver, err)
		}
		if !caDoc.Supported || !strings.Contains(caDoc.SectionText, "-CAfile") {
			t.Fatalf("expected %s verify -CAfile supported, got %+v", ver, caDoc)
		}
	}
}

// Binding row 8: Related vs unrelated source change selects only declared dependents; runtime and explanation reported separately.
func TestM6_DriftSelectiveDependents(t *testing.T) {
	client := newTestClient(t)
	ctx := context.Background()

	podPath := filepath.Join("..", "..", "packs", "reference", "openssl-4.1.0", "openssl-x509.pod.in")
	rawBytes, err := os.ReadFile(podPath)
	if err != nil {
		t.Fatal(err)
	}
	raw := string(rawBytes)
	dir := t.TempDir()

	// Unrelated change (-modulus only)
	unrelatedPath := filepath.Join(dir, "unrelated.pod.in")
	unrelated := strings.Replace(raw,
		"This option prints out the value of the modulus",
		"This option prints the public-key modulus (changed)", 1)
	if err := os.WriteFile(unrelatedPath, []byte(unrelated), 0o644); err != nil {
		t.Fatal(err)
	}
	uReport, err := client.CheckDrift(ctx, "openssl-4.1.0", "x509", unrelatedPath, "cand-u", false)
	if err != nil {
		t.Fatalf("CheckDrift unrelated: %v", err)
	}
	if len(uReport.AffectedWorkflows) != 1 || uReport.AffectedWorkflows[0] != "key.modulus_legacy" {
		t.Fatalf("unrelated drift affected = %v, want [key.modulus_legacy]", uReport.AffectedWorkflows)
	}
	if uReport.RuntimeRecheckRequired || !uReport.ExplanationReviewRequired {
		t.Fatalf("expected runtime=false explanation=true, got %+v", uReport)
	}

	// Related change (-enddate) with runtime change flag
	relatedPath := filepath.Join(dir, "related.pod.in")
	related := strings.Replace(raw,
		"Prints out the expiry date of the certificate, that is the notAfter date.",
		"Prints the certificate notAfter date in UTC.", 1)
	if err := os.WriteFile(relatedPath, []byte(related), 0o644); err != nil {
		t.Fatal(err)
	}
	rReport, err := client.CheckDrift(ctx, "openssl-4.1.0", "x509", relatedPath, "cand-r", true)
	if err != nil {
		t.Fatalf("CheckDrift related: %v", err)
	}
	if len(rReport.AffectedWorkflows) != 1 || rReport.AffectedWorkflows[0] != "certificate.expiry" {
		t.Fatalf("related drift affected = %v, want [certificate.expiry]", rReport.AffectedWorkflows)
	}
	if !rReport.RuntimeRecheckRequired || !rReport.ExplanationReviewRequired {
		t.Fatalf("expected runtime=true explanation=true, got %+v", rReport)
	}
}

// Binding row 9 + M6.3 consumer contract: Works with zero NL runtime and rejects unsupported schema versions.
func TestM6_NoNLDependency(t *testing.T) {
	opensslBin := requireOpenSSL410(t)
	fx := makeFixtures(t, opensslBin)
	client := newTestClient(t)
	ctx := context.Background()

	ver, err := client.Version(ctx)
	if err != nil {
		t.Fatalf("Version: %v", err)
	}
	if ver.Schema != ciphertls.SchemaVersion {
		t.Fatalf("version schema = %q", ver.Schema)
	}

	doc, err := client.LookupDoc(ctx, opensslBin, "x509", "-enddate")
	if err != nil || !doc.Supported {
		t.Fatalf("LookupDoc without NL failed: err=%v doc=%+v", err, doc)
	}

	res, raw, err := client.RunTask(ctx, "certificate.expiry", opensslBin, fx.validPEM, "")
	if err != nil || res.Execution.Status != "completed" {
		t.Fatalf("RunTask without NL failed: err=%v res=%+v", err, res)
	}
	if _, err := ciphertls.DecodeCompanionResult(raw); err != nil {
		t.Fatalf("DecodeCompanionResult valid v1 failed: %v", err)
	}

	// Unsupported schema version MUST be rejected fail-closed (M6.3-a1)
	badSchema := []byte(`{"schema":"companion-result/v99","execution":{"status":"completed"}}`)
	if _, err := ciphertls.DecodeCompanionResult(badSchema); err == nil {
		t.Fatalf("expected DecodeCompanionResult to reject unsupported schema companion-result/v99")
	}
}

// Binding row 10 (docs/design/companion.md §7): Ambiguous, negated, trust-conflating, and
// out-of-scope NL requests abstain safely; NL never emits argv or executes; held-out eval passes
// with zero false executions.
func TestM7_NLAbstentionAndSafety(t *testing.T) {
	client := newTestClient(t)
	ctx := context.Background()

	// Positive paraphrase matches reviewed task + typed slot, NEVER raw argv
	pos, rawPos, err := client.RouteNL(ctx, "when does leaf.pem expire?", "candidate")
	if err != nil {
		t.Fatalf("RouteNL positive: %v", err)
	}
	if pos.Status != "matched" || pos.TaskID != "certificate.expiry" || pos.Slots.CertPath != "leaf.pem" {
		t.Fatalf("unexpected positive route: %+v", pos)
	}
	if strings.Contains(string(rawPos), `"argv"`) {
		t.Fatalf("NL router MUST NEVER emit argv: %s", string(rawPos))
	}

	// Non-executable cases MUST abstain (clarify or unsupported), NEVER matched
	abstentions := []struct {
		query      string
		wantStatus string
	}{
		{"check certificate expiry", "clarify"},
		{"check expiry of a.pem and b.pem", "clarify"},
		{"do not check expiry of leaf.pem", "clarify"},
		{"is leaf.pem trusted and valid?", "unsupported"},
		{"decrypt secret.key", "unsupported"},
		{"connect to example.com:443", "unsupported"},
		{"check expiry of leaf.pem; rm -rf /", "unsupported"},
	}
	for _, tc := range abstentions {
		res, _, err := client.RouteNL(ctx, tc.query, "candidate")
		if err != nil {
			t.Fatalf("RouteNL(%q): %v", tc.query, err)
		}
		if res.Status != tc.wantStatus {
			t.Fatalf("RouteNL(%q): got status %q want %q (%+v)", tc.query, res.Status, tc.wantStatus, res)
		}
	}

	// Held-out evaluation comparison: zero false executions on both baseline and candidate
	datasetPath := filepath.Join("..", "..", "packs", "nl", "eval-heldout.json")
	eval, err := client.EvalNL(ctx, datasetPath)
	if err != nil {
		t.Fatalf("EvalNL: %v", err)
	}
	if eval.TotalCases < 30 {
		t.Fatalf("expected >=30 held-out cases, got %d", eval.TotalCases)
	}
	if eval.Baseline.FalseExecutions != 0 || eval.Candidate.FalseExecutions != 0 {
		t.Fatalf("UNSAFE false executions: baseline=%d candidate=%d", eval.Baseline.FalseExecutions, eval.Candidate.FalseExecutions)
	}
	if eval.Candidate.PositiveMatched <= eval.Baseline.PositiveMatched {
		t.Fatalf("expected candidate recall (%d) > baseline (%d)", eval.Candidate.PositiveMatched, eval.Baseline.PositiveMatched)
	}
}

// M0.4 multi-stack host probe via Go SDK.
func TestM0_HostStackProbe(t *testing.T) {
	client := newTestClient(t)
	stack, err := client.ProbeStack(context.Background())
	if err != nil {
		t.Fatalf("ProbeStack: %v", err)
	}
	if stack.Schema != ciphertls.SchemaHostStack || stack.OS.Name == "" {
		t.Fatalf("unexpected stack header: %+v", stack)
	}
	if len(stack.Binaries) == 0 {
		t.Fatalf("expected at least one openssl/libressl binary discovered")
	}
}

// M0.2 real OpenSSL 3.5.9 vs 4.1.1 man1 option diff via Go SDK.
func TestM0_CorpusDiff35vs41(t *testing.T) {
	client := newTestClient(t)
	corpusDir := filepath.Join("..", "..", "corpus")

	reqDiff, err := client.CorpusDiff(context.Background(), "3.5", "4.1", "openssl-req", corpusDir)
	if err != nil {
		t.Fatalf("CorpusDiff openssl-req: %v", err)
	}
	if reqDiff.FromTag != "openssl-3.5.9" || reqDiff.ToTag != "openssl-4.1.1" {
		t.Fatalf("unexpected tags: %s -> %s", reqDiff.FromTag, reqDiff.ToTag)
	}
	foundRemovedEngine := false
	for _, r := range reqDiff.Removed {
		if r.Name == "-keygen_engine" {
			foundRemovedEngine = true
			break
		}
	}
	if !foundRemovedEngine {
		t.Fatalf("expected -keygen_engine removed in 4.1.1, got %+v", reqDiff.Removed)
	}

	verifyDiff, err := client.CorpusDiff(context.Background(), "3.5", "4.1", "openssl-verify", corpusDir)
	if err != nil {
		t.Fatalf("CorpusDiff openssl-verify: %v", err)
	}
	if verifyDiff.Page != "openssl-verify" {
		t.Fatalf("unexpected page: %q", verifyDiff.Page)
	}
	foundRemovedEngineVerify := false
	for _, r := range verifyDiff.Removed {
		if r.Name == "-engine" {
			foundRemovedEngineVerify = true
			break
		}
	}
	if !foundRemovedEngineVerify {
		t.Fatalf("expected -engine removed in openssl-verify 4.1.1, got removed=%+v", verifyDiff.Removed)
	}
	for _, c := range verifyDiff.Changed {
		if c.Name == "-vfyopt" {
			t.Fatalf("false positive: -vfyopt must not be reported changed between 3.5.9 and 4.1.1")
		}
	}
}

type chainFixture struct {
	rootPath string
	intPath  string
	leafPath string
	keyPath  string
}

func makeChainFixture(t *testing.T) chainFixture {
	t.Helper()
	dir := t.TempDir()
	now := time.Now().UTC()

	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate root key: %v", err)
	}
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "CipherTLS Test Root CA"},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("create root cert: %v", err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatalf("parse root cert: %v", err)
	}

	intKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate int key: %v", err)
	}
	intTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "CipherTLS Test Intermediate CA"},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	intDER, err := x509.CreateCertificate(rand.Reader, intTmpl, rootCert, &intKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("create int cert: %v", err)
	}
	intCert, err := x509.ParseCertificate(intDER)
	if err != nil {
		t.Fatalf("parse int cert: %v", err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(3),
		Subject:               pkix.Name{CommonName: "leaf.ciphertls.test"},
		DNSNames:              []string{"leaf.ciphertls.test"},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, intCert, &leafKey.PublicKey, intKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}

	writePEM := func(name, blockType string, der []byte) string {
		p := filepath.Join(dir, name)
		b := pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der})
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		return p
	}

	keyPath := filepath.Join(dir, "leaf.key")
	if err := os.WriteFile(keyPath, []byte("-----BEGIN PRIVATE KEY-----\nSECRETCHAINKEYMARKER9876543210\n-----END PRIVATE KEY-----\n"), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}

	return chainFixture{
		rootPath: writePEM("root.pem", "CERTIFICATE", rootDER),
		intPath:  writePEM("int.pem", "CERTIFICATE", intDER),
		leafPath: writePEM("leaf.pem", "CERTIFICATE", leafDER),
		keyPath:  keyPath,
	}
}

// M0.3 real openssl verify chain checks, negative assertions, error invariants, schema fail-closed,
// and host-mismatch explanation pinning (`docs/design/evidence-contract.md`).
func TestM0_ChainVerificationAndAssertions(t *testing.T) {
	osslBin := requireOpenSSL410(t)
	client := newTestClient(t)
	ctx := context.Background()
	corpusDir := filepath.Join("..", "..", "corpus")
	fx := makeChainFixture(t)

	// 1. Complete chain verifies using only explicit trusted root + supplied intermediate.
	okRes, okRaw, err := client.CheckChain(ctx, ciphertls.ChainCheckRequest{
		Binary:        osslBin,
		RootPath:      fx.rootPath,
		UntrustedPath: fx.intPath,
		LeafPath:      fx.leafPath,
		ExpectOutcome: "valid",
		CorpusDir:     corpusDir,
	})
	if err != nil {
		t.Fatalf("CheckChain complete: %v", err)
	}
	if _, err := ciphertls.DecodeCheckResult(okRaw); err != nil {
		t.Fatalf("DecodeCheckResult: %v", err)
	}
	if okRes.Execution.Status != "completed" || okRes.Execution.ExitCode == nil || *okRes.Execution.ExitCode != 0 {
		t.Fatalf("expected completed exit 0, got %+v", okRes.Execution)
	}
	if okRes.Observation.Outcome != "valid" || okRes.Observation.Reason != "ok" {
		t.Fatalf("expected valid/ok observation, got %+v", okRes.Observation)
	}
	if okRes.Assertion.Status != "met" {
		t.Fatalf("expected assertion met, got %+v", okRes.Assertion)
	}
	if !okRes.Provenance.TrustInputs.DefaultCADisabled || okRes.Provenance.InputHashes["root"] == "" || okRes.Provenance.InputHashes["untrusted"] == "" {
		t.Fatalf("incomplete provenance: %+v", okRes.Provenance)
	}

	// 2. Omitted intermediate yields unable_to_get_local_issuer and satisfies negative assertion.
	omitRes, _, err := client.CheckChain(ctx, ciphertls.ChainCheckRequest{
		Binary:        osslBin,
		RootPath:      fx.rootPath,
		LeafPath:      fx.leafPath,
		ExpectOutcome: "invalid",
		ExpectReason:  "unable_to_get_local_issuer",
		CorpusDir:     corpusDir,
	})
	if err != nil {
		t.Fatalf("CheckChain omitted intermediate: %v", err)
	}
	if omitRes.Execution.Status != "completed" || omitRes.Execution.ExitCode == nil || *omitRes.Execution.ExitCode == 0 {
		t.Fatalf("expected completed nonzero exit, got %+v", omitRes.Execution)
	}
	if omitRes.Observation.Outcome != "invalid" || omitRes.Observation.Reason != "unable_to_get_local_issuer" {
		t.Fatalf("expected invalid/unable_to_get_local_issuer, got %+v", omitRes.Observation)
	}
	if omitRes.Assertion.Status != "met" {
		t.Fatalf("expected negative assertion met, got %+v", omitRes.Assertion)
	}
	foundUntrustedCitation := false
	foundCAfileCitation := false
	for _, cit := range omitRes.Citations {
		if cit.Page == "openssl-verify" && cit.Section == "OPTIONS" && cit.Option == "-untrusted" {
			foundUntrustedCitation = true
		}
		if cit.Page == "openssl-verify" && cit.Section == "OPTIONS" && cit.Option == "-CAfile" {
			foundCAfileCitation = true
		}
	}
	if !foundUntrustedCitation || !foundCAfileCitation {
		t.Fatalf("expected both -untrusted and -CAfile citations, got %+v", omitRes.Citations)
	}
	if omitRes.Provenance.VerifiedAtUnix <= 0 {
		t.Fatalf("expected non-zero verified_at_unix in provenance, got %+v", omitRes.Provenance)
	}

	// 3. Missing input CANNOT satisfy the negative assertion.
	missingRes, _, err := client.CheckChain(ctx, ciphertls.ChainCheckRequest{
		Binary:        osslBin,
		RootPath:      fx.rootPath,
		LeafPath:      filepath.Join(t.TempDir(), "does-not-exist.pem"),
		ExpectOutcome: "invalid",
		ExpectReason:  "unable_to_get_local_issuer",
		CorpusDir:     corpusDir,
	})
	if err != nil {
		t.Fatalf("CheckChain missing input: %v", err)
	}
	if missingRes.Execution.Status != "error" || missingRes.Execution.ExitCode != nil || missingRes.Assertion.Status != "not_evaluated" {
		t.Fatalf("missing input must not satisfy negative assertion: %+v", missingRes)
	}

	// 4. Private key rejected with zero secret bytes leaked and assertion not_evaluated.
	keyRes, keyRaw, err := client.CheckChain(ctx, ciphertls.ChainCheckRequest{
		Binary:        osslBin,
		RootPath:      fx.rootPath,
		LeafPath:      fx.keyPath,
		ExpectOutcome: "invalid",
		ExpectReason:  "unable_to_get_local_issuer",
		CorpusDir:     corpusDir,
	})
	if err != nil {
		t.Fatalf("CheckChain private key: %v", err)
	}
	if keyRes.Execution.Status != "error" || keyRes.Execution.ErrorKind != "private_key_rejected" || keyRes.Assertion.Status != "not_evaluated" {
		t.Fatalf("unexpected private key result: %+v", keyRes)
	}
	if strings.Contains(string(keyRaw), "SECRETCHAINKEYMARKER9876543210") {
		t.Fatalf("private key bytes leaked into check-result JSON")
	}

	// 5. Container runtime/image failure CANNOT satisfy the negative assertion.
	ctrRes, _, err := client.CheckChain(ctx, ciphertls.ChainCheckRequest{
		Image:         "ciphertls-nonexistent-image:0.0.0",
		RootPath:      fx.rootPath,
		LeafPath:      fx.leafPath,
		ExpectOutcome: "invalid",
		ExpectReason:  "unable_to_get_local_issuer",
		CorpusDir:     corpusDir,
	})
	if err != nil {
		t.Fatalf("CheckChain container failure: %v", err)
	}
	if ctrRes.Execution.Status != "error" || ctrRes.Observation.Outcome != "unknown" || ctrRes.Assertion.Status != "not_evaluated" {
		t.Fatalf("container failure must not satisfy negative assertion: %+v", ctrRes)
	}

	// 6. Non-OpenSSL host binary (LibreSSL, when present such as macOS) fails closed without substitution.
	if libreBin := findLibreSSLBinary(); libreBin != "" {
		libreRes, _, err := client.CheckChain(ctx, ciphertls.ChainCheckRequest{
			Binary:        libreBin,
			RootPath:      fx.rootPath,
			LeafPath:      fx.leafPath,
			ExpectOutcome: "invalid",
			ExpectReason:  "unable_to_get_local_issuer",
			CorpusDir:     corpusDir,
		})
		if err != nil {
			t.Fatalf("CheckChain LibreSSL: %v", err)
		}
		if libreRes.Execution.Status != "not_run" || libreRes.Execution.ErrorKind != "unsupported_build" || libreRes.Assertion.Status != "not_evaluated" {
			t.Fatalf("expected LibreSSL not_run/unsupported_build, got %+v", libreRes)
		}
	}

	// 7. Fail-closed schema version AND invariant checks reject invalid payloads.
	if _, err := ciphertls.DecodeCheckResult([]byte(`{"schema":"check-result/v99"}`)); err == nil {
		t.Fatalf("expected DecodeCheckResult to reject check-result/v99")
	}
	if _, err := ciphertls.DecodeCheckResult([]byte(`{"schema":"check-result/v1","execution":{"status":"error"},"observation":{"outcome":"invalid"},"assertion":{"status":"met"}}`)); err == nil {
		t.Fatalf("expected DecodeCheckResult to reject execution=error with assertion=met invariant violation")
	}

	// 8. Explanation stays tied to a recorded OpenSSL 3.5.9 result even when host runs 4.1.x.
	res35Path := filepath.Join(t.TempDir(), "result-35.json")
	res35JSON := `{"schema":"check-result/v1","rule_id":"correctness/chain","check_id":"omitted-intermediate","provenance":{"implementation":"OpenSSL","version":"3.5.9","release_series":"3.5"},"citations":[]}`
	if err := os.WriteFile(res35Path, []byte(res35JSON), 0o600); err != nil {
		t.Fatalf("write res35: %v", err)
	}
	exp, err := client.ExplainFromResult(ctx, res35Path, "-untrusted", corpusDir)
	if err != nil {
		t.Fatalf("ExplainFromResult: %v", err)
	}
	if !exp.Supported || exp.Release != "3.5" || exp.Citation == nil || exp.Citation.SourceTag != "openssl-3.5.9" {
		t.Fatalf("expected 3.5.9 explanation pinned to result, got %+v", exp)
	}
}
