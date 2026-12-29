package main

import (
	"encoding/csv"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	"github.com/derekFixBug/open-secret-guard/internal/allowlist"
	"github.com/derekFixBug/open-secret-guard/internal/scanner"
)

func TestNormalizeScanArgsAllowsFlagsAfterPaths(t *testing.T) {
	args := normalizeScanArgs([]string{"examples", "-format", "sarif", "-allowlist", ".open-secret-guard.allowlist", "-min-severity", "high", "-fail-on-severity", "critical", "-only-rules", "github-token,private-key", "-provider", "github,generic", "-max-file-bytes", "3145728", "-max-findings", "20", "-expires-on", "2026-12-31", "-exclude-file", ".open-secret-guard.exclude", "-include-hidden"})

	want := []string{"-format", "sarif", "-allowlist", ".open-secret-guard.allowlist", "-min-severity", "high", "-fail-on-severity", "critical", "-only-rules", "github-token,private-key", "-provider", "github,generic", "-max-file-bytes", "3145728", "-max-findings", "20", "-expires-on", "2026-12-31", "-exclude-file", ".open-secret-guard.exclude", "-include-hidden", "examples"}
	if len(args) != len(want) {
		t.Fatalf("expected %d args, got %d: %#v", len(want), len(args), args)
	}

	for index := range want {
		if args[index] != want[index] {
			t.Fatalf("arg %d: expected %q, got %q", index, want[index], args[index])
		}
	}
}

func TestRunScanFailOnSkipped(t *testing.T) {
	path := filepath.Join(t.TempDir(), "input.bin")
	if err := os.WriteFile(path, []byte{0, 1, 2}, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runScan([]string{path, "-fail-on-skipped", "-format", "summary"}); err == nil || !strings.Contains(err.Error(), "1 file(s) skipped") {
		t.Fatalf("expected skipped file failure, got %v", err)
	}
	if err := runScan([]string{path, "-format", "summary"}); err != nil {
		t.Fatalf("default behavior should allow skipped files: %v", err)
	}
	if err := os.WriteFile(path, []byte("plain text\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runScan([]string{path, "-fail-on-skipped", "-format", "summary"}); err != nil {
		t.Fatalf("expected scanned file to pass: %v", err)
	}
}

func TestLoadAllowlistReturnsNilInterfaceWhenUnset(t *testing.T) {
	matcher, err := loadAllowlist("")
	if err != nil {
		t.Fatalf("load allowlist: %v", err)
	}
	if matcher != nil {
		t.Fatalf("expected nil matcher, got %#v", matcher)
	}
}

func TestLoadExcludePatternsSkipsCommentsAndEmptyLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "exclude.txt")
	content := "# generated files\n\n*.env\n fixtures \n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write exclude patterns: %v", err)
	}

	patterns, err := loadExcludePatterns(path)
	if err != nil {
		t.Fatalf("load exclude patterns: %v", err)
	}
	if strings.Join(patterns, ",") != "*.env,fixtures" {
		t.Fatalf("unexpected patterns: %#v", patterns)
	}
}

func TestLoadExcludePatternsReturnsNilWhenUnset(t *testing.T) {
	patterns, err := loadExcludePatterns("")
	if err != nil || patterns != nil {
		t.Fatalf("expected no patterns, got %#v, %v", patterns, err)
	}
}

func TestNormalizeEnvExampleArgsAllowsOutputAfterPath(t *testing.T) {
	args := normalizeEnvExampleArgs([]string{".env", "-output", ".env.example", "-placeholder", "CHANGE_ME"})

	want := []string{"-output", ".env.example", "-placeholder", "CHANGE_ME", ".env"}
	if len(args) != len(want) {
		t.Fatalf("expected %d args, got %d: %#v", len(want), len(args), args)
	}

	for index := range want {
		if args[index] != want[index] {
			t.Fatalf("arg %d: expected %q, got %q", index, want[index], args[index])
		}
	}
}

func TestRunEnvExampleRejectsUnsafePlaceholder(t *testing.T) {
	if err := runEnvExample([]string{"-placeholder", "NOT SAFE", "example.env"}); err == nil || !strings.Contains(err.Error(), "placeholder must contain only") {
		t.Fatalf("expected unsafe placeholder to fail, got %v", err)
	}
}

func TestNormalize1PasswordTemplateArgsAllowsFlagsAfterPath(t *testing.T) {
	args := normalize1PasswordTemplateArgs([]string{".env.example", "-vault", "Open Source", "-item", "open-secret-guard", "-output", ".env.1password", "-preserve-references"})
	want := []string{"-vault", "Open Source", "-item", "open-secret-guard", "-output", ".env.1password", "-preserve-references", ".env.example"}
	if len(args) != len(want) {
		t.Fatalf("expected %d args, got %d: %#v", len(want), len(args), args)
	}
	for index := range want {
		if args[index] != want[index] {
			t.Fatalf("arg %d: expected %q, got %q", index, want[index], args[index])
		}
	}
}

func TestRun1PasswordTemplateRequiresVaultAndItem(t *testing.T) {
	if err := run1PasswordTemplate([]string{".env.example", "-item", "project"}); err == nil {
		t.Fatal("expected missing vault to fail")
	}
	if err := run1PasswordTemplate([]string{".env.example", "-vault", "Open Source"}); err == nil {
		t.Fatal("expected missing item to fail")
	}
}

func TestNormalizeInstallHookArgsAllowsFlagsInAnyOrder(t *testing.T) {
	args := normalizeInstallHookArgs([]string{"-allowlist", ".open-secret-guard.allowlist", "-output", ".git/hooks/pre-commit", "-min-severity", "high", "-fail-on-skipped"})

	want := []string{"-allowlist", ".open-secret-guard.allowlist", "-output", ".git/hooks/pre-commit", "-min-severity", "high", "-fail-on-skipped"}
	if len(args) != len(want) {
		t.Fatalf("expected %d args, got %d: %#v", len(want), len(args), args)
	}

	for index := range want {
		if args[index] != want[index] {
			t.Fatalf("arg %d: expected %q, got %q", index, want[index], args[index])
		}
	}
}

func TestRunInstallHookCanFailWhenFilesAreSkipped(t *testing.T) {
	outputPath := filepath.Join(t.TempDir(), "pre-commit")
	if err := runInstallHook([]string{"-fail-on-skipped", "-output", outputPath}); err != nil {
		t.Fatalf("generate hook: %v", err)
	}
	content, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("read hook: %v", err)
	}
	if !strings.Contains(string(content), "scan . -fail-on-findings -fail-on-skipped") {
		t.Fatalf("expected fail-on-skipped in generated hook:\n%s", content)
	}
}

func TestRunInstallHookRejectsUnsupportedMinimumSeverity(t *testing.T) {
	if err := runInstallHook([]string{"-min-severity", "urgent"}); err == nil {
		t.Fatal("expected unsupported minimum severity to fail")
	}
}

func TestRuleIDsText(t *testing.T) {
	rules := []scanner.RuleMetadata{
		{ID: "github-token", Provider: "github"},
		{ID: "private-key", Severity: "critical"},
	}
	if got := ruleIDsText(rules); got != "github-token\nprivate-key\n" {
		t.Fatalf("expected one rule ID per line, got %q", got)
	}
	if got := ruleIDsText(nil); got != "" {
		t.Fatalf("expected no output without rules, got %q", got)
	}
}

func TestRunRulesRejectsArguments(t *testing.T) {
	if err := runRules([]string{"extra"}); err == nil {
		t.Fatal("expected rules command to reject arguments")
	}
}

func TestRunRulesRejectsUnsupportedFormat(t *testing.T) {
	if err := runRules([]string{"-format", "yaml"}); err == nil {
		t.Fatal("expected rules command to reject unsupported format")
	}
}

func TestFilterRuleMetadataByID(t *testing.T) {
	rules, err := filterRuleMetadata(scanner.Rules(), "github-token,private-key")
	if err != nil || len(rules) != 2 || rules[0].ID != "github-token" || rules[1].ID != "private-key" {
		t.Fatalf("unexpected filtered rules: %#v, %v", rules, err)
	}
	if _, err := filterRuleMetadata(scanner.Rules(), "unknown-rule"); err == nil {
		t.Fatal("expected unknown rule to fail")
	}
}

func TestSearchRuleMetadataMatchesRuleFieldsCaseInsensitively(t *testing.T) {
	rules := searchRuleMetadata(scanner.Rules(), "AWS ACCESS KEY")
	if len(rules) != 1 || rules[0].ID != "aws-access-key" {
		t.Fatalf("unexpected search results: %#v", rules)
	}
	if got := searchRuleMetadata(rules, "   "); len(got) != len(rules) {
		t.Fatalf("empty search should leave rules unchanged: %#v", got)
	}
}

func TestRunVersionRejectsArguments(t *testing.T) {
	if err := runVersion([]string{"extra"}); err == nil {
		t.Fatal("expected version command to reject arguments")
	}
}

func TestRunVersionAliases(t *testing.T) {
	for _, alias := range []string{"version", "-version", "--version"} {
		t.Run(alias, func(t *testing.T) {
			if err := run([]string{alias}); err != nil {
				t.Fatalf("version alias failed: %v", err)
			}
			if err := run([]string{alias, "extra"}); err == nil {
				t.Fatal("expected extra argument to be rejected")
			}
		})
	}
}

func TestFormatVersionIncludesRevisionAndDirtyState(t *testing.T) {
	info := &debug.BuildInfo{
		Main: debug.Module{Version: "v1.2.3"},
		Settings: []debug.BuildSetting{
			{Key: "vcs.revision", Value: "0123456789abcdef"},
			{Key: "vcs.modified", Value: "true"},
		},
	}

	if got, want := formatVersion(info), "open-secret-guard v1.2.3 (0123456789ab, modified)"; got != want {
		t.Fatalf("expected %q, got %q", want, got)
	}
}

func TestRunGitHubActionRejectsArguments(t *testing.T) {
	if err := runGitHubAction([]string{"extra"}); err == nil {
		t.Fatal("expected github-action command to reject arguments")
	}
}

func TestRunGitHubActionRejectsNegativeMaximumFileSize(t *testing.T) {
	if err := runGitHubAction([]string{"-max-file-bytes", "-1"}); err == nil {
		t.Fatal("expected negative maximum file size to fail")
	}
}

func TestRunGitHubActionRejectsNegativeMaximumFindings(t *testing.T) {
	if err := runGitHubAction([]string{"-max-findings", "-1"}); err == nil {
		t.Fatal("expected negative maximum findings to fail")
	}
}

func TestRunGitHubActionValidatesAndEmitsTimeout(t *testing.T) {
	if err := runGitHubAction([]string{"-timeout-minutes", "361"}); err == nil || !strings.Contains(err.Error(), "between 0 and 360") {
		t.Fatalf("expected out-of-range timeout to fail, got %v", err)
	}
	outputPath := filepath.Join(t.TempDir(), "workflow.yml")
	if err := runGitHubAction([]string{"-timeout-minutes", "25", "-output", outputPath}); err != nil {
		t.Fatalf("generate workflow: %v", err)
	}
	content, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("read workflow: %v", err)
	}
	if !strings.Contains(string(content), "    timeout-minutes: 25\n    steps:") {
		t.Fatalf("expected configured job timeout:\n%s", content)
	}
}

func TestRunGitHubActionCanCancelInProgressRuns(t *testing.T) {
	outputPath := filepath.Join(t.TempDir(), "workflow.yml")
	if err := runGitHubAction([]string{"-cancel-in-progress", "-output", outputPath}); err != nil {
		t.Fatalf("generate workflow: %v", err)
	}
	content, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("read workflow: %v", err)
	}
	if !strings.Contains(string(content), "cancel-in-progress: true") {
		t.Fatalf("expected concurrency cancellation in generated workflow:\n%s", content)
	}
}

func TestRunGitHubActionRejectsMultipleReportOutputs(t *testing.T) {
	if err := runGitHubAction([]string{"-sarif-output", "results.sarif", "-junit-output", "results.xml"}); err == nil {
		t.Fatal("expected conflicting report outputs to fail")
	}
}

func TestRunGitHubActionRejectsUnsupportedFailureSeverity(t *testing.T) {
	if err := runGitHubAction([]string{"-fail-on-severity", "urgent"}); err == nil {
		t.Fatal("expected unsupported failure severity to fail")
	}
}

func TestRunGitHubActionCanFailWhenFilesAreSkipped(t *testing.T) {
	outputPath := filepath.Join(t.TempDir(), "workflow.yml")
	if err := runGitHubAction([]string{"-fail-on-skipped", "-output", outputPath}); err != nil {
		t.Fatalf("generate workflow: %v", err)
	}
	content, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("read workflow: %v", err)
	}
	if !strings.Contains(string(content), "-fail-on-findings -fail-on-skipped") {
		t.Fatalf("expected fail-on-skipped in generated workflow:\n%s", content)
	}
}

func TestRunAllowlistCheckRequiresOnePath(t *testing.T) {
	if err := runAllowlistCheck(nil); err == nil {
		t.Fatal("expected allowlist-check to require a path")
	}
}

func TestNormalizeAllowlistCheckArgsAllowsFlagAfterPath(t *testing.T) {
	args := normalizeAllowlistCheckArgs([]string{".open-secret-guard.allowlist", "-expires-within", "30", "-max-expiry-days", "90", "-require-expiry", "-require-line", "-require-exact-path", "-require-reason", "-format", "json"})
	want := []string{"-expires-within", "30", "-max-expiry-days", "90", "-require-expiry", "-require-line", "-require-exact-path", "-require-reason", "-format", "json", ".open-secret-guard.allowlist"}
	if len(args) != len(want) {
		t.Fatalf("expected %d args, got %d: %#v", len(want), len(args), args)
	}
	for index := range want {
		if args[index] != want[index] {
			t.Fatalf("arg %d: expected %q, got %q", index, want[index], args[index])
		}
	}
}

func TestRunAllowlistCheckRejectsInvalidExpiryWindow(t *testing.T) {
	if err := runAllowlistCheck([]string{"-expires-within", "-2", ".open-secret-guard.allowlist"}); err == nil {
		t.Fatal("expected invalid expiry window to fail")
	}
}

func TestRunAllowlistCheckRejectsInvalidMaximumExpiryWindow(t *testing.T) {
	if err := runAllowlistCheck([]string{"-max-expiry-days", "-2", ".open-secret-guard.allowlist"}); err == nil {
		t.Fatal("expected invalid maximum expiry window to fail")
	}
}

func TestRunAllowlistCheckLimitsEntries(t *testing.T) {
	path := filepath.Join(t.TempDir(), "allowlist.txt")
	if err := os.WriteFile(path, []byte(scanner.Rules()[0].ID+" example.env 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runAllowlistCheck([]string{path, "-max-entries", "0"}); err == nil || !strings.Contains(err.Error(), "maximum is 0") {
		t.Fatalf("expected entry limit failure, got %v", err)
	}
	if err := runAllowlistCheck([]string{path, "-max-entries", "1"}); err != nil {
		t.Fatalf("expected limit to allow one entry: %v", err)
	}
	if err := runAllowlistCheck([]string{path, "-max-entries", "-2"}); err == nil {
		t.Fatal("expected invalid limit to fail")
	}
}

func TestRunAllowlistCheckEnforcesMaximumExpiryWindow(t *testing.T) {
	path := filepath.Join(t.TempDir(), "allowlist.txt")
	ruleID := scanner.Rules()[0].ID
	if err := os.WriteFile(path, []byte(ruleID+" examples/sample.env 3 2099-12-31\n"), 0o600); err != nil {
		t.Fatalf("write allowlist: %v", err)
	}
	if err := runAllowlistCheck([]string{"-max-expiry-days", "90", path}); err == nil || !strings.Contains(err.Error(), "expire later than 90 day(s)") {
		t.Fatalf("expected long-lived exception to fail, got %v", err)
	}
}

func TestRunAllowlistCheckRejectsUnsupportedFormat(t *testing.T) {
	if err := runAllowlistCheck([]string{"-format", "yaml", ".open-secret-guard.allowlist"}); err == nil {
		t.Fatal("expected unsupported format to fail")
	}
}

func TestRunAllowlistCheckCanRequireExpiry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "allowlist.txt")
	ruleID := scanner.Rules()[0].ID
	if err := os.WriteFile(path, []byte(ruleID+" examples/sample.env\n"), 0o600); err != nil {
		t.Fatalf("write allowlist: %v", err)
	}
	if err := runAllowlistCheck([]string{"-require-expiry", path}); err == nil || !strings.Contains(err.Error(), "expiry date is required") {
		t.Fatalf("expected missing expiry to fail, got %v", err)
	}
}

func TestRunAllowlistCheckKeepsExpiryOptionalByDefault(t *testing.T) {
	path := filepath.Join(t.TempDir(), "allowlist.txt")
	ruleID := scanner.Rules()[0].ID
	if err := os.WriteFile(path, []byte(ruleID+" examples/sample.env\n"), 0o600); err != nil {
		t.Fatalf("write allowlist: %v", err)
	}
	if err := runAllowlistCheck([]string{path}); err != nil {
		t.Fatalf("expiry should remain optional by default: %v", err)
	}
}

func TestRunAllowlistCheckCanRequireReason(t *testing.T) {
	path := filepath.Join(t.TempDir(), "allowlist.txt")
	ruleID := scanner.Rules()[0].ID
	if err := os.WriteFile(path, []byte(ruleID+" examples/sample.env\n"), 0o600); err != nil {
		t.Fatalf("write allowlist: %v", err)
	}
	if err := runAllowlistCheck([]string{"-require-reason", path}); err == nil || !strings.Contains(err.Error(), "reason is required") {
		t.Fatalf("expected missing reason to fail, got %v", err)
	}
	if err := os.WriteFile(path, []byte(ruleID+" examples/sample.env # reason: reviewed fixture\n"), 0o600); err != nil {
		t.Fatalf("write allowlist with reason: %v", err)
	}
	if err := runAllowlistCheck([]string{"-require-reason", path}); err != nil {
		t.Fatalf("reasoned allowlist should pass: %v", err)
	}
}

func TestAllowlistCheckReportJSONIncludesOnlyReviewableFields(t *testing.T) {
	expiresAt := time.Date(2026, time.December, 31, 0, 0, 0, 0, time.UTC)
	entry := allowlist.Entry{RuleID: "github-token", PathPattern: "config/example.env", Line: 4, ExpiresAt: expiresAt}
	output, err := allowlistCheckReportJSON(
		[]allowlist.Entry{entry},
		[]allowlist.Entry{entry},
		nil,
		nil,
		nil,
		nil,
		nil,
	)
	if err != nil {
		t.Fatalf("build JSON report: %v", err)
	}

	var report allowlistCheckReport
	if err := json.Unmarshal([]byte(output), &report); err != nil {
		t.Fatalf("decode JSON report: %v\n%s", err, output)
	}
	if report.Entries != 1 || len(report.Expiring) != 1 || report.Expiring[0].PathPattern != "config/example.env" {
		t.Fatalf("unexpected JSON report: %#v", report)
	}
	if strings.Contains(output, "RedactedMatch") || strings.Contains(output, "super-secret") {
		t.Fatalf("JSON report must not contain secret values: %s", output)
	}
}

func TestAllowlistMarkdownListsEntriesAndEscapesPipes(t *testing.T) {
	entry := allowlist.Entry{
		RuleID:      "github-token",
		PathPattern: "config/team|shared.env",
		Line:        7,
		ExpiresAt:   time.Date(2026, time.December, 31, 0, 0, 0, 0, time.UTC),
	}
	got := allowlistMarkdown([]allowlist.Entry{entry})
	for _, want := range []string{
		"| Rule | Path | Line | Expires | Reason |",
		"| github-token | config/team\\|shared.env | 7 | 2026-12-31 |  |",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("expected markdown report to contain %q:\n%s", want, got)
		}
	}
	if got := allowlistMarkdown(nil); !strings.HasSuffix(got, "| --- | --- | ---: | --- | --- |\n") {
		t.Fatalf("empty report should still contain the table header: %q", got)
	}
}

func TestAllowlistCSVQuotesFieldsAndKeepsMissingValuesEmpty(t *testing.T) {
	entry := allowlist.Entry{
		RuleID:      "github-token",
		PathPattern: `config/team, "shared".env`,
		Line:        7,
		ExpiresAt:   time.Date(2026, time.December, 31, 0, 0, 0, 0, time.UTC),
	}
	output, err := allowlistCSV([]allowlist.Entry{entry, {RuleID: "private-key", PathPattern: "keys/*.pem"}})
	if err != nil {
		t.Fatalf("build CSV report: %v", err)
	}
	rows, err := csv.NewReader(strings.NewReader(output)).ReadAll()
	if err != nil {
		t.Fatalf("parse CSV report: %v\n%s", err, output)
	}
	want := [][]string{
		{"rule_id", "path_pattern", "line", "expires_at", "reason"},
		{"github-token", entry.PathPattern, "7", "2026-12-31", ""},
		{"private-key", "keys/*.pem", "", "", ""},
	}
	if len(rows) != len(want) {
		t.Fatalf("expected %d CSV rows, got %#v", len(want), rows)
	}
	for i := range want {
		if strings.Join(rows[i], "\x00") != strings.Join(want[i], "\x00") {
			t.Fatalf("row %d: expected %#v, got %#v", i, want[i], rows[i])
		}
	}
}

func TestAllowlistCheckReportJSONIncludesMissingExpiryEntries(t *testing.T) {
	entry := allowlist.Entry{RuleID: "github-token", PathPattern: "config/example.env", Line: 4}
	output, err := allowlistCheckReportJSON([]allowlist.Entry{entry}, nil, nil, []allowlist.Entry{entry}, nil, nil, nil)
	if err != nil {
		t.Fatalf("build JSON report: %v", err)
	}
	var report allowlistCheckReport
	if err := json.Unmarshal([]byte(output), &report); err != nil {
		t.Fatalf("decode JSON report: %v\n%s", err, output)
	}
	if len(report.MissingExpiry) != 1 || report.MissingExpiry[0].PathPattern != entry.PathPattern {
		t.Fatalf("expected missing expiry entry in JSON report, got %#v", report)
	}
	if strings.Contains(output, "0001-01-01") {
		t.Fatalf("missing expiry must not be serialized as a zero date: %s", output)
	}
}

func TestAllowlistCheckReportJSONIncludesLongLivedEntries(t *testing.T) {
	entry := allowlist.Entry{
		RuleID:      "github-token",
		PathPattern: "config/example.env",
		ExpiresAt:   time.Date(2099, time.December, 31, 0, 0, 0, 0, time.UTC),
	}
	output, err := allowlistCheckReportJSON([]allowlist.Entry{entry}, nil, []allowlist.Entry{entry}, nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("build JSON report: %v", err)
	}
	var report allowlistCheckReport
	if err := json.Unmarshal([]byte(output), &report); err != nil {
		t.Fatalf("decode JSON report: %v\n%s", err, output)
	}
	if len(report.ExpiresLater) != 1 || report.ExpiresLater[0].PathPattern != entry.PathPattern {
		t.Fatalf("expected long-lived entry in JSON report, got %#v", report)
	}
}

func TestRunAllowlistCheckCanRequireLineNumber(t *testing.T) {
	path := filepath.Join(t.TempDir(), "allowlist.txt")
	ruleID := scanner.Rules()[0].ID
	if err := os.WriteFile(path, []byte(ruleID+" examples/sample.env\n"), 0o600); err != nil {
		t.Fatalf("write allowlist: %v", err)
	}
	if err := runAllowlistCheck([]string{"-require-line", path}); err == nil || !strings.Contains(err.Error(), "line number is required") {
		t.Fatalf("expected missing line number to fail, got %v", err)
	}
}

func TestRunAllowlistCheckCanRequireExactPaths(t *testing.T) {
	path := filepath.Join(t.TempDir(), "allowlist.txt")
	ruleID := scanner.Rules()[0].ID
	if err := os.WriteFile(path, []byte(ruleID+" config/*.env 3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runAllowlistCheck([]string{"-require-exact-path", path}); err == nil || !strings.Contains(err.Error(), "exact paths are required") {
		t.Fatalf("expected broad path to fail, got %v", err)
	}
	if err := os.WriteFile(path, []byte(ruleID+" config/example.env 3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runAllowlistCheck([]string{"-require-exact-path", path}); err != nil {
		t.Fatalf("exact path should pass: %v", err)
	}
}

func TestRunAllowlistCheckAcceptsLineNumberWhenRequired(t *testing.T) {
	path := filepath.Join(t.TempDir(), "allowlist.txt")
	ruleID := scanner.Rules()[0].ID
	if err := os.WriteFile(path, []byte(ruleID+" examples/sample.env 3\n"), 0o600); err != nil {
		t.Fatalf("write allowlist: %v", err)
	}
	if err := runAllowlistCheck([]string{"-require-line", path}); err != nil {
		t.Fatalf("line-scoped allowlist should pass: %v", err)
	}
}

func TestAllowlistCheckReportJSONIncludesMissingLineEntries(t *testing.T) {
	entry := allowlist.Entry{RuleID: "github-token", PathPattern: "config/example.env"}
	output, err := allowlistCheckReportJSON([]allowlist.Entry{entry}, nil, nil, nil, []allowlist.Entry{entry}, nil, nil)
	if err != nil {
		t.Fatalf("build JSON report: %v", err)
	}
	var report allowlistCheckReport
	if err := json.Unmarshal([]byte(output), &report); err != nil {
		t.Fatalf("decode JSON report: %v\n%s", err, output)
	}
	if len(report.MissingLine) != 1 || report.MissingLine[0].PathPattern != entry.PathPattern {
		t.Fatalf("expected missing line entry in JSON report, got %#v", report)
	}
}

func TestAllowlistCheckReportJSONIncludesBroadPaths(t *testing.T) {
	entry := allowlist.Entry{RuleID: "github-token", PathPattern: "config/*.env"}
	output, err := allowlistCheckReportJSON([]allowlist.Entry{entry}, nil, nil, nil, nil, []allowlist.Entry{entry}, nil)
	if err != nil {
		t.Fatalf("build JSON report: %v", err)
	}
	var report allowlistCheckReport
	if err := json.Unmarshal([]byte(output), &report); err != nil {
		t.Fatalf("decode JSON report: %v\n%s", err, output)
	}
	if len(report.BroadPaths) != 1 || report.BroadPaths[0].PathPattern != entry.PathPattern {
		t.Fatalf("expected broad path entry in JSON report, got %#v", report)
	}
}

func TestAllowlistCheckReportJSONIncludesMissingReason(t *testing.T) {
	entry := allowlist.Entry{RuleID: "github-token", PathPattern: "config/example.env"}
	output, err := allowlistCheckReportJSON([]allowlist.Entry{entry}, nil, nil, nil, nil, nil, []allowlist.Entry{entry})
	if err != nil {
		t.Fatalf("build JSON report: %v", err)
	}
	var report allowlistCheckReport
	if err := json.Unmarshal([]byte(output), &report); err != nil {
		t.Fatalf("decode JSON report: %v\n%s", err, output)
	}
	if len(report.MissingReason) != 1 || report.MissingReason[0].PathPattern != entry.PathPattern {
		t.Fatalf("expected missing reason entry in JSON report, got %#v", report)
	}
}

func TestAllowlistSuggestionTextIncludesOnlyReviewableFields(t *testing.T) {
	report := scanner.Report{Findings: []scanner.Finding{
		{RuleID: "github-token", Path: "config/.env", Line: 4, RedactedMatch: "should-not-appear"},
		{RuleID: "private-key", Path: "secrets/key.pem", Line: 1, RedactedMatch: "should-not-appear"},
	}}

	suggestions := allowlistSuggestionText(report, "")
	for _, item := range []string{
		"# Review every entry before adding it to an allowlist.",
		"github-token config/.env 4",
		"private-key secrets/key.pem 1",
	} {
		if !strings.Contains(suggestions, item) {
			t.Fatalf("expected suggestions to contain %q:\n%s", item, suggestions)
		}
	}
	if strings.Contains(suggestions, "should-not-appear") {
		t.Fatalf("suggestions should not contain matches:\n%s", suggestions)
	}
}

func TestAllowlistSuggestionTextExplainsTruncation(t *testing.T) {
	report := scanner.Report{
		TotalFindings:     4,
		FindingsTruncated: true,
		Findings:          []scanner.Finding{{RuleID: "github-token", Path: "config/.env", Line: 4}},
	}
	if got := allowlistSuggestionText(report, ""); !strings.Contains(got, "Showing first 1 of 4 findings") {
		t.Fatalf("suggestions should explain truncation:\n%s", got)
	}
}

func TestAllowlistSuggestionJSONIncludesTruncationMetadata(t *testing.T) {
	report := scanner.Report{
		TotalFindings:     4,
		FindingsTruncated: true,
		Findings:          []scanner.Finding{{RuleID: "github-token", Path: "config/.env", Line: 4}},
	}
	output, err := allowlistSuggestionJSON(report, "")
	if err != nil {
		t.Fatalf("build JSON suggestions: %v", err)
	}
	var result struct {
		TotalFindings     int  `json:"total_findings"`
		FindingsTruncated bool `json:"findings_truncated"`
	}
	if err := json.Unmarshal([]byte(output), &result); err != nil {
		t.Fatalf("decode JSON suggestions: %v\n%s", err, output)
	}
	if result.TotalFindings != 4 || !result.FindingsTruncated {
		t.Fatalf("unexpected truncation metadata: %#v", result)
	}
}

func TestAllowlistSuggestionTextExplainsNoFindings(t *testing.T) {
	suggestions := allowlistSuggestionText(scanner.Report{}, "")
	if !strings.Contains(suggestions, "# No findings to suggest.") {
		t.Fatalf("expected no-findings message:\n%s", suggestions)
	}
}

func TestAllowlistSuggestionTextAddsRequestedExpiry(t *testing.T) {
	report := scanner.Report{Findings: []scanner.Finding{{RuleID: "github-token", Path: "config/example.env", Line: 4}}}
	suggestions := allowlistSuggestionText(report, "2026-12-31")
	for _, item := range []string{
		"# Suggested entries expire on 2026-12-31.",
		"github-token config/example.env 4 2026-12-31",
	} {
		if !strings.Contains(suggestions, item) {
			t.Fatalf("expected suggestions to contain %q:\n%s", item, suggestions)
		}
	}
}

func TestParseCandidateExpiryRejectsInvalidAndPastDates(t *testing.T) {
	now := time.Date(2026, time.September, 7, 12, 0, 0, 0, time.UTC)
	for _, value := range []string{"2026/12/31", "2026-09-06"} {
		if _, err := parseCandidateExpiry(value, now); err == nil {
			t.Fatalf("expected %q to fail", value)
		}
	}
	if got, err := parseCandidateExpiry("2026-09-07", now); err != nil || got != "2026-09-07" {
		t.Fatalf("expected today to be accepted, got %q, %v", got, err)
	}
}

func TestMarkdownCellEscapesTableContent(t *testing.T) {
	got := markdownCell("first|second\nthird")
	if got != "first\\|second third" {
		t.Fatalf("unexpected markdown cell %q", got)
	}
}

func TestPluralSuffix(t *testing.T) {
	if got := pluralSuffix(1); got != "y" {
		t.Fatalf("expected singular suffix, got %q", got)
	}
	if got := pluralSuffix(2); got != "ies" {
		t.Fatalf("expected plural suffix, got %q", got)
	}
}

func TestSummaryReportIncludesCountsWithoutMatches(t *testing.T) {
	report := scanner.Report{
		ScannedFiles: 4,
		SkippedFiles: 1,
		Findings: []scanner.Finding{
			{RuleID: "private-key", Severity: "critical", RedactedMatch: "never-print-this"},
			{RuleID: "github-token", Severity: "high", RedactedMatch: "never-print-this"},
			{RuleID: "github-token", Severity: "high", RedactedMatch: "never-print-this"},
		},
	}

	summary := summaryText(report)
	for _, item := range []string{
		"Scanned files: 4",
		"Skipped files: 1",
		"Findings: 3",
		"critical: 1",
		"high: 2",
		"github-token: 2",
		"private-key: 1",
		"By provider:\ngeneric: 1\ngithub: 2\n",
	} {
		if !strings.Contains(summary, item) {
			t.Fatalf("expected summary to contain %q:\n%s", item, summary)
		}
	}
	if strings.Contains(summary, "never-print-this") {
		t.Fatalf("summary should not contain redacted matches:\n%s", summary)
	}
}

func TestSummaryTextOmitsProviderSectionWithoutFindings(t *testing.T) {
	if got := summaryText(scanner.Report{}); strings.Contains(got, "By provider:") {
		t.Fatalf("empty summary should omit provider counts:\n%s", got)
	}
}

func TestSummaryTextExplainsTruncatedFindings(t *testing.T) {
	report := scanner.Report{
		TotalFindings:     5,
		FindingsTruncated: true,
		Findings:          []scanner.Finding{{RuleID: "github-token", Severity: "high"}, {RuleID: "private-key", Severity: "critical"}},
	}
	if got := summaryText(report); !strings.Contains(got, "Findings: 2 shown of 5 total (truncated)") {
		t.Fatalf("summary should explain truncation:\n%s", got)
	}
}

func TestSummaryJSONIncludesAggregateCountsWithoutPathsOrMatches(t *testing.T) {
	report := scanner.Report{
		ScannedFiles: 3,
		SkippedFiles: 1,
		Findings: []scanner.Finding{
			{RuleID: "github-token", Severity: "high", Path: "private/config.env", RedactedMatch: "never-print-this"},
			{RuleID: "github-token", Severity: "high", Path: "private/other.env", RedactedMatch: "never-print-this"},
			{RuleID: "private-key", Severity: "critical", Path: "private/key.pem", RedactedMatch: "never-print-this"},
		},
	}
	output, err := summaryJSON(report)
	if err != nil {
		t.Fatalf("build JSON summary: %v", err)
	}
	var summary scanSummary
	if err := json.Unmarshal([]byte(output), &summary); err != nil {
		t.Fatalf("decode JSON summary: %v\n%s", err, output)
	}
	if summary.ScannedFiles != 3 || summary.SkippedFiles != 1 || summary.Findings != 3 || summary.BySeverity["high"] != 2 || summary.BySeverity["critical"] != 1 || summary.ByProvider["github"] != 2 || summary.ByProvider["generic"] != 1 || summary.ByRule["github-token"] != 2 {
		t.Fatalf("unexpected JSON summary: %#v", summary)
	}
	for _, forbidden := range []string{"private/config.env", "never-print-this", "redactedMatch"} {
		if strings.Contains(output, forbidden) {
			t.Fatalf("JSON summary must not contain %q: %s", forbidden, output)
		}
	}
}

func TestSummaryJSONReportsTruncatedFindings(t *testing.T) {
	report := scanner.Report{
		TotalFindings:     5,
		FindingsTruncated: true,
		Findings:          []scanner.Finding{{RuleID: "github-token", Severity: "high"}},
	}
	output, err := summaryJSON(report)
	if err != nil {
		t.Fatalf("build JSON summary: %v", err)
	}
	var summary scanSummary
	if err := json.Unmarshal([]byte(output), &summary); err != nil {
		t.Fatalf("decode JSON summary: %v\n%s", err, output)
	}
	if summary.Findings != 1 || summary.TotalFindings != 5 || !summary.FindingsTruncated {
		t.Fatalf("unexpected truncation metadata: %#v", summary)
	}
}

func TestMarkdownReportExplainsTruncatedFindings(t *testing.T) {
	report := scanner.Report{
		TotalFindings:     4,
		FindingsTruncated: true,
		Findings:          []scanner.Finding{{RuleID: "github-token", Severity: "high"}},
	}
	if got := markdownReportText(report); !strings.Contains(got, "Showing 1 of 4 findings") {
		t.Fatalf("markdown should explain truncation:\n%s", got)
	}
}

func TestMarkdownReportIncludesRuleMetadataWithoutMatches(t *testing.T) {
	report := scanner.Report{Findings: []scanner.Finding{
		{
			RuleID:        "github-token",
			Severity:      "high",
			Path:          "config|example.env",
			Line:          4,
			Message:       "GitHub tokens should be stored in a secret manager, not source files.",
			RedactedMatch: "never-print-this",
		},
	}}

	markdown := markdownReportText(report)
	for _, item := range []string{
		"| Path | Line | Rule | Provider | Severity | Description |",
		"`config\\|example.env`",
		"| 4 | `github-token` | github | high |",
	} {
		if !strings.Contains(markdown, item) {
			t.Fatalf("expected markdown report to contain %q:\n%s", item, markdown)
		}
	}
	if strings.Contains(markdown, "never-print-this") {
		t.Fatalf("markdown report should not contain matches:\n%s", markdown)
	}
}

func TestMarkdownReportExplainsNoFindings(t *testing.T) {
	if got := markdownReportText(scanner.Report{}); got != "No likely secrets found.\n" {
		t.Fatalf("unexpected no-findings report %q", got)
	}
}

func TestCSVReportIncludesMetadataWithoutMatches(t *testing.T) {
	report := scanner.Report{Findings: []scanner.Finding{{
		RuleID:        "github-token",
		Severity:      "high",
		Path:          "config,example.env",
		Line:          4,
		Column:        7,
		Message:       "GitHub tokens should be stored in a secret manager, not source files.",
		RedactedMatch: "never-print-this",
	}}}

	output, err := csvReportText(report)
	if err != nil {
		t.Fatalf("create CSV report: %v", err)
	}
	rows, err := csv.NewReader(strings.NewReader(output)).ReadAll()
	if err != nil {
		t.Fatalf("read CSV report: %v\n%s", err, output)
	}
	if len(rows) != 2 || strings.Join(rows[0], ",") != "path,line,column,rule,provider,severity,description" {
		t.Fatalf("unexpected CSV rows: %#v", rows)
	}
	if strings.Join(rows[1], "|") != "config,example.env|4|7|github-token|github|high|GitHub tokens should be stored in a secret manager, not source files." {
		t.Fatalf("unexpected CSV finding: %#v", rows[1])
	}
	if strings.Contains(output, "never-print-this") {
		t.Fatalf("CSV report must not include matched values: %s", output)
	}
}

func TestCSVRulesIncludesSelectedMetadata(t *testing.T) {
	output, err := csvRulesText([]scanner.RuleMetadata{{
		ID:       "github-token",
		Provider: "github",
		Severity: "high",
		Message:  "GitHub tokens should be stored in a secret manager, not source files.",
	}})
	if err != nil {
		t.Fatalf("create CSV rules: %v", err)
	}
	rows, err := csv.NewReader(strings.NewReader(output)).ReadAll()
	if err != nil {
		t.Fatalf("read CSV rules: %v\n%s", err, output)
	}
	if len(rows) != 2 || strings.Join(rows[0], ",") != "rule,provider,severity,description" {
		t.Fatalf("unexpected CSV rules: %#v", rows)
	}
	if strings.Join(rows[1], "|") != "github-token|github|high|GitHub tokens should be stored in a secret manager, not source files." {
		t.Fatalf("unexpected CSV rule: %#v", rows[1])
	}
}

func TestFilterRulesBySeverityKeepsRulesAtOrAboveThreshold(t *testing.T) {
	rules := []scanner.RuleMetadata{
		{ID: "assigned-secret", Severity: "medium"},
		{ID: "github-token", Severity: "high"},
		{ID: "private-key", Severity: "critical"},
	}

	filtered, err := filterRulesBySeverity(rules, "high")
	if err != nil {
		t.Fatalf("filter rules: %v", err)
	}

	if len(filtered) != 2 {
		t.Fatalf("expected 2 rules, got %d: %#v", len(filtered), filtered)
	}
	if filtered[0].ID != "github-token" || filtered[1].ID != "private-key" {
		t.Fatalf("unexpected filtered rules: %#v", filtered)
	}
}

func TestFilterRulesBySeverityRejectsUnsupportedLevel(t *testing.T) {
	if _, err := filterRulesBySeverity(nil, "urgent"); err == nil {
		t.Fatal("expected unsupported severity to fail")
	}
}

func TestFilterRulesByProviderKeepsSelectedProviders(t *testing.T) {
	rules := []scanner.RuleMetadata{
		{ID: "github-token", Provider: "github", Severity: "high"},
		{ID: "gitlab-token", Provider: "gitlab", Severity: "high"},
		{ID: "private-key", Provider: "generic", Severity: "critical"},
	}

	filtered, err := filterRulesByProvider(rules, "GitHub, generic")
	if err != nil {
		t.Fatalf("filter rules: %v", err)
	}
	if len(filtered) != 2 || filtered[0].ID != "github-token" || filtered[1].ID != "private-key" {
		t.Fatalf("unexpected filtered rules: %#v", filtered)
	}
}

func TestFilterRulesByProviderRejectsUnknownProvider(t *testing.T) {
	if _, err := filterRulesByProvider(scanner.Rules(), "not-a-provider"); err == nil {
		t.Fatal("expected unknown provider to fail")
	}
}

func TestFilterReportBySeverityKeepsFindingsAtOrAboveThreshold(t *testing.T) {
	report := scanner.Report{
		Findings: []scanner.Finding{
			{RuleID: "assigned-secret", Severity: "medium"},
			{RuleID: "github-token", Severity: "high"},
			{RuleID: "private-key", Severity: "critical"},
		},
	}

	filtered, err := filterReportBySeverity(report, "high")
	if err != nil {
		t.Fatalf("filter report: %v", err)
	}

	if len(filtered.Findings) != 2 {
		t.Fatalf("expected 2 findings, got %d: %#v", len(filtered.Findings), filtered.Findings)
	}
	if filtered.Findings[0].RuleID != "github-token" || filtered.Findings[1].RuleID != "private-key" {
		t.Fatalf("unexpected filtered findings: %#v", filtered.Findings)
	}
}

func TestFilterReportBySeverityRejectsUnsupportedLevel(t *testing.T) {
	if _, err := filterReportBySeverity(scanner.Report{}, "urgent"); err == nil {
		t.Fatal("expected unsupported severity to fail")
	}
}

func TestHasFindingsAtOrAboveUsesFailureThreshold(t *testing.T) {
	report := scanner.Report{Findings: []scanner.Finding{
		{RuleID: "assigned-secret", Severity: "medium"},
		{RuleID: "github-token", Severity: "high"},
	}}
	if !hasFindingsAtOrAbove(report, "high") {
		t.Fatal("expected high finding to meet high threshold")
	}
	if hasFindingsAtOrAbove(report, "critical") {
		t.Fatal("did not expect findings to meet critical threshold")
	}
}

func TestRunScanRejectsUnsupportedFailureSeverity(t *testing.T) {
	if err := runScan([]string{"-fail-on-severity", "urgent"}); err == nil {
		t.Fatal("expected unsupported failure severity to fail")
	}
}

func TestRunScanFailsOnSelectedRulesBeforeTruncation(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{
		"a.txt": "clientSecret=example-secret-value\n",
		"z.txt": "-----BEGIN PRIVATE KEY-----\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := runScan([]string{dir, "-format", "summary", "-max-findings", "1", "-fail-on-rules", "private-key"}); err == nil || !strings.Contains(err.Error(), "private-key") {
		t.Fatalf("expected private-key failure even with truncated output, got %v", err)
	}
	if err := runScan([]string{dir, "-fail-on-rules", "unknown-rule"}); err == nil || !strings.Contains(err.Error(), "unknown rule ID") {
		t.Fatalf("expected unknown rule error, got %v", err)
	}
}

func TestGeneratorsRejectUnknownFailureRules(t *testing.T) {
	for _, run := range []func([]string) error{runGitHubAction, runInstallHook} {
		if err := run([]string{"-fail-on-rules", "unknown-rule"}); err == nil || !strings.Contains(err.Error(), "unknown rule ID") {
			t.Fatalf("expected unknown rule error, got %v", err)
		}
	}
}

func TestFilterReportByRulesKeepsMatchingRuleIDs(t *testing.T) {
	report := scanner.Report{
		Findings: []scanner.Finding{
			{RuleID: "assigned-secret", Severity: "medium"},
			{RuleID: "github-token", Severity: "high"},
			{RuleID: "private-key", Severity: "critical"},
		},
	}

	filtered, err := filterReportByRules(report, "github-token, private-key")
	if err != nil {
		t.Fatalf("filter report: %v", err)
	}

	if len(filtered.Findings) != 2 {
		t.Fatalf("expected 2 findings, got %d: %#v", len(filtered.Findings), filtered.Findings)
	}
	if filtered.Findings[0].RuleID != "github-token" || filtered.Findings[1].RuleID != "private-key" {
		t.Fatalf("unexpected filtered findings: %#v", filtered.Findings)
	}
}

func TestFilterReportByRulesRejectsUnknownRuleID(t *testing.T) {
	if _, err := filterReportByRules(scanner.Report{}, "not-a-real-rule"); err == nil {
		t.Fatal("expected unknown rule ID to fail")
	}
}

func TestFilterReportExcludingRules(t *testing.T) {
	report := scanner.Report{Findings: []scanner.Finding{
		{RuleID: "github-token"}, {RuleID: "assigned-secret"}, {RuleID: "private-key"},
	}}
	filtered, err := filterReportExcludingRules(report, "assigned-secret,private-key")
	if err != nil {
		t.Fatalf("filter report: %v", err)
	}
	if len(filtered.Findings) != 1 || filtered.Findings[0].RuleID != "github-token" {
		t.Fatalf("unexpected findings: %#v", filtered.Findings)
	}
	if _, err := filterReportExcludingRules(scanner.Report{}, "unknown-rule"); err == nil {
		t.Fatal("expected unknown excluded rule to fail")
	}
}

func TestRuleExclusionsRejectUnknownIDsInGenerators(t *testing.T) {
	for _, run := range []func([]string) error{runGitHubAction, runInstallHook} {
		if err := run([]string{"-exclude-rules", "unknown-rule"}); err == nil || !strings.Contains(err.Error(), "unknown rule ID") {
			t.Fatalf("expected unknown rule ID error, got %v", err)
		}
	}
}

func TestFilterReportByRulesAllowsEmptyFilter(t *testing.T) {
	report := scanner.Report{
		Findings: []scanner.Finding{
			{RuleID: "github-token", Severity: "high"},
		},
	}

	filtered, err := filterReportByRules(report, "")
	if err != nil {
		t.Fatalf("filter report: %v", err)
	}
	if len(filtered.Findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %#v", len(filtered.Findings), filtered.Findings)
	}
}

func TestFilterReportByProviderKeepsSelectedProviders(t *testing.T) {
	report := scanner.Report{Findings: []scanner.Finding{
		{RuleID: "github-token", Severity: "high"},
		{RuleID: "gitlab-token", Severity: "high"},
		{RuleID: "private-key", Severity: "critical"},
	}}

	filtered, err := filterReportByProvider(report, "github,generic")
	if err != nil {
		t.Fatalf("filter report: %v", err)
	}
	if len(filtered.Findings) != 2 || filtered.Findings[0].RuleID != "github-token" || filtered.Findings[1].RuleID != "private-key" {
		t.Fatalf("unexpected filtered report: %#v", filtered)
	}
}

func TestFilterReportByProviderRejectsUnknownProvider(t *testing.T) {
	if _, err := filterReportByProvider(scanner.Report{}, "not-a-provider"); err == nil {
		t.Fatal("expected unknown provider to fail")
	}
}

func TestLimitReportFindingsTruncatesSortedFindings(t *testing.T) {
	report := scanner.Report{Findings: []scanner.Finding{
		{RuleID: "github-token", Path: "config/.env", Line: 3},
		{RuleID: "gitlab-token", Path: "config/.env", Line: 7},
		{RuleID: "private-key", Path: "secrets/key.pem", Line: 1},
	}}

	limited, err := limitReportFindings(report, 2)
	if err != nil {
		t.Fatalf("limit report: %v", err)
	}
	if len(limited.Findings) != 2 {
		t.Fatalf("expected 2 findings, got %d: %#v", len(limited.Findings), limited.Findings)
	}
	if limited.Findings[0].RuleID != "github-token" || limited.Findings[1].RuleID != "gitlab-token" {
		t.Fatalf("expected the first findings in sorted order, got %#v", limited.Findings)
	}
	if limited.TotalFindings != 3 || !limited.FindingsTruncated {
		t.Fatalf("expected truncation metadata, got %#v", limited)
	}
}

func TestLimitReportFindingsKeepsAllWhenUnset(t *testing.T) {
	report := scanner.Report{Findings: []scanner.Finding{
		{RuleID: "github-token"},
		{RuleID: "private-key"},
	}}

	limited, err := limitReportFindings(report, 0)
	if err != nil {
		t.Fatalf("limit report: %v", err)
	}
	if len(limited.Findings) != 2 {
		t.Fatalf("expected all findings, got %d", len(limited.Findings))
	}
	if limited.TotalFindings != 0 || limited.FindingsTruncated {
		t.Fatalf("unexpected truncation metadata: %#v", limited)
	}
}

func TestLimitReportFindingsKeepsShorterReports(t *testing.T) {
	report := scanner.Report{Findings: []scanner.Finding{
		{RuleID: "github-token"},
	}}

	limited, err := limitReportFindings(report, 5)
	if err != nil {
		t.Fatalf("limit report: %v", err)
	}
	if len(limited.Findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(limited.Findings))
	}
}

func TestRunScanRejectsNegativeMaxFindings(t *testing.T) {
	if err := runScan([]string{".", "-max-findings", "-1"}); err == nil {
		t.Fatal("expected negative max-findings to fail")
	}
}

func TestRunAllowlistSuggestRejectsNegativeMaxFindings(t *testing.T) {
	if err := runAllowlistSuggest([]string{".", "-max-findings", "-1"}); err == nil {
		t.Fatal("expected negative max-findings to fail")
	}
}

func TestRunAllowlistSuggestCanRejectSkippedFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.env")
	if err := os.WriteFile(path, []byte("API_KEY=example-value\n"), 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	err := runAllowlistSuggest([]string{path, "-max-file-bytes", "1", "-fail-on-skipped"})
	if err == nil || !strings.Contains(err.Error(), "refusing to generate allowlist suggestions") {
		t.Fatalf("expected skipped file to prevent suggestions, got %v", err)
	}
}
