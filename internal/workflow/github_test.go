package workflow

import (
	"strings"
	"testing"
)

func TestGitHubActionsUsesDefaults(t *testing.T) {
	content := GitHubActions(GitHubActionsOptions{})

	required := []string{
		"name: Secret guard",
		"go-version: '1.22'",
		"pull_request:\n    branches:\n      - 'main'",
		"push:\n    branches:\n      - 'main'",
		"go run ./cmd/open-secret-guard scan . -fail-on-findings",
	}
	for _, item := range required {
		if !strings.Contains(content, item) {
			t.Fatalf("expected workflow to contain %q:\n%s", item, content)
		}
	}
}

func TestGitHubActionsIncludesScanOptions(t *testing.T) {
	content := GitHubActions(GitHubActionsOptions{
		AllowlistPath: ".open-secret-guard.allowlist",
		Exclude:       "examples,testdata",
		ExcludeFile:   "config/scan excludes.txt",
		MinSeverity:   "high",
		OnlyRules:     "github-token,private-key",
		Provider:      "github,generic",
		GoVersion:     "1.23",
	})

	required := []string{
		"go-version: '1.23'",
		"-exclude 'examples,testdata'",
		"-exclude-file 'config/scan excludes.txt'",
		"-allowlist '.open-secret-guard.allowlist'",
		"-min-severity 'high'",
		"-only-rules 'github-token,private-key'",
		"-provider 'github,generic'",
		"-fail-on-findings",
	}
	for _, item := range required {
		if !strings.Contains(content, item) {
			t.Fatalf("expected workflow to contain %q:\n%s", item, content)
		}
	}
}

func TestGitHubActionsUsesFailureSeverityWithoutFilteringReport(t *testing.T) {
	content := GitHubActions(GitHubActionsOptions{FailOnSeverity: "high"})
	if !strings.Contains(content, "scan . -fail-on-severity 'high'") {
		t.Fatalf("expected failure threshold in generated scan:\n%s", content)
	}
	if strings.Contains(content, "-fail-on-findings") || strings.Contains(content, "-min-severity") {
		t.Fatalf("failure threshold should preserve the full scan report:\n%s", content)
	}
}

func TestGitHubActionsCanFailWhenFilesAreSkipped(t *testing.T) {
	content := GitHubActions(GitHubActionsOptions{FailOnSkipped: true})
	if !strings.Contains(content, "scan . -fail-on-findings -fail-on-skipped") {
		t.Fatalf("expected generated scan to fail when files are skipped:\n%s", content)
	}
}

func TestGitHubActionsCanUploadSARIF(t *testing.T) {
	content := GitHubActions(GitHubActionsOptions{
		SARIFOutput: "reports/open-secret-guard.sarif",
	})

	required := []string{
		"permissions:\n  contents: read\n  security-events: write",
		"scan . -fail-on-findings -format sarif > 'reports/open-secret-guard.sarif'",
		"- uses: github/codeql-action/upload-sarif@v3",
		"if: always()",
		"sarif_file: 'reports/open-secret-guard.sarif'",
	}
	for _, item := range required {
		if !strings.Contains(content, item) {
			t.Fatalf("expected workflow to contain %q:\n%s", item, content)
		}
	}
}

func TestGitHubActionsCanUploadJUnit(t *testing.T) {
	content := GitHubActions(GitHubActionsOptions{
		JUnitOutput: "reports/open-secret-guard.xml",
	})

	required := []string{
		"scan . -fail-on-findings -format junit > 'reports/open-secret-guard.xml'",
		"- uses: actions/upload-artifact@v4",
		"if: always()",
		"name: open-secret-guard-junit",
		"path: 'reports/open-secret-guard.xml'",
		"if-no-files-found: error",
	}
	for _, item := range required {
		if !strings.Contains(content, item) {
			t.Fatalf("expected workflow to contain %q:\n%s", item, content)
		}
	}
}

func TestGitHubActionsSupportsTriggerAndScanPaths(t *testing.T) {
	content := GitHubActions(GitHubActionsOptions{
		TriggerPaths: "cmd/**, internal/**",
		ScanPaths:    "cmd,internal",
	})

	required := []string{
		"pull_request:\n    branches:\n      - 'main'\n    paths:\n      - 'cmd/**'\n      - 'internal/**'",
		"push:\n    branches:\n      - 'main'\n    paths:\n      - 'cmd/**'\n      - 'internal/**'",
		"go run ./cmd/open-secret-guard scan 'cmd' 'internal' -fail-on-findings",
	}
	for _, item := range required {
		if !strings.Contains(content, item) {
			t.Fatalf("expected workflow to contain %q:\n%s", item, content)
		}
	}
}

func TestGitHubActionsSupportsConfiguredBranches(t *testing.T) {
	content := GitHubActions(GitHubActionsOptions{Branches: "main,develop,release/**"})

	required := []string{
		"pull_request:\n    branches:\n      - 'main'\n      - 'develop'\n      - 'release/**'",
		"push:\n    branches:\n      - 'main'\n      - 'develop'\n      - 'release/**'",
	}
	for _, item := range required {
		if !strings.Contains(content, item) {
			t.Fatalf("expected workflow to contain %q:\n%s", item, content)
		}
	}
}

func TestGitHubActionsSupportsScheduledScans(t *testing.T) {
	content := GitHubActions(GitHubActionsOptions{Schedule: "0 9 * * 1"})

	if !strings.Contains(content, "on:\n  schedule:\n    - cron: '0 9 * * 1'\n  pull_request:") {
		t.Fatalf("expected workflow to include scheduled trigger:\n%s", content)
	}
}

func TestGitHubActionsSupportsManualTrigger(t *testing.T) {
	content := GitHubActions(GitHubActionsOptions{ManualTrigger: true})

	if !strings.Contains(content, "on:\n  workflow_dispatch:\n  pull_request:") {
		t.Fatalf("expected workflow to include manual trigger:\n%s", content)
	}
}

func TestGitHubActionsIncludesConfiguredMaximumFileSize(t *testing.T) {
	content := GitHubActions(GitHubActionsOptions{MaxFileBytes: 8 * 1024 * 1024})
	if !strings.Contains(content, "-max-file-bytes 8388608 -fail-on-findings") {
		t.Fatalf("expected workflow to include configured file size:\n%s", content)
	}
}

func TestGitHubActionsIncludesConfiguredMaximumFindings(t *testing.T) {
	content := GitHubActions(GitHubActionsOptions{MaxFindings: 25})
	if !strings.Contains(content, "-max-findings 25 -fail-on-findings") {
		t.Fatalf("expected workflow to include configured findings limit:\n%s", content)
	}
}

func TestGitHubActionsCanSetJobTimeout(t *testing.T) {
	content := GitHubActions(GitHubActionsOptions{TimeoutMinutes: 20})
	if !strings.Contains(content, "    runs-on: ubuntu-latest\n    timeout-minutes: 20\n    steps:\n") {
		t.Fatalf("expected generated job timeout:\n%s", content)
	}
}

func TestGitHubActionsCanCancelOlderRunsOnSameBranch(t *testing.T) {
	content := GitHubActions(GitHubActionsOptions{CancelInProgress: true})
	for _, item := range []string{
		"concurrency:\n",
		"  group: secret-guard-${{ github.workflow }}-${{ github.ref }}\n",
		"  cancel-in-progress: true\n",
	} {
		if !strings.Contains(content, item) {
			t.Fatalf("expected generated workflow to contain %q:\n%s", item, content)
		}
	}
}

func TestGitHubActionsIncludesExcludedRules(t *testing.T) {
	content := GitHubActions(GitHubActionsOptions{ExcludeRules: "assigned-secret, database-url"})
	if !strings.Contains(content, "-exclude-rules 'assigned-secret, database-url'") {
		t.Fatalf("expected excluded rules in scan command:\n%s", content)
	}
}

func TestGitHubActionsCanFailOnSelectedRules(t *testing.T) {
	content := GitHubActions(GitHubActionsOptions{FailOnRules: "private-key,github-token"})
	if !strings.Contains(content, "-fail-on-rules 'private-key,github-token'") || strings.Contains(content, "-fail-on-findings") {
		t.Fatalf("unexpected failure policy:\n%s", content)
	}
}
