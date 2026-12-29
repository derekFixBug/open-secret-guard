# open-secret-guard

`open-secret-guard` is a small local CLI for open source maintainers who want to catch accidental secret leaks before they reach a public repository.

It scans source files for common high-risk patterns such as GitHub, GitLab, and Azure DevOps tokens, Slack tokens and webhooks, Discord bot tokens, AI service tokens, JWT and opaque bearer tokens, HTTP Basic authorization credentials, AWS access key identifiers, npm and PyPI tokens, DigitalOcean and Shopify tokens, Terraform Cloud tokens, private key headers, database and service URLs with inline credentials, and suspicious secret assignments.

Private key detection also covers encrypted PKCS#8 key headers.
Credentialed URL detection includes MongoDB SRV, Redis TLS, HTTP(S), FTP(S), SMTP(S), and AMQP(S) connection strings.
Generic secret-assignment checks recognize common snake_case, kebab-case, and camelCase keys such as `client_secret`, `client-secret`, and `clientSecret`.

## Why this exists

Open source projects often need to document configuration without exposing real credentials. This tool helps maintainers:

- scan a repository before pushing code;
- generate clear findings that can be used in CI;
- teach contributors which values belong in a password manager or secret store;
- keep example configuration files safe.

## Install

From this repository:

```sh
go install ./cmd/open-secret-guard
```

Or run it directly:

```sh
go run ./cmd/open-secret-guard scan .
```

## Usage

Show the installed version and, when available, its source revision:

```sh
open-secret-guard version
```

The `--version` and `-version` flags are equivalent.

Scan the current directory:

```sh
open-secret-guard scan .
```

Return JSON for automation:

```sh
open-secret-guard scan . -format json
```

Return SARIF for GitHub code scanning integrations:

```sh
open-secret-guard scan . -format sarif
```

Scan piped content without writing it to disk. Standard input is treated as one source named `stdin` and respects the configured maximum file size:

```sh
git diff --cached | open-secret-guard scan - -format summary
```

Export findings as JUnit XML for CI systems that collect test reports. Each finding becomes a failing test case, and the report contains no matched secret values:

```sh
open-secret-guard scan . -format junit > open-secret-guard-results.xml
```

Generate a GitLab Code Quality report for merge request widgets. Save the JSON as a CI artifact using the `codequality` report type; the report includes stable fingerprints and never includes matched values:

```sh
open-secret-guard scan . -format gitlab > gl-code-quality-report.json
```

Fail CI when findings are detected:

```sh
open-secret-guard scan . -fail-on-findings
```

Fail when the report counts skipped files:

```sh
open-secret-guard scan . -fail-on-skipped
```

This uses the report's skipped-file count, including excluded or hidden files, binary files and oversized files. Skipped directories and their contents are not counted, so this option does not guarantee that every file was scanned.

Keep every finding in the report but only fail CI for high- or critical-severity findings:

```sh
open-secret-guard scan . -fail-on-severity high
```

Fail only for selected rule IDs while keeping other findings in the report. This also works with `github-action` and `install-hook`; failure checks run before output truncation:

```sh
open-secret-guard scan . -fail-on-rules private-key,github-token
```

Only report high and critical findings:

```sh
open-secret-guard scan . -min-severity high
```

Only report selected rule IDs:

```sh
open-secret-guard scan . -only-rules github-token,private-key
```

Exclude specific rule IDs from the report and failure checks. This suppresses all findings from those rules, so prefer a narrowly scoped allowlist for individual exceptions. The same option is available to `allowlist-suggest`, `github-action`, and `install-hook`:

```sh
open-secret-guard scan . -exclude-rules assigned-secret
```

Scan hidden files and directories:

```sh
open-secret-guard scan . -include-hidden
```

Exclude demo or fixture paths:

```sh
open-secret-guard scan . -exclude examples,testdata
```

Path patterns are matched relative to scanned paths too, so entries like `examples/*.env` still work when the scan root is supplied as an absolute path.

Exclude generated credential files everywhere by filename pattern:

```sh
open-secret-guard scan . -exclude '*.env,*.pem'
```

Keep shared exclusions in a text file; blank lines and lines beginning with `#` are ignored:

```text
# .open-secret-guard.exclude
examples
*.generated.env
```

```sh
open-secret-guard scan . -exclude-file .open-secret-guard.exclude
```

Increase the maximum file size for generated or minified configuration files. The default is 2 MiB:

```sh
open-secret-guard scan . -max-file-bytes 8388608
```

Limit the number of reported findings. Findings are sorted by path and line before the limit is applied, so the output stays deterministic. Text, Markdown, JSON, and summary output indicate when additional findings were omitted:

```sh
open-secret-guard scan . -max-findings 20
```

Allow a reviewed finding without skipping the whole file:

```sh
open-secret-guard scan . -allowlist .open-secret-guard.allowlist
```

Allowlist entries use this format. The optional expiry date is inclusive and prevents a review exception from being used indefinitely:

```text
rule-id path-glob [line] [expires-on:YYYY-MM-DD] [# reason: explanation]
```

For example:

```text
database-url examples/leaky.env 4
github-token docs/token.md 12 2026-12-31 # reason: documented demo token pending removal
```

Validate an allowlist before using it in CI. The scanner also performs this validation automatically when `-allowlist` is supplied, so misspelled rule IDs, malformed path globs, and duplicate entries do not silently weaken a scan:

```sh
open-secret-guard allowlist-check .open-secret-guard.allowlist
```

Export the allowlist as a Markdown table for a pull request or audit note:

```sh
open-secret-guard allowlist-check .open-secret-guard.allowlist -format markdown
```

Export the same inventory as CSV for spreadsheets and audit tooling:

```sh
open-secret-guard allowlist-check .open-secret-guard.allowlist -format csv > allowlist.csv
```

Fail a CI check before temporary allowlist exceptions expire. The window includes entries expiring today and never prints matched values:

```sh
open-secret-guard allowlist-check .open-secret-guard.allowlist -expires-within 30
```

Return the allowlist entry count and expiring entries as JSON for CI scripts. The command still exits non-zero when the requested expiry window contains entries:

```sh
open-secret-guard allowlist-check .open-secret-guard.allowlist -format json -expires-within 30
```

Set a maximum exception lifetime. Entries expiring after the allowed window fail the check and are included in JSON output:

```sh
open-secret-guard allowlist-check .open-secret-guard.allowlist -max-expiry-days 90
open-secret-guard allowlist-check .open-secret-guard.allowlist -format json -max-expiry-days 90
```

Limit the total number of exceptions in CI (the JSON report still contains the entry count when the limit is exceeded):

```sh
open-secret-guard allowlist-check .open-secret-guard.allowlist -max-entries 20
```

Require every exception to have an expiry date. This is opt-in so existing allowlists remain valid by default; JSON output includes entries missing a date:

```sh
open-secret-guard allowlist-check .open-secret-guard.allowlist -require-expiry
open-secret-guard allowlist-check .open-secret-guard.allowlist -format json -require-expiry
```

Document why each exception is needed. Reasons are optional for backwards compatibility; enable `-require-reason` in CI to reject undocumented exceptions. JSON reports list entries missing a reason, and Markdown/CSV exports include the reason column:

```sh
open-secret-guard allowlist-check .open-secret-guard.allowlist -require-reason
open-secret-guard allowlist-check .open-secret-guard.allowlist -format json -require-reason
```

Require each exception to target one specific line instead of allowing every matching finding in a file. JSON output lists entries without a line number:

```sh
open-secret-guard allowlist-check .open-secret-guard.allowlist -require-line
open-secret-guard allowlist-check .open-secret-guard.allowlist -format json -require-line
```

Require exact file paths instead of glob patterns to keep exceptions narrowly scoped. JSON output lists entries using path glob characters:

```sh
open-secret-guard allowlist-check .open-secret-guard.allowlist -require-exact-path
open-secret-guard allowlist-check .open-secret-guard.allowlist -format json -require-exact-path
```

Generate reviewed allowlist candidates from current findings. This command never changes a file and never prints matched values:

```sh
open-secret-guard allowlist-suggest . -min-severity high > .open-secret-guard.allowlist.candidates
```

Refuse to generate candidates if any files were skipped, so the suggestion list cannot silently represent only a partial scan:

```sh
open-secret-guard allowlist-suggest . -fail-on-skipped
```

For scripts that consume candidate metadata, emit JSON instead. The output contains only the rule ID, path, line, and optional expiry date:

```sh
open-secret-guard allowlist-suggest . -min-severity high -format json
```

For a temporary reviewed exception, append the same inclusive expiry date to every generated candidate. Dates in the past are rejected:

```sh
open-secret-guard allowlist-suggest . -min-severity high -expires-on 2026-12-31 > .open-secret-guard.allowlist.candidates
```

Focus a scan or candidate review on selected providers. Multiple providers are comma-separated:

```sh
open-secret-guard scan . -provider github,gitlab
open-secret-guard allowlist-suggest . -provider github -min-severity high
```

List the built-in rule IDs, providers, severity levels, and descriptions:

```sh
open-secret-guard rules
```

Return the rule metadata as JSON for scripts or CI configuration:

```sh
open-secret-guard rules -format json
```

Print only rule IDs, one per line, for shell scripts:

```sh
open-secret-guard rules -provider github,gitlab -format ids
```

Only list rules at or above a severity level:

```sh
open-secret-guard rules -min-severity high
```

Only list rules for selected providers. Multiple providers are comma-separated:

```sh
open-secret-guard rules -provider github,gitlab
```

List specific rules by ID:

```sh
open-secret-guard rules -only-rules github-token,private-key
```

Search rule IDs, providers, severity levels, and descriptions without case sensitivity. Search can be combined with the other rule filters:

```sh
open-secret-guard rules -search "AWS access key"
open-secret-guard rules -provider github -search token
```

Print the rules as a Markdown table for project documentation:

```sh
open-secret-guard rules -format markdown
```

Export rule metadata as CSV for a spreadsheet or audit inventory:

```sh
open-secret-guard rules -format csv > open-secret-guard-rules.csv
```

Print a CI-friendly scan summary with counts by severity, rule, and provider, without paths or matched values:

```sh
open-secret-guard scan . -format summary
```

Get aggregate counts by severity, provider, and rule as JSON for CI dashboards and scripts. The output contains no file paths or matched values:

```sh
open-secret-guard scan . -format summary-json
```

Create a Markdown findings table for a pull request or issue. It includes paths, rules, providers, and severity levels, but never matched values:

```sh
open-secret-guard scan . -format markdown
```

Export findings as CSV for a spreadsheet or a CI artifact. The export includes metadata only and never matched values:

```sh
open-secret-guard scan . -format csv > open-secret-guard-findings.csv
```

Emit GitHub Actions annotations so findings link to their source locations in workflow logs. High and critical findings are errors, medium findings are warnings, and low findings are notices; matched values are never included:

```sh
open-secret-guard scan . -format github
```

Generate a safe `.env.example` from a local `.env` file:

```sh
open-secret-guard env-example .env -output .env.example
```

Fill generated assignments with a consistent placeholder instead of leaving values blank. Placeholder values may contain only letters, numbers, dots, underscores, and hyphens:

```sh
open-secret-guard env-example .env -output .env.example -placeholder CHANGE_ME
```

Generate a 1Password CLI template from `.env.example`. It contains only `op://` secret references, not source values:

```sh
open-secret-guard 1password-template .env.example -vault 'Open Source' -item 'open-secret-guard' -output .env.1password
op run --env-file=.env.1password -- your-command
```

When migrating a template that already has selected `op://` references, keep those references while generating missing fields for the supplied vault and item:

```sh
open-secret-guard 1password-template .env.example -vault 'Open Source' -item 'open-secret-guard' -preserve-references
```

Generate a local pre-commit hook:

```sh
open-secret-guard install-hook -allowlist .open-secret-guard.allowlist -output .git/hooks/pre-commit
```

Only block commits for high- or critical-severity findings:

```sh
open-secret-guard install-hook -min-severity high -output .git/hooks/pre-commit
```

Configure the pre-commit scan to share exclusions with CI, scan larger files, and fail only on high or critical findings:

```sh
open-secret-guard install-hook -exclude-file .open-secret-guard.exclude -max-file-bytes 8388608 -fail-on-severity high -output .git/hooks/pre-commit
```

Fail the commit if the hook skips any files, such as files above the configured size limit:

```sh
open-secret-guard install-hook -max-file-bytes 8388608 -fail-on-skipped -output .git/hooks/pre-commit
```

Generate a minimal GitHub Actions workflow:

```sh
open-secret-guard github-action -allowlist .open-secret-guard.allowlist -output .github/workflows/secret-guard.yml
```

Set a job timeout so a stalled scan does not occupy a runner indefinitely. The default is unchanged unless configured; accepted values are 1 through 360 minutes:

```sh
open-secret-guard github-action -timeout-minutes 20 -output .github/workflows/secret-guard.yml
```

Avoid wasting runner time on obsolete scans by cancelling an earlier run when a newer run starts for the same branch:

```sh
open-secret-guard github-action -cancel-in-progress -output .github/workflows/secret-guard.yml
```

Generate a workflow that reports every finding but fails only for high or critical severity:

```sh
open-secret-guard github-action -fail-on-severity high -output .github/workflows/secret-guard.yml
```

Make CI fail if any files are skipped because they are too large or cannot be scanned, so a partial scan does not pass silently:

```sh
open-secret-guard github-action -fail-on-skipped -output .github/workflows/secret-guard.yml
```

Pass selected providers through to the workflow scan step when the repository only needs specific credential families:

```sh
open-secret-guard github-action -provider github,gitlab -output .github/workflows/secret-guard.yml
```

Generate a Code Scanning-ready workflow that uploads SARIF results:

```sh
open-secret-guard github-action -allowlist .open-secret-guard.allowlist -sarif-output open-secret-guard.sarif -output .github/workflows/secret-guard.yml
```

Generate a workflow that uploads a JUnit XML report as an artifact, even when findings fail the scan. `-junit-output` and `-sarif-output` are alternatives because a scan has one output format:

```sh
open-secret-guard github-action -junit-output reports/open-secret-guard.xml -output .github/workflows/secret-guard.yml
```

Use the same larger file-size limit in generated CI workflows when repositories contain minified or generated configuration files:

```sh
open-secret-guard github-action -max-file-bytes 8388608 -output .github/workflows/secret-guard.yml
```

Cap the number of findings printed by CI while preserving the scanner's sorted order:

```sh
open-secret-guard github-action -max-findings 20 -output .github/workflows/secret-guard.yml
```

For a monorepo, generate a workflow that runs only when selected directories change and scans only those directories:

```sh
open-secret-guard github-action -trigger-paths 'services/api/**,packages/shared/**' -scan-paths 'services/api,packages/shared' -output .github/workflows/secret-guard.yml
```

Keep generated CI aligned with local scans by excluding demo data or test fixtures:

```sh
open-secret-guard github-action -exclude 'examples,testdata' -output .github/workflows/secret-guard.yml
```

Use a committed exclusion file in generated CI as well:

```sh
open-secret-guard github-action -exclude-file .open-secret-guard.exclude -output .github/workflows/secret-guard.yml
```

Choose the pull request and push branches for repositories that do not use only `main`:

```sh
open-secret-guard github-action -branches 'main,develop,release/**' -output .github/workflows/secret-guard.yml
```

Add a weekly scheduled scan alongside pull request and push checks. GitHub Actions cron uses UTC:

```sh
open-secret-guard github-action -schedule '0 9 * * 1' -output .github/workflows/secret-guard.yml
```

Include a manual **Run workflow** button for an on-demand review from the GitHub Actions page:

```sh
open-secret-guard github-action -manual-trigger -output .github/workflows/secret-guard.yml
```

## Example output

```text
Found 1 likely secret(s):

config/.env:3:1 [medium] assigned-secret
  This assignment looks like it may contain a secret value.
  matched: API_********alue
```

## GitHub Actions

```yaml
name: Secret guard

on:
  pull_request:
  push:
    branches: [main]

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with:
          go-version: "1.22"
      - run: go run ./cmd/open-secret-guard scan . -allowlist .open-secret-guard.allowlist -fail-on-findings
```

Pass `-sarif-output open-secret-guard.sarif` to `github-action` to generate a workflow with the required `security-events: write` permission and an `upload-sarif` step. The upload step uses `if: always()` so GitHub can receive findings even when the scan fails the build.

## Project status

This project is intentionally small and early. The first goal is to provide a clear, auditable baseline for maintainers who want lightweight local checks without sending repository content to a hosted service.

Maintenance docs:

- `ROADMAP.md` tracks near-term work.
- `CHANGELOG.md` tracks user-visible changes until tagged releases begin.
- `CONTRIBUTING.md` explains how to add rules safely with synthetic fixtures.
- `SECURITY.md` explains how to report false negatives, unsafe output behavior, or other security issues privately.

Planned improvements:

- more provider-specific token patterns;
- stronger negative tests for noisy patterns;
- configurable workflow branch filters;
- provider-aware CI presets;
- tagged releases once the CLI surface stabilizes.

## License

MIT
