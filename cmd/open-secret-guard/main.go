package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"flag"
	"fmt"
	"os"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/derekFixBug/open-secret-guard/internal/allowlist"
	"github.com/derekFixBug/open-secret-guard/internal/envexample"
	"github.com/derekFixBug/open-secret-guard/internal/hook"
	"github.com/derekFixBug/open-secret-guard/internal/onepassword"
	"github.com/derekFixBug/open-secret-guard/internal/sarif"
	"github.com/derekFixBug/open-secret-guard/internal/scanner"
	"github.com/derekFixBug/open-secret-guard/internal/workflow"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "open-secret-guard: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		printUsage()
		return nil
	}

	switch args[0] {
	case "allowlist-check":
		return runAllowlistCheck(args[1:])
	case "allowlist-suggest":
		return runAllowlistSuggest(args[1:])
	case "env-example":
		return runEnvExample(args[1:])
	case "github-action":
		return runGitHubAction(args[1:])
	case "install-hook":
		return runInstallHook(args[1:])
	case "1password-template":
		return run1PasswordTemplate(args[1:])
	case "rules":
		return runRules(args[1:])
	case "version", "-version", "--version":
		return runVersion(args[1:])
	case "scan":
		return runScan(args[1:])
	case "help", "-h", "--help":
		printUsage()
		return nil
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func runVersion(args []string) error {
	if len(args) != 0 {
		return errors.New("version does not accept arguments")
	}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		fmt.Println("open-secret-guard version unavailable")
		return nil
	}
	fmt.Println(formatVersion(info))
	return nil
}

func formatVersion(info *debug.BuildInfo) string {
	if info == nil {
		return "open-secret-guard version unavailable"
	}
	version := info.Main.Version
	if version == "" {
		version = "unknown"
	}
	output := "open-secret-guard " + version
	for _, setting := range info.Settings {
		if setting.Key != "vcs.revision" || setting.Value == "" {
			continue
		}
		revision := setting.Value
		if len(revision) > 12 {
			revision = revision[:12]
		}
		output += " (" + revision
		for _, vcsSetting := range info.Settings {
			if vcsSetting.Key == "vcs.modified" && vcsSetting.Value == "true" {
				output += ", modified"
				break
			}
		}
		output += ")"
		break
	}
	return output
}

func runAllowlistCheck(args []string) error {
	flags := flag.NewFlagSet("allowlist-check", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)

	format := flags.String("format", "text", "output format: text, json, markdown, or csv")
	expiresWithin := flags.Int("expires-within", -1, "fail when an allowlist entry expires within this many days")
	maxExpiryDays := flags.Int("max-expiry-days", -1, "fail when an allowlist entry expires later than this many days from today")
	maxEntries := flags.Int("max-entries", -1, "maximum number of allowlist entries; -1 disables the limit")
	requireExpiry := flags.Bool("require-expiry", false, "fail when an allowlist entry has no expiry date")
	requireLine := flags.Bool("require-line", false, "fail when an allowlist entry has no line number")
	requireExactPath := flags.Bool("require-exact-path", false, "fail when an allowlist entry uses path glob characters")
	requireReason := flags.Bool("require-reason", false, "fail when an allowlist entry has no reason")
	normalizedArgs := normalizeAllowlistCheckArgs(args)
	if err := flags.Parse(normalizedArgs); err != nil {
		return err
	}
	if *format != "text" && *format != "json" && *format != "markdown" && *format != "csv" {
		return fmt.Errorf("unsupported format %q", *format)
	}
	if *expiresWithin < -1 {
		return errors.New("expires-within cannot be less than -1")
	}
	if *maxExpiryDays < -1 {
		return errors.New("max-expiry-days cannot be less than -1")
	}
	if *maxEntries < -1 {
		return errors.New("max-entries cannot be less than -1")
	}

	paths := flags.Args()
	if len(paths) != 1 {
		return errors.New("allowlist-check requires exactly one allowlist file")
	}

	entries, err := allowlist.Load(paths[0])
	if err != nil {
		return err
	}
	if err := allowlist.Validate(entries, scanner.Rules()); err != nil {
		return err
	}
	expiring := allowlist.ExpiringWithin(entries, time.Now().UTC(), *expiresWithin)
	tooFar := allowlist.ExpiringAfter(entries, time.Now().UTC(), *maxExpiryDays)
	var missingExpiry []allowlist.Entry
	if *requireExpiry {
		missingExpiry = allowlistEntriesWithoutExpiry(entries)
	}
	var missingLine []allowlist.Entry
	if *requireLine {
		missingLine = allowlistEntriesWithoutLine(entries)
	}
	var broadPaths []allowlist.Entry
	if *requireExactPath {
		broadPaths = allowlistEntriesWithBroadPath(entries)
	}
	var missingReason []allowlist.Entry
	if *requireReason {
		missingReason = allowlistEntriesWithoutReason(entries)
	}
	switch *format {
	case "text":
		if *maxEntries < 0 || len(entries) <= *maxEntries {
			fmt.Printf("Allowlist is valid: %d entr%s.\n", len(entries), pluralSuffix(len(entries)))
		}
	case "json":
		output, err := allowlistCheckReportJSON(entries, expiring, tooFar, missingExpiry, missingLine, broadPaths, missingReason)
		if err != nil {
			return err
		}
		fmt.Print(output)
	case "markdown":
		fmt.Print(allowlistMarkdown(entries))
	case "csv":
		output, err := allowlistCSV(entries)
		if err != nil {
			return err
		}
		fmt.Print(output)
	}
	if *maxEntries >= 0 && len(entries) > *maxEntries {
		return fmt.Errorf("allowlist has %d entries; maximum is %d", len(entries), *maxEntries)
	}
	if len(expiring) > 0 {
		return fmt.Errorf("%d allowlist entr%s expire within %d day(s): %s", len(expiring), pluralSuffix(len(expiring)), *expiresWithin, formatExpiringAllowlistEntries(expiring))
	}
	if len(tooFar) > 0 {
		return fmt.Errorf("%d allowlist entr%s expire later than %d day(s): %s", len(tooFar), pluralSuffix(len(tooFar)), *maxExpiryDays, formatExpiringAllowlistEntries(tooFar))
	}
	if len(missingExpiry) > 0 {
		return fmt.Errorf("expiry date is required for %d allowlist entr%s", len(missingExpiry), pluralSuffix(len(missingExpiry)))
	}
	if len(missingLine) > 0 {
		return fmt.Errorf("line number is required for %d allowlist entr%s", len(missingLine), pluralSuffix(len(missingLine)))
	}
	if len(broadPaths) > 0 {
		return fmt.Errorf("exact paths are required for %d allowlist entr%s", len(broadPaths), pluralSuffix(len(broadPaths)))
	}
	if len(missingReason) > 0 {
		return fmt.Errorf("reason is required for %d allowlist entr%s", len(missingReason), pluralSuffix(len(missingReason)))
	}

	return nil
}

type allowlistCheckReport struct {
	Entries       int                      `json:"entries"`
	Expiring      []allowlist.Entry        `json:"expiring"`
	ExpiresLater  []allowlist.Entry        `json:"expires_later_than,omitempty"`
	MissingExpiry []allowlistCheckIssueRow `json:"missing_expiry,omitempty"`
	MissingLine   []allowlistCheckIssueRow `json:"missing_line,omitempty"`
	BroadPaths    []allowlistCheckIssueRow `json:"broad_paths,omitempty"`
	MissingReason []allowlistCheckIssueRow `json:"missing_reason,omitempty"`
}

type allowlistCheckIssueRow struct {
	RuleID      string `json:"ruleId"`
	PathPattern string `json:"pathPattern"`
	Line        int    `json:"line,omitempty"`
}

func allowlistCheckReportJSON(entries []allowlist.Entry, expiring, expiresLater, missingExpiry, missingLine, broadPaths, missingReason []allowlist.Entry) (string, error) {
	if expiring == nil {
		expiring = []allowlist.Entry{}
	}
	missingExpiryRows := allowlistCheckRows(missingExpiry)
	missingLineRows := allowlistCheckRows(missingLine)
	output, err := json.MarshalIndent(allowlistCheckReport{
		Entries:       len(entries),
		Expiring:      expiring,
		ExpiresLater:  expiresLater,
		MissingExpiry: missingExpiryRows,
		MissingLine:   missingLineRows,
		BroadPaths:    allowlistCheckRows(broadPaths),
		MissingReason: allowlistCheckRows(missingReason),
	}, "", "  ")
	if err != nil {
		return "", err
	}
	return string(output) + "\n", nil
}

func allowlistEntriesWithBroadPath(entries []allowlist.Entry) []allowlist.Entry {
	var broad []allowlist.Entry
	for _, entry := range entries {
		if strings.ContainsAny(entry.PathPattern, "*?[") {
			broad = append(broad, entry)
		}
	}
	return broad
}

func allowlistCheckRows(entries []allowlist.Entry) []allowlistCheckIssueRow {
	rows := make([]allowlistCheckIssueRow, 0, len(entries))
	for _, entry := range entries {
		rows = append(rows, allowlistCheckIssueRow{
			RuleID:      entry.RuleID,
			PathPattern: entry.PathPattern,
			Line:        entry.Line,
		})
	}
	return rows
}

func allowlistMarkdown(entries []allowlist.Entry) string {
	var builder strings.Builder
	builder.WriteString("| Rule | Path | Line | Expires | Reason |\n| --- | --- | ---: | --- | --- |\n")
	for _, entry := range entries {
		line := "-"
		if entry.Line > 0 {
			line = strconv.Itoa(entry.Line)
		}
		expires := "-"
		if !entry.ExpiresAt.IsZero() {
			expires = entry.ExpiresAt.Format(time.DateOnly)
		}
		path := strings.ReplaceAll(entry.PathPattern, "|", "\\|")
		reason := strings.ReplaceAll(entry.Reason, "|", "\\|")
		builder.WriteString(fmt.Sprintf("| %s | %s | %s | %s | %s |\n", entry.RuleID, path, line, expires, reason))
	}
	return builder.String()
}

func allowlistCSV(entries []allowlist.Entry) (string, error) {
	var output strings.Builder
	writer := csv.NewWriter(&output)
	if err := writer.Write([]string{"rule_id", "path_pattern", "line", "expires_at", "reason"}); err != nil {
		return "", err
	}
	for _, entry := range entries {
		line := ""
		if entry.Line > 0 {
			line = strconv.Itoa(entry.Line)
		}
		expires := ""
		if !entry.ExpiresAt.IsZero() {
			expires = entry.ExpiresAt.Format(time.DateOnly)
		}
		if err := writer.Write([]string{entry.RuleID, entry.PathPattern, line, expires, entry.Reason}); err != nil {
			return "", err
		}
	}
	writer.Flush()
	if err := writer.Error(); err != nil {
		return "", err
	}
	return output.String(), nil
}

func allowlistEntriesWithoutReason(entries []allowlist.Entry) []allowlist.Entry {
	var missing []allowlist.Entry
	for _, entry := range entries {
		if strings.TrimSpace(entry.Reason) == "" {
			missing = append(missing, entry)
		}
	}
	return missing
}

func allowlistEntriesWithoutExpiry(entries []allowlist.Entry) []allowlist.Entry {
	var missing []allowlist.Entry
	for _, entry := range entries {
		if entry.ExpiresAt.IsZero() {
			missing = append(missing, entry)
		}
	}
	return missing
}

func allowlistEntriesWithoutLine(entries []allowlist.Entry) []allowlist.Entry {
	var missing []allowlist.Entry
	for _, entry := range entries {
		if entry.Line == 0 {
			missing = append(missing, entry)
		}
	}
	return missing
}

func runAllowlistSuggest(args []string) error {
	flags := flag.NewFlagSet("allowlist-suggest", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)

	includeHidden := flags.Bool("include-hidden", false, "scan hidden files and directories")
	failOnSkipped := flags.Bool("fail-on-skipped", false, "refuse to generate suggestions when files are skipped")
	exclude := flags.String("exclude", "", "comma-separated file or directory patterns to skip")
	excludeFile := flags.String("exclude-file", "", "path to newline-separated file or directory patterns to skip")
	minSeverity := flags.String("min-severity", "", "minimum severity to include: low, medium, high, or critical")
	onlyRules := flags.String("only-rules", "", "comma-separated rule IDs to include")
	excludeRules := flags.String("exclude-rules", "", "comma-separated rule IDs to exclude")
	provider := flags.String("provider", "", "comma-separated providers to include")
	maxFileBytes := flags.Int("max-file-bytes", 0, "maximum scanned file size in bytes; 0 uses the default")
	maxFindings := flags.Int("max-findings", 0, "maximum number of findings to include; 0 includes all")
	expiresOn := flags.String("expires-on", "", "optional YYYY-MM-DD expiry appended to every suggested entry")
	format := flags.String("format", "text", "output format: text or json")

	normalizedArgs := normalizeScanArgs(args)
	if err := flags.Parse(normalizedArgs); err != nil {
		return err
	}
	if *maxFindings < 0 {
		return errors.New("max-findings cannot be negative")
	}
	if *format != "text" && *format != "json" {
		return fmt.Errorf("unsupported format %q", *format)
	}
	expiry, err := parseCandidateExpiry(*expiresOn, time.Now().UTC())
	if err != nil {
		return err
	}
	excludePatterns, err := loadExcludePatterns(*excludeFile)
	if err != nil {
		return err
	}

	paths := flags.Args()
	if len(paths) == 0 {
		paths = []string{"."}
	}

	report, err := scanner.Scan(scanner.Options{
		Paths:         paths,
		IncludeHidden: *includeHidden,
		Exclude:       append(splitCSV(*exclude), excludePatterns...),
		MaxFileBytes:  *maxFileBytes,
	})
	if err != nil {
		return err
	}
	if *failOnSkipped && report.SkippedFiles > 0 {
		return fmt.Errorf("%d file(s) skipped; refusing to generate allowlist suggestions", report.SkippedFiles)
	}
	report, err = filterReportByRules(report, *onlyRules)
	if err != nil {
		return err
	}
	report, err = filterReportExcludingRules(report, *excludeRules)
	if err != nil {
		return err
	}
	report, err = filterReportByProvider(report, *provider)
	if err != nil {
		return err
	}
	report, err = filterReportBySeverity(report, *minSeverity)
	if err != nil {
		return err
	}
	report, err = limitReportFindings(report, *maxFindings)
	if err != nil {
		return err
	}
	warnIfFindingsTruncated(report)

	if *format == "json" {
		output, err := allowlistSuggestionJSON(report, expiry)
		if err != nil {
			return err
		}
		fmt.Print(output)
	} else {
		fmt.Print(allowlistSuggestionText(report, expiry))
	}
	return nil
}

func runRules(args []string) error {
	flags := flag.NewFlagSet("rules", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)

	format := flags.String("format", "text", "output format: text, json, markdown, csv, or ids")
	minSeverity := flags.String("min-severity", "", "minimum severity to list: low, medium, high, or critical")
	provider := flags.String("provider", "", "comma-separated providers to list")
	onlyRules := flags.String("only-rules", "", "comma-separated rule IDs to list")
	search := flags.String("search", "", "case-insensitive search across rule IDs, providers, severity, and descriptions")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("rules does not accept positional arguments")
	}

	rules := scanner.Rules()
	var err error
	rules, err = filterRuleMetadata(rules, *onlyRules)
	if err != nil {
		return err
	}
	rules, err = filterRulesBySeverity(rules, *minSeverity)
	if err != nil {
		return err
	}
	rules, err = filterRulesByProvider(rules, *provider)
	if err != nil {
		return err
	}
	rules = searchRuleMetadata(rules, *search)
	switch *format {
	case "ids":
		_, err := fmt.Print(ruleIDsText(rules))
		return err
	case "text":
		for _, rule := range rules {
			fmt.Printf("%s\t%s\t%s\t%s\n", rule.ID, rule.Provider, rule.Severity, rule.Message)
		}
	case "json":
		encoder := json.NewEncoder(os.Stdout)
		encoder.SetIndent("", "  ")
		return encoder.Encode(rules)
	case "markdown":
		printMarkdownRules(rules)
	case "csv":
		if err := printCSVRules(rules); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unsupported format %q", *format)
	}
	return nil
}

func ruleIDsText(rules []scanner.RuleMetadata) string {
	var output strings.Builder
	for _, rule := range rules {
		output.WriteString(rule.ID)
		output.WriteByte('\n')
	}
	return output.String()
}

func runGitHubAction(args []string) error {
	flags := flag.NewFlagSet("github-action", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)

	outputPath := flags.String("output", "", "path to write the generated workflow")
	allowlistPath := flags.String("allowlist", "", "allowlist path used by the scan step")
	minSeverity := flags.String("min-severity", "", "minimum severity used by the scan step")
	failOnSeverity := flags.String("fail-on-severity", "", "minimum severity that fails the generated scan: low, medium, high, or critical")
	failOnRules := flags.String("fail-on-rules", "", "comma-separated rule IDs that fail the generated scan")
	onlyRules := flags.String("only-rules", "", "comma-separated rule IDs used by the scan step")
	excludeRules := flags.String("exclude-rules", "", "comma-separated rule IDs excluded by the scan step")
	provider := flags.String("provider", "", "comma-separated providers used by the scan step")
	goVersion := flags.String("go-version", "1.22", "Go version used by the workflow")
	sarifOutput := flags.String("sarif-output", "", "path for optional SARIF output uploaded to GitHub code scanning")
	junitOutput := flags.String("junit-output", "", "path for optional JUnit XML output uploaded as a workflow artifact")
	scanPaths := flags.String("scan-paths", "", "comma-separated paths scanned by the generated workflow")
	exclude := flags.String("exclude", "", "comma-separated paths excluded by the generated scan")
	excludeFile := flags.String("exclude-file", "", "path to the exclusion patterns file used by the generated scan")
	triggerPaths := flags.String("trigger-paths", "", "comma-separated paths that trigger the generated workflow")
	branches := flags.String("branches", "", "comma-separated branches that trigger the generated workflow; defaults to main")
	schedule := flags.String("schedule", "", "optional GitHub Actions cron schedule for recurring scans")
	manualTrigger := flags.Bool("manual-trigger", false, "include a GitHub Actions workflow_dispatch trigger")
	cancelInProgress := flags.Bool("cancel-in-progress", false, "cancel an older scan when a newer run starts for the same branch")
	failOnSkipped := flags.Bool("fail-on-skipped", false, "fail the generated scan when files are skipped")
	maxFileBytes := flags.Int("max-file-bytes", 0, "maximum file size used by the generated scan; 0 uses the default")
	maxFindings := flags.Int("max-findings", 0, "maximum findings reported by the generated scan; 0 reports all")
	timeoutMinutes := flags.Int("timeout-minutes", 0, "GitHub Actions job timeout in minutes; 0 uses the GitHub default")
	if err := flags.Parse(args); err != nil {
		return err
	}

	if flags.NArg() != 0 {
		return errors.New("github-action does not accept positional arguments")
	}
	if *maxFileBytes < 0 {
		return errors.New("max-file-bytes cannot be negative")
	}
	if *maxFindings < 0 {
		return errors.New("max-findings cannot be negative")
	}
	if *timeoutMinutes < 0 || *timeoutMinutes > 360 {
		return errors.New("timeout-minutes must be between 0 and 360")
	}
	if _, err := selectedRuleIDs(*excludeRules); err != nil {
		return err
	}
	if _, err := selectedRuleIDs(*failOnRules); err != nil {
		return err
	}
	if *failOnSeverity != "" {
		if _, ok := severityRank(*failOnSeverity); !ok {
			return fmt.Errorf("unsupported failure severity %q", *failOnSeverity)
		}
	}
	if strings.TrimSpace(*sarifOutput) != "" && strings.TrimSpace(*junitOutput) != "" {
		return errors.New("github-action accepts only one of -sarif-output or -junit-output")
	}

	content := workflow.GitHubActions(workflow.GitHubActionsOptions{
		AllowlistPath:    *allowlistPath,
		MinSeverity:      *minSeverity,
		FailOnSeverity:   *failOnSeverity,
		FailOnRules:      *failOnRules,
		OnlyRules:        *onlyRules,
		ExcludeRules:     *excludeRules,
		Provider:         *provider,
		GoVersion:        *goVersion,
		SARIFOutput:      *sarifOutput,
		JUnitOutput:      *junitOutput,
		ScanPaths:        *scanPaths,
		Exclude:          *exclude,
		ExcludeFile:      *excludeFile,
		TriggerPaths:     *triggerPaths,
		Branches:         *branches,
		Schedule:         *schedule,
		ManualTrigger:    *manualTrigger,
		CancelInProgress: *cancelInProgress,
		FailOnSkipped:    *failOnSkipped,
		MaxFileBytes:     *maxFileBytes,
		MaxFindings:      *maxFindings,
		TimeoutMinutes:   *timeoutMinutes,
	})
	if *outputPath == "" {
		fmt.Print(content)
		return nil
	}

	return os.WriteFile(*outputPath, []byte(content), 0o644)
}

func runInstallHook(args []string) error {
	flags := flag.NewFlagSet("install-hook", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)

	outputPath := flags.String("output", "", "path to write the generated pre-commit hook")
	command := flags.String("command", "open-secret-guard", "command used inside the generated hook")
	allowlistPath := flags.String("allowlist", "", "allowlist path used inside the generated hook")
	exclude := flags.String("exclude", "", "comma-separated file or directory patterns excluded by the hook scan")
	excludeFile := flags.String("exclude-file", "", "path to newline-separated exclusion patterns used by the hook scan")
	excludeRules := flags.String("exclude-rules", "", "comma-separated rule IDs excluded by the hook scan")
	minSeverity := flags.String("min-severity", "", "minimum severity used inside the generated hook")
	failOnSeverity := flags.String("fail-on-severity", "", "minimum severity that fails the hook scan: low, medium, high, or critical")
	failOnRules := flags.String("fail-on-rules", "", "comma-separated rule IDs that fail the hook scan")
	failOnSkipped := flags.Bool("fail-on-skipped", false, "fail the hook scan when files are skipped")
	maxFileBytes := flags.Int("max-file-bytes", 0, "maximum file size scanned by the hook; 0 uses the default")

	normalizedArgs := normalizeInstallHookArgs(args)
	if err := flags.Parse(normalizedArgs); err != nil {
		return err
	}

	if flags.NArg() != 0 {
		return errors.New("install-hook does not accept positional arguments")
	}
	if *maxFileBytes < 0 {
		return errors.New("max-file-bytes cannot be negative")
	}
	if _, err := selectedRuleIDs(*excludeRules); err != nil {
		return err
	}
	if _, err := selectedRuleIDs(*failOnRules); err != nil {
		return err
	}
	if *minSeverity != "" {
		if _, ok := severityRank(*minSeverity); !ok {
			return fmt.Errorf("unsupported minimum severity %q", *minSeverity)
		}
	}
	if *failOnSeverity != "" {
		if _, ok := severityRank(*failOnSeverity); !ok {
			return fmt.Errorf("unsupported failure severity %q", *failOnSeverity)
		}
	}

	content := hook.PreCommit(hook.Options{
		Command:        *command,
		AllowlistPath:  *allowlistPath,
		Exclude:        *exclude,
		ExcludeFile:    *excludeFile,
		ExcludeRules:   *excludeRules,
		MinSeverity:    *minSeverity,
		FailOnSeverity: *failOnSeverity,
		FailOnRules:    *failOnRules,
		FailOnSkipped:  *failOnSkipped,
		MaxFileBytes:   *maxFileBytes,
	})
	if *outputPath == "" {
		fmt.Print(content)
		return nil
	}

	return os.WriteFile(*outputPath, []byte(content), 0o755)
}

func runEnvExample(args []string) error {
	flags := flag.NewFlagSet("env-example", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)

	outputPath := flags.String("output", "", "path to write the generated .env.example")
	placeholder := flags.String("placeholder", "", "safe placeholder value for every generated assignment")
	normalizedArgs := normalizeEnvExampleArgs(args)
	if err := flags.Parse(normalizedArgs); err != nil {
		return err
	}
	if *placeholder != "" && !validEnvPlaceholder(*placeholder) {
		return errors.New("placeholder must contain only letters, digits, dot, underscore, or hyphen")
	}

	paths := flags.Args()
	if len(paths) != 1 {
		return errors.New("env-example requires exactly one input file")
	}

	inputPath := paths[0]
	if *outputPath == inputPath {
		return errors.New("output path must be different from input path")
	}

	content, err := os.ReadFile(inputPath)
	if err != nil {
		return err
	}

	generated := envexample.GenerateWithPlaceholder(string(content), *placeholder)
	if *outputPath == "" {
		fmt.Print(generated)
		return nil
	}

	return os.WriteFile(*outputPath, []byte(generated), 0o644)
}

func run1PasswordTemplate(args []string) error {
	flags := flag.NewFlagSet("1password-template", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)

	vault := flags.String("vault", "", "1Password vault name used by generated references")
	item := flags.String("item", "", "1Password item name used by generated references")
	outputPath := flags.String("output", "", "path to write the generated 1Password environment template")
	preserveReferences := flags.Bool("preserve-references", false, "keep existing op:// references instead of replacing them")
	normalizedArgs := normalize1PasswordTemplateArgs(args)
	if err := flags.Parse(normalizedArgs); err != nil {
		return err
	}
	if strings.TrimSpace(*vault) == "" {
		return errors.New("1password-template requires -vault")
	}
	if strings.TrimSpace(*item) == "" {
		return errors.New("1password-template requires -item")
	}

	paths := flags.Args()
	if len(paths) != 1 {
		return errors.New("1password-template requires exactly one environment template file")
	}
	if *outputPath == paths[0] {
		return errors.New("output path must be different from input path")
	}

	content, err := os.ReadFile(paths[0])
	if err != nil {
		return err
	}

	generated := onepassword.GenerateWithOptions(string(content), strings.TrimSpace(*vault), strings.TrimSpace(*item), onepassword.Options{
		PreserveExistingReferences: *preserveReferences,
	})
	if *outputPath == "" {
		fmt.Print(generated)
		return nil
	}
	return os.WriteFile(*outputPath, []byte(generated), 0o644)
}

func runScan(args []string) error {
	flags := flag.NewFlagSet("scan", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)

	format := flags.String("format", "text", "output format: text, json, sarif, summary, summary-json, markdown, csv, github, junit, or gitlab")
	failOnFindings := flags.Bool("fail-on-findings", false, "exit with a non-zero status when findings are detected")
	failOnSkipped := flags.Bool("fail-on-skipped", false, "exit with a non-zero status when files are skipped")
	failOnSeverity := flags.String("fail-on-severity", "", "minimum severity that exits non-zero: low, medium, high, or critical")
	failOnRules := flags.String("fail-on-rules", "", "comma-separated rule IDs that exit non-zero")
	includeHidden := flags.Bool("include-hidden", false, "scan hidden files and directories")
	exclude := flags.String("exclude", "", "comma-separated file or directory patterns to skip")
	excludeFile := flags.String("exclude-file", "", "path to newline-separated file or directory patterns to skip")
	allowlistPath := flags.String("allowlist", "", "path to an allowlist file")
	minSeverity := flags.String("min-severity", "", "minimum severity to report: low, medium, high, or critical")
	onlyRules := flags.String("only-rules", "", "comma-separated rule IDs to include in the report")
	excludeRules := flags.String("exclude-rules", "", "comma-separated rule IDs to exclude from the report")
	provider := flags.String("provider", "", "comma-separated providers to include in the report")
	maxFileBytes := flags.Int("max-file-bytes", 0, "maximum scanned file size in bytes; 0 uses the default")
	maxFindings := flags.Int("max-findings", 0, "maximum number of findings to report; 0 reports all")

	normalizedArgs := normalizeScanArgs(args)
	if err := flags.Parse(normalizedArgs); err != nil {
		return err
	}
	if *maxFindings < 0 {
		return errors.New("max-findings cannot be negative")
	}
	if *failOnSeverity != "" {
		if _, ok := severityRank(*failOnSeverity); !ok {
			return fmt.Errorf("unsupported failure severity %q", *failOnSeverity)
		}
	}
	failureRules, err := selectedRuleIDs(*failOnRules)
	if err != nil {
		return err
	}
	excludePatterns, err := loadExcludePatterns(*excludeFile)
	if err != nil {
		return err
	}

	paths := flags.Args()
	if len(paths) == 0 {
		paths = []string{"."}
	}

	allowlistMatcher, err := loadAllowlist(*allowlistPath)
	if err != nil {
		return err
	}

	report, err := scanner.Scan(scanner.Options{
		Paths:         paths,
		IncludeHidden: *includeHidden,
		Exclude:       append(splitCSV(*exclude), excludePatterns...),
		Allowlist:     allowlistMatcher,
		MaxFileBytes:  *maxFileBytes,
	})
	if err != nil {
		return err
	}
	report, err = filterReportByRules(report, *onlyRules)
	if err != nil {
		return err
	}
	report, err = filterReportExcludingRules(report, *excludeRules)
	if err != nil {
		return err
	}
	report, err = filterReportByProvider(report, *provider)
	if err != nil {
		return err
	}
	report, err = filterReportBySeverity(report, *minSeverity)
	if err != nil {
		return err
	}
	failureReport := report
	report, err = limitReportFindings(report, *maxFindings)
	if err != nil {
		return err
	}
	warnIfFindingsTruncated(report)

	switch *format {
	case "text":
		printTextReport(report)
	case "json":
		encoder := json.NewEncoder(os.Stdout)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(report); err != nil {
			return err
		}
	case "sarif":
		encoder := json.NewEncoder(os.Stdout)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(sarif.FromReport(report)); err != nil {
			return err
		}
	case "summary":
		printSummaryReport(report)
	case "summary-json":
		output, err := summaryJSON(report)
		if err != nil {
			return err
		}
		fmt.Print(output)
	case "markdown":
		printMarkdownReport(report)
	case "csv":
		if err := printCSVReport(report); err != nil {
			return err
		}
	case "github":
		printGitHubReport(report)
	case "junit":
		if err := printJUnitReport(report); err != nil {
			return err
		}
	case "gitlab":
		if err := printGitLabReport(report); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unsupported format %q", *format)
	}

	if *failOnFindings && len(report.Findings) > 0 {
		return errors.New("findings detected")
	}
	if *failOnSeverity != "" && hasFindingsAtOrAbove(failureReport, *failOnSeverity) {
		return fmt.Errorf("findings at or above %s severity detected", *failOnSeverity)
	}
	for _, finding := range failureReport.Findings {
		if failureRules[finding.RuleID] {
			return fmt.Errorf("finding for rule %s detected", finding.RuleID)
		}
	}
	if *failOnSkipped && report.SkippedFiles > 0 {
		return fmt.Errorf("%d file(s) skipped", report.SkippedFiles)
	}

	return nil
}

func normalizeScanArgs(args []string) []string {
	var flagArgs []string
	var pathArgs []string

	for index := 0; index < len(args); index++ {
		arg := args[index]
		switch arg {
		case "-format":
			flagArgs = append(flagArgs, arg)
			if index+1 < len(args) {
				index++
				flagArgs = append(flagArgs, args[index])
			}
		case "-fail-on-findings", "-fail-on-skipped", "-include-hidden":
			flagArgs = append(flagArgs, arg)
		case "-exclude", "-exclude-file":
			flagArgs = append(flagArgs, arg)
			if index+1 < len(args) {
				index++
				flagArgs = append(flagArgs, args[index])
			}
		case "-allowlist", "-min-severity", "-fail-on-severity", "-fail-on-rules", "-only-rules", "-exclude-rules", "-provider", "-max-file-bytes", "-max-findings", "-expires-on":
			flagArgs = append(flagArgs, arg)
			if index+1 < len(args) {
				index++
				flagArgs = append(flagArgs, args[index])
			}
		default:
			pathArgs = append(pathArgs, arg)
		}
	}

	return append(flagArgs, pathArgs...)
}

func normalizeAllowlistCheckArgs(args []string) []string {
	var flagArgs []string
	var pathArgs []string

	for index := 0; index < len(args); index++ {
		arg := args[index]
		switch arg {
		case "-require-expiry", "-require-line", "-require-exact-path", "-require-reason":
			flagArgs = append(flagArgs, arg)
		case "-format", "-expires-within", "-max-expiry-days", "-max-entries":
			flagArgs = append(flagArgs, arg)
			if index+1 < len(args) {
				index++
				flagArgs = append(flagArgs, args[index])
			}
		default:
			pathArgs = append(pathArgs, arg)
		}
	}

	return append(flagArgs, pathArgs...)
}

func normalizeEnvExampleArgs(args []string) []string {
	var flagArgs []string
	var pathArgs []string

	for index := 0; index < len(args); index++ {
		arg := args[index]
		switch arg {
		case "-output", "-placeholder":
			flagArgs = append(flagArgs, arg)
			if index+1 < len(args) {
				index++
				flagArgs = append(flagArgs, args[index])
			}
		default:
			pathArgs = append(pathArgs, arg)
		}
	}

	return append(flagArgs, pathArgs...)
}

func validEnvPlaceholder(value string) bool {
	for _, char := range value {
		if (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') || (char >= '0' && char <= '9') || char == '.' || char == '_' || char == '-' {
			continue
		}
		return false
	}
	return value != ""
}

func normalize1PasswordTemplateArgs(args []string) []string {
	var flagArgs []string
	var pathArgs []string

	for index := 0; index < len(args); index++ {
		arg := args[index]
		switch arg {
		case "-vault", "-item", "-output":
			flagArgs = append(flagArgs, arg)
			if index+1 < len(args) {
				index++
				flagArgs = append(flagArgs, args[index])
			}
		case "-preserve-references":
			flagArgs = append(flagArgs, arg)
		default:
			pathArgs = append(pathArgs, arg)
		}
	}

	return append(flagArgs, pathArgs...)
}

func normalizeInstallHookArgs(args []string) []string {
	var flagArgs []string
	var pathArgs []string

	for index := 0; index < len(args); index++ {
		arg := args[index]
		switch arg {
		case "-output", "-command", "-allowlist", "-exclude", "-exclude-file", "-exclude-rules", "-min-severity", "-fail-on-severity", "-fail-on-rules", "-max-file-bytes":
			flagArgs = append(flagArgs, arg)
			if index+1 < len(args) {
				index++
				flagArgs = append(flagArgs, args[index])
			}
		case "-fail-on-skipped":
			flagArgs = append(flagArgs, arg)
		default:
			pathArgs = append(pathArgs, arg)
		}
	}

	return append(flagArgs, pathArgs...)
}

type allowlistMatcher struct {
	entries []allowlist.Entry
}

func loadAllowlist(path string) (scanner.Allowlist, error) {
	if path == "" {
		return nil, nil
	}

	entries, err := allowlist.Load(path)
	if err != nil {
		return nil, err
	}
	if err := allowlist.Validate(entries, scanner.Rules()); err != nil {
		return nil, err
	}
	return &allowlistMatcher{entries: entries}, nil
}

func (matcher *allowlistMatcher) IsAllowed(finding scanner.Finding) bool {
	return allowlist.IsAllowed(finding, matcher.entries)
}

func splitCSV(value string) []string {
	var values []string
	for _, item := range strings.Split(value, ",") {
		item = strings.TrimSpace(item)
		if item != "" {
			values = append(values, item)
		}
	}
	return values
}

func loadExcludePatterns(path string) ([]string, error) {
	if path == "" {
		return nil, nil
	}

	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	var patterns []string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		pattern := strings.TrimSpace(scanner.Text())
		if pattern == "" || strings.HasPrefix(pattern, "#") {
			continue
		}
		patterns = append(patterns, pattern)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return patterns, nil
}

func filterReportBySeverity(report scanner.Report, minSeverity string) (scanner.Report, error) {
	if minSeverity == "" {
		return report, nil
	}

	minRank, ok := severityRank(minSeverity)
	if !ok {
		return report, fmt.Errorf("unsupported minimum severity %q", minSeverity)
	}

	filtered := report.Findings[:0]
	for _, finding := range report.Findings {
		rank, ok := severityRank(finding.Severity)
		if ok && rank >= minRank {
			filtered = append(filtered, finding)
		}
	}
	report.Findings = filtered
	return report, nil
}

func hasFindingsAtOrAbove(report scanner.Report, minSeverity string) bool {
	minimumRank, ok := severityRank(minSeverity)
	if !ok {
		return false
	}
	for _, finding := range report.Findings {
		rank, ok := severityRank(finding.Severity)
		if ok && rank >= minimumRank {
			return true
		}
	}
	return false
}

func filterReportByRules(report scanner.Report, onlyRules string) (scanner.Report, error) {
	allowedRules, err := selectedRuleIDs(onlyRules)
	if err != nil {
		return report, err
	}
	if len(allowedRules) == 0 {
		return report, nil
	}
	filtered := report.Findings[:0]
	for _, finding := range report.Findings {
		if allowedRules[finding.RuleID] {
			filtered = append(filtered, finding)
		}
	}
	report.Findings = filtered
	return report, nil
}

func filterReportExcludingRules(report scanner.Report, excludeRules string) (scanner.Report, error) {
	excluded, err := selectedRuleIDs(excludeRules)
	if err != nil || len(excluded) == 0 {
		return report, err
	}
	filtered := report.Findings[:0]
	for _, finding := range report.Findings {
		if !excluded[finding.RuleID] {
			filtered = append(filtered, finding)
		}
	}
	report.Findings = filtered
	return report, nil
}

func selectedRuleIDs(onlyRules string) (map[string]bool, error) {
	ruleIDs := splitCSV(onlyRules)
	if len(ruleIDs) == 0 {
		return nil, nil
	}

	knownRules := make(map[string]bool, len(scanner.Rules()))
	for _, rule := range scanner.Rules() {
		knownRules[rule.ID] = true
	}

	allowedRules := make(map[string]bool, len(ruleIDs))
	for _, ruleID := range ruleIDs {
		if !knownRules[ruleID] {
			return nil, fmt.Errorf("unknown rule ID %q", ruleID)
		}
		allowedRules[ruleID] = true
	}

	return allowedRules, nil
}

func filterRuleMetadata(rules []scanner.RuleMetadata, onlyRules string) ([]scanner.RuleMetadata, error) {
	selected, err := selectedRuleIDs(onlyRules)
	if err != nil || len(selected) == 0 {
		return rules, err
	}
	filtered := rules[:0]
	for _, rule := range rules {
		if selected[rule.ID] {
			filtered = append(filtered, rule)
		}
	}
	return filtered, nil
}

func filterRulesBySeverity(rules []scanner.RuleMetadata, minSeverity string) ([]scanner.RuleMetadata, error) {
	if minSeverity == "" {
		return rules, nil
	}

	minRank, ok := severityRank(minSeverity)
	if !ok {
		return rules, fmt.Errorf("unsupported minimum severity %q", minSeverity)
	}

	filtered := rules[:0]
	for _, rule := range rules {
		rank, ok := severityRank(rule.Severity)
		if ok && rank >= minRank {
			filtered = append(filtered, rule)
		}
	}
	return filtered, nil
}

func filterRulesByProvider(rules []scanner.RuleMetadata, providerFilter string) ([]scanner.RuleMetadata, error) {
	selectedProviders, err := selectedProviders(providerFilter)
	if err != nil {
		return rules, err
	}
	if len(selectedProviders) == 0 {
		return rules, nil
	}

	filtered := rules[:0]
	for _, rule := range rules {
		if selectedProviders[strings.ToLower(rule.Provider)] {
			filtered = append(filtered, rule)
		}
	}
	return filtered, nil
}

func searchRuleMetadata(rules []scanner.RuleMetadata, query string) []scanner.RuleMetadata {
	query = strings.ToLower(strings.TrimSpace(query))
	if query == "" {
		return rules
	}

	filtered := rules[:0]
	for _, rule := range rules {
		fields := []string{rule.ID, rule.Provider, rule.Severity, rule.Message}
		for _, field := range fields {
			if strings.Contains(strings.ToLower(field), query) {
				filtered = append(filtered, rule)
				break
			}
		}
	}
	return filtered
}

func limitReportFindings(report scanner.Report, maxFindings int) (scanner.Report, error) {
	if maxFindings < 0 {
		return report, errors.New("max-findings cannot be negative")
	}
	if maxFindings == 0 || len(report.Findings) <= maxFindings {
		return report, nil
	}
	report.TotalFindings = len(report.Findings)
	report.FindingsTruncated = true
	report.Findings = report.Findings[:maxFindings]
	return report, nil
}

func warnIfFindingsTruncated(report scanner.Report) {
	if report.FindingsTruncated {
		fmt.Fprintf(os.Stderr, "open-secret-guard: showing %d of %d findings due to -max-findings\n", len(report.Findings), report.TotalFindings)
	}
}

func filterReportByProvider(report scanner.Report, providerFilter string) (scanner.Report, error) {
	selectedProviders, err := selectedProviders(providerFilter)
	if err != nil {
		return report, err
	}
	if len(selectedProviders) == 0 {
		return report, nil
	}

	ruleProviders := make(map[string]string, len(scanner.Rules()))
	for _, rule := range scanner.Rules() {
		ruleProviders[rule.ID] = strings.ToLower(rule.Provider)
	}

	filtered := report.Findings[:0]
	for _, finding := range report.Findings {
		if selectedProviders[ruleProviders[finding.RuleID]] {
			filtered = append(filtered, finding)
		}
	}
	report.Findings = filtered
	return report, nil
}

func selectedProviders(providerFilter string) (map[string]bool, error) {
	providers := splitCSV(providerFilter)
	if len(providers) == 0 {
		return nil, nil
	}

	knownProviders := make(map[string]bool, len(scanner.Rules()))
	for _, rule := range scanner.Rules() {
		knownProviders[strings.ToLower(rule.Provider)] = true
	}

	selectedProviders := make(map[string]bool, len(providers))
	for _, provider := range providers {
		provider = strings.ToLower(provider)
		if !knownProviders[provider] {
			return nil, fmt.Errorf("unknown provider %q", provider)
		}
		selectedProviders[provider] = true
	}
	return selectedProviders, nil
}

func severityRank(severity string) (int, bool) {
	switch severity {
	case "low":
		return 1, true
	case "medium":
		return 2, true
	case "high":
		return 3, true
	case "critical":
		return 4, true
	default:
		return 0, false
	}
}

func printTextReport(report scanner.Report) {
	if len(report.Findings) == 0 {
		fmt.Println("No likely secrets found.")
		return
	}

	if report.FindingsTruncated {
		fmt.Printf("Found %d likely secret(s), showing first %d:\n\n", report.TotalFindings, len(report.Findings))
	} else {
		fmt.Printf("Found %d likely secret(s):\n\n", len(report.Findings))
	}
	for _, finding := range report.Findings {
		fmt.Printf("%s:%d:%d [%s] %s\n", finding.Path, finding.Line, finding.Column, finding.Severity, finding.RuleID)
		fmt.Printf("  %s\n", finding.Message)
		fmt.Printf("  matched: %s\n\n", finding.RedactedMatch)
	}
}

func printMarkdownRules(rules []scanner.RuleMetadata) {
	fmt.Println("| Rule ID | Provider | Severity | Description |")
	fmt.Println("| --- | --- | --- | --- |")
	for _, rule := range rules {
		fmt.Printf("| `%s` | %s | %s | %s |\n", markdownCell(rule.ID), markdownCell(rule.Provider), markdownCell(rule.Severity), markdownCell(rule.Message))
	}
}

func printCSVRules(rules []scanner.RuleMetadata) error {
	output, err := csvRulesText(rules)
	if err != nil {
		return err
	}
	fmt.Print(output)
	return nil
}

func printSummaryReport(report scanner.Report) {
	fmt.Print(summaryText(report))
}

func printMarkdownReport(report scanner.Report) {
	fmt.Print(markdownReportText(report))
}

func printCSVReport(report scanner.Report) error {
	output, err := csvReportText(report)
	if err != nil {
		return err
	}
	fmt.Print(output)
	return nil
}

func printGitHubReport(report scanner.Report) {
	for _, finding := range report.Findings {
		level := "notice"
		switch strings.ToLower(finding.Severity) {
		case "critical", "high":
			level = "error"
		case "medium":
			level = "warning"
		}

		properties := []string{
			"file=" + escapeGitHubProperty(finding.Path),
			fmt.Sprintf("line=%d", finding.Line),
			fmt.Sprintf("col=%d", finding.Column),
			"title=" + escapeGitHubProperty("Open Secret Guard: "+finding.RuleID),
		}
		message := fmt.Sprintf("[%s] %s", finding.Severity, finding.Message)
		fmt.Printf("::%s %s::%s\n", level, strings.Join(properties, ","), escapeGitHubData(message))
	}
}

func escapeGitHubProperty(value string) string {
	value = strings.ReplaceAll(value, "%", "%25")
	value = strings.ReplaceAll(value, "\r", "%0D")
	value = strings.ReplaceAll(value, "\n", "%0A")
	value = strings.ReplaceAll(value, ":", "%3A")
	return strings.ReplaceAll(value, ",", "%2C")
}

func escapeGitHubData(value string) string {
	value = strings.ReplaceAll(value, "%", "%25")
	value = strings.ReplaceAll(value, "\r", "%0D")
	return strings.ReplaceAll(value, "\n", "%0A")
}

type junitFailure struct {
	Message string `xml:"message,attr"`
	Text    string `xml:",chardata"`
}

type junitTestCase struct {
	Name      string        `xml:"name,attr"`
	Classname string        `xml:"classname,attr"`
	Failure   *junitFailure `xml:"failure,omitempty"`
}

type junitTestSuite struct {
	XMLName  xml.Name        `xml:"testsuite"`
	Name     string          `xml:"name,attr"`
	Tests    int             `xml:"tests,attr"`
	Failures int             `xml:"failures,attr"`
	Cases    []junitTestCase `xml:"testcase"`
}

func printJUnitReport(report scanner.Report) error {
	suite := junitTestSuite{
		Name:     "open-secret-guard",
		Tests:    len(report.Findings),
		Failures: len(report.Findings),
		Cases:    make([]junitTestCase, 0, len(report.Findings)),
	}
	for _, finding := range report.Findings {
		suite.Cases = append(suite.Cases, junitTestCase{
			Name:      finding.RuleID,
			Classname: finding.Path,
			Failure: &junitFailure{
				Message: fmt.Sprintf("%s severity finding at line %d", finding.Severity, finding.Line),
				Text:    finding.Message,
			},
		})
	}
	output, err := xml.MarshalIndent(suite, "", "  ")
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(os.Stdout, "%s%s\n", xml.Header, output)
	return err
}

type gitLabCodeQualityIssue struct {
	Type        string   `json:"type"`
	CheckName   string   `json:"check_name"`
	Description string   `json:"description"`
	Categories  []string `json:"categories"`
	Severity    string   `json:"severity"`
	Fingerprint string   `json:"fingerprint"`
	Location    struct {
		Path  string `json:"path"`
		Lines struct {
			Begin int `json:"begin"`
		} `json:"lines"`
	} `json:"location"`
}

func printGitLabReport(report scanner.Report) error {
	issues := make([]gitLabCodeQualityIssue, 0, len(report.Findings))
	for _, finding := range report.Findings {
		issue := gitLabCodeQualityIssue{
			Type:        "issue",
			CheckName:   finding.RuleID,
			Description: finding.Message,
			Categories:  []string{"Security"},
			Severity:    gitLabSeverity(finding.Severity),
			Fingerprint: gitLabFingerprint(finding),
		}
		issue.Location.Path = finding.Path
		issue.Location.Lines.Begin = finding.Line
		issues = append(issues, issue)
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	return encoder.Encode(issues)
}

func gitLabSeverity(severity string) string {
	switch strings.ToLower(severity) {
	case "critical":
		return "blocker"
	case "high":
		return "critical"
	case "medium":
		return "major"
	case "low":
		return "minor"
	default:
		return "info"
	}
}

func gitLabFingerprint(finding scanner.Finding) string {
	identity := fmt.Sprintf("%s\x00%s\x00%d\x00%d", finding.RuleID, finding.Path, finding.Line, finding.Column)
	digest := sha256.Sum256([]byte(identity))
	return hex.EncodeToString(digest[:])
}

func parseCandidateExpiry(value string, now time.Time) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", nil
	}

	expiresAt, err := time.Parse(time.DateOnly, value)
	if err != nil {
		return "", errors.New("expires-on must be a YYYY-MM-DD date")
	}
	now = now.UTC()
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	if expiresAt.Before(today) {
		return "", errors.New("expires-on cannot be in the past")
	}
	return expiresAt.Format(time.DateOnly), nil
}

func allowlistSuggestionText(report scanner.Report, expiresOn string) string {
	lines := []string{
		"# Review every entry before adding it to an allowlist.",
		"# Format: rule-id path-glob [line] [expires-on:YYYY-MM-DD]",
	}
	if expiresOn != "" {
		lines = append(lines, fmt.Sprintf("# Suggested entries expire on %s.", expiresOn))
	}
	if report.FindingsTruncated {
		lines = append(lines, fmt.Sprintf("# Showing first %d of %d findings; output was truncated by -max-findings.", len(report.Findings), report.TotalFindings))
	}
	for _, finding := range report.Findings {
		line := fmt.Sprintf("%s %s %d", finding.RuleID, finding.Path, finding.Line)
		if expiresOn != "" {
			line += " " + expiresOn
		}
		lines = append(lines, line)
	}
	if len(report.Findings) == 0 {
		lines = append(lines, "# No findings to suggest.")
	}
	return strings.Join(lines, "\n") + "\n"
}

func allowlistSuggestionJSON(report scanner.Report, expiresOn string) (string, error) {
	type suggestion struct {
		RuleID    string `json:"rule_id"`
		Path      string `json:"path"`
		Line      int    `json:"line"`
		ExpiresOn string `json:"expires_on,omitempty"`
	}

	suggestions := make([]suggestion, 0, len(report.Findings))
	for _, finding := range report.Findings {
		suggestions = append(suggestions, suggestion{
			RuleID:    finding.RuleID,
			Path:      finding.Path,
			Line:      finding.Line,
			ExpiresOn: expiresOn,
		})
	}
	output, err := json.MarshalIndent(struct {
		Suggestions       []suggestion `json:"suggestions"`
		TotalFindings     int          `json:"total_findings,omitempty"`
		FindingsTruncated bool         `json:"findings_truncated,omitempty"`
	}{
		Suggestions:       suggestions,
		TotalFindings:     report.TotalFindings,
		FindingsTruncated: report.FindingsTruncated,
	}, "", "  ")
	if err != nil {
		return "", err
	}
	return string(output) + "\n", nil
}

func summaryText(report scanner.Report) string {
	summary := buildScanSummary(report)

	lines := []string{
		fmt.Sprintf("Scanned files: %d", report.ScannedFiles),
		fmt.Sprintf("Skipped files: %d", report.SkippedFiles),
		fmt.Sprintf("Findings: %d", len(report.Findings)),
	}
	if report.FindingsTruncated {
		lines[2] = fmt.Sprintf("Findings: %d shown of %d total (truncated)", len(report.Findings), report.TotalFindings)
	}

	if len(report.Findings) == 0 {
		return strings.Join(lines, "\n") + "\n"
	}

	lines = append(lines, "", "By severity:")
	for _, severity := range []string{"critical", "high", "medium", "low"} {
		if count := summary.BySeverity[severity]; count > 0 {
			lines = append(lines, fmt.Sprintf("%s: %d", severity, count))
		}
	}

	lines = appendSummaryCounts(lines, "By rule:", summary.ByRule)
	lines = appendSummaryCounts(lines, "By provider:", summary.ByProvider)
	return strings.Join(lines, "\n") + "\n"
}

func appendSummaryCounts(lines []string, heading string, counts map[string]int) []string {
	keys := make([]string, 0, len(counts))
	for key := range counts {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	lines = append(lines, "", heading)
	for _, key := range keys {
		lines = append(lines, fmt.Sprintf("%s: %d", key, counts[key]))
	}
	return lines
}

type scanSummary struct {
	ScannedFiles      int            `json:"scannedFiles"`
	SkippedFiles      int            `json:"skippedFiles"`
	Findings          int            `json:"findings"`
	TotalFindings     int            `json:"totalFindings,omitempty"`
	FindingsTruncated bool           `json:"findingsTruncated,omitempty"`
	BySeverity        map[string]int `json:"bySeverity"`
	ByProvider        map[string]int `json:"byProvider"`
	ByRule            map[string]int `json:"byRule"`
}

func buildScanSummary(report scanner.Report) scanSummary {
	providersByRule := make(map[string]string, len(scanner.Rules()))
	for _, rule := range scanner.Rules() {
		providersByRule[rule.ID] = rule.Provider
	}
	summary := scanSummary{
		ScannedFiles:      report.ScannedFiles,
		SkippedFiles:      report.SkippedFiles,
		Findings:          len(report.Findings),
		TotalFindings:     report.TotalFindings,
		FindingsTruncated: report.FindingsTruncated,
		BySeverity:        make(map[string]int),
		ByProvider:        make(map[string]int),
		ByRule:            make(map[string]int),
	}
	for _, finding := range report.Findings {
		summary.BySeverity[finding.Severity]++
		provider, ok := providersByRule[finding.RuleID]
		if !ok {
			provider = "unknown"
		}
		summary.ByProvider[provider]++
		summary.ByRule[finding.RuleID]++
	}
	return summary
}

func summaryJSON(report scanner.Report) (string, error) {
	output, err := json.MarshalIndent(buildScanSummary(report), "", "  ")
	if err != nil {
		return "", err
	}
	return string(output) + "\n", nil
}

func markdownReportText(report scanner.Report) string {
	if len(report.Findings) == 0 {
		return "No likely secrets found.\n"
	}

	providers := make(map[string]string, len(scanner.Rules()))
	for _, rule := range scanner.Rules() {
		providers[rule.ID] = rule.Provider
	}

	lines := []string{
		"| Path | Line | Rule | Provider | Severity | Description |",
		"| --- | ---: | --- | --- | --- | --- |",
	}
	for _, finding := range report.Findings {
		lines = append(lines, fmt.Sprintf("| `%s` | %d | `%s` | %s | %s | %s |",
			markdownCell(finding.Path),
			finding.Line,
			markdownCell(finding.RuleID),
			markdownCell(providers[finding.RuleID]),
			markdownCell(finding.Severity),
			markdownCell(finding.Message),
		))
	}
	if report.FindingsTruncated {
		lines = append(lines, "", fmt.Sprintf("Showing %d of %d findings; output was truncated by `-max-findings`.", len(report.Findings), report.TotalFindings))
	}
	return strings.Join(lines, "\n") + "\n"
}

func csvReportText(report scanner.Report) (string, error) {
	providers := make(map[string]string, len(scanner.Rules()))
	for _, rule := range scanner.Rules() {
		providers[rule.ID] = rule.Provider
	}

	var builder strings.Builder
	writer := csv.NewWriter(&builder)
	if err := writer.Write([]string{"path", "line", "column", "rule", "provider", "severity", "description"}); err != nil {
		return "", err
	}
	for _, finding := range report.Findings {
		if err := writer.Write([]string{
			finding.Path,
			strconv.Itoa(finding.Line),
			strconv.Itoa(finding.Column),
			finding.RuleID,
			providers[finding.RuleID],
			finding.Severity,
			finding.Message,
		}); err != nil {
			return "", err
		}
	}
	writer.Flush()
	if err := writer.Error(); err != nil {
		return "", err
	}
	return builder.String(), nil
}

func csvRulesText(rules []scanner.RuleMetadata) (string, error) {
	var builder strings.Builder
	writer := csv.NewWriter(&builder)
	if err := writer.Write([]string{"rule", "provider", "severity", "description"}); err != nil {
		return "", err
	}
	for _, rule := range rules {
		if err := writer.Write([]string{rule.ID, rule.Provider, rule.Severity, rule.Message}); err != nil {
			return "", err
		}
	}
	writer.Flush()
	if err := writer.Error(); err != nil {
		return "", err
	}
	return builder.String(), nil
}

func markdownCell(value string) string {
	value = strings.ReplaceAll(value, "|", "\\|")
	return strings.ReplaceAll(value, "\n", " ")
}

func pluralSuffix(count int) string {
	if count == 1 {
		return "y"
	}
	return "ies"
}

func formatExpiringAllowlistEntries(entries []allowlist.Entry) string {
	formatted := make([]string, 0, len(entries))
	for _, entry := range entries {
		formatted = append(formatted, fmt.Sprintf("%s %s (expires %s)", entry.RuleID, entry.PathPattern, entry.ExpiresAt.Format(time.DateOnly)))
	}
	return strings.Join(formatted, "; ")
}

func printUsage() {
	fmt.Println(`open-secret-guard

Usage:
  open-secret-guard allowlist-check <allowlist-file> [-format text|json|markdown|csv] [-expires-within days] [-max-expiry-days days] [-max-entries count] [-require-expiry] [-require-line] [-require-exact-path] [-require-reason]
  open-secret-guard allowlist-suggest [path ...] [-format text|json] [-fail-on-skipped] [flags]
  open-secret-guard env-example <env-file> [-output .env.example] [-placeholder CHANGE_ME]
  open-secret-guard 1password-template <env-example-file> -vault <vault> -item <item> [-output .env.1password] [-preserve-references]
  open-secret-guard github-action [-output .github/workflows/secret-guard.yml] [-provider github,gitlab] [-branches main,develop] [-schedule '0 9 * * 1'] [-manual-trigger] [-cancel-in-progress] [-fail-on-skipped] [-sarif-output open-secret-guard.sarif] [-scan-paths cmd,internal] [-exclude examples,testdata] [-exclude-file .open-secret-guard.exclude] [-trigger-paths cmd/**,internal/**] [-max-file-bytes 8388608] [-max-findings 20] [-timeout-minutes 20]
  open-secret-guard install-hook [-output .git/hooks/pre-commit] [-allowlist .open-secret-guard.allowlist] [-exclude examples,testdata] [-exclude-file .open-secret-guard.exclude] [-min-severity medium] [-fail-on-severity high] [-fail-on-skipped] [-max-file-bytes 8388608]
  open-secret-guard rules [-format text|json|markdown|csv|ids] [-min-severity low|medium|high|critical] [-provider github,gitlab] [-only-rules ids] [-search query]
  open-secret-guard version | --version | -version
  open-secret-guard scan [path ...] [flags]

Flags:
  -format text|json|sarif|summary|summary-json|markdown|csv|github|junit|gitlab Output format
  -fail-on-findings       Exit non-zero when findings are detected
  -fail-on-skipped        Exit non-zero when files are skipped
  -fail-on-severity level Exit non-zero for findings at or above low|medium|high|critical
  -fail-on-rules ids      Exit non-zero for findings matching these rule IDs
  -min-severity level     Only report findings at or above low|medium|high|critical
  -only-rules ids         Only report findings for the given comma-separated rule IDs
  -exclude-rules ids      Exclude findings for the given comma-separated rule IDs
  -provider names         Only report findings for the given comma-separated providers
  -include-hidden         Scan hidden files and directories
  -exclude pattern        Comma-separated file or directory patterns to skip
  -allowlist path         Path to an allowlist file
  -max-file-bytes count   Maximum scanned file size; 0 uses the default
  -max-findings count     Maximum number of findings to report; 0 reports all`)
}
