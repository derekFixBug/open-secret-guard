package hook

import (
	"strconv"
	"strings"
)

type Options struct {
	Command        string
	AllowlistPath  string
	Exclude        string
	ExcludeFile    string
	ExcludeRules   string
	MinSeverity    string
	FailOnSeverity string
	FailOnRules    string
	FailOnSkipped  bool
	MaxFileBytes   int
}

func PreCommit(options Options) string {
	command := strings.TrimSpace(options.Command)
	if command == "" {
		command = "open-secret-guard"
	}

	args := []string{"scan", "."}
	if strings.TrimSpace(options.AllowlistPath) != "" {
		args = append(args, "-allowlist", shellQuote(options.AllowlistPath))
	}
	if strings.TrimSpace(options.Exclude) != "" {
		args = append(args, "-exclude", shellQuote(options.Exclude))
	}
	if strings.TrimSpace(options.ExcludeFile) != "" {
		args = append(args, "-exclude-file", shellQuote(options.ExcludeFile))
	}
	if strings.TrimSpace(options.ExcludeRules) != "" {
		args = append(args, "-exclude-rules", shellQuote(options.ExcludeRules))
	}
	if strings.TrimSpace(options.MinSeverity) != "" {
		args = append(args, "-min-severity", shellQuote(options.MinSeverity))
	}
	if options.MaxFileBytes > 0 {
		args = append(args, "-max-file-bytes", strconv.Itoa(options.MaxFileBytes))
	}
	if strings.TrimSpace(options.FailOnSeverity) != "" {
		args = append(args, "-fail-on-severity", shellQuote(options.FailOnSeverity))
	}
	if strings.TrimSpace(options.FailOnRules) != "" {
		args = append(args, "-fail-on-rules", shellQuote(options.FailOnRules))
	}
	if strings.TrimSpace(options.FailOnSeverity) == "" && strings.TrimSpace(options.FailOnRules) == "" {
		args = append(args, "-fail-on-findings")
	}
	if options.FailOnSkipped {
		args = append(args, "-fail-on-skipped")
	}

	return "#!/bin/sh\n" +
		"set -eu\n\n" +
		"echo \"open-secret-guard: scanning staged repository before commit\"\n" +
		command + " " + strings.Join(args, " ") + "\n"
}

func shellQuote(value string) string {
	if value == "" {
		return "''"
	}
	return "'" + strings.ReplaceAll(value, "'", "'\"'\"'") + "'"
}
