package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/distribution/distribution/v3/registry/mirrorguard"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout io.Writer, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}

	switch args[0] {
	case "verify-lock":
		return verifyLockCommand(args[1:], stdout, stderr)
	case "fetch":
		return fetchCommand(args[1:], stdout, stderr)
	case "weekly":
		return weeklyCommand(args[1:], stdout, stderr)
	case "version":
		fmt.Fprintln(stdout, "mirrorguard dev")
		return 0
	case "-h", "--help", "help":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func verifyLockCommand(args []string, stdout io.Writer, stderr io.Writer) int {
	flags := flag.NewFlagSet("verify-lock", flag.ContinueOnError)
	flags.SetOutput(stderr)
	lockfilePath := flags.String("lockfile", "", "path to mirror lockfile")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *lockfilePath == "" {
		fmt.Fprintln(stderr, "error: --lockfile is required")
		return 2
	}

	lockfile, err := mirrorguard.ReadLockfile(*lockfilePath)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	encoder := json.NewEncoder(stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(map[string]any{
		"valid":     true,
		"version":   lockfile.Version,
		"mirrors":   len(lockfile.Mirrors),
		"artifacts": len(lockfile.Artifacts),
	}); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	return 0
}

func fetchCommand(args []string, stdout io.Writer, stderr io.Writer) int {
	flags := flag.NewFlagSet("fetch", flag.ContinueOnError)
	flags.SetOutput(stderr)
	lockfilePath := flags.String("lockfile", "", "path to mirror lockfile")
	key := flags.String("key", "", "artifact key to fetch")
	cacheDir := flags.String("cache-dir", "", "content-addressed cache directory")
	auditPath := flags.String("audit-log", "", "JSON Lines audit log path")
	timeout := flags.Duration("timeout", 5*time.Minute, "per-fetch timeout")
	all := flags.Bool("all", false, "fetch every artifact in the lockfile")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *lockfilePath == "" {
		fmt.Fprintln(stderr, "error: --lockfile is required")
		return 2
	}
	if !*all && *key == "" {
		fmt.Fprintln(stderr, "error: --key or --all is required")
		return 2
	}

	lockfile, err := mirrorguard.ReadLockfile(*lockfilePath)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	var audit *mirrorguard.AuditLog
	if *auditPath != "" {
		audit, err = mirrorguard.NewFileAuditLog(*auditPath)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		defer audit.Close()
	}

	options := []mirrorguard.Option{mirrorguard.WithRequestTimeout(*timeout)}
	if *cacheDir != "" {
		options = append(options, mirrorguard.WithCacheDir(*cacheDir))
	}
	if audit != nil {
		options = append(options, mirrorguard.WithAudit(audit))
	}
	fetcher, err := mirrorguard.NewFetcher(lockfile, options...)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	ctx := context.Background()
	encoder := json.NewEncoder(stdout)
	encoder.SetIndent("", "  ")

	if *all {
		results, err := fetcher.FetchAll(ctx)
		if err != nil {
			if encodeErr := encoder.Encode(map[string]any{"results": results, "error": err.Error()}); encodeErr != nil {
				fmt.Fprintf(stderr, "error: %v\n", encodeErr)
			}
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		if err := encoder.Encode(map[string]any{"results": results}); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		return 0
	}

	result, err := fetcher.Fetch(ctx, *key)
	if err != nil {
		_ = encoder.Encode(map[string]any{"key": *key, "error": err.Error()})
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if err := encoder.Encode(result); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	return 0
}

func weeklyCommand(args []string, stdout io.Writer, stderr io.Writer) int {
	flags := flag.NewFlagSet("weekly", flag.ContinueOnError)
	flags.SetOutput(stderr)
	auditPath := flags.String("audit-log", "", "JSON Lines audit log path")
	window := flags.Duration("window", 7*24*time.Hour, "reporting window")
	nowText := flags.String("now", "", "report time in RFC3339 (testing only)")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *auditPath == "" {
		fmt.Fprintln(stderr, "error: --audit-log is required")
		return 2
	}

	now := time.Now().UTC()
	if *nowText != "" {
		parsed, err := time.Parse(time.RFC3339, *nowText)
		if err != nil {
			fmt.Fprintf(stderr, "error: invalid --now: %v\n", err)
			return 2
		}
		now = parsed
	}

	report, err := mirrorguard.ReadWeeklyReport(*auditPath, now, *window)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	encoder := json.NewEncoder(stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(report); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if !report.Clean {
		return 1
	}
	return 0
}

func printUsage(w io.Writer) {
	fmt.Fprint(w, `usage: mirrorguard <command> [options]

Commands:
  verify-lock  Validate a mirror lockfile.
  fetch        Fetch and verify one or all pinned artifacts.
  weekly       Summarize a JSON Lines audit log over the last seven days.
  version      Print the CLI version.

Run "<command> -h" for command-specific options.
`)
}
