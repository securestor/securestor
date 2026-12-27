//go:build unix

// Command scan-worker runs scanner programs for a SecureStor server, away from
// its database, keys and storage. See docs/SCAN_WORKERS.md.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/securestor/securestor/internal/sandbox"
	"github.com/securestor/securestor/internal/scanworker/agent"
)

func main() {
	if len(os.Args) > 1 {
		var err error
		switch os.Args[1] {
		case sandbox.Command:
			err = sandbox.Main(os.Args[2:])
		case agent.GuardJobCommand:
			err = agent.GuardJob(os.Args[2:])
		case agent.RunJobCommand:
			err = agent.RunJob()
		default:
			err = fmt.Errorf("unknown argument %q: the worker is configured with SCAN_WORKER_* variables", os.Args[1])
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(126)
		}
		return
	}
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))
	config, err := agent.ConfigFromEnv()
	if err == nil {
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
		defer stop()
		err = agent.Run(ctx, config)
	}
	if err != nil {
		slog.Error("scan worker stopped", "component", "scan-worker", "error", err)
		os.Exit(1)
	}
}
