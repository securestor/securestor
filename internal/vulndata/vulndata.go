// Package vulndata keeps vulnerability databases of programs that overwrite
// their files while updating. Each download goes to a new folder, which scans
// use once it is complete, so a scan never reads a half-written database.
package vulndata

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/securestor/securestor/internal/toolenv"
)

const (
	// CompleteMark is the file that says a folder's download finished.
	CompleteMark  = ".complete"
	keepOld       = 2 * time.Hour // a scan may still read the previous folder
	updateTimeout = 45 * time.Minute
)

// Set is one program's database.
type Set struct {
	Name    string
	Program string
	Every   time.Duration
	Env     string // variable that names the folder
	Fetch   [][]string
}

// DepScan is dep-scan's database. The scope is "app" (application packages) or
// "full", which adds operating system packages and is many times larger.
func DepScan(scope string) Set {
	set := Set{Name: "depscan", Program: "depscan-vdb", Every: 7 * 24 * time.Hour, Env: "VDB_HOME", Fetch: [][]string{{"download"}}}
	if scope != "full" {
		set.Fetch[0] = append(set.Fetch[0], "--scope", "app")
	}
	return set
}

// Current is the newest complete folder under root, and when it was completed;
// empty when there is none.
func Current(root string) (dir string, at time.Time) {
	marks, _ := filepath.Glob(filepath.Join(root, "*", CompleteMark))
	sort.Strings(marks) // folders are named after the time
	for i := len(marks) - 1; i >= 0; i-- {
		if st, err := os.Stat(marks[i]); err == nil {
			return filepath.Dir(marks[i]), st.ModTime()
		}
	}
	return "", time.Time{}
}

// Update downloads the set into a new folder under root when the current one
// is missing or due. It returns whether it downloaded.
func Update(ctx context.Context, root string, set Set) (bool, error) {
	newest, at := Current(root)
	RemoveOld(root, newest, at)
	if newest != "" && time.Since(at) < set.Every {
		return false, nil
	}
	dir := filepath.Join(root, time.Now().UTC().Format("20060102T150405.000"))
	err := os.MkdirAll(dir, 0o700)
	for _, args := range set.Fetch {
		if err == nil {
			err = Run(ctx, []string{set.Env + "=" + dir}, set.Program, args...)
		}
	}
	if err == nil {
		err = checkNotEmpty(dir)
	}
	if err == nil {
		err = os.WriteFile(filepath.Join(dir, CompleteMark), nil, 0o600)
	}
	if err != nil {
		os.RemoveAll(dir)
		return false, err
	}
	return true, nil
}

func checkNotEmpty(dir string) error {
	var size int64
	_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			if info, err := d.Info(); err == nil {
				size += info.Size()
			}
		}
		return nil
	})
	if size < 1<<20 {
		return errors.New("the download is empty")
	}
	return nil
}

// RemoveOld deletes folders that scans no longer use, and unfinished ones.
func RemoveOld(root, newest string, at time.Time) {
	if newest != "" && time.Since(at) < keepOld {
		return
	}
	entries, _ := os.ReadDir(root)
	for _, e := range entries {
		dir := filepath.Join(root, e.Name())
		info, err := e.Info()
		if err != nil || !e.IsDir() || e.Name() == "lost+found" || dir == newest || time.Since(info.ModTime()) < keepOld {
			continue
		}
		if err := os.RemoveAll(dir); err != nil {
			slog.Warn("old vulnerability data not removed", "component", "scanner", "error", err)
		}
	}
}

// Run runs a program that downloads data.
func Run(ctx context.Context, env []string, program string, args ...string) error {
	ctx, cancel := context.WithTimeout(ctx, updateTimeout)
	defer cancel()
	var log tail
	cmd := toolenv.Command(ctx, program, args...)
	cmd.Env = append(cmd.Env, env...)
	cmd.Stdout, cmd.Stderr = &log, &log
	if err := cmd.Run(); err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return fmt.Errorf("%s is not installed", program)
		}
		return fmt.Errorf("%s %s: %w: %s", program, strings.Join(args, " "), err, log.String())
	}
	return nil
}

// tail keeps the end of what a program printed.
type tail struct{ buf []byte }

func (t *tail) Write(p []byte) (int, error) {
	t.buf = append(t.buf, p...)
	if len(t.buf) > 4096 {
		t.buf = append([]byte(nil), t.buf[len(t.buf)-2048:]...)
	}
	return len(p), nil
}

func (t *tail) String() string {
	lines := strings.Split(strings.TrimSpace(string(t.buf)), "\n")
	return strings.ToValidUTF8(lines[len(lines)-1], "")
}
