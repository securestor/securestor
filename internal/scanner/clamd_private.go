package scanner

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// A scan worker runs scanners it does not trust, as the same user as clamd.
// Any of them could open clamd's socket, stop clamd or feed it files. So the
// worker's clamd is private: once its socket exists, the worker keeps a handle
// on it and removes its name. Only a process that is given the handle can
// connect, and only the processes of malware jobs are. They hand clamd the
// opened artifact, because clamd itself may not open any.

// clamdDoor is the handle this process was given.
var clamdDoor *os.File

// StartPrivateClamd is StartClamd for a scan worker. clamd's files go in dir.
func StartPrivateClamd(dir string) (stop func()) { return startClamd(dir) }

// PrivateClamd returns the handle to pass to the process of a malware job, or
// nil while clamd cannot scan. The caller closes it.
func PrivateClamd(ctx context.Context) *os.File {
	s := clamd.Load()
	if s == nil || !s.ready(ctx) {
		return nil
	}
	return s.openDoor()
}

// UsePrivateClamd makes this process scan with the clamd behind door. When
// that fails it uses clamscan.
func UsePrivateClamd(door *os.File) { clamdDoor = door }

func doorPath(door *os.File) string { return fmt.Sprintf("/proc/self/fd/%d", door.Fd()) }

// hideSocket waits for clamd's socket, opens the door and removes the name.
func (s *clamdServer) hideSocket(ended <-chan struct{}) {
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for {
		// clamd sets the mode by name after it creates the socket, and then
		// has no more use for the name.
		if info, err := os.Lstat(s.socket); err == nil && info.Mode()&os.ModeSocket != 0 && info.Mode().Perm() == 0o600 {
			door, err := openPath(s.socket)
			if err = errors.Join(err, os.Remove(s.socket)); err == nil {
				s.setDoor(door)
				return
			}
			if door != nil {
				door.Close()
			}
			s.setDetail("unreachable: " + err.Error())
		}
		select {
		case <-tick.C:
		case <-ended:
			return
		}
	}
}

func (s *clamdServer) setDoor(door *os.File) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.door != nil {
		s.door.Close()
	}
	s.door = door
}

// openDoor returns a handle of the caller's own, or nil.
func (s *clamdServer) openDoor() *os.File {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.door == nil {
		return nil
	}
	door, err := openPath(doorPath(s.door))
	if err != nil {
		return nil
	}
	return door
}

// scanThroughDoor has clamd scan the file at path. An error means the scan did
// not complete; it never means "clean".
func scanThroughDoor(ctx context.Context, door *os.File, path string) (*MalwareReport, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	report := &MalwareReport{Engine: "clamd"}
	if info.Size() > 0 {
		report.ScannedFiles = 1
	}
	answer, err := askClamd(ctx, doorPath(door), "FILDES", file)
	if err != nil {
		return nil, err
	}
	// "fd[12]: OK", "fd[12]: Eicar-Test FOUND" or "fd[12]: reason ERROR"
	_, verdict, _ := strings.Cut(answer, ": ")
	if signature, found := strings.CutSuffix(verdict, " FOUND"); found && signature != "" {
		report.Detections = []MalwareDetection{{File: filepath.Base(path), Signature: signature}}
		report.InfectedFiles, report.ScannedFiles = 1, 1
	} else if verdict != "OK" {
		return nil, fmt.Errorf("clamd answered %q", answer)
	}
	if version, err := askClamd(ctx, doorPath(door), "VERSION", nil); err == nil {
		report.EngineVersion, report.SignatureVersion, report.SignatureDate = ParseClamVersion(version)
	}
	return report, nil
}

// askClamd sends one command, with file if the command takes one, and returns
// the answer.
func askClamd(ctx context.Context, address, command string, file *os.File) (string, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", address)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	if _, err := conn.Write([]byte("z" + command + "\x00")); err != nil {
		return "", err
	}
	if file != nil {
		if err := sendFile(conn.(*net.UnixConn), file); err != nil {
			return "", err
		}
	}
	answer, err := io.ReadAll(io.LimitReader(conn, 4096))
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if err != nil {
		return "", err
	}
	text, complete := strings.CutSuffix(string(answer), "\x00")
	if !complete {
		return "", errors.New("clamd closed the connection without an answer")
	}
	return text, nil
}
