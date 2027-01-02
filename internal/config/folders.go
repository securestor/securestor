package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Folder is a folder that the server's administrator has approved for a
// storage zone, such as a network drive. Nobody can enter a path in the app.
type Folder struct{ Name, Path string }

var folderName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,39}$`)

// realPath resolves symbolic links in as much of a path as exists.
func realPath(path string) (string, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	rest := ""
	for at := path; ; at = filepath.Dir(at) {
		real, err := filepath.EvalSymlinks(at)
		if err == nil {
			return filepath.Join(real, rest), nil
		}
		if !errors.Is(err, os.ErrNotExist) || at == filepath.Dir(at) {
			return "", err
		}
		rest = filepath.Join(filepath.Base(at), rest)
	}
}

// parseFolders reads STORAGE_ZONE_DIRS: name=/path, separated by commas.
// taken are the server's own folders and files, by the setting that names them.
func parseFolders(s string, taken [][2]string) ([]Folder, error) {
	var out []Folder
	type used struct{ what, path string }
	var all []used
	for _, t := range taken {
		if strings.TrimSpace(t[1]) == "" {
			continue
		}
		path, err := realPath(t[1])
		if err != nil {
			return nil, fmt.Errorf("STORAGE_ZONE_DIRS cannot be compared with %s: %w", t[0], err)
		}
		all = append(all, used{t[0], path})
	}
	for _, entry := range strings.Split(s, ",") {
		if entry = strings.TrimSpace(entry); entry == "" {
			continue
		}
		name, path, ok := strings.Cut(entry, "=")
		name, path = strings.TrimSpace(name), strings.TrimSpace(path)
		if !ok || !folderName.MatchString(name) {
			return nil, fmt.Errorf("STORAGE_ZONE_DIRS: %q is not name=/path, where the name has small letters, digits, - and _", entry)
		}
		if !filepath.IsAbs(path) {
			return nil, fmt.Errorf("STORAGE_ZONE_DIRS: the path of %q must start with /", name)
		}
		real, err := realPath(path)
		if err != nil {
			return nil, fmt.Errorf("STORAGE_ZONE_DIRS: %q: %w", name, err)
		}
		if real == string(filepath.Separator) {
			return nil, fmt.Errorf("STORAGE_ZONE_DIRS: %q is the whole disk of the server", name)
		}
		for _, f := range out {
			if f.Name == name {
				return nil, fmt.Errorf("STORAGE_ZONE_DIRS has the name %q twice", name)
			}
		}
		for _, u := range all {
			if pathWithin(u.path, real) || pathWithin(real, u.path) {
				return nil, fmt.Errorf("STORAGE_ZONE_DIRS: the folder %q overlaps with %s. A zone needs a folder of its own", name, u.what)
			}
		}
		all = append(all, used{fmt.Sprintf("the folder %q", name), real})
		out = append(out, Folder{name, real})
	}
	return out, nil
}

// takenFolders are the folders and files of the server itself.
func takenFolders(shardPaths []string) [][2]string {
	storagePath := GetEnvWithFallback("STORAGE_PATH", "./data")
	out := [][2]string{{"STORAGE_PATH", storagePath}}
	for _, name := range []string{"BACKUP_DIR", "PROXY_CACHE_DIR", "LOCAL_KMS_KEY_FILE", "AUDIT_CHAIN_KEY_FILE", "AUDIT_CHAIN_ANCHOR_FILE"} {
		if v := strings.TrimSpace(GetEnvWithFallback(name, "")); v != "" && !strings.EqualFold(v, "off") {
			out = append(out, [2]string{name, v})
		}
	}
	for _, p := range shardPaths {
		out = append(out, [2]string{"ERASURE_SHARD_PATHS", p})
	}
	return out
}
