package migrate

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"
)

// ErrExists is returned when the destination already has the package version.
var ErrExists = errors.New("already exists in SecureStor")

// Dest writes into one SecureStor repository.
type Dest struct {
	BaseURL string // SecureStor public URL
	Repo    string // repository name (native registries)
	RepoID  string // repository UUID (hosted upload API)
	// APIKey ("<key_id>:<secret>") authenticates the native registries.
	APIKey string
	// Token is a SecureStor session token for the hosted upload API.
	Token  string
	Client *Client
}

func (d *Dest) base() string { return strings.TrimRight(d.BaseURL, "/") }

// --- npm ---------------------------------------------------------------------

// NPMPackage is what a tarball's package.json says about it.
type NPMPackage struct {
	Name     string
	Version  string
	Manifest map[string]interface{}
}

// ReadNPMTarball reads package.json from an npm tarball.
func ReadNPMTarball(tgz []byte) (*NPMPackage, error) {
	gz, err := gzip.NewReader(bytes.NewReader(tgz))
	if err != nil {
		return nil, fmt.Errorf("not a gzip tarball: %w", err)
	}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil, errors.New("tarball has no package.json")
		}
		if err != nil {
			return nil, fmt.Errorf("read tarball: %w", err)
		}
		// npm packs everything under one top-level folder, usually "package/"
		clean := strings.TrimPrefix(path.Clean("/"+h.Name), "/")
		if dir, file := path.Split(clean); file != "package.json" || strings.Count(dir, "/") != 1 {
			continue
		}
		raw, err := io.ReadAll(io.LimitReader(tr, 8<<20))
		if err != nil {
			return nil, err
		}
		var m map[string]interface{}
		if err := json.Unmarshal(raw, &m); err != nil {
			return nil, fmt.Errorf("package.json: %w", err)
		}
		name, _ := m["name"].(string)
		version, _ := m["version"].(string)
		if name == "" || version == "" {
			return nil, errors.New("package.json has no name or version")
		}
		return &NPMPackage{Name: name, Version: version, Manifest: m}, nil
	}
}

// PublishNPM publishes one version. latest names the version that should
// carry the "latest" dist-tag once the migration is done ("" leaves tags as
// the server decides).
func (d *Dest) PublishNPM(ctx context.Context, pkg *NPMPackage, tgz []byte, latest string) error {
	s1 := sha1.Sum(tgz)
	s512 := sha512.Sum512(tgz)
	manifest := map[string]interface{}{}
	for k, v := range pkg.Manifest {
		manifest[k] = v
	}
	manifest["_id"] = pkg.Name + "@" + pkg.Version
	manifest["dist"] = map[string]interface{}{
		"shasum":    hex.EncodeToString(s1[:]),
		"integrity": "sha512-" + base64.StdEncoding.EncodeToString(s512[:]),
	}
	file := path.Base(pkg.Name) + "-" + pkg.Version + ".tgz"
	tags := map[string]string{}
	if latest != "" {
		tags["latest"] = latest
	}
	body, err := json.Marshal(map[string]interface{}{
		"_id":       pkg.Name,
		"name":      pkg.Name,
		"versions":  map[string]interface{}{pkg.Version: manifest},
		"dist-tags": tags,
		"_attachments": map[string]interface{}{
			file: map[string]interface{}{"content_type": "application/octet-stream", "data": base64.StdEncoding.EncodeToString(tgz), "length": len(tgz)},
		},
	})
	if err != nil {
		return err
	}
	u := fmt.Sprintf("%s/npm/%s/%s", d.base(), url.PathEscape(d.Repo), strings.Replace(url.PathEscape(pkg.Name), "%40", "@", 1))
	_, _, err = d.Client.Do(ctx, func() (*http.Request, error) {
		r, err := http.NewRequest(http.MethodPut, u, bytes.NewReader(body))
		if err == nil {
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Authorization", "Bearer "+d.APIKey)
		}
		return r, err
	})
	if IsStatus(err, http.StatusForbidden) && strings.Contains(err.Error(), "previously published") {
		return ErrExists
	}
	return err
}

// --- PyPI --------------------------------------------------------------------

var wheelRe = regexp.MustCompile(`^([A-Za-z0-9_.]+)-([^-]+)(-[0-9][^-]*)?-[^-]+-[^-]+-[^-]+\.whl$`)

// PyPIFileInfo returns the project and version encoded in a distribution file name.
func PyPIFileInfo(file string) (name, version, filetype string, ok bool) {
	if m := wheelRe.FindStringSubmatch(file); m != nil {
		return m[1], m[2], "bdist_wheel", true
	}
	for _, ext := range []string{".tar.gz", ".zip", ".tar.bz2", ".tgz"} {
		if strings.HasSuffix(strings.ToLower(file), ext) {
			stem := file[:len(file)-len(ext)]
			i := strings.LastIndex(stem, "-")
			if i <= 0 || i == len(stem)-1 {
				return "", "", "", false
			}
			return stem[:i], stem[i+1:], "sdist", true
		}
	}
	return "", "", "", false
}

// UploadPyPI uploads one distribution file the way twine does.
func (d *Dest) UploadPyPI(ctx context.Context, file string, data []byte) error {
	name, version, filetype, ok := PyPIFileInfo(file)
	if !ok {
		return fmt.Errorf("%s: not a wheel or sdist file name", file)
	}
	sum := sha256.Sum256(data)
	// The index page tells pip the required Python version, so it is sent
	// along as twine does
	meta := ReadPythonMetadata(file, data)
	body, ctype, err := multipartBody(map[string]string{
		":action": "file_upload", "protocol_version": "1", "metadata_version": "2.1",
		"name": name, "version": version, "filetype": filetype,
		"sha256_digest":   hex.EncodeToString(sum[:]),
		"requires_python": meta.Get("Requires-Python"), "summary": meta.Get("Summary"),
	}, "content", file, data)
	if err != nil {
		return err
	}
	u := fmt.Sprintf("%s/pypi/%s/legacy/", d.base(), url.PathEscape(d.Repo))
	_, _, err = d.Client.Do(ctx, func() (*http.Request, error) {
		r, err := http.NewRequest(http.MethodPost, u, bytes.NewReader(body))
		if err == nil {
			r.Header.Set("Content-Type", ctype)
			r.SetBasicAuth("__token__", d.APIKey)
		}
		return r, err
	})
	if IsStatus(err, http.StatusConflict) {
		return ErrExists
	}
	return err
}

// --- hosted upload API (Maven, generic, anything else) ------------------------

// GenericCoordinates names a file for the hosted upload API: the name is the
// file's repository path, which keeps every file distinct, and the version is
// the Maven version when the path follows the Maven layout.
func GenericCoordinates(p string) (name, version string) {
	dir, file := path.Split(p)
	parts := strings.Split(strings.Trim(dir, "/"), "/")
	if len(parts) >= 3 {
		artifact, ver := parts[len(parts)-2], parts[len(parts)-1]
		// Snapshot files carry a timestamp instead of "SNAPSHOT"
		if strings.HasPrefix(file, artifact+"-"+strings.TrimSuffix(ver, "SNAPSHOT")) {
			return p, ver
		}
	}
	return p, "0"
}

// IsMavenMetadata reports files the destination regenerates or does not need.
func IsMavenMetadata(p string) bool {
	base := path.Base(p)
	if strings.HasPrefix(base, "maven-metadata.xml") {
		return true
	}
	for _, ext := range []string{".md5", ".sha1", ".sha256", ".sha512", ".asc.md5", ".asc.sha1"} {
		if strings.HasSuffix(base, ext) {
			return true
		}
	}
	return false
}

// UploadGeneric stores a file through POST /api/v1/artifacts/upload.
func (d *Dest) UploadGeneric(ctx context.Context, it Item, data []byte, sourceRef string) error {
	name, version := GenericCoordinates(it.Path)
	meta, _ := json.Marshal(map[string]string{"migrated_from": sourceRef, "source_path": it.Path})
	body, ctype, err := multipartBody(map[string]string{
		"name": name, "version": version, "repository_id": d.RepoID, "metadata": string(meta),
	}, "file", path.Base(it.Path), data)
	if err != nil {
		return err
	}
	_, _, err = d.Client.Do(ctx, func() (*http.Request, error) {
		r, err := http.NewRequest(http.MethodPost, d.base()+"/api/v1/artifacts/upload", bytes.NewReader(body))
		if err == nil {
			r.Header.Set("Content-Type", ctype)
			r.Header.Set("Authorization", "Bearer "+d.Token)
		}
		return r, err
	})
	return err
}

// Login exchanges a SecureStor user name and password for a session token.
func Login(ctx context.Context, c *Client, baseURL, user, password string) (string, error) {
	body, _ := json.Marshal(map[string]string{"username": user, "password": password})
	_, resp, err := c.Do(ctx, func() (*http.Request, error) {
		r, err := http.NewRequest(http.MethodPost, strings.TrimRight(baseURL, "/")+"/api/auth/login", bytes.NewReader(body))
		if err == nil {
			r.Header.Set("Content-Type", "application/json")
		}
		return r, err
	})
	if err != nil {
		return "", fmt.Errorf("SecureStor login: %w", err)
	}
	var out struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(resp, &out); err != nil || out.Token == "" {
		return "", errors.New("SecureStor login returned no token (accounts with MFA must pass a token instead)")
	}
	return out.Token, nil
}

func multipartBody(fields map[string]string, fileField, fileName string, data []byte) ([]byte, string, error) {
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	for k, v := range fields {
		if err := w.WriteField(k, v); err != nil {
			return nil, "", err
		}
	}
	fw, err := w.CreateFormFile(fileField, fileName)
	if err != nil {
		return nil, "", err
	}
	if _, err := fw.Write(data); err != nil {
		return nil, "", err
	}
	if err := w.Close(); err != nil {
		return nil, "", err
	}
	return buf.Bytes(), w.FormDataContentType(), nil
}
