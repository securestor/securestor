package registry

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/securestor/securestor/internal/deb"
	"github.com/securestor/securestor/internal/models"
)

// Debian packages on /apt/<repository>/, for apt:
//
//	/apt/<repository>/key.asc                             the key that signs the index
//	/apt/<repository>/dists/<suite>/InRelease, …          the index, made from the database
//	/apt/<repository>/pool/<name>/<epoch>/<file>.deb      a package
//
//	curl -u ci:<key_id>:<secret> -T hello_1.0_amd64.deb \
//	    https://<host>/apt/<repository>/pool/<suite>/<component>/
//
// An artifact is named by its package, with the version "<version>_<architecture>".

const (
	aptFormat  = "apt"
	debControl = "deb_control"
	debSuites  = "deb_suites" // ["<suite>/<component>", …]
)

// RegisterAPT mounts the APT repositories.
func (s *Service) RegisterAPT(r gin.IRoutes) {
	r.Any("/apt/:repo/*path", s.distro(aptFormat, s.aptPublish, s.aptRead))
}

func (s *Service) aptRead(c *gin.Context, repo *models.Repository, rel string) {
	if dist, ok := strings.CutPrefix(rel, "dists/"); ok {
		s.aptIndexFile(c, repo, dist)
		return
	}
	name, version, ok := deb.ParsePoolPath(rel)
	if !ok {
		distroError(c, http.StatusNotFound, "not found")
		return
	}
	s.distroDownload(c, repo, name, version, "application/vnd.debian.binary-package")
}

func (s *Service) aptIndex(ctx context.Context, repo *models.Repository, suite string) (*deb.Index, error) {
	all, err := s.Backend.ListRecords(ctx, repo, "")
	if err != nil {
		return nil, err
	}
	var entries []deb.Entry
	state := sha256.New()
	for _, a := range all {
		control, _ := a.Metadata[debControl].(string)
		if control == "" {
			continue
		}
		for _, place := range stringList(a.Metadata[debSuites]) {
			if in, component, ok := strings.Cut(place, "/"); ok && in == suite {
				e := deb.Entry{Component: component, Name: a.Name, Version: a.Version, Control: control, Size: a.Size, SHA256: strings.TrimPrefix(a.Checksum, "sha256:")}
				entries = append(entries, e)
				fmt.Fprintf(state, "%s %s %s %s\n", e.Component, e.Name, e.Version, e.SHA256)
			}
		}
	}
	if len(entries) == 0 {
		return nil, ErrNotFound
	}
	key := indexKey{repo: repo.ID, place: suite, state: [32]byte(state.Sum(nil))}
	if x, ok := s.aptIndexes.get(key); ok {
		return x, nil
	}
	x, err := deb.Build(entries)
	if err != nil {
		return nil, err
	}
	s.aptIndexes.add(key, x)
	return x, nil
}

func (s *Service) aptIndexFile(c *gin.Context, repo *models.Repository, rel string) {
	suite, file, _ := strings.Cut(rel, "/")
	if !deb.ValidPlace(suite) {
		distroError(c, http.StatusNotFound, "not found")
		return
	}
	// A client reads InRelease and then the files it names. Those stay available by their hash
	// when a package is published in between.
	if strings.Contains(file, "/by-hash/") {
		if data := s.aptIndexes.file(repo.ID, suite, file); data != nil {
			c.Data(http.StatusOK, "application/octet-stream", data)
			return
		}
	}
	ctx := c.Request.Context()
	x, err := s.aptIndex(ctx, repo, suite)
	if errors.Is(err, ErrNotFound) {
		distroError(c, http.StatusNotFound, "repository "+repo.Name+" has no packages for the suite "+suite)
		return
	}
	if err != nil {
		s.distroFailed(c, repo, "make the package index", err)
		return
	}
	// Not cached by proxies: a stale file does not match the others
	c.Header("Cache-Control", "no-cache")
	switch file {
	case "InRelease", "Release", "Release.gpg":
		s.aptRelease(c, repo, suite, file, x)
		return
	}
	data, ok := x.Get(file)
	if !ok {
		distroError(c, http.StatusNotFound, "not found")
		return
	}
	contentType := "text/plain; charset=utf-8"
	if !strings.HasSuffix(file, "/Packages") {
		contentType = "application/octet-stream"
	}
	c.Data(http.StatusOK, contentType, data)
}

func (s *Service) aptRelease(c *gin.Context, repo *models.Repository, suite, file string, x *deb.Index) {
	// Always the current time: apt ignores an index that is older than the one it has, also
	// after a package was deleted. It refuses one from the future, so a client's clock may be
	// a little behind.
	now := time.Now().Add(-distroClockSkew)
	if file != "InRelease" { // two requests that must see the same date
		now = now.Truncate(time.Minute)
	}
	release := x.Release(repo.Name, suite, now)
	if file == "Release" {
		c.Data(http.StatusOK, "text/plain; charset=utf-8", release)
		return
	}
	key, err := s.signingKey(c.Request.Context(), repo)
	if err != nil {
		s.distroFailed(c, repo, "read the signing key", err)
		return
	}
	sign := signInline
	if file == "Release.gpg" {
		sign = signDetached
	}
	signed, err := sign(key, release, now)
	if err != nil {
		s.distroFailed(c, repo, "sign the package index", err)
		return
	}
	c.Data(http.StatusOK, "text/plain; charset=utf-8", signed)
}

// aptPublish stores the .deb sent as the body of PUT pool/<suite>/<component>/<file>.deb.
func (s *Service) aptPublish(c *gin.Context, p *Principal, repo *models.Repository, rel string) {
	segs := strings.Split(rel, "/")
	if len(segs) != 4 || segs[0] != "pool" || !strings.HasSuffix(segs[3], ".deb") || !deb.ValidPlace(segs[1]) || !deb.ValidPlace(segs[2]) {
		distroError(c, http.StatusBadRequest, "publish with PUT pool/<suite>/<component>/<file>.deb, for example pool/stable/main/hello_1.0_amd64.deb")
		return
	}
	u := s.receive(c, repo)
	if u == nil {
		return
	}
	defer removeTemp(u.file)
	pkg, err := deb.Read(u.file, u.size)
	if err != nil {
		distroError(c, http.StatusBadRequest, "invalid package: "+err.Error())
		return
	}
	u.name, u.version = pkg.Name, pkg.ArtifactVersion()
	u.title = pkg.Name + " " + pkg.Version + " (" + pkg.Arch + ")"
	u.place, u.places = segs[1]+"/"+segs[2], debSuites
	u.hint = "Give the new build another version, such as one that ends in ~deb12u1"
	u.metadata = map[string]interface{}{
		debControl:          pkg.Control,
		"description":       pkg.Field("Description"),
		"original_filename": pkg.Name + "_" + u.version[strings.IndexByte(u.version, ':')+1:] + ".deb",
	}
	s.distroPublish(c, p, repo, u, nil)
}
