package registry

import (
	"archive/zip"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/repository"
	"github.com/securestor/securestor/internal/validation"
)

// Uploads by `mvn deploy`, Gradle's maven-publish and the like: one PUT per
// file, each followed by its checksums, and maven-metadata.xml at the end.
//
// The checksums are compared with what was stored. The metadata is taken and
// dropped, since it is generated on every read: the client's copy would lose
// versions when two builds deploy at once.

// metaMavenChecksums is the artifact metadata that keeps a file's checksums
// (extension → hex), so that reading one does not read the file.
const metaMavenChecksums = "maven_checksums"

// maxMavenSmallFile bounds the uploads that are read into memory.
const maxMavenSmallFile = 8 << 20

// mavenFile is a file's place in the Maven layout.
type mavenFile struct {
	version string // the directory: "1.0" or "1.1-SNAPSHOT"
	// mutable: a snapshot file without a build timestamp, which every deploy
	// replaces (sbt, and uniqueVersion=false in old Maven versions)
	mutable bool
}

// parseMavenPath checks <group>/<artifact>/<version>/<artifact>-<version>[-<classifier>].<extension>.
// Clients could not find a file with another name.
func parseMavenPath(file string) (mavenFile, error) {
	segs := strings.Split(file, "/")
	for _, s := range segs {
		if s == "" || s[0] == '.' || strings.ContainsAny(s, "\\:\"<>|?*[](){}, ") {
			return mavenFile{}, errors.New("the path has a part that Maven does not allow")
		}
	}
	if len(segs) < 4 {
		return mavenFile{}, errors.New("the path must be <group>/<artifact>/<version>/<file>")
	}
	artifact, version, name := segs[len(segs)-3], segs[len(segs)-2], segs[len(segs)-1]
	f := mavenFile{version: version}
	wrong := fmt.Errorf("the file name must start with %s-%s", artifact, version)
	rest, ok := strings.CutPrefix(name, artifact+"-")
	if !ok {
		return f, wrong
	}
	if base, snapshot := strings.CutSuffix(version, "SNAPSHOT"); snapshot {
		if build, ok := strings.CutPrefix(rest, base); ok && mavenBuildRe.MatchString(build) {
			return f, validation.ArtifactFields(file, version, "", nil)
		}
		f.mutable = true
	}
	rest, ok = strings.CutPrefix(rest, version)
	if !ok || len(rest) < 2 || (rest[0] != '-' && rest[0] != '.') || !strings.Contains(rest, ".") {
		return f, wrong
	}
	return f, validation.ArtifactFields(file, version, "", nil)
}

// mavenPut stores a deployed file.
func (s *Service) mavenPut(c *gin.Context) {
	p, repo, status, msg := s.access(c, c.Param("repo"), "maven", true)
	if status != 0 {
		mavenError(c, status, msg)
		return
	}
	file := strings.TrimPrefix(c.Param("path"), "/")
	target, ext := file, path.Ext(file)
	if mavenChecksums[ext] != nil {
		target = strings.TrimSuffix(file, ext)
	}
	switch {
	case path.Base(target) == mavenMetadataFile:
		if _, err := io.Copy(io.Discard, http.MaxBytesReader(c.Writer, c.Request.Body, maxMavenSmallFile)); err != nil {
			mavenError(c, http.StatusBadRequest, "failed to read "+file)
			return
		}
		c.Status(http.StatusCreated)
	case target != file:
		s.mavenPutChecksum(c, repo, target, ext)
	default:
		s.mavenPutFile(c, p, repo, file)
	}
}

// mavenPutChecksum compares a deployed checksum with the stored file.
func (s *Service) mavenPutChecksum(c *gin.Context, repo *models.Repository, target, ext string) {
	ctx := c.Request.Context()
	body, err := readLimited(c.Request.Body, 4<<10)
	// "<hex>", or "<hex>  <file name>" as sha256sum prints it
	fields := strings.Fields(string(body))
	if err != nil || len(fields) == 0 {
		mavenError(c, http.StatusBadRequest, "not a checksum file")
		return
	}
	a, err := s.mavenArtifact(ctx, repo, target)
	if err != nil {
		slog.ErrorContext(ctx, "maven checksum not checked", "component", "registry", "repository_id", repo.ID, "path", target, "error", err)
		mavenError(c, http.StatusInternalServerError, "failed to check the checksum")
		return
	}
	if a == nil {
		mavenError(c, http.StatusNotFound, "upload "+path.Base(target)+" before its checksum")
		return
	}
	// Files that came in another way have no checksums noted; theirs are
	// calculated on every read, and this one is not needed.
	if want := storedMavenChecksum(a, ext); want != "" && !strings.EqualFold(want, fields[0]) {
		mavenError(c, http.StatusBadRequest, "the checksum does not match "+path.Base(target)+" as it was received")
		return
	}
	c.Status(http.StatusCreated)
}

func storedMavenChecksum(a *models.Artifact, ext string) string {
	switch sums := a.Metadata[metaMavenChecksums].(type) {
	case map[string]interface{}:
		v, _ := sums[strings.TrimPrefix(ext, ".")].(string)
		return v
	}
	return ""
}

func (s *Service) mavenPutFile(c *gin.Context, p *Principal, repo *models.Repository, file string) {
	ctx := c.Request.Context()
	place, err := parseMavenPath(file)
	if err != nil {
		mavenError(c, http.StatusBadRequest, "cannot store "+file+": "+err.Error())
		return
	}
	fail := func(what string, err error) {
		slog.ErrorContext(ctx, "maven deploy failed", "component", "registry", "repository_id", repo.ID, "path", file, "step", what, "error", err)
		mavenError(c, http.StatusInternalServerError, "failed to "+what)
	}

	// Kept on disk first, to check it before anything is stored
	if err := os.MkdirAll(s.UploadDir, 0o700); err != nil {
		fail("stage the upload", err)
		return
	}
	tmp, err := os.CreateTemp(s.UploadDir, "maven-*.data")
	if err != nil {
		fail("stage the upload", err)
		return
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	sums := map[string]io.Writer{}
	writers := []io.Writer{tmp}
	for ext, mk := range mavenChecksums {
		h := mk()
		sums[ext] = h
		writers = append(writers, h)
	}
	size, err := io.Copy(io.MultiWriter(writers...), io.LimitReader(c.Request.Body, s.maxBlob()+1))
	switch {
	case err != nil:
		mavenError(c, http.StatusBadRequest, "failed to read the upload")
		return
	case size > s.maxBlob():
		mavenError(c, http.StatusRequestEntityTooLarge, errTooLarge.Error())
		return
	case size == 0:
		mavenError(c, http.StatusBadRequest, "the file is empty")
		return
	}
	if err := checkMavenFile(tmp, size, file); err != nil {
		mavenError(c, http.StatusBadRequest, "invalid file: "+err.Error())
		return
	}
	checksums := map[string]interface{}{}
	for ext, w := range sums {
		checksums[strings.TrimPrefix(ext, ".")] = hex.EncodeToString(w.(interface{ Sum([]byte) []byte }).Sum(nil))
	}
	sha256Sum := "sha256:" + checksums["sha256"].(string)

	// By path alone, as reads look files up
	existing, err := s.mavenArtifact(ctx, repo, file)
	if err != nil {
		fail("look the file up", err)
		return
	}
	if existing != nil {
		if "sha256:"+strings.TrimPrefix(existing.Checksum, "sha256:") == sha256Sum {
			c.Status(http.StatusOK) // a deploy that failed half-way is run again
			return
		}
		if !place.mutable {
			s.mavenExists(c, p, repo, existing)
			return
		}
	}

	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		fail("read the upload", err)
		return
	}
	storageID := "maven-" + uuid.NewString()
	if err := s.putStream(ctx, repo, storageID, tmp); err != nil {
		fail("store the file", err)
		return
	}
	a := s.newArtifact(p, repo, file, place.version, size, sha256Sum, storageID, map[string]interface{}{
		"original_filename": path.Base(file),
		metaMavenChecksums:  checksums,
	})
	if existing != nil {
		a.Version = existing.Version
		err = s.replace(ctx, repo, a, existing, storageID)
	} else {
		err = s.publish(ctx, repo, a, storageID)
	}
	switch {
	case errors.Is(err, ErrExists): // deployed by someone else since the check above
		s.mavenExists(c, p, repo, a)
		return
	case errors.Is(err, repository.ErrSameFile):
		mavenError(c, http.StatusForbidden, err.Error())
		return
	case errors.Is(err, repository.ErrUnderLegalHold):
		mavenError(c, http.StatusForbidden, path.Base(file)+" is under a legal hold and cannot be replaced")
		return
	case errors.Is(err, repository.ErrPromoted):
		mavenError(c, http.StatusForbidden, path.Base(file)+" belongs to a promoted build and cannot be replaced")
		return
	case errors.Is(err, repository.ErrReleased):
		mavenError(c, http.StatusForbidden, path.Base(file)+" cannot be replaced. "+repository.ReleaseViolation(err).Error())
		return
	case err != nil:
		fail("record the file", err)
		return
	}
	s.audit(c, p, "registry.push", "maven", repo, a, true, "")
	s.scan(a)
	c.Status(http.StatusCreated)
}

// mavenExists refuses another file for a published version. Maven shows only
// the status, so the reason is in the audit log too.
func (s *Service) mavenExists(c *gin.Context, p *Principal, repo *models.Repository, a *models.Artifact) {
	s.audit(c, p, "registry.denied", "maven", repo, a, false, "already published with other content")
	mavenError(c, http.StatusConflict, path.Base(a.Name)+" is already published; versions are immutable, deploy a new version")
}

// checkMavenFile refuses archives and POMs that no client could read.
func checkMavenFile(f io.ReaderAt, size int64, name string) error {
	switch path.Ext(name) {
	case ".jar", ".war", ".ear", ".aar":
		if _, err := zip.NewReader(f, size); err != nil {
			return errors.New(path.Base(name) + " is not a zip archive")
		}
	case ".pom":
		if size > maxMavenSmallFile {
			return errors.New("the POM is too large")
		}
		d := xml.NewDecoder(io.NewSectionReader(f, 0, size))
		// Only the structure matters here, not the text
		d.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil }
		d.Strict = false
		for {
			t, err := d.Token()
			if err != nil {
				return errors.New("the POM is not XML")
			}
			if e, ok := t.(xml.StartElement); ok {
				if e.Name.Local != "project" {
					return errors.New("the POM has no <project>")
				}
				return nil
			}
		}
	}
	return nil
}
