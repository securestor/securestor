package registry

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/rpm"
)

// RPM packages on /rpm/<repository>/, for dnf, yum and zypper:
//
//	/rpm/<repository>/key.asc                                the key that signs the index
//	/rpm/<repository>/<channel>/repodata/repomd.xml, …       the index, made from the database
//	/rpm/<repository>/<channel>/Packages/<epoch>/<file>.rpm  a package
//
//	curl -u ci:<key_id>:<secret> -T hello-1.0-1.x86_64.rpm \
//	    https://<host>/rpm/<repository>/<channel>/
//
// An artifact is named by its package, with the version "<version>-<release>.<architecture>".

const (
	rpmFormat   = "rpm"
	rpmChannels = "rpm_channels"
)

// RPMIndexEntries keeps what the index says about each package. It is only a copy: without an
// entry, the package itself is read.
type RPMIndexEntries interface {
	// Entries returns the entries there are of these artifacts of a tenant, by artifact.
	Entries(ctx context.Context, tenantID uuid.UUID, artifacts []*models.Artifact) (map[uuid.UUID][]byte, error)
	SaveEntry(ctx context.Context, a *models.Artifact, data []byte) error
}

// SQLRPMIndexEntries is the production RPMIndexEntries.
type SQLRPMIndexEntries struct{ DB *sql.DB }

// Entries implements RPMIndexEntries.
func (s SQLRPMIndexEntries) Entries(ctx context.Context, tenantID uuid.UUID, artifacts []*models.Artifact) (map[uuid.UUID][]byte, error) {
	ids, checksums := make([]string, len(artifacts)), make(map[uuid.UUID]string, len(artifacts))
	for i, a := range artifacts {
		ids[i], checksums[a.ID] = a.ID.String(), a.Checksum
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT artifact_id, checksum, data FROM rpm_index_entries
		WHERE tenant_id = $1 AND artifact_id = ANY($2::uuid[])`, tenantID, pq.Array(ids))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[uuid.UUID][]byte, len(artifacts))
	for rows.Next() {
		var id uuid.UUID
		var checksum string
		var data []byte
		if err := rows.Scan(&id, &checksum, &data); err != nil {
			return nil, err
		}
		if checksum == checksums[id] {
			out[id] = data
		}
	}
	return out, rows.Err()
}

// SaveEntry implements RPMIndexEntries.
func (s SQLRPMIndexEntries) SaveEntry(ctx context.Context, a *models.Artifact, data []byte) error {
	_, err := s.DB.ExecContext(ctx, `INSERT INTO rpm_index_entries (artifact_id, tenant_id, checksum, data) VALUES ($1, $2, $3, $4)
		ON CONFLICT (artifact_id) DO UPDATE SET checksum = EXCLUDED.checksum, data = EXCLUDED.data`, a.ID, a.TenantID, a.Checksum, data)
	return err
}

// RegisterRPM mounts the RPM repositories.
func (s *Service) RegisterRPM(r gin.IRoutes) {
	r.Any("/rpm/:repo/*path", s.distro(rpmFormat, s.rpmPublish, s.rpmRead))
}

func (s *Service) rpmRead(c *gin.Context, repo *models.Repository, rel string) {
	channel, file, _ := strings.Cut(rel, "/")
	if !rpm.ValidChannel(channel) {
		distroError(c, http.StatusNotFound, "not found")
		return
	}
	if strings.HasPrefix(file, "repodata/") {
		s.rpmIndexFile(c, repo, channel, file)
		return
	}
	name, version, ok := rpm.ParsePath(file)
	if !ok {
		distroError(c, http.StatusNotFound, "not found")
		return
	}
	s.distroDownload(c, repo, name, version, "application/x-rpm")
}

func (s *Service) rpmIndexFile(c *gin.Context, repo *models.Repository, channel, file string) {
	switch file {
	case "repodata/repomd.xml.key": // where zypper looks for it
		s.distroKey(c, repo)
		return
	case "repodata/repomd.xml", "repodata/repomd.xml.asc":
	default: // the other files have their hash in the name
		if data := s.rpmIndexes.file(repo.ID, channel, file); data != nil {
			c.Data(http.StatusOK, "application/gzip", data)
			return
		}
	}
	ctx := c.Request.Context()
	x, err := s.rpmIndex(ctx, repo, channel)
	if errors.Is(err, ErrNotFound) {
		distroError(c, http.StatusNotFound, "repository "+repo.Name+" has no packages in the channel "+channel)
		return
	}
	if err != nil {
		s.distroFailed(c, repo, "make the package index", err)
		return
	}
	// Not cached by proxies: a stale file does not match the others
	c.Header("Cache-Control", "no-cache")
	named, signature := strings.CutSuffix(file, ".asc")
	data, ok := x.Get(named)
	if !ok {
		distroError(c, http.StatusNotFound, "not found")
		return
	}
	if !signature {
		contentType := "application/gzip"
		if strings.HasSuffix(file, ".xml") {
			contentType = "text/xml; charset=utf-8"
		}
		c.Data(http.StatusOK, contentType, data)
		return
	}
	key, err := s.signingKey(ctx, repo)
	if err != nil {
		s.distroFailed(c, repo, "read the signing key", err)
		return
	}
	// A minute ago for clients whose clock is a little behind
	signed, err := signDetached(key, data, time.Now().Add(-distroClockSkew))
	if err != nil {
		s.distroFailed(c, repo, "sign the package index", err)
		return
	}
	c.Data(http.StatusOK, "application/pgp-signature", signed)
}

func (s *Service) rpmIndex(ctx context.Context, repo *models.Repository, channel string) (*rpm.Index, error) {
	all, err := s.Backend.ListRecords(ctx, repo, "")
	if err != nil {
		return nil, err
	}
	var packages []*models.Artifact
	for _, a := range all {
		if slices.Contains(stringList(a.Metadata[rpmChannels]), channel) {
			packages = append(packages, a)
		}
	}
	if len(packages) == 0 {
		return nil, ErrNotFound
	}
	slices.SortFunc(packages, func(a, b *models.Artifact) int {
		return strings.Compare(a.Name+"\x00"+a.Version, b.Name+"\x00"+b.Version)
	})
	state, latest := sha256.New(), int64(0)
	for _, a := range packages {
		fmt.Fprintf(state, "%s %s %s\n", a.Name, a.Version, a.Checksum)
		latest = max(latest, a.UploadedAt.Unix())
	}
	key := indexKey{repo: repo.ID, place: channel, state: [32]byte(state.Sum(nil))}
	if x, ok := s.rpmIndexes.get(key); ok {
		return x, nil
	}
	entries := map[uuid.UUID][]byte{}
	if s.RPMEntries != nil {
		if entries, err = s.RPMEntries.Entries(ctx, repo.TenantID, packages); err != nil {
			return nil, err
		}
	}
	parts := make([]rpm.Fragments, len(packages))
	for i, a := range packages {
		if data, ok := entries[a.ID]; ok {
			if parts[i], err = unpackRPMEntry(data); err == nil {
				continue
			}
			slog.WarnContext(ctx, "unreadable index entry of an RPM package, reading the package", "component", "registry", "artifact_id", a.ID, "error", err)
		}
		if parts[i], err = s.rpmFragments(ctx, repo, a); err != nil {
			return nil, fmt.Errorf("package %s %s: %w", a.Name, a.Version, err)
		}
		s.saveRPMEntry(ctx, a, parts[i])
	}
	x, err := rpm.Build(parts, latest)
	if err != nil {
		return nil, err
	}
	s.rpmIndexes.add(key, x)
	return x, nil
}

// rpmFragments reads the index entry from the package itself.
func (s *Service) rpmFragments(ctx context.Context, repo *models.Repository, a *models.Artifact) (rpm.Fragments, error) {
	blob, err := s.openArtifact(ctx, repo, a)
	if err != nil {
		return rpm.Fragments{}, err
	}
	defer blob.Close()
	pkg, err := rpm.Read(blob, blob.Size())
	if err != nil {
		return rpm.Fragments{}, err
	}
	return pkg.Fragments(strings.TrimPrefix(a.Checksum, "sha256:"))
}

// saveRPMEntry spares later requests to read the package. They can do without.
func (s *Service) saveRPMEntry(ctx context.Context, a *models.Artifact, f rpm.Fragments) {
	if s.RPMEntries == nil {
		return
	}
	data, err := packRPMEntry(f)
	if err == nil {
		err = s.RPMEntries.SaveEntry(ctx, a, data)
	}
	if err != nil {
		slog.WarnContext(ctx, "could not save the index entry of an RPM package", "component", "registry", "artifact_id", a.ID, "error", err)
	}
}

// An entry is the package's part of the three lists, which are XML and so have no NUL.
func packRPMEntry(f rpm.Fragments) ([]byte, error) {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	if _, err := w.Write(bytes.Join([][]byte{f.Primary, f.Files, f.Other}, []byte{0})); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func unpackRPMEntry(data []byte) (rpm.Fragments, error) {
	r, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return rpm.Fragments{}, err
	}
	plain, err := io.ReadAll(r)
	if err != nil {
		return rpm.Fragments{}, err
	}
	parts := bytes.Split(plain, []byte{0})
	if len(parts) != 3 {
		return rpm.Fragments{}, errors.New("unknown format")
	}
	return rpm.Fragments{Primary: parts[0], Files: parts[1], Other: parts[2]}, nil
}

// rpmPublish stores the package sent as the body of PUT <channel>/<file>.rpm.
func (s *Service) rpmPublish(c *gin.Context, p *Principal, repo *models.Repository, rel string) {
	channel, file, _ := strings.Cut(rel, "/")
	if !rpm.ValidChannel(channel) || !strings.HasSuffix(file, ".rpm") || strings.Contains(file, "/") {
		distroError(c, http.StatusBadRequest, "publish with PUT <channel>/<file>.rpm, for example el9/hello-1.0-1.x86_64.rpm")
		return
	}
	u := s.receive(c, repo)
	if u == nil {
		return
	}
	defer removeTemp(u.file)
	pkg, err := rpm.Read(u.file, u.size)
	if err != nil {
		distroError(c, http.StatusBadRequest, "invalid package: "+err.Error())
		return
	}
	fragments, err := pkg.Fragments(strings.TrimPrefix(u.checksum, "sha256:"))
	if err != nil {
		distroError(c, http.StatusBadRequest, "invalid package: "+err.Error())
		return
	}
	u.name, u.version = pkg.Name, pkg.ArtifactVersion()
	u.title = u.name + "-" + u.version
	u.place, u.places = channel, rpmChannels
	u.hint = "Raise the release of the new build"
	u.metadata = map[string]interface{}{
		"description":       strings.ToValidUTF8(strings.ReplaceAll(pkg.Summary, "\x00", ""), "\uFFFD"),
		"original_filename": u.name + "-" + u.version[strings.IndexByte(u.version, ':')+1:] + ".rpm",
	}
	s.distroPublish(c, p, repo, u, func(a *models.Artifact) { s.saveRPMEntry(c.Request.Context(), a, fragments) })
}
