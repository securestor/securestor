package registry

import (
	"cmp"
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/xml"
	"hash"
	"io"
	"log/slog"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/securestor/securestor/internal/depversions"
	"github.com/securestor/securestor/internal/models"
)

// Maven on /maven/<repository>/: for Maven, Gradle and the like. A
// remote repository is served from Maven Central through the proxy:
//
//	<mirror><url>https://<host>/maven/<repository>/</url></mirror>  (with an API key as the password)
//
// A hosted repository serves the artifacts whose name is their path in the
// Maven layout (com/acme/core/1.0.0/core-1.0.0.jar), as securestor-migrate
// and `mvn deploy` (maven_deploy.go) store them. Checksum files and
// maven-metadata.xml are generated.

// RegisterMaven mounts the Maven endpoint.
func (s *Service) RegisterMaven(r gin.IRoutes) {
	r.GET("/maven/:repo/*path", s.maven)
	r.HEAD("/maven/:repo/*path", s.maven)
	r.PUT("/maven/:repo/*path", s.mavenPut)
}

func mavenError(c *gin.Context, status int, msg string) {
	if status == http.StatusUnauthorized {
		c.Header("WWW-Authenticate", `Basic realm="SecureStor Maven"`)
	}
	c.AbortWithStatus(status)
	c.Writer.Header().Set("Content-Type", "text/plain; charset=utf-8")
	c.Writer.WriteString(msg + "\n")
}

func (s *Service) maven(c *gin.Context) {
	p, repo, status, msg := s.access(c, c.Param("repo"), "maven", false)
	if status != 0 {
		mavenError(c, status, msg)
		return
	}
	file := strings.TrimPrefix(c.Param("path"), "/")
	if file == "" {
		mavenError(c, http.StatusNotFound, "not found")
		return
	}
	fromRemote := func(upstream *models.Repository) {
		if status, msg := s.serveRemote(c, p, upstream, file, "/maven/"+repo.Name); status != 0 {
			mavenError(c, status, msg)
		}
	}
	if IsRemote(repo) {
		fromRemote(repo)
		return
	}
	local := func() { s.mavenLocal(c, repo, file) }
	if !localThenRemote(c, repo, local, fromRemote) {
		local()
	}
}

var mavenChecksums = map[string]func() hash.Hash{".md5": md5.New, ".sha1": sha1.New, ".sha256": sha256.New, ".sha512": sha512.New}

const mavenMetadataFile = "maven-metadata.xml"

// mavenLocal serves a file of a hosted (or virtual) repository, its checksum,
// or generated metadata.
func (s *Service) mavenLocal(c *gin.Context, repo *models.Repository, file string) {
	ctx := c.Request.Context()
	fail := func(err error) {
		slog.ErrorContext(ctx, "maven read failed", "component", "registry", "repository_id", repo.ID, "path", file, "error", err)
		mavenError(c, http.StatusInternalServerError, "failed to read "+file)
	}
	a, err := s.mavenArtifact(ctx, repo, file)
	if err != nil {
		fail(err)
		return
	}
	var sum hash.Hash
	target := file
	if a == nil {
		if mk := mavenChecksums[path.Ext(file)]; mk != nil {
			sum, target = mk(), strings.TrimSuffix(file, path.Ext(file))
			if a, err = s.mavenArtifact(ctx, repo, target); err != nil {
				fail(err)
				return
			}
		}
	}

	var content io.Reader
	switch {
	case a != nil:
		if err := s.checkDownload(ctx, a); err != nil {
			c.Header("X-SecureStor-Policy", "blocked")
			mavenError(c, http.StatusForbidden, "blocked by SecureStor security policy: "+err.Error())
			return
		}
		if sum != nil {
			if known := storedMavenChecksum(a, path.Ext(file)); known != "" {
				c.Data(http.StatusOK, "text/plain; charset=utf-8", []byte(known))
				return
			}
		}
		blob, err := s.openArtifact(ctx, repo, a)
		if err != nil {
			fail(err)
			return
		}
		defer blob.Close()
		if sum == nil {
			serveBlob(c, path.Base(file), mavenContentType(file), blob)
			return
		}
		content = blob.Reader()
	case path.Base(target) == mavenMetadataFile:
		names, err := s.Backend.ListNames(ctx, repo, path.Dir(target)+"/")
		if err != nil {
			fail(err)
			return
		}
		doc := mavenMetadata(path.Dir(target), names)
		if doc == nil {
			mavenError(c, http.StatusNotFound, "not found")
			return
		}
		c.Header("Cache-Control", "no-cache")
		if sum == nil {
			c.Data(http.StatusOK, "application/xml", doc)
			return
		}
		content = strings.NewReader(string(doc))
	default:
		mavenError(c, http.StatusNotFound, "not found")
		return
	}
	if _, err := io.Copy(sum, content); err != nil {
		fail(err)
		return
	}
	c.Data(http.StatusOK, "text/plain; charset=utf-8", []byte(hex.EncodeToString(sum.Sum(nil))))
}

// mavenArtifact finds the artifact stored under a path, or nil. The newest one
// counts, of the first member that has it when repo is virtual.
func (s *Service) mavenArtifact(ctx context.Context, repo *models.Repository, file string) (*models.Artifact, error) {
	list, err := s.Backend.ListArtifacts(ctx, repo, file)
	if err != nil {
		return nil, err
	}
	var found *models.Artifact
	for _, a := range list {
		if found == nil || a.RepositoryID == found.RepositoryID {
			found = a
		}
	}
	return found, nil
}

func mavenContentType(file string) string {
	switch path.Ext(file) {
	case ".jar", ".war", ".ear", ".aar":
		return "application/java-archive"
	case ".pom", ".xml":
		return "application/xml"
	}
	return "application/octet-stream"
}

type mavenMetadataDoc struct {
	XMLName    xml.Name `xml:"metadata"`
	Model      string   `xml:"modelVersion,attr"`
	GroupID    string   `xml:"groupId"`
	ArtifactID string   `xml:"artifactId"`
	Version    string   `xml:"version,omitempty"`
	Versioning struct {
		Latest           string                 `xml:"latest,omitempty"`
		Release          string                 `xml:"release,omitempty"`
		Snapshot         *mavenSnapshot         `xml:"snapshot"`
		Versions         []string               `xml:"versions>version,omitempty"`
		LastUpdated      string                 `xml:"lastUpdated,omitempty"`
		SnapshotVersions []mavenSnapshotVersion `xml:"snapshotVersions>snapshotVersion,omitempty"`
	} `xml:"versioning"`
}

type mavenSnapshot struct {
	Timestamp   string `xml:"timestamp"`
	BuildNumber int    `xml:"buildNumber"`
}

type mavenSnapshotVersion struct {
	Classifier string `xml:"classifier,omitempty"`
	Extension  string `xml:"extension"`
	Value      string `xml:"value"`
	Updated    string `xml:"updated"`
}

// mavenMetadata generates the maven-metadata.xml of a directory from the paths
// stored under it: the versions of <group>/<artifact>, or the builds of
// <group>/<artifact>/<version>-SNAPSHOT. It returns nil when there are none.
func mavenMetadata(dir string, names []string) []byte {
	doc := mavenMetadataDoc{Model: "1.1.0"}
	artifactDir := dir
	ok := false
	if strings.HasSuffix(dir, "-SNAPSHOT") {
		artifactDir, doc.Version = path.Dir(dir), path.Base(dir)
	}
	group := path.Dir(artifactDir)
	if group == "." || group == "/" {
		return nil
	}
	doc.GroupID, doc.ArtifactID = strings.ReplaceAll(group, "/", "."), path.Base(artifactDir)
	if doc.Version != "" {
		ok = doc.addSnapshots(dir, names)
	} else {
		ok = doc.addVersions(dir, names)
	}
	if !ok {
		return nil
	}
	out, err := xml.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil
	}
	return append([]byte(xml.Header), append(out, '\n')...)
}

func (d *mavenMetadataDoc) addVersions(dir string, names []string) bool {
	v := &d.Versioning
	for _, n := range names {
		version, file, ok := strings.Cut(strings.TrimPrefix(n, dir+"/"), "/")
		// Snapshot files carry a timestamp instead of "SNAPSHOT"
		if ok && strings.HasPrefix(file, d.ArtifactID+"-"+strings.TrimSuffix(version, "SNAPSHOT")) && !slices.Contains(v.Versions, version) {
			v.Versions = append(v.Versions, version)
		}
	}
	if len(v.Versions) == 0 {
		return false
	}
	slices.SortFunc(v.Versions, func(a, b string) int {
		if n, ok := depversions.Compare(a, b); ok && n != 0 {
			return n
		}
		return strings.Compare(a, b)
	})
	v.Latest = v.Versions[len(v.Versions)-1]
	for _, version := range v.Versions {
		if !strings.HasSuffix(version, "-SNAPSHOT") {
			v.Release = version
		}
	}
	return true
}

// <timestamp>-<build>[-<classifier>].<extension>
var mavenBuildRe = regexp.MustCompile(`^(\d{8}\.\d{6})-(\d+)(?:-([^.]+))?\.(.+)$`)

func (d *mavenMetadataDoc) addSnapshots(dir string, names []string) bool {
	base := strings.TrimSuffix(d.Version, "SNAPSHOT") // "1.1-"
	newest := map[string]mavenSnapshotVersion{}
	builds := map[string]mavenSnapshot{}
	order := func(a, b mavenSnapshot) int {
		return cmp.Or(strings.Compare(a.Timestamp, b.Timestamp), a.BuildNumber-b.BuildNumber)
	}
	v := &d.Versioning
	for _, n := range names {
		file, ok := strings.CutPrefix(n, dir+"/"+d.ArtifactID+"-"+base)
		m := mavenBuildRe.FindStringSubmatch(file)
		if !ok || m == nil || mavenChecksums[path.Ext(file)] != nil {
			continue
		}
		build, err := strconv.Atoi(m[2])
		if err != nil {
			continue
		}
		b := mavenSnapshot{Timestamp: m[1], BuildNumber: build}
		if v.Snapshot == nil || order(b, *v.Snapshot) > 0 {
			v.Snapshot = &b
		}
		key := m[3] + "\x00" + m[4]
		if old, seen := builds[key]; !seen || order(b, old) > 0 {
			builds[key] = b
			newest[key] = mavenSnapshotVersion{Classifier: m[3], Extension: m[4],
				Value: base + m[1] + "-" + m[2], Updated: strings.Replace(m[1], ".", "", 1)}
		}
	}
	if v.Snapshot == nil {
		return false
	}
	v.LastUpdated = strings.Replace(v.Snapshot.Timestamp, ".", "", 1)
	for _, sv := range newest {
		v.SnapshotVersions = append(v.SnapshotVersions, sv)
	}
	slices.SortFunc(v.SnapshotVersions, func(a, b mavenSnapshotVersion) int {
		return cmp.Or(strings.Compare(a.Classifier, b.Classifier), strings.Compare(a.Extension, b.Extension))
	})
	return true
}
