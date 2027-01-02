package handlers

import (
	"context"
	"crypto/sha1"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"mime/multipart"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/artifactdata"
	"github.com/securestor/securestor/internal/artifacttypes"
	"github.com/securestor/securestor/internal/embedded"
	"github.com/securestor/securestor/internal/encrypt"
	"github.com/securestor/securestor/internal/gomodule"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/repoaccess"
	"github.com/securestor/securestor/internal/repository"
	"github.com/securestor/securestor/internal/service"
	"github.com/securestor/securestor/internal/storage"
	"github.com/securestor/securestor/internal/tfmodule"
	"github.com/securestor/securestor/internal/validation"
	"github.com/securestor/securestor/internal/virtualrepo"
)

const MaxUploadSize = 10 << 30 // 10 GB

// formMemory is how much of a multipart upload is kept in memory; the file
// itself is spooled to a temporary file and streamed into storage.
const formMemory = 1 << 20

type UploadDownloadHandler struct {
	artifactService   *service.ArtifactService
	repositoryService *service.RepositoryService
	encryptionService *encrypt.EncryptionService
	tmkService        *encrypt.TMKService
	policyService     interface{} // Generic policy service to avoid circular dependency
	auditLogService   *service.AuditLogService
	scanService       *service.ScanService
	storeSignature    func(ctx context.Context, tenantID, artifactID uuid.UUID, m *embedded.SignatureMaterial) error
	blobStorage       *storage.BlobStorage
	config            *UploadDownloadConfig

	// downloadGate, if set, can veto a download (for example an unsigned firmware image).
	downloadGate func(ctx context.Context, artifact *models.Artifact) error

	// registryContent, if set, opens artifacts that package clients published (registry.OpenContent).
	registryContent RegistryContent

	// virtual, if set, resolves uploads to virtual repositories.
	virtual *virtualrepo.Store
}

// RegistryContent opens an artifact that a package client published. ok is false for any other
// artifact. packed means that the content was put together from several files, so that it does not
// have the artifact's checksum.
type RegistryContent func(ctx context.Context, a *models.Artifact) (content artifactdata.Reader, packed, ok bool, err error)

// SetRegistryContent sets how artifacts that package clients published are opened.
func (h *UploadDownloadHandler) SetRegistryContent(open RegistryContent) {
	h.registryContent = open
}

func (h *UploadDownloadHandler) openContent(ctx context.Context, a *models.Artifact) (content artifactdata.Reader, packed bool, err error) {
	if h.registryContent != nil {
		if content, packed, ok, err := h.registryContent(ctx, a); ok {
			return content, packed, err
		}
	}
	content, err = h.store().Open(ctx, a)
	return content, false, err
}

// SetVirtualRepositories lets uploads to a virtual repository go to its
// deploy repository.
func (h *UploadDownloadHandler) SetVirtualRepositories(store *virtualrepo.Store) {
	h.virtual = store
}

// deployRepository resolves a virtual repository's deploy repository; it
// answers the request when there is none.
func (h *UploadDownloadHandler) deployRepository(c *gin.Context, repo *models.Repository) (*models.Repository, bool) {
	if h.virtual == nil {
		c.JSON(http.StatusMethodNotAllowed, gin.H{"error": "Repository " + repo.Name + " is a virtual repository and cannot be uploaded to"})
		return nil, false
	}
	_, deploy, err := h.virtual.Members(c.Request.Context(), repo.TenantID, repo.ID)
	if err != nil {
		respondInternal(c, err, "")
		return nil, false
	}
	if deploy == nil {
		c.JSON(http.StatusMethodNotAllowed, gin.H{"error": "Virtual repository " + repo.Name + " has no deploy repository: upload to one of its members"})
		return nil, false
	}
	return deploy, true
}

// SetSignatureStore lets uploads carry a cosign signature (form files
// signature_bundle, or signature with an optional certificate).
func (h *UploadDownloadHandler) SetSignatureStore(fn func(ctx context.Context, tenantID, artifactID uuid.UUID, m *embedded.SignatureMaterial) error) {
	h.storeSignature = fn
}

// SetDownloadGate registers a policy check that runs before an artifact is served.
func (h *UploadDownloadHandler) SetDownloadGate(gate func(ctx context.Context, artifact *models.Artifact) error) {
	h.downloadGate = gate
}

type UploadDownloadConfig struct {
	EncryptionEnabled   bool
	EncryptionEnforced  bool
	EncryptionMode      string
	AWSKMSKeyID         string
	ErasureDataShards   int
	ErasureParityShards int
}

func NewUploadDownloadHandler(
	artifactService *service.ArtifactService,
	repositoryService *service.RepositoryService,
	encryptionService *encrypt.EncryptionService,
	tmkService *encrypt.TMKService,
	policyService interface{},
	auditLogService *service.AuditLogService,
	scanService *service.ScanService,
	blobStorage *storage.BlobStorage,
	config *UploadDownloadConfig,
) *UploadDownloadHandler {
	return &UploadDownloadHandler{
		artifactService:   artifactService,
		repositoryService: repositoryService,
		encryptionService: encryptionService,
		tmkService:        tmkService,
		policyService:     policyService,
		auditLogService:   auditLogService,
		scanService:       scanService,
		blobStorage:       blobStorage,
		config:            config,
	}
}

// store reads and writes artifact content with this handler's encryption settings.
func (h *UploadDownloadHandler) store() *artifactdata.Store {
	return &artifactdata.Store{
		Blobs:      h.blobStorage,
		Encrypt:    h.config.EncryptionEnabled,
		Encryption: h.encryptionService,
		TMK:        h.tmkService,
		KMSKeyID:   h.config.AWSKMSKeyID,
	}
}

// RegisterRoutes registers upload/download routes
func (h *UploadDownloadHandler) RegisterRoutes(rg *gin.RouterGroup) {
	rg.POST("/artifacts/upload", h.UploadArtifact)
	rg.GET("/artifacts/:id/download", h.DownloadArtifact)
	rg.HEAD("/artifacts/:id/download", h.DownloadArtifact)
}

// serverMetadata are the fields registries and scans rely on. An uploader who
// could set them could pass one file off as another.
var serverMetadata = map[string]bool{
	"registry": true, "artifact_type": true, "media_type": true, "manifest_digest": true, "layer_digests": true,
	"child_digests": true, "subject_digest": true, "image": true, "npm_manifest": true, "npm_shasum": true, "npm_integrity": true,
	"npm_dist_tags": true, "nuget_id": true, "nuget_version": true, "nuget_manifest": true, "nuget_listed": true,
	gomodule.MetaGoMod: true, gomodule.MetaSum: true, gomodule.MetaGoModSum: true, gomodule.MetaTime: true,
	"cargo_index": true, "cargo_yanked": true, "deb_control": true, "deb_suites": true, "rpm_channels": true,
	"conan_files": true, "conan_time": true, "conan_info": true, "hf_commit": true, "oci_model": true,
	"storage_id": true, "storage_type": true, "file_path": true,
}

// commitVersion is the version of a model or dataset that a Hugging Face client uploaded.
var commitVersion = regexp.MustCompile(`^[0-9a-f]{40}$`)

func rejectServerMetadata(c *gin.Context, metadata map[string]interface{}) bool {
	for key := range metadata {
		if serverMetadata[key] {
			c.JSON(http.StatusBadRequest, gin.H{"error": "The metadata field " + strconv.Quote(key) + " is set by the server. Choose another name."})
			return true
		}
	}
	return false
}

// UploadArtifact handles artifact upload with streaming and encryption
func (h *UploadDownloadHandler) UploadArtifact(c *gin.Context) {
	// Get tenant ID from context
	tenantIDVal, exists := c.Get("tenant_id")
	if !exists {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "No tenant context found"})
		return
	}
	tenantID, ok := tenantIDVal.(uuid.UUID)
	if !ok {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Invalid tenant ID format"})
		return
	}

	// Parse the form keeping at most 1 MiB in memory: the file part is
	// spooled to a temporary file and streamed from there, so memory use does
	// not grow with the upload. The body is capped at MaxUploadSize.
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, MaxUploadSize+(1<<20))
	if err := c.Request.ParseMultipartForm(formMemory); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "File too large or invalid form data"})
		return
	}
	defer c.Request.MultipartForm.RemoveAll()

	// Get file from form
	file, header, err := c.Request.FormFile("file")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "File is required"})
		return
	}
	defer file.Close()

	// SECURITY: Zip Bomb Protection - Validate archives before processing
	filename := header.Filename
	if validation.IsArchiveFile(filename) {
		// Save to temporary file for validation (archives need file-based validation)
		tempFile, err := os.CreateTemp("", "upload-validation-*"+filepath.Ext(filename))
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create temporary file for validation"})
			return
		}
		tempPath := tempFile.Name()
		defer os.Remove(tempPath) // Clean up temp file

		// Copy uploaded file to temp file
		if _, err := io.Copy(tempFile, file); err != nil {
			tempFile.Close()
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to save file for validation"})
			return
		}
		tempFile.Close()

		// Validate archive safety (zip bomb, compression ratio, file count, etc.)
		limits := validation.DefaultDecompressionLimits()
		if err := validation.ValidateArchiveSafety(tempPath, limits); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{
				"error":   "Archive validation failed",
				"details": err.Error(),
			})
			return
		}

		// Reset file pointer by reopening the temp file
		file.Close()
		file, err = os.Open(tempPath)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to reopen validated file"})
			return
		}
		defer file.Close()
	} else if err := validation.IsZipBomb(file, header.Size, validation.DefaultDecompressionLimits()); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Archive validation failed", "details": err.Error()})
		return
	}

	// Get form data
	name := c.Request.FormValue("name")
	version := c.Request.FormValue("version")
	repositoryID := c.Request.FormValue("repository_id")
	license := c.Request.FormValue("license")
	tagsJSON := c.Request.FormValue("tags")
	metadataJSON := c.Request.FormValue("metadata")
	artifactType := c.Request.FormValue("artifact_type")

	// An optional signature travels with the file, so the upload's own scan
	// verifies it against the repository's trust policy: no second call that
	// needs the new artifact's ID.
	sigMaterial, err := signatureFromForm(c.Request.MultipartForm)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if sigMaterial != nil && h.storeSignature == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Signatures cannot be attached on this server"})
		return
	}

	// Validate required fields
	if name == "" || version == "" || repositoryID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Name, version, and repository are required"})
		return
	}

	// Parse repository ID
	repoID, err := uuid.Parse(repositoryID)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid repository ID format"})
		return
	}

	// Get repository to determine type and tenant
	repo, err := h.repositoryService.GetByID(repoID)
	// SECURITY: only upload into repositories of the caller's own tenant
	if err != nil || !callerMayAccessTenant(c, repo.TenantID) {
		c.JSON(http.StatusNotFound, gin.H{"error": "Repository not found"})
		return
	}
	// An upload to a virtual repository goes to its deploy repository
	if virtualrepo.IsVirtual(repo) {
		if !repoaccess.Require(c, repo.ID, repoaccess.Read) {
			return
		}
		deploy, ok := h.deployRepository(c, repo)
		if !ok {
			return
		}
		repo = deploy
		repoID = deploy.ID // the file is stored in, and belongs to, the deploy repository
	}
	if strings.EqualFold(repo.RepositoryType, "remote") {
		c.JSON(http.StatusMethodNotAllowed, gin.H{"error": "Repository " + repo.Name + " is a remote repository and cannot be uploaded to"})
		return
	}
	// Per-repository permissions: the form names the repository, so the
	// route middleware cannot check it
	if !repoaccess.Require(c, repo.ID, repoaccess.Write) {
		return
	}

	// Parse tags
	var tags []string
	if tagsJSON != "" {
		if err := json.Unmarshal([]byte(tagsJSON), &tags); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid tags JSON format"})
			return
		}
	}

	if err := validation.ArtifactFields(name, version, license, tags); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid artifact: " + err.Error()})
		return
	}

	// Parse metadata
	metadata := make(map[string]interface{})
	if metadataJSON != "" {
		if err := json.Unmarshal([]byte(metadataJSON), &metadata); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{
				"error":         "Invalid metadata JSON format",
				"details":       err.Error(),
				"received_json": metadataJSON,
			})
			return
		}
	}

	if rejectServerMetadata(c, metadata) {
		return
	}

	if repo.Type == "docker" && (artifactType == "manifest" || artifactType == "blob") {
		c.JSON(http.StatusNotImplemented, gin.H{"error": "Push Docker images with docker push (the /v2/ registry API)"})
		return
	}

	if repo.Type == "cargo" { // only the publish request says what the index needs
		c.JSON(http.StatusNotImplemented, gin.H{"error": "Publish Rust crates with cargo publish. The repository's Set me up tab shows how"})
		return
	}

	if repo.Type == "apt" { // the upload does not say which suite the package is for
		c.JSON(http.StatusNotImplemented, gin.H{"error": "Publish Debian packages with curl to the repository's /apt/ address. Its Set me up tab shows how"})
		return
	}

	if repo.Type == "rpm" { // nor which channel
		c.JSON(http.StatusNotImplemented, gin.H{"error": "Publish RPM packages with curl to the repository's /rpm/ address. Its Set me up tab shows how"})
		return
	}

	if (repo.Type == "model" || repo.Type == "dataset") && commitVersion.MatchString(version) { // it would replace the commit
		c.JSON(http.StatusBadRequest, gin.H{"error": "A version of 40 hexadecimal digits is a commit, which only Hugging Face clients make. Choose another version"})
		return
	}

	if repo.Type == "conan" { // a package is several files, and the upload does not say which revision
		c.JSON(http.StatusNotImplemented, gin.H{"error": "Publish Conan packages with conan upload. The repository's Set me up tab shows how"})
		return
	}

	if repo.Type == "terraform" { // the same checks as for one sent to /terraform/
		what, err := "module", error(nil)
		if kind, platform, ok := tfmodule.SplitProvider(name); ok {
			what = "provider"
			if _, _, _, err = tfmodule.ParseProviderFile(tfmodule.ProviderFile(kind, version, platform)); err == nil {
				err = tfmodule.CheckProvider(file, header.Size, kind)
			}
		} else if err = tfmodule.CheckID(name, version); err == nil {
			err = tfmodule.Check(file)
		}
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid Terraform " + what + ": " + err.Error()})
			return
		}
		if _, err := file.Seek(0, io.SeekStart); err != nil {
			respondInternal(c, err, "Failed to store artifact")
			return
		}
	}

	// A Go module is stored as the go command would write it, like one sent to /go/
	var goModule *gomodule.Module
	if repo.Type == "go" {
		built, err := os.CreateTemp("", "go-module-*.zip")
		if err != nil {
			respondInternal(c, err, "Failed to store artifact")
			return
		}
		defer os.Remove(built.Name())
		defer built.Close()
		if goModule, err = gomodule.Build(built, file, header.Size, name, version); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid Go module: " + err.Error()})
			return
		}
		if _, err := built.Seek(0, io.SeekStart); err != nil {
			respondInternal(c, err, "Failed to store artifact")
			return
		}
		file = built
	}

	// The stored file's ID is unique to this upload, so a refused upload can remove its own
	// file without touching another's of the same name and version.
	artifactID := "upload-" + uuid.NewString()
	ctx := c.Request.Context()

	var createdBy uuid.UUID
	if userIDVal, exists := c.Get("user_id"); exists {
		if userID, ok := userIDVal.(uuid.UUID); ok {
			createdBy = userID
		}
	}

	// Stream: file -> SHA-256 -> envelope encryption (if enabled) -> erasure coding
	var content io.Reader = file
	npmSHA1, npmSHA512 := sha1.New(), sha512.New()
	if repo.Type == "npm" {
		content = io.TeeReader(file, io.MultiWriter(npmSHA1, npmSHA512)) // what npm clients verify
	}
	stored, err := h.store().Write(ctx, tenantID, repoID, artifactID, content, createdBy)
	if err != nil {
		respondInternal(c, err, "Failed to store artifact")
		return
	}
	fileSize := stored.Size
	checksum := stored.Checksum()

	// Create artifact record
	licensePtr := (*string)(nil)
	if license != "" {
		licensePtr = &license
	}

	// Extract authenticated user ID from context (enterprise-grade auth integration)
	var uploadedByPtr *string
	if userIDVal, exists := c.Get("user_id"); exists {
		var userIDStr string

		// Handle multiple authentication token formats
		switch v := userIDVal.(type) {
		case uuid.UUID:
			userIDStr = v.String()
		case string:
			// Validate string is a valid UUID
			if _, err := uuid.Parse(v); err == nil {
				userIDStr = v
			} else {
				// Log invalid user ID format but continue (non-blocking)
				slog.WarnContext(c.Request.Context(), "invalid user_id format in request context")
			}
		case *uuid.UUID:
			if v != nil {
				userIDStr = v.String()
			}
		default:
			// Unsupported type - log and continue without user ID
			slog.WarnContext(c.Request.Context(), "unsupported user_id type in request context", "type", fmt.Sprintf("%T", v))
		}

		// Set uploadedByPtr if we successfully extracted a user ID
		if userIDStr != "" {
			uploadedByPtr = &userIDStr
			slog.DebugContext(c.Request.Context(), "artifact upload by authenticated user", "uploaded_by", userIDStr)
		}
	} else {
		// No user_id in context - could be:
		// 1. Anonymous/public upload (if repository allows)
		// 2. API key authentication without user association
		// 3. System/service account upload
		slog.InfoContext(c.Request.Context(), "artifact upload without user context",
			"tenant_id", tenantID, "artifact_name", name, "artifact_version", version)
	}

	artifact := &models.Artifact{
		Name:         name,
		Version:      version,
		Type:         repo.Type,
		RepositoryID: repoID,
		TenantID:     tenantID,
		Size:         fileSize,
		Checksum:     checksum,
		UploadedBy:   uploadedByPtr,
		License:      licensePtr,
		Metadata:     metadata,
		Tags:         tags,
	}

	// Storage and encryption metadata
	stored.Apply(artifact)
	artifact.Metadata["original_filename"] = header.Filename
	artifact.Metadata["file_extension"] = filepath.Ext(header.Filename)
	artifact.Metadata["data_shards"] = h.config.ErasureDataShards
	artifact.Metadata["parity_shards"] = h.config.ErasureParityShards

	if goModule != nil {
		maps.Copy(artifact.Metadata, goModule.Metadata(time.Now()))
	}
	if repo.Type == "npm" {
		artifact.Metadata["npm_shasum"] = hex.EncodeToString(npmSHA1.Sum(nil))
		artifact.Metadata["npm_integrity"] = "sha512-" + base64.StdEncoding.EncodeToString(npmSHA512.Sum(nil))
	}

	// Policy evaluation placeholder - skipped to avoid circular dependency
	// In production, proper policy integration would be implemented
	_ = h.policyService

	create := h.artifactService.Create
	if artifacttypes.IsImmutable(repo.Type) {
		create = h.artifactService.CreateNew
	}
	if err := create(artifact); err != nil {
		// Rollback: delete uploaded shards
		h.blobStorage.DeleteArtifact(ctx, tenantID.String(), repoID.String(), artifactID)
		if errors.Is(err, repository.ErrArtifactExists) {
			c.JSON(http.StatusConflict, gin.H{"error": fmt.Sprintf("%s %s is already published in %s. Published %s versions cannot be replaced: upload a new version, or delete this one first.",
				name, version, repo.Name, repo.Type)})
			return
		}
		respondInternal(c, err, "Failed to create artifact record")
		return
	}

	signatureState := ""
	if sigMaterial != nil {
		if err := h.storeSignature(ctx, tenantID, artifact.ID, sigMaterial); err != nil {
			// The file is stored either way; say so rather than fail the upload.
			slog.WarnContext(ctx, "signature not recorded with upload", "artifact_id", artifact.ID, "error", err)
			signatureState = "failed: " + err.Error()
		} else {
			signatureState = "recorded"
		}
	}

	// Trigger automatic security scan for the uploaded artifact (it also
	// verifies a signature recorded above)
	go h.triggerAutomaticScan(tenantID, artifact)

	// Prepare response
	response := gin.H{
		"id":             artifact.ID,
		"name":           artifact.Name,
		"version":        artifact.Version,
		"type":           artifact.Type,
		"repository":     repo.Name,
		"size":           artifact.Size,
		"size_formatted": formatSize(artifact.Size),
		"checksum":       artifact.Checksum,
		"uploaded_by": func() string {
			if artifact.UploadedBy != nil {
				return *artifact.UploadedBy
			}
			return ""
		}(),
		"uploaded_at":  artifact.UploadedAt.Format(time.RFC3339),
		"storage_type": "erasure_coded",
		"shard_count":  h.config.ErasureDataShards + h.config.ErasureParityShards,
		"message":      "Artifact deployed successfully with erasure coding",
	}
	if signatureState != "" {
		response["signature"] = signatureState
	}

	c.JSON(http.StatusCreated, response)
}

// DownloadArtifact handles artifact download with decryption
func (h *UploadDownloadHandler) DownloadArtifact(c *gin.Context) {
	// Parse artifact ID
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid artifact ID"})
		return
	}

	// Get artifact from database
	artifact, err := h.artifactService.GetByID(id)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Artifact not found"})
		return
	}

	// Check repository public access
	var publicAccess bool
	// This would need database access - for now, assume private
	publicAccess = false

	// If repository is not public, verify tenant access
	if !publicAccess {
		tenantIDVal, exists := c.Get("tenant_id")
		if !exists {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "Authentication required for private repository"})
			return
		}
		tenantID, ok := tenantIDVal.(uuid.UUID)
		if !ok || tenantID != artifact.TenantID {
			c.JSON(http.StatusForbidden, gin.H{"error": "Access denied to this artifact"})
			return
		}
	}

	if h.downloadGate != nil {
		if err := h.downloadGate(c.Request.Context(), artifact); err != nil {
			c.JSON(http.StatusForbidden, gin.H{"error": err.Error(), "code": "policy_violation"})
			return
		}
	}

	// Open the content (decrypting on the fly); nothing is read until served
	ctx := c.Request.Context()
	content, packed, err := h.openContent(ctx, artifact)
	if err != nil {
		if errors.Is(err, artifactdata.ErrNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "Artifact data not found. This artifact may need to be re-uploaded."})
		} else {
			respondInternal(c, err, "Failed to open artifact")
		}
		return
	}
	defer content.Close()

	// Count and audit a download once, not for every range request of it
	firstRequest := c.Request.Method != http.MethodHead &&
		(c.GetHeader("Range") == "" || strings.HasPrefix(c.GetHeader("Range"), "bytes=0-"))
	if firstRequest {
		h.auditDownload(c, artifact, id, content.Size())
	}

	// Determine filename
	filename := ""
	if originalFilename, ok := artifact.Metadata["original_filename"].(string); ok && originalFilename != "" {
		filename = originalFilename
	} else {
		filename = fmt.Sprintf("%s-%s", artifact.Name, artifact.Version)
		if ext, ok := artifact.Metadata["file_extension"].(string); ok && ext != "" {
			if len(ext) > 1 && ext[0] == '.' && !containsOnlyDigits(ext[1:]) {
				filename += ext
			}
		} else {
			switch artifact.Type {
			case "npm":
				filename += ".tgz"
			case "maven":
				filename += ".jar"
			case "pypi":
				filename += ".whl"
			case "nuget":
				filename += ".nupkg"
			case "docker":
				filename += ".json"
			case "helm":
				filename += ".tgz"
			default:
				// Detect file type from the first bytes
				head := make([]byte, 4)
				n, _ := content.ReadAt(head, 0)
				head = head[:n]
				switch {
				case len(head) == 4 && head[0] == 0x1f && head[1] == 0x8b:
					filename += ".tar.gz"
				case len(head) == 4 && head[0] == 0x50 && head[1] == 0x4b && head[2] == 0x03 && head[3] == 0x04:
					filename += ".zip"
				case len(head) == 4 && (head[0] == '{' || head[0] == '['):
					filename += ".json"
				default:
					filename += ".bin"
				}
			}
		}
	}

	// Detect content type
	contentType := "application/octet-stream"
	ext := filepath.Ext(filename)
	switch ext {
	case ".tar", ".tar.gz", ".tgz":
		contentType = "application/gzip"
	case ".zip":
		contentType = "application/zip"
	case ".json":
		contentType = "application/json"
	case ".jar":
		contentType = "application/java-archive"
	case ".war":
		contentType = "application/x-webarchive"
	case ".whl", ".nupkg":
		contentType = "application/zip"
	case ".exe":
		contentType = "application/x-msdownload"
	case ".deb":
		contentType = "application/x-debian-package"
	case ".rpm":
		contentType = "application/x-rpm"
	default:
		// Use artifact type as hint
		switch artifact.Type {
		case "docker":
			contentType = "application/vnd.docker.distribution.manifest.v2+json"
		case "npm":
			contentType = "application/gzip"
		case "maven":
			contentType = "application/java-archive"
		case "pypi":
			contentType = "application/zip"
		}
	}

	// Stream the response; ServeContent answers Range, If-Range and HEAD
	c.Header("Content-Disposition", attachment(filename))
	c.Header("Content-Type", contentType)
	if !packed {
		c.Header("X-Checksum", artifact.Checksum)
	}
	c.Header("X-Artifact-Type", artifact.Type)
	c.Header("Cache-Control", "private, no-store")
	http.ServeContent(c.Writer, c.Request, filename, artifact.UpdatedAt, content)
}

// auditDownload counts a download and records it in the audit log (with a
// separate decryption event for encrypted artifacts).
func (h *UploadDownloadHandler) auditDownload(c *gin.Context, artifact *models.Artifact, id uuid.UUID, size int64) {
	h.artifactService.IncrementDownloads(id)
	if h.auditLogService == nil {
		return
	}
	userID := c.GetString("user_id")
	if userID == "" {
		userID = "anonymous"
	}
	sessionID := c.GetString("session_id")
	ipAddress := c.GetHeader("X-Forwarded-For")
	if ipAddress == "" {
		ipAddress = c.GetHeader("X-Real-IP")
	}
	if ipAddress == "" {
		if host, _, err := net.SplitHostPort(c.Request.RemoteAddr); err == nil {
			ipAddress = host
		} else {
			ipAddress = c.Request.RemoteAddr
		}
	}
	userAgent := c.GetHeader("User-Agent")
	go func() {
		auditCtx := context.Background()
		if artifact.Encrypted {
			h.auditLogService.LogEvent(auditCtx, &service.AuditLogEntry{
				TenantID:     artifact.TenantID.String(),
				EventType:    "artifact_decryption",
				ResourceID:   id.String(),
				ResourceType: "artifact",
				UserID:       &userID,
				Action:       "decrypt_download",
				IPAddress:    ipAddress,
				SessionID:    sessionID,
				Success:      true,
				Metadata: map[string]interface{}{
					"artifact_name":      artifact.Name,
					"artifact_version":   artifact.Version,
					"encryption_version": artifact.EncryptionVersion,
					"encryption_algo":    artifact.EncryptionAlgorithm,
					"plaintext_size":     size,
					"purpose":            "download",
				},
				Timestamp: time.Now(),
			})
		}
		h.auditLogService.LogDownload(auditCtx, artifact.TenantID.String(), id, userID, ipAddress, userAgent, sessionID)
	}()
}

// Helper functions

func formatSize(size int64) string {
	const unit = 1024
	if size < unit {
		return fmt.Sprintf("%d B", size)
	}
	div, exp := int64(unit), 0
	for n := size / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(size)/float64(div), "KMGTPE"[exp])
}

func containsOnlyDigits(s string) bool {
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return len(s) > 0
}

// triggerAutomaticScan initiates a security scan for a newly uploaded artifact
// TriggerScan starts the automatic security scan for a stored artifact in the background.
func (h *UploadDownloadHandler) TriggerScan(artifact *models.Artifact) {
	go h.triggerAutomaticScan(artifact.TenantID, artifact)
}

// ScanImported starts the automatic security scan for an artifact that
// arrived some other way than an upload (for example an air-gapped bundle).
func (h *UploadDownloadHandler) ScanImported(tenantID uuid.UUID, artifact *models.Artifact) {
	go h.triggerAutomaticScan(tenantID, artifact)
}

func (h *UploadDownloadHandler) triggerAutomaticScan(tenantID uuid.UUID, artifact *models.Artifact) {
	// Skip scan if scanService is not available
	if h.scanService == nil {
		return
	}

	// Check if a scan is already in progress for this artifact
	if existingScan, err := h.scanService.GetActiveScan(artifact.ID); err == nil && existingScan != nil {
		slog.Info("scan already in progress, skipping automatic scan", "artifact_id", artifact.ID)
		return
	}

	// Create a full security scan with all scan types enabled
	scan := &models.SecurityScan{
		TenantID:          tenantID,
		ArtifactID:        artifact.ID,
		Status:            "initiated",
		ScanType:          "full",
		Priority:          "normal",
		VulnerabilityScan: true,
		MalwareScan:       true,
		LicenseScan:       true,
		DependencyScan:    true,
		InitiatedBy:       nil, // System-initiated scan
		StartedAt:         time.Now(),
	}

	// Create scan record
	if err := h.scanService.CreateScan(scan); err != nil {
		slog.Error("failed to create automatic scan", "artifact_id", artifact.ID, "error", err)
		return
	}

	slog.Info("automatic security scan initiated",
		"tenant_id", tenantID, "artifact_id", artifact.ID, "artifact_name", artifact.Name, "artifact_version", artifact.Version, "scan_id", scan.ID)

	// Queue the scan for the worker pool
	if err := h.scanService.Submit(context.Background(), artifact, scan); err != nil {
		slog.Error("automatic scan not scheduled", "artifact_id", artifact.ID, "error", err)
	}
}

// maxSignaturePart bounds each signature form file.
const maxSignaturePart = 1 << 20

// signatureFromForm reads the optional signature form files: signature_bundle
// (cosign sign-blob --bundle), or signature (base64) with an optional
// certificate (PEM). It returns nil when none is given.
func signatureFromForm(form *multipart.Form) (*embedded.SignatureMaterial, error) {
	if form == nil {
		return nil, nil
	}
	read := func(field string) (string, error) {
		files := form.File[field]
		if len(files) == 0 {
			return "", nil
		}
		if files[0].Size > maxSignaturePart {
			return "", fmt.Errorf("%s exceeds 1 MiB", field)
		}
		f, err := files[0].Open()
		if err != nil {
			return "", fmt.Errorf("read %s: %w", field, err)
		}
		defer f.Close()
		b, err := io.ReadAll(io.LimitReader(f, maxSignaturePart+1))
		if err != nil {
			return "", fmt.Errorf("read %s: %w", field, err)
		}
		return strings.TrimSpace(string(b)), nil
	}
	bundle, err := read("signature_bundle")
	if err != nil {
		return nil, err
	}
	sig, err := read("signature")
	if err != nil {
		return nil, err
	}
	cert, err := read("certificate")
	if err != nil {
		return nil, err
	}
	switch {
	case bundle == "" && sig == "" && cert == "":
		return nil, nil
	case bundle != "" && sig != "":
		return nil, errors.New("give signature_bundle or signature, not both")
	case bundle == "" && sig == "":
		return nil, errors.New("certificate needs a signature")
	}
	m := &embedded.SignatureMaterial{Signature: sig, Certificate: cert}
	if bundle != "" {
		m = &embedded.SignatureMaterial{Bundle: json.RawMessage(bundle)}
	}
	if err := m.Validate(); err != nil {
		return nil, fmt.Errorf("signature: %w", err)
	}
	return m, nil
}
