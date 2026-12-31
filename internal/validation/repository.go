package validation

import (
	"errors"
	"regexp"
	"strings"

	"github.com/securestor/securestor/internal/artifacttypes"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/remoteupstream"
	"github.com/securestor/securestor/internal/security"
)

var repositoryNameRegex = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*[a-z0-9]$`)

func ValidateCreateRepository(req *models.CreateRepositoryRequest) error {
	// Validate name
	if req.Name == "" {
		return errors.New("repository name is required")
	}

	if len(req.Name) < 3 || len(req.Name) > 255 {
		return errors.New("repository name must be between 3 and 255 characters")
	}

	if !repositoryNameRegex.MatchString(req.Name) {
		return errors.New("repository name must contain only lowercase letters, numbers, and hyphens, and must start and end with a letter or number")
	}

	// Validate type
	if !artifacttypes.IsValid(req.Type) {
		return errors.New("invalid repository type")
	}

	// Validate repository type
	validRepoTypes := []string{"local", "remote", "cloud", "virtual"}
	if !contains(validRepoTypes, req.RepositoryType) {
		return errors.New("invalid repository type")
	}

	// A virtual repository holds nothing itself: it resolves from members
	if req.RepositoryType == "virtual" {
		if req.RemoteURL != "" || req.EnableReplication || req.EnableEncryption || req.CloudProvider != "" {
			return errors.New("a virtual repository has no upstream, storage, encryption or replication settings of its own")
		}
	} else if len(req.Members) > 0 || req.DeployRepositoryID != nil {
		return errors.New("members and deploy_repository_id apply to virtual repositories only")
	}

	// Validate remote URL for remote repositories
	if req.RepositoryType == "remote" {
		if req.RemoteURL == "" {
			return errors.New("remote URL is required for remote repositories")
		}
		if !strings.HasPrefix(req.RemoteURL, "http://") && !strings.HasPrefix(req.RemoteURL, "https://") {
			return errors.New("remote URL must start with http:// or https://")
		}

		// A remote repository reads through the proxy, which fetches from a
		// fixed public registry per format, so the URL must name that
		// registry. This allowlist is also the SSRF protection: no other host
		// can be entered, and the proxy checks every address it connects to.
		// (A DNS-based check here used to refuse registry.npmjs.org, which
		// resolves to many addresses.)
		if err := remoteupstream.Check(req.Type, req.RemoteURL); err != nil {
			return err
		}
	}

	// Validate cloud storage settings
	if req.RepositoryType == "cloud" {
		if req.CloudProvider == "" {
			return errors.New("cloud provider is required for cloud repositories")
		}

		validCloudProviders := []string{"s3", "s3-compatible", "github", "aws-ecr", "azure", "gcp"}
		if !contains(validCloudProviders, req.CloudProvider) {
			return errors.New("invalid cloud provider")
		}

		// Validate S3 settings
		if req.CloudProvider == "s3" || req.CloudProvider == "s3-compatible" {
			if req.BucketName == "" {
				return errors.New("bucket name is required for S3 storage")
			}
			if req.AccessKeyID == "" || req.SecretAccessKey == "" {
				return errors.New("access credentials are required for S3 storage")
			}
			if req.CloudProvider == "s3" && req.Region == "" {
				return errors.New("region is required for AWS S3")
			}
			if req.CloudProvider == "s3-compatible" {
				if req.Endpoint == "" {
					return errors.New("endpoint is required for S3-compatible storage")
				}
				// SECURITY: Validate S3-compatible endpoint for SSRF protection
				ssrfProtection := security.NewSSRFProtection(security.SSRFConfig{
					AllowedDomains: nil,   // No domain restriction for S3-compatible endpoints
					AllowPrivate:   false, // Block private IPs in production
				})
				if err := ssrfProtection.ValidateURL(req.Endpoint); err != nil {
					return errors.New("S3 endpoint validation failed: " + err.Error())
				}
			}
		}

		// Validate GitHub settings
		if req.CloudProvider == "github" {
			if req.GithubToken == "" {
				return errors.New("GitHub token is required")
			}
			if req.GithubOrg == "" {
				return errors.New("GitHub organization/username is required")
			}
		}

		// Validate AWS ECR settings
		if req.CloudProvider == "aws-ecr" {
			if req.AccessKeyID == "" || req.SecretAccessKey == "" {
				return errors.New("AWS credentials are required for ECR")
			}
			if req.Region == "" {
				return errors.New("region is required for AWS ECR")
			}
		}
	}

	if req.CopyPolicy != "" && req.CopyPolicy != "inherit" && req.CopyPolicy != "never" {
		return errors.New("copy_policy must be inherit or never")
	}

	// Validate replication settings
	if req.EnableReplication && req.RepositoryType == "local" {
		if len(req.ReplicationBuckets) == 0 {
			return errors.New("at least one replication target is required when replication is enabled")
		}

		validSyncFrequencies := []string{"realtime", "hourly", "daily", "weekly"}
		if req.SyncFrequency != "" && !contains(validSyncFrequencies, req.SyncFrequency) {
			return errors.New("invalid sync frequency")
		}
	}

	// Validate storage limits
	if req.MaxStorageGB < 0 {
		return errors.New("max storage must be positive")
	}

	if req.RetentionDays < 0 {
		return errors.New("retention days must be positive")
	}

	return nil
}

func contains(slice []string, item string) bool {
	for _, s := range slice {
		if s == item {
			return true
		}
	}
	return false
}
