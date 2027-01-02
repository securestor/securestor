// Package artifacttypes is the single source of truth for repository/artifact types.
// Validators, the API and the UI read from it, so a new type is one Register call
// (plus a scanner workflow) instead of edits across several files.
package artifacttypes

import (
	"sort"
	"sync"
)

const (
	CategoryContainers  = "containers"
	CategoryPackages    = "packages"
	CategoryAI          = "ai"
	CategoryEmbedded    = "embedded"
	CategorySpecialized = "specialized"
)

// Type describes a repository/artifact type and its capabilities.
type Type struct {
	Name        string `json:"value"`
	Label       string `json:"label"`
	Description string `json:"description"`
	Category    string `json:"category"`
	// Signable types can carry a Cosign signature that is verified on scan and download.
	Signable bool `json:"signable"`
	// Versioned types are compared with version ordering (anti-downgrade, OTA).
	Versioned bool `json:"versioned"`
	// OTA types can be published through staged rollouts.
	OTA bool `json:"ota"`
	// Immutable types never replace a published version: package managers pin its hash in
	// lock files.
	Immutable bool `json:"immutable"`
}

var (
	mu       sync.RWMutex
	registry = map[string]Type{}
)

func init() {
	for _, t := range []Type{
		{Name: "docker", Label: "Docker", Description: "Container images", Category: CategoryContainers, Signable: true},
		{Name: "helm", Label: "Helm", Description: "Kubernetes charts", Category: CategoryContainers, Signable: true},
		{Name: "npm", Label: "npm", Description: "Node.js packages", Category: CategoryPackages, Immutable: true},
		{Name: "maven", Label: "Maven", Description: "Java packages", Category: CategoryPackages},
		{Name: "pypi", Label: "PyPI", Description: "Python packages", Category: CategoryPackages, Immutable: true},
		{Name: "nuget", Label: "NuGet", Description: ".NET packages", Category: CategoryPackages, Immutable: true},
		{Name: "go", Label: "Go", Description: "Go modules", Category: CategoryPackages, Immutable: true},
		{Name: "cargo", Label: "Cargo", Description: "Rust crates", Category: CategoryPackages, Immutable: true},
		{Name: "apt", Label: "APT", Description: "Debian and Ubuntu packages", Category: CategoryPackages, Immutable: true},
		{Name: "rpm", Label: "RPM", Description: "Red Hat and Fedora packages", Category: CategoryPackages, Immutable: true},
		{Name: "conan", Label: "Conan", Description: "C and C++ packages", Category: CategoryPackages, Immutable: true},
		{Name: "terraform", Label: "Terraform", Description: "Terraform and OpenTofu modules and providers", Category: CategoryPackages, Immutable: true},
		{Name: "generic", Label: "Generic", Description: "Any file type", Category: CategorySpecialized},
		{Name: "model", Label: "AI Model", Description: "Machine learning models", Category: CategoryAI},
		{Name: "dataset", Label: "Dataset", Description: "Training and evaluation datasets", Category: CategoryAI},
		{Name: "firmware", Label: "Firmware", Description: "Device firmware images", Category: CategoryEmbedded, Signable: true, Versioned: true, OTA: true},
		{Name: "sdk", Label: "SDK", Description: "Development kits and toolchains", Category: CategoryEmbedded, Signable: true, Versioned: true},
		{Name: "fpga", Label: "FPGA", Description: "FPGA bitstreams", Category: CategoryEmbedded, Signable: true, Versioned: true},
		{Name: "ota", Label: "OTA Updates", Description: "Over-the-air update packages", Category: CategoryEmbedded, Signable: true, Versioned: true, OTA: true},
	} {
		registry[t.Name] = t
	}
}

// Register adds or replaces a type. Call it from an init function of the package that owns the type.
func Register(t Type) {
	mu.Lock()
	defer mu.Unlock()
	registry[t.Name] = t
}

// Get returns the type with the given name.
func Get(name string) (Type, bool) {
	mu.RLock()
	defer mu.RUnlock()
	t, ok := registry[name]
	return t, ok
}

// IsValid reports whether name is a known type.
func IsValid(name string) bool {
	_, ok := Get(name)
	return ok
}

// IsImmutable reports whether a published version of this type can never be replaced.
func IsImmutable(name string) bool {
	t, _ := Get(name)
	return t.Immutable
}

// SignsBlob reports whether artifacts of this type can carry a Cosign blob
// signature over the stored file. Container images are signed in the
// registry instead (cosign sign/verify on the image reference), so docker is
// the one type without blob signatures.
func SignsBlob(name string) bool {
	_, ok := Get(name)
	return ok && name != "docker"
}

// IsEmbedded reports whether name belongs to the embedded & IoT category.
func IsEmbedded(name string) bool {
	t, ok := Get(name)
	return ok && t.Category == CategoryEmbedded
}

// All returns every type sorted by category then name.
func All() []Type {
	mu.RLock()
	defer mu.RUnlock()
	out := make([]Type, 0, len(registry))
	for _, t := range registry {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Category != out[j].Category {
			return out[i].Category < out[j].Category
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// Names returns all type names sorted alphabetically.
func Names() []string {
	all := All()
	names := make([]string, len(all))
	for i, t := range all {
		names[i] = t.Name
	}
	sort.Strings(names)
	return names
}
