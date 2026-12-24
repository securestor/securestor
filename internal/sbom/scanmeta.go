package sbom

// Keys and states exchanged between the step that prepares an artifact for scanning and the
// scanners that consume the SBOM. They live here so neither side imports the other.
const (
	MetaState          = "sbom_state"
	MetaPath           = "sbom_path"
	MetaError          = "sbom_error"
	MetaFormat         = "sbom_format"
	MetaSource         = "sbom_source"
	MetaComponents     = "sbom_components"
	MetaMissingVersion = "sbom_missing_version"
	MetaMissingPURL    = "sbom_missing_purl"
)

// SourceGenerated is the MetaSource value (and stored source) of an SBOM the registry
// generated itself from the artifact content, as opposed to one the supplier provided.
const SourceGenerated = "generated"

// StagePrefix is the temp file name prefix of the SBOM copy staged for the scanners.
const StagePrefix = "sbom-scan-"

// Values of MetaState.
const (
	StateOK      = "ok"
	StateMissing = "missing"
	StateInvalid = "invalid"
	// StateError means a stored SBOM exists but could not be handed to the scanners.
	StateError = "error"
)
