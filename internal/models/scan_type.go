package models

const (
	// MetaOCIModel is the metadata field with the format of an AI model that was pushed to a
	// Docker repository. Only the server sets it.
	MetaOCIModel = "oci_model"
	// ScanTypeModel is the type of AI models.
	ScanTypeModel = "model"
)

// ScanType is the type whose scan workflow applies to the artifact.
func (a *Artifact) ScanType() string {
	if format, _ := a.Metadata[MetaOCIModel].(string); format != "" {
		return ScanTypeModel
	}
	return a.Type
}
