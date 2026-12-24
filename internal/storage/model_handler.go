package storage

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"strings"
)

// AIModelHandler handles AI/ML model storage and metadata extraction
type AIModelHandler struct {
	basePath string
}

// AIModelType represents supported model types
type AIModelType string

const (
	ModelTypePyTorch     AIModelType = "pytorch"
	ModelTypeTensorFlow  AIModelType = "tensorflow"
	ModelTypeKeras       AIModelType = "keras"
	ModelTypeONNX        AIModelType = "onnx"
	ModelTypeScikitLearn AIModelType = "scikit-learn"
	ModelTypeXGBoost     AIModelType = "xgboost"
	ModelTypeLightGBM    AIModelType = "lightgbm"
	ModelTypeCustom      AIModelType = "custom"
)

// AIModelMetadata represents extracted model metadata
type AIModelMetadata struct {
	ModelType           string                   `json:"model_type"`
	Framework           string                   `json:"framework"`
	FrameworkVersion    string                   `json:"framework_version,omitempty"`
	PythonVersion       string                   `json:"python_version,omitempty"`
	ModelSizeBytes      int64                    `json:"model_size_bytes"`
	ModelSizeMB         float64                  `json:"model_size_mb"`
	Architecture        string                   `json:"architecture,omitempty"`
	TotalParameters     int64                    `json:"total_parameters,omitempty"`
	TrainableParameters int64                    `json:"trainable_parameters,omitempty"`
	InputShape          []map[string]interface{} `json:"input_shape,omitempty"`
	OutputShape         []map[string]interface{} `json:"output_shape,omitempty"`
	CustomMetadata      map[string]interface{}   `json:"custom_metadata,omitempty"`
}

// NewAIModelHandler creates a new AI model handler
func NewAIModelHandler(basePath string) *AIModelHandler {
	return &AIModelHandler{basePath: basePath}
}

// ValidatePackage validates an AI model package
func (h *AIModelHandler) ValidatePackage(reader io.Reader, filename string) error {
	modelType, err := h.DetectModelType(filename)
	if err != nil {
		return fmt.Errorf("invalid model file: %w", err)
	}

	// Read first few bytes to validate file signature
	buf := make([]byte, 512)
	if _, err := reader.Read(buf); err != nil && err != io.EOF {
		return fmt.Errorf("failed to read file signature: %w", err)
	}

	switch modelType {
	case ModelTypePyTorch:
		return h.validatePyTorchModel(buf, filename)
	case ModelTypeONNX:
		return h.validateONNXModel(buf, filename)
	case ModelTypeTensorFlow, ModelTypeKeras:
		return h.validateTensorFlowModel(buf, filename)
	case ModelTypeScikitLearn, ModelTypeXGBoost, ModelTypeLightGBM:
		return h.validatePickleModel(buf, filename)
	default:
		return fmt.Errorf("unsupported model type: %s", modelType)
	}
}

// DetectModelType detects the model type based on file extension
func (h *AIModelHandler) DetectModelType(filename string) (AIModelType, error) {
	ext := strings.ToLower(filepath.Ext(filename))

	switch ext {
	case ".pt", ".pth":
		return ModelTypePyTorch, nil
	case ".onnx":
		return ModelTypeONNX, nil
	case ".h5", ".hdf5":
		return ModelTypeKeras, nil
	case ".pb":
		return ModelTypeTensorFlow, nil
	case ".pkl", ".pickle", ".joblib":
		return ModelTypeScikitLearn, nil
	case ".model", ".txt":
		// Could be XGBoost or LightGBM text format
		if strings.Contains(strings.ToLower(filename), "xgboost") {
			return ModelTypeXGBoost, nil
		}
		if strings.Contains(strings.ToLower(filename), "lightgbm") {
			return ModelTypeLightGBM, nil
		}
		return ModelTypeCustom, nil
	case ".zip":
		// Could be TensorFlow SavedModel or custom format
		return h.detectZippedModelType(filename)
	default:
		return ModelTypeCustom, nil
	}
}

// validatePyTorchModel validates PyTorch .pt or .pth files
func (h *AIModelHandler) validatePyTorchModel(buf []byte, _ string) error {
	// PyTorch files use pickle/zip format
	// Check for ZIP signature (PK\x03\x04) which PyTorch uses
	if len(buf) < 4 {
		return fmt.Errorf("file too small to be a valid PyTorch model")
	}

	// PyTorch models are typically ZIP archives
	if buf[0] == 0x50 && buf[1] == 0x4B && buf[2] == 0x03 && buf[3] == 0x04 {
		return nil // Valid ZIP signature
	}

	// Also accept pickle protocol signatures (0x80, 0x02-0x05)
	if buf[0] == 0x80 && buf[1] >= 0x02 && buf[1] <= 0x05 {
		return nil // Valid pickle signature
	}

	return fmt.Errorf("invalid PyTorch model file format")
}

// validateONNXModel validates ONNX .onnx files
func (h *AIModelHandler) validateONNXModel(buf []byte, _ string) error {
	// ONNX files are Protocol Buffer format
	// Check for protobuf signature
	if len(buf) < 2 {
		return fmt.Errorf("file too small to be a valid ONNX model")
	}

	// Basic validation - ONNX files typically start with specific bytes
	// More sophisticated validation would parse the protobuf
	if buf[0] == 0x08 || buf[0] == 0x0a {
		return nil // Likely protobuf format
	}

	return fmt.Errorf("invalid ONNX model file format")
}

// validateTensorFlowModel validates TensorFlow/Keras .h5, .pb files
func (h *AIModelHandler) validateTensorFlowModel(buf []byte, filename string) error {
	ext := strings.ToLower(filepath.Ext(filename))

	if ext == ".h5" || ext == ".hdf5" {
		// HDF5 file signature: \x89HDF\r\n\x1a\n
		if len(buf) < 8 {
			return fmt.Errorf("file too small to be a valid HDF5 file")
		}
		if buf[0] == 0x89 && buf[1] == 'H' && buf[2] == 'D' && buf[3] == 'F' {
			return nil
		}
		return fmt.Errorf("invalid HDF5 file format")
	}

	if ext == ".pb" {
		// Protocol buffer format (TensorFlow SavedModel)
		if len(buf) < 2 {
			return fmt.Errorf("file too small to be a valid TensorFlow model")
		}
		// Basic validation for protobuf
		return nil
	}

	return fmt.Errorf("unsupported TensorFlow model format: %s", ext)
}

// validatePickleModel validates pickle-based model files
func (h *AIModelHandler) validatePickleModel(buf []byte, _ string) error {
	// Pickle protocol signatures
	if len(buf) < 2 {
		return fmt.Errorf("file too small to be a valid pickle file")
	}

	// Check for pickle protocol signature (0x80, 0x02-0x05)
	if buf[0] == 0x80 && buf[1] >= 0x02 && buf[1] <= 0x05 {
		return nil
	}

	// Also accept older pickle formats starting with '(' or ']'
	if buf[0] == '(' || buf[0] == ']' || buf[0] == 0x80 {
		return nil
	}

	return fmt.Errorf("invalid pickle model file format")
}

// detectZippedModelType detects model type for ZIP archives
func (h *AIModelHandler) detectZippedModelType(filename string) (AIModelType, error) {
	// Could be TensorFlow SavedModel, PyTorch, or custom
	lowerName := strings.ToLower(filename)

	if strings.Contains(lowerName, "tensorflow") || strings.Contains(lowerName, "savedmodel") {
		return ModelTypeTensorFlow, nil
	}
	if strings.Contains(lowerName, "pytorch") || strings.Contains(lowerName, "torch") {
		return ModelTypePyTorch, nil
	}

	return ModelTypeCustom, nil
}

// ExtractMetadata extracts comprehensive metadata from model files
func (h *AIModelHandler) ExtractMetadata(reader io.Reader, filename string) (map[string]interface{}, error) {
	modelType, err := h.DetectModelType(filename)
	if err != nil {
		return nil, err
	}

	// Read entire file into buffer for metadata extraction
	var buf bytes.Buffer
	fileSize, err := io.Copy(&buf, reader)
	if err != nil {
		return nil, fmt.Errorf("failed to read model file: %w", err)
	}

	metadata := AIModelMetadata{
		ModelType:      string(modelType),
		ModelSizeBytes: fileSize,
		ModelSizeMB:    float64(fileSize) / (1024 * 1024),
	}

	// Extract type-specific metadata
	switch modelType {
	case ModelTypePyTorch:
		if err := h.extractPyTorchMetadata(&buf, &metadata); err != nil {
			return nil, err
		}
	case ModelTypeONNX:
		if err := h.extractONNXMetadata(&buf, &metadata); err != nil {
			return nil, err
		}
	case ModelTypeTensorFlow, ModelTypeKeras:
		if err := h.extractTensorFlowMetadata(&buf, filename, &metadata); err != nil {
			return nil, err
		}
	case ModelTypeScikitLearn, ModelTypeXGBoost, ModelTypeLightGBM:
		if err := h.extractPickleMetadata(&buf, &metadata); err != nil {
			return nil, err
		}
	}

	// Convert to map for JSON storage
	result := make(map[string]interface{})
	jsonBytes, _ := json.Marshal(metadata)
	json.Unmarshal(jsonBytes, &result)

	return result, nil
}

// extractPyTorchMetadata extracts metadata from PyTorch models
func (h *AIModelHandler) extractPyTorchMetadata(buf *bytes.Buffer, metadata *AIModelMetadata) error {
	metadata.Framework = "PyTorch"

	// Try to extract metadata from PyTorch model
	// PyTorch models are ZIP archives containing data.pkl
	zipReader, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		// Not a ZIP, might be older pickle format
		metadata.CustomMetadata = map[string]interface{}{
			"format": "pickle",
		}
		return nil
	}

	// Look for version and metadata files
	for _, file := range zipReader.File {
		if file.Name == "version" {
			f, err := file.Open()
			if err != nil {
				continue
			}
			versionBytes, _ := io.ReadAll(f)
			f.Close()
			metadata.FrameworkVersion = strings.TrimSpace(string(versionBytes))
		}

		// Extract Python version if available
		if strings.Contains(file.Name, "python") {
			metadata.PythonVersion = "3.x" // Default assumption
		}
	}

	if metadata.CustomMetadata == nil {
		metadata.CustomMetadata = make(map[string]interface{})
	}
	metadata.CustomMetadata["format"] = "torch_zip"
	metadata.CustomMetadata["num_files"] = len(zipReader.File)

	return nil
}

// extractONNXMetadata extracts metadata from ONNX models
func (h *AIModelHandler) extractONNXMetadata(buf *bytes.Buffer, metadata *AIModelMetadata) error {
	metadata.Framework = "ONNX"

	// ONNX models are Protocol Buffer format
	// Basic extraction without full protobuf parsing
	content := buf.Bytes()

	// Look for common ONNX version patterns in the binary
	if bytes.Contains(content, []byte("ir_version")) {
		metadata.FrameworkVersion = "1.x" // Default ONNX version
	}

	// Try to extract model architecture name
	if idx := bytes.Index(content, []byte("graph")); idx != -1 {
		metadata.Architecture = "ONNX Graph"
	}

	if metadata.CustomMetadata == nil {
		metadata.CustomMetadata = make(map[string]interface{})
	}
	metadata.CustomMetadata["format"] = "onnx_protobuf"
	metadata.CustomMetadata["ir_version"] = "detected"

	return nil
}

// extractTensorFlowMetadata extracts metadata from TensorFlow/Keras models
func (h *AIModelHandler) extractTensorFlowMetadata(buf *bytes.Buffer, filename string, metadata *AIModelMetadata) error {
	ext := strings.ToLower(filepath.Ext(filename))

	if ext == ".h5" || ext == ".hdf5" {
		metadata.Framework = "Keras"
		metadata.CustomMetadata = map[string]interface{}{
			"format": "hdf5",
		}
		return h.extractHDF5Metadata(buf, metadata)
	}

	metadata.Framework = "TensorFlow"
	metadata.CustomMetadata = map[string]interface{}{
		"format": "saved_model",
	}

	return nil
}

// extractHDF5Metadata extracts metadata from HDF5 files
func (h *AIModelHandler) extractHDF5Metadata(_ *bytes.Buffer, metadata *AIModelMetadata) error {
	// HDF5 parsing would require cgo library
	// For now, provide basic metadata
	metadata.CustomMetadata["hdf5_version"] = "detected"
	return nil
}

// extractPickleMetadata extracts metadata from pickle-based models
func (h *AIModelHandler) extractPickleMetadata(buf *bytes.Buffer, metadata *AIModelMetadata) error {
	metadata.Framework = "Scikit-learn"

	// Detect pickle protocol version
	content := buf.Bytes()
	if len(content) >= 2 && content[0] == 0x80 {
		protocol := int(content[1])
		if metadata.CustomMetadata == nil {
			metadata.CustomMetadata = make(map[string]interface{})
		}
		metadata.CustomMetadata["pickle_protocol"] = protocol
		metadata.CustomMetadata["format"] = "pickle"
	}

	return nil
}

// GetStoragePath returns the storage path for a model
func (h *AIModelHandler) GetStoragePath(name, version string, extra map[string]string) string {
	// Organize models by type and name
	modelType := extra["model_type"]
	if modelType == "" {
		modelType = "custom"
	}

	// Clean model name
	// Lowercase first so capital letters are kept rather than replaced with "-".
	safeName := regexp.MustCompile(`[^a-z0-9_-]`).ReplaceAllString(strings.ToLower(name), "-")
	safeVersion := regexp.MustCompile(`[^a-z0-9._-]`).ReplaceAllString(strings.ToLower(version), "-")

	return filepath.Join(h.basePath, "models", modelType, safeName, safeVersion)
}

// GetContentType returns the appropriate content type for model files
func (h *AIModelHandler) GetContentType(filename string) string {
	ext := strings.ToLower(filepath.Ext(filename))

	switch ext {
	case ".pt", ".pth":
		return "application/octet-stream"
	case ".onnx":
		return "application/onnx"
	case ".h5", ".hdf5":
		return "application/x-hdf5"
	case ".pb":
		return "application/x-protobuf"
	case ".pkl", ".pickle", ".joblib":
		return "application/octet-stream"
	case ".zip":
		return "application/zip"
	default:
		return "application/octet-stream"
	}
}

// SupportsVersioning returns true as AI models support versioning
func (h *AIModelHandler) SupportsVersioning() bool {
	return true
}

// RequiresManifest returns false as models don't require a manifest
func (h *AIModelHandler) RequiresManifest() bool {
	return false
}

// ValidateModelName validates AI model naming conventions
func (h *AIModelHandler) ValidateModelName(name string) error {
	if name == "" {
		return fmt.Errorf("model name cannot be empty")
	}

	if len(name) > 255 {
		return fmt.Errorf("model name too long (max 255 characters)")
	}

	// Allow alphanumeric, hyphens, underscores, and dots
	validNameRegex := regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]*$`)
	if !validNameRegex.MatchString(name) {
		return fmt.Errorf("invalid model name: must start with alphanumeric and contain only letters, numbers, hyphens, underscores, and dots")
	}

	return nil
}

// ValidateModelVersion validates semantic versioning for models
func (h *AIModelHandler) ValidateModelVersion(version string) error {
	if version == "" {
		return fmt.Errorf("model version cannot be empty")
	}

	// Support semantic versioning (e.g., v1.0.0, 1.0.0, 1.0, etc.)
	// Allows dotted pre-release identifiers such as 1.0.0-rc.1.
	versionRegex := regexp.MustCompile(`^v?(\d+)\.(\d+)(\.(\d+))?([.-]?[a-zA-Z0-9]+(\.[a-zA-Z0-9]+)*)?$`)
	if !versionRegex.MatchString(version) {
		return fmt.Errorf("invalid version format: use semantic versioning (e.g., v1.0.0, 1.2.3-beta)")
	}

	return nil
}

// ParseModelFilename parses model filename to extract name and version
func (h *AIModelHandler) ParseModelFilename(filename string) (name, version string, err error) {
	// Remove extension
	base := strings.TrimSuffix(filename, filepath.Ext(filename))

	// Common patterns:
	// model-name-v1.0.0.pt
	// model_name_1.0.0.h5
	// modelname-1.0.onnx

	// Try to match pattern: name-version
	versionPattern := regexp.MustCompile(`^(.+?)[-_]v?(\d+\.\d+(?:\.\d+)?(?:[.-][a-zA-Z0-9]+)?)$`)
	matches := versionPattern.FindStringSubmatch(base)

	if len(matches) == 3 {
		return matches[1], matches[2], nil
	}

	// If no version found, use filename as name and require explicit version
	return base, "", fmt.Errorf("could not extract version from filename, please specify explicitly")
}

// CompareVersions compares two semantic versions
func (h *AIModelHandler) CompareVersions(v1, v2 string) (int, error) {
	// Remove 'v' prefix if present
	v1 = strings.TrimPrefix(v1, "v")
	v2 = strings.TrimPrefix(v2, "v")

	// Simple lexicographic comparison for now
	// A full implementation would parse and compare major.minor.patch
	if v1 == v2 {
		return 0, nil
	}
	if v1 < v2 {
		return -1, nil
	}
	return 1, nil
}

// GenerateModelCard generates a basic model card for documentation
func (h *AIModelHandler) GenerateModelCard(metadata *AIModelMetadata) string {
	card := fmt.Sprintf(`# Model Card

## Model Information
- **Model Type**: %s
- **Framework**: %s
- **Framework Version**: %s
- **Model Size**: %.2f MB
- **Total Parameters**: %d

## Architecture
- **Architecture**: %s

## Input/Output
- **Input Shape**: %v
- **Output Shape**: %v

`, metadata.ModelType, metadata.Framework, metadata.FrameworkVersion,
		metadata.ModelSizeMB, metadata.TotalParameters, metadata.Architecture,
		metadata.InputShape, metadata.OutputShape)

	return card
}

// ExtractModelFromTarGz extracts model metadata from tar.gz archive
func (h *AIModelHandler) ExtractModelFromTarGz(reader io.Reader) ([]byte, string, error) {
	gzReader, err := gzip.NewReader(reader)
	if err != nil {
		return nil, "", fmt.Errorf("failed to create gzip reader: %w", err)
	}
	defer gzReader.Close()

	tarReader := tar.NewReader(gzReader)

	var modelData []byte
	var modelFilename string

	for {
		header, err := tarReader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, "", fmt.Errorf("failed to read tar entry: %w", err)
		}

		// Look for model files
		if strings.HasSuffix(header.Name, ".pt") ||
			strings.HasSuffix(header.Name, ".pth") ||
			strings.HasSuffix(header.Name, ".onnx") ||
			strings.HasSuffix(header.Name, ".h5") ||
			strings.HasSuffix(header.Name, ".pb") ||
			strings.HasSuffix(header.Name, ".pkl") {
			modelData, err = io.ReadAll(tarReader)
			if err != nil {
				return nil, "", fmt.Errorf("failed to read model file: %w", err)
			}
			modelFilename = header.Name
			break
		}
	}

	if modelData == nil {
		return nil, "", fmt.Errorf("no model file found in archive")
	}

	return modelData, modelFilename, nil
}
