package storage

import (
	"bytes"
	"strings"
	"testing"
)

func TestAIModelHandler_DetectModelType(t *testing.T) {
	handler := NewAIModelHandler("/tmp/models")

	tests := []struct {
		filename string
		expected AIModelType
		wantErr  bool
	}{
		{"model.pt", ModelTypePyTorch, false},
		{"model.pth", ModelTypePyTorch, false},
		{"model.onnx", ModelTypeONNX, false},
		{"model.h5", ModelTypeKeras, false},
		{"model.hdf5", ModelTypeKeras, false},
		{"model.pb", ModelTypeTensorFlow, false},
		{"model.pkl", ModelTypeScikitLearn, false},
		{"model.pickle", ModelTypeScikitLearn, false},
		{"xgboost_model.model", ModelTypeXGBoost, false},
		{"lightgbm_model.txt", ModelTypeLightGBM, false},
	}

	for _, tt := range tests {
		t.Run(tt.filename, func(t *testing.T) {
			got, err := handler.DetectModelType(tt.filename)
			if (err != nil) != tt.wantErr {
				t.Errorf("DetectModelType() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if got != tt.expected {
				t.Errorf("DetectModelType() = %v, want %v", got, tt.expected)
			}
		})
	}
}

func TestAIModelHandler_ValidateModelName(t *testing.T) {
	handler := NewAIModelHandler("/tmp/models")

	tests := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{"valid alphanumeric", "resnet50", false},
		{"valid with underscore", "bert_base", false},
		{"valid with hyphen", "gpt-2", false},
		{"valid with dot", "yolo.v3", false},
		{"valid complex", "efficientnet-b0_v1.0", false},
		{"empty", "", true},
		{"too long", strings.Repeat("a", 256), true},
		{"starts with hyphen", "-model", true},
		{"starts with dot", ".model", true},
		{"special characters", "model@test", true},
		{"spaces", "my model", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := handler.ValidateModelName(tt.input)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateModelName() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestAIModelHandler_ValidateModelVersion(t *testing.T) {
	handler := NewAIModelHandler("/tmp/models")

	tests := []struct {
		name    string
		version string
		wantErr bool
	}{
		{"semantic v1.0.0", "v1.0.0", false},
		{"semantic 1.0.0", "1.0.0", false},
		{"major.minor 1.0", "1.0", false},
		{"with prerelease", "1.0.0-beta", false},
		{"with build", "1.0.0-rc.1", false},
		{"empty", "", true},
		{"invalid format", "version1", true},
		{"letters only", "v1a", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := handler.ValidateModelVersion(tt.version)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateModelVersion() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestAIModelHandler_ParseModelFilename(t *testing.T) {
	handler := NewAIModelHandler("/tmp/models")

	tests := []struct {
		filename    string
		expectName  string
		expectVer   string
		expectError bool
	}{
		{"resnet50-v1.0.0.pt", "resnet50", "1.0.0", false},
		{"bert_base_1.2.3.h5", "bert_base", "1.2.3", false},
		{"model-1.0.onnx", "model", "1.0", false},
		{"yolo_v3.pkl", "", "", true}, // single-number versions are not inferred; caller must specify
		{"noversion.pt", "noversion", "", true},
	}

	for _, tt := range tests {
		t.Run(tt.filename, func(t *testing.T) {
			name, version, err := handler.ParseModelFilename(tt.filename)

			if (err != nil) != tt.expectError {
				t.Errorf("ParseModelFilename() error = %v, expectError %v", err, tt.expectError)
				return
			}

			if !tt.expectError {
				if name != tt.expectName {
					t.Errorf("ParseModelFilename() name = %v, want %v", name, tt.expectName)
				}
				if version != tt.expectVer {
					t.Errorf("ParseModelFilename() version = %v, want %v", version, tt.expectVer)
				}
			}
		})
	}
}

func TestAIModelHandler_ValidatePyTorchModel(t *testing.T) {
	handler := NewAIModelHandler("/tmp/models")

	tests := []struct {
		name    string
		data    []byte
		wantErr bool
	}{
		{
			name:    "valid ZIP signature",
			data:    []byte{0x50, 0x4B, 0x03, 0x04, 0x00, 0x00},
			wantErr: false,
		},
		{
			name:    "valid pickle protocol 2",
			data:    []byte{0x80, 0x02, 0x00, 0x00},
			wantErr: false,
		},
		{
			name:    "valid pickle protocol 4",
			data:    []byte{0x80, 0x04, 0x00, 0x00},
			wantErr: false,
		},
		{
			name:    "invalid signature",
			data:    []byte{0x00, 0x00, 0x00, 0x00},
			wantErr: true,
		},
		{
			name:    "too small",
			data:    []byte{0x50},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := handler.validatePyTorchModel(tt.data, "model.pt")
			if (err != nil) != tt.wantErr {
				t.Errorf("validatePyTorchModel() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestAIModelHandler_ValidateONNXModel(t *testing.T) {
	handler := NewAIModelHandler("/tmp/models")

	tests := []struct {
		name    string
		data    []byte
		wantErr bool
	}{
		{
			name:    "valid protobuf signature 1",
			data:    []byte{0x08, 0x01, 0x00, 0x00},
			wantErr: false,
		},
		{
			name:    "valid protobuf signature 2",
			data:    []byte{0x0a, 0x01, 0x00, 0x00},
			wantErr: false,
		},
		{
			name:    "invalid signature",
			data:    []byte{0xFF, 0xFF, 0x00, 0x00},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := handler.validateONNXModel(tt.data, "model.onnx")
			if (err != nil) != tt.wantErr {
				t.Errorf("validateONNXModel() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestAIModelHandler_ValidateTensorFlowModel(t *testing.T) {
	handler := NewAIModelHandler("/tmp/models")

	tests := []struct {
		name     string
		filename string
		data     []byte
		wantErr  bool
	}{
		{
			name:     "valid HDF5",
			filename: "model.h5",
			data:     []byte{0x89, 'H', 'D', 'F', 0x0d, 0x0a, 0x1a, 0x0a},
			wantErr:  false,
		},
		{
			name:     "invalid HDF5",
			filename: "model.h5",
			data:     []byte{0x00, 0x00, 0x00, 0x00},
			wantErr:  true,
		},
		{
			name:     "valid protobuf",
			filename: "model.pb",
			data:     []byte{0x0a, 0x01},
			wantErr:  false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := handler.validateTensorFlowModel(tt.data, tt.filename)
			if (err != nil) != tt.wantErr {
				t.Errorf("validateTensorFlowModel() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestAIModelHandler_GetStoragePath(t *testing.T) {
	handler := NewAIModelHandler("/storage/models")

	tests := []struct {
		name      string
		modelName string
		version   string
		extra     map[string]string
		want      string
	}{
		{
			name:      "PyTorch model",
			modelName: "ResNet50",
			version:   "v1.0.0",
			extra:     map[string]string{"model_type": "pytorch"},
			want:      "/storage/models/models/pytorch/resnet50/v1.0.0",
		},
		{
			name:      "ONNX model",
			modelName: "BERT_Base",
			version:   "2.0.1",
			extra:     map[string]string{"model_type": "onnx"},
			want:      "/storage/models/models/onnx/bert_base/2.0.1",
		},
		{
			name:      "custom model",
			modelName: "my-model",
			version:   "1.0",
			extra:     map[string]string{},
			want:      "/storage/models/models/custom/my-model/1.0",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := handler.GetStoragePath(tt.modelName, tt.version, tt.extra)
			if got != tt.want {
				t.Errorf("GetStoragePath() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestAIModelHandler_GetContentType(t *testing.T) {
	handler := NewAIModelHandler("/tmp/models")

	tests := []struct {
		filename string
		want     string
	}{
		{"model.pt", "application/octet-stream"},
		{"model.pth", "application/octet-stream"},
		{"model.onnx", "application/onnx"},
		{"model.h5", "application/x-hdf5"},
		{"model.hdf5", "application/x-hdf5"},
		{"model.pb", "application/x-protobuf"},
		{"model.pkl", "application/octet-stream"},
		{"model.zip", "application/zip"},
		{"model.unknown", "application/octet-stream"},
	}

	for _, tt := range tests {
		t.Run(tt.filename, func(t *testing.T) {
			got := handler.GetContentType(tt.filename)
			if got != tt.want {
				t.Errorf("GetContentType() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestAIModelHandler_ExtractMetadata(t *testing.T) {
	handler := NewAIModelHandler("/tmp/models")

	// Test PyTorch model metadata extraction
	t.Run("PyTorch ZIP format", func(t *testing.T) {
		// Create a simple ZIP file in memory
		zipData := []byte{0x50, 0x4B, 0x03, 0x04, 0x00, 0x00}
		reader := bytes.NewReader(zipData)

		metadata, err := handler.ExtractMetadata(reader, "model.pt")
		if err != nil {
			t.Fatalf("ExtractMetadata() error = %v", err)
		}

		if metadata["model_type"] != string(ModelTypePyTorch) {
			t.Errorf("Expected model_type to be pytorch, got %v", metadata["model_type"])
		}

		if metadata["framework"] != "PyTorch" {
			t.Errorf("Expected framework to be PyTorch, got %v", metadata["framework"])
		}
	})

	// Test metadata size calculation
	t.Run("Size calculation", func(t *testing.T) {
		data := bytes.Repeat([]byte{0x00}, 1024*1024) // 1MB
		reader := bytes.NewReader(data)

		metadata, err := handler.ExtractMetadata(reader, "model.pkl")
		if err != nil {
			t.Fatalf("ExtractMetadata() error = %v", err)
		}

		sizeMB, ok := metadata["model_size_mb"].(float64)
		if !ok {
			t.Fatal("model_size_mb not found or wrong type")
		}

		if sizeMB < 0.9 || sizeMB > 1.1 {
			t.Errorf("Expected size around 1MB, got %.2f MB", sizeMB)
		}
	})
}

func TestAIModelHandler_CompareVersions(t *testing.T) {
	handler := NewAIModelHandler("/tmp/models")

	tests := []struct {
		name     string
		version1 string
		version2 string
		want     int
	}{
		{"equal versions", "1.0.0", "1.0.0", 0},
		{"v1 less than v2", "1.0.0", "2.0.0", -1},
		{"v1 greater than v2", "2.0.0", "1.0.0", 1},
		{"with v prefix", "v1.0.0", "v2.0.0", -1},
		{"mixed prefix", "v1.0.0", "2.0.0", -1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := handler.CompareVersions(tt.version1, tt.version2)
			if err != nil {
				t.Fatalf("CompareVersions() error = %v", err)
			}
			if got != tt.want {
				t.Errorf("CompareVersions() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestAIModelHandler_SupportsVersioning(t *testing.T) {
	handler := NewAIModelHandler("/tmp/models")

	if !handler.SupportsVersioning() {
		t.Error("AI models should support versioning")
	}
}

func TestAIModelHandler_RequiresManifest(t *testing.T) {
	handler := NewAIModelHandler("/tmp/models")

	if handler.RequiresManifest() {
		t.Error("AI models should not require manifest")
	}
}
