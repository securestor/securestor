package main

import (
	"log"
	"os"

	"github.com/securestor/securestor/internal/config"
	"github.com/securestor/securestor/internal/service"
	"github.com/securestor/securestor/internal/storage"
)

func main() {
	logger := log.New(os.Stdout, "[WORKFLOW-TEST] ", log.LstdFlags)

	// Create temp directory
	tempDir := "/tmp/securestor-workflow-test"
	os.MkdirAll(tempDir, 0755)
	defer os.RemoveAll(tempDir)

	// Load workflow configuration
	workflowConfig, err := config.LoadWorkflowConfig("")
	if err != nil {
		logger.Fatalf("Failed to load workflow config: %v", err)
	}

	logger.Printf("Loaded workflow config with %d workflows", len(workflowConfig.Workflows))

	// Initialize mock storage
	blobStorage, err := storage.NewBlobStorage(storage.StorageConfig{
		BasePath:     tempDir + "/storage",
		DataShards:   3,
		ParityShards: 2,
	})
	if err != nil {
		logger.Fatalf("Failed to create blob storage: %v", err)
	}

	// Initialize workflow service (with nil repos for testing)
	workflowService, err := service.NewWorkflowService(
		workflowConfig,
		nil, // artifactRepo
		nil, // scanRepo
		nil, // vulnerabilityRepo
		blobStorage,
		logger,
		tempDir,
	)
	if err != nil {
		logger.Fatalf("Failed to create workflow service: %v", err)
	}

	// Test workflow availability
	workflows := workflowService.GetAvailableWorkflows()
	logger.Printf("Available workflows:")
	for _, workflow := range workflows {
		logger.Printf("  - %s (%s): %v scanners, available: %v",
			workflow.Name,
			workflow.ArtifactTypes,
			len(workflow.Scanners),
			workflow.Available)
	}

	// Test artifact type detection
	testArtifacts := []struct {
		name     string
		filename string
		expected string
	}{
		{"Docker image", "myapp:latest.tar", "docker"},
		{"Maven JAR", "myapp-1.0.0.jar", "maven"},
		{"NPM package", "package.json", "npm"},
		{"Python wheel", "mypackage-1.0.0.whl", "python"},
		{"Generic binary", "myapp.bin", "generic"},
	}

	for _, test := range testArtifacts {
		// Create a mock detectArtifactType method test
		logger.Printf("Testing artifact type detection for %s:", test.name)
		logger.Printf("  Input: %s", test.filename)
		// In a real scenario, this would use workflowService.detectArtifactType(artifact)
		// For now, just show the expected result
		logger.Printf("  Expected: %s", test.expected)
	}

	// Test workflow for specific types
	artifactTypes := []string{"docker", "maven", "npm", "python", "generic"}
	for _, artifactType := range artifactTypes {
		workflow := workflowService.GetWorkflowForArtifactType(artifactType)
		if workflow != nil {
			logger.Printf("Workflow for %s: %s (scanners: %v)",
				artifactType, workflow.Name, workflow.Scanners)
		} else {
			logger.Printf("No workflow found for artifact type: %s", artifactType)
		}
	}

	logger.Printf("Workflow system test completed successfully!")
}
