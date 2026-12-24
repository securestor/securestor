package models

import (
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

// AIModelMetadata represents comprehensive AI/ML model metadata
type AIModelMetadata struct {
	// Identity
	ID         uuid.UUID `json:"id" db:"id"`
	TenantID   uuid.UUID `json:"tenant_id" db:"tenant_id"`
	ArtifactID uuid.UUID `json:"artifact_id" db:"artifact_id"`

	// Model Identity
	ModelName    string `json:"model_name" db:"model_name"`
	ModelVersion string `json:"model_version" db:"model_version"`
	ModelType    string `json:"model_type" db:"model_type"` // pytorch, tensorflow, keras, onnx, scikit-learn, xgboost, lightgbm

	// Framework Information
	Framework        string  `json:"framework" db:"framework"`
	FrameworkVersion *string `json:"framework_version,omitempty" db:"framework_version"`
	PythonVersion    *string `json:"python_version,omitempty" db:"python_version"`
	CudaVersion      *string `json:"cuda_version,omitempty" db:"cuda_version"`
	CudnnVersion     *string `json:"cudnn_version,omitempty" db:"cudnn_version"`

	// Model Architecture
	ArchitectureName    *string   `json:"architecture_name,omitempty" db:"architecture_name"`
	ArchitectureConfig  *JSONBMap `json:"architecture_config,omitempty" db:"architecture_config"`
	TotalParameters     *int64    `json:"total_parameters,omitempty" db:"total_parameters"`
	TrainableParameters *int64    `json:"trainable_parameters,omitempty" db:"trainable_parameters"`
	ModelSizeBytes      int64     `json:"model_size_bytes" db:"model_size_bytes"`
	ModelSizeMB         *float64  `json:"model_size_mb,omitempty" db:"model_size_mb"`

	// Input/Output Specifications
	InputShape           *JSONBArray `json:"input_shape,omitempty" db:"input_shape"`
	OutputShape          *JSONBArray `json:"output_shape,omitempty" db:"output_shape"`
	InputPreprocessing   *JSONBMap   `json:"input_preprocessing,omitempty" db:"input_preprocessing"`
	OutputPostprocessing *JSONBMap   `json:"output_postprocessing,omitempty" db:"output_postprocessing"`

	// Training Information
	TrainingDataset         *string   `json:"training_dataset,omitempty" db:"training_dataset"`
	TrainingDatasetSize     *int      `json:"training_dataset_size,omitempty" db:"training_dataset_size"`
	TrainingEpochs          *int      `json:"training_epochs,omitempty" db:"training_epochs"`
	TrainingDurationHours   *float64  `json:"training_duration_hours,omitempty" db:"training_duration_hours"`
	TrainingFrameworkConfig *JSONBMap `json:"training_framework_config,omitempty" db:"training_framework_config"`
	LossFunction            *string   `json:"loss_function,omitempty" db:"loss_function"`
	Optimizer               *string   `json:"optimizer,omitempty" db:"optimizer"`
	LearningRate            *float64  `json:"learning_rate,omitempty" db:"learning_rate"`
	BatchSize               *int      `json:"batch_size,omitempty" db:"batch_size"`

	// Performance Metrics
	Accuracy                *float64  `json:"accuracy,omitempty" db:"accuracy"`
	PrecisionScore          *float64  `json:"precision_score,omitempty" db:"precision_score"`
	Recall                  *float64  `json:"recall,omitempty" db:"recall"`
	F1Score                 *float64  `json:"f1_score,omitempty" db:"f1_score"`
	Top5Accuracy            *float64  `json:"top5_accuracy,omitempty" db:"top5_accuracy"`
	InferenceTimeMs         *float64  `json:"inference_time_ms,omitempty" db:"inference_time_ms"`
	ThroughputSamplesPerSec *int      `json:"throughput_samples_per_sec,omitempty" db:"throughput_samples_per_sec"`
	CustomMetrics           *JSONBMap `json:"custom_metrics,omitempty" db:"custom_metrics"`

	// Model Lineage and Versioning
	ParentModelID         *uuid.UUID `json:"parent_model_id,omitempty" db:"parent_model_id"`
	IsFineTuned           bool       `json:"is_fine_tuned" db:"is_fine_tuned"`
	FineTuningDescription *string    `json:"fine_tuning_description,omitempty" db:"fine_tuning_description"`
	CheckpointPath        *string    `json:"checkpoint_path,omitempty" db:"checkpoint_path"`
	VersionNotes          *string    `json:"version_notes,omitempty" db:"version_notes"`
	SemanticVersion       *string    `json:"semantic_version,omitempty" db:"semantic_version"`

	// Deployment Information
	DeploymentStatus     string    `json:"deployment_status" db:"deployment_status"` // development, staging, production, deprecated
	DeploymentPlatform   *string   `json:"deployment_platform,omitempty" db:"deployment_platform"`
	ServingFramework     *string   `json:"serving_framework,omitempty" db:"serving_framework"`
	HardwareRequirements *JSONBMap `json:"hardware_requirements,omitempty" db:"hardware_requirements"`
	RuntimeEnvironment   *JSONBMap `json:"runtime_environment,omitempty" db:"runtime_environment"`
	EndpointURL          *string   `json:"endpoint_url,omitempty" db:"endpoint_url"`
	APIVersion           *string   `json:"api_version,omitempty" db:"api_version"`

	// License and Compliance
	ModelLicense          *string   `json:"model_license,omitempty" db:"model_license"`
	LicenseRestrictions   *JSONBMap `json:"license_restrictions,omitempty" db:"license_restrictions"`
	DataLicense           *string   `json:"data_license,omitempty" db:"data_license"`
	EthicalConsiderations *string   `json:"ethical_considerations,omitempty" db:"ethical_considerations"`
	IntendedUse           *string   `json:"intended_use,omitempty" db:"intended_use"`
	OutOfScopeUse         *string   `json:"out_of_scope_use,omitempty" db:"out_of_scope_use"`

	// Security and Privacy
	ContainsPII                bool     `json:"contains_pii" db:"contains_pii"`
	DifferentialPrivacyApplied bool     `json:"differential_privacy_applied" db:"differential_privacy_applied"`
	PrivacyEpsilon             *float64 `json:"privacy_epsilon,omitempty" db:"privacy_epsilon"`
	FederatedLearning          bool     `json:"federated_learning" db:"federated_learning"`
	ModelEncryptionEnabled     bool     `json:"model_encryption_enabled" db:"model_encryption_enabled"`

	// Tags and Classification
	Tags     pq.StringArray `json:"tags" db:"tags"`
	UseCase  *string        `json:"use_case,omitempty" db:"use_case"`
	Domain   *string        `json:"domain,omitempty" db:"domain"`
	TaskType *string        `json:"task_type,omitempty" db:"task_type"`

	// Metadata and Timestamps
	CreatedBy      *string    `json:"created_by,omitempty" db:"created_by"`
	CreatedAt      time.Time  `json:"created_at" db:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at" db:"updated_at"`
	LastDeployedAt *time.Time `json:"last_deployed_at,omitempty" db:"last_deployed_at"`
	DeprecatedAt   *time.Time `json:"deprecated_at,omitempty" db:"deprecated_at"`

	// Additional metadata
	AdditionalMetadata *JSONBMap `json:"additional_metadata,omitempty" db:"additional_metadata"`
	DocumentationURL   *string   `json:"documentation_url,omitempty" db:"documentation_url"`
	ModelCardURL       *string   `json:"model_card_url,omitempty" db:"model_card_url"`
}

// CreateAIModelRequest represents the request to create AI model metadata
type CreateAIModelRequest struct {
	ModelName    string `json:"model_name" binding:"required"`
	ModelVersion string `json:"model_version" binding:"required"`
	ModelType    string `json:"model_type" binding:"required"`
	Framework    string `json:"framework" binding:"required"`

	FrameworkVersion *string `json:"framework_version,omitempty"`
	PythonVersion    *string `json:"python_version,omitempty"`
	CudaVersion      *string `json:"cuda_version,omitempty"`
	CudnnVersion     *string `json:"cudnn_version,omitempty"`

	ArchitectureName    *string   `json:"architecture_name,omitempty"`
	ArchitectureConfig  *JSONBMap `json:"architecture_config,omitempty"`
	TotalParameters     *int64    `json:"total_parameters,omitempty"`
	TrainableParameters *int64    `json:"trainable_parameters,omitempty"`

	InputShape           *JSONBArray `json:"input_shape,omitempty"`
	OutputShape          *JSONBArray `json:"output_shape,omitempty"`
	InputPreprocessing   *JSONBMap   `json:"input_preprocessing,omitempty"`
	OutputPostprocessing *JSONBMap   `json:"output_postprocessing,omitempty"`

	TrainingDataset         *string   `json:"training_dataset,omitempty"`
	TrainingDatasetSize     *int      `json:"training_dataset_size,omitempty"`
	TrainingEpochs          *int      `json:"training_epochs,omitempty"`
	TrainingDurationHours   *float64  `json:"training_duration_hours,omitempty"`
	TrainingFrameworkConfig *JSONBMap `json:"training_framework_config,omitempty"`
	LossFunction            *string   `json:"loss_function,omitempty"`
	Optimizer               *string   `json:"optimizer,omitempty"`
	LearningRate            *float64  `json:"learning_rate,omitempty"`
	BatchSize               *int      `json:"batch_size,omitempty"`

	Accuracy                *float64  `json:"accuracy,omitempty"`
	PrecisionScore          *float64  `json:"precision_score,omitempty"`
	Recall                  *float64  `json:"recall,omitempty"`
	F1Score                 *float64  `json:"f1_score,omitempty"`
	Top5Accuracy            *float64  `json:"top5_accuracy,omitempty"`
	InferenceTimeMs         *float64  `json:"inference_time_ms,omitempty"`
	ThroughputSamplesPerSec *int      `json:"throughput_samples_per_sec,omitempty"`
	CustomMetrics           *JSONBMap `json:"custom_metrics,omitempty"`

	ParentModelID         *uuid.UUID `json:"parent_model_id,omitempty"`
	IsFineTuned           bool       `json:"is_fine_tuned"`
	FineTuningDescription *string    `json:"fine_tuning_description,omitempty"`
	CheckpointPath        *string    `json:"checkpoint_path,omitempty"`
	VersionNotes          *string    `json:"version_notes,omitempty"`
	SemanticVersion       *string    `json:"semantic_version,omitempty"`

	DeploymentStatus     *string   `json:"deployment_status,omitempty"`
	DeploymentPlatform   *string   `json:"deployment_platform,omitempty"`
	ServingFramework     *string   `json:"serving_framework,omitempty"`
	HardwareRequirements *JSONBMap `json:"hardware_requirements,omitempty"`
	RuntimeEnvironment   *JSONBMap `json:"runtime_environment,omitempty"`
	EndpointURL          *string   `json:"endpoint_url,omitempty"`
	APIVersion           *string   `json:"api_version,omitempty"`

	ModelLicense          *string   `json:"model_license,omitempty"`
	LicenseRestrictions   *JSONBMap `json:"license_restrictions,omitempty"`
	DataLicense           *string   `json:"data_license,omitempty"`
	EthicalConsiderations *string   `json:"ethical_considerations,omitempty"`
	IntendedUse           *string   `json:"intended_use,omitempty"`
	OutOfScopeUse         *string   `json:"out_of_scope_use,omitempty"`

	ContainsPII                bool     `json:"contains_pii"`
	DifferentialPrivacyApplied bool     `json:"differential_privacy_applied"`
	PrivacyEpsilon             *float64 `json:"privacy_epsilon,omitempty"`
	FederatedLearning          bool     `json:"federated_learning"`
	ModelEncryptionEnabled     bool     `json:"model_encryption_enabled"`

	Tags     []string `json:"tags,omitempty"`
	UseCase  *string  `json:"use_case,omitempty"`
	Domain   *string  `json:"domain,omitempty"`
	TaskType *string  `json:"task_type,omitempty"`

	AdditionalMetadata *JSONBMap `json:"additional_metadata,omitempty"`
	DocumentationURL   *string   `json:"documentation_url,omitempty"`
	ModelCardURL       *string   `json:"model_card_url,omitempty"`
}

// UpdateAIModelRequest represents the request to update AI model metadata
type UpdateAIModelRequest struct {
	FrameworkVersion *string `json:"framework_version,omitempty"`
	PythonVersion    *string `json:"python_version,omitempty"`

	Accuracy                *float64  `json:"accuracy,omitempty"`
	PrecisionScore          *float64  `json:"precision_score,omitempty"`
	Recall                  *float64  `json:"recall,omitempty"`
	F1Score                 *float64  `json:"f1_score,omitempty"`
	Top5Accuracy            *float64  `json:"top5_accuracy,omitempty"`
	InferenceTimeMs         *float64  `json:"inference_time_ms,omitempty"`
	ThroughputSamplesPerSec *int      `json:"throughput_samples_per_sec,omitempty"`
	CustomMetrics           *JSONBMap `json:"custom_metrics,omitempty"`

	VersionNotes         *string   `json:"version_notes,omitempty"`
	DeploymentStatus     *string   `json:"deployment_status,omitempty"`
	DeploymentPlatform   *string   `json:"deployment_platform,omitempty"`
	ServingFramework     *string   `json:"serving_framework,omitempty"`
	HardwareRequirements *JSONBMap `json:"hardware_requirements,omitempty"`
	RuntimeEnvironment   *JSONBMap `json:"runtime_environment,omitempty"`
	EndpointURL          *string   `json:"endpoint_url,omitempty"`
	APIVersion           *string   `json:"api_version,omitempty"`

	EthicalConsiderations *string `json:"ethical_considerations,omitempty"`
	IntendedUse           *string `json:"intended_use,omitempty"`
	OutOfScopeUse         *string `json:"out_of_scope_use,omitempty"`

	Tags               []string  `json:"tags,omitempty"`
	AdditionalMetadata *JSONBMap `json:"additional_metadata,omitempty"`
	DocumentationURL   *string   `json:"documentation_url,omitempty"`
	ModelCardURL       *string   `json:"model_card_url,omitempty"`
}

// AIModelVersionHistory tracks version changes
type AIModelVersionHistory struct {
	ID                uuid.UUID `json:"id" db:"id"`
	TenantID          uuid.UUID `json:"tenant_id" db:"tenant_id"`
	ModelName         string    `json:"model_name" db:"model_name"`
	FromVersion       *string   `json:"from_version,omitempty" db:"from_version"`
	ToVersion         string    `json:"to_version" db:"to_version"`
	VersionType       string    `json:"version_type" db:"version_type"` // major, minor, patch, hotfix
	ChangeSummary     string    `json:"change_summary" db:"change_summary"`
	PerformanceDelta  *JSONBMap `json:"performance_delta,omitempty" db:"performance_delta"`
	BreakingChanges   bool      `json:"breaking_changes" db:"breaking_changes"`
	MigrationRequired bool      `json:"migration_required" db:"migration_required"`
	MigrationGuide    *string   `json:"migration_guide,omitempty" db:"migration_guide"`
	ChangedBy         *string   `json:"changed_by,omitempty" db:"changed_by"`
	ChangedAt         time.Time `json:"changed_at" db:"changed_at"`
}

// AIModelDeploymentHistory tracks deployment events
type AIModelDeploymentHistory struct {
	ID              uuid.UUID `json:"id" db:"id"`
	ModelMetadataID uuid.UUID `json:"model_metadata_id" db:"model_metadata_id"`
	TenantID        uuid.UUID `json:"tenant_id" db:"tenant_id"`

	DeploymentID string `json:"deployment_id" db:"deployment_id"`
	Environment  string `json:"environment" db:"environment"` // development, staging, production
	Platform     string `json:"platform" db:"platform"`
	Status       string `json:"status" db:"status"` // pending, deploying, active, failed, rollback

	DeployedAt   time.Time  `json:"deployed_at" db:"deployed_at"`
	DeployedBy   *string    `json:"deployed_by,omitempty" db:"deployed_by"`
	UndeployedAt *time.Time `json:"undeployed_at,omitempty" db:"undeployed_at"`
	UndeployedBy *string    `json:"undeployed_by,omitempty" db:"undeployed_by"`

	DeploymentConfig       *JSONBMap `json:"deployment_config,omitempty" db:"deployment_config"`
	RollbackStrategy       *string   `json:"rollback_strategy,omitempty" db:"rollback_strategy"`
	HealthCheckURL         *string   `json:"health_check_url,omitempty" db:"health_check_url"`
	MonitoringDashboardURL *string   `json:"monitoring_dashboard_url,omitempty" db:"monitoring_dashboard_url"`

	ErrorMessage *string `json:"error_message,omitempty" db:"error_message"`
	LogsURL      *string `json:"logs_url,omitempty" db:"logs_url"`
}

// AIModelExperiment tracks ML experiments
type AIModelExperiment struct {
	ID              uuid.UUID  `json:"id" db:"id"`
	TenantID        uuid.UUID  `json:"tenant_id" db:"tenant_id"`
	ModelMetadataID *uuid.UUID `json:"model_metadata_id,omitempty" db:"model_metadata_id"`

	ExperimentName string  `json:"experiment_name" db:"experiment_name"`
	ExperimentID   string  `json:"experiment_id" db:"experiment_id"`
	Description    *string `json:"description,omitempty" db:"description"`

	Hyperparameters JSONBMap  `json:"hyperparameters" db:"hyperparameters"`
	Metrics         JSONBMap  `json:"metrics" db:"metrics"`
	Artifacts       *JSONBMap `json:"artifacts,omitempty" db:"artifacts"`

	Status          string     `json:"status" db:"status"` // running, completed, failed, cancelled
	StartTime       time.Time  `json:"start_time" db:"start_time"`
	EndTime         *time.Time `json:"end_time,omitempty" db:"end_time"`
	DurationSeconds *int       `json:"duration_seconds,omitempty" db:"duration_seconds"`

	GitCommitHash *string `json:"git_commit_hash,omitempty" db:"git_commit_hash"`
	GitBranch     *string `json:"git_branch,omitempty" db:"git_branch"`
	CodeVersion   *string `json:"code_version,omitempty" db:"code_version"`

	CreatedBy *string        `json:"created_by,omitempty" db:"created_by"`
	Tags      pq.StringArray `json:"tags" db:"tags"`
	Notes     *string        `json:"notes,omitempty" db:"notes"`

	CreatedAt time.Time `json:"created_at" db:"created_at"`
}

// AIModelPerformanceMonitoring tracks model performance in production
type AIModelPerformanceMonitoring struct {
	ID              uuid.UUID  `json:"id" db:"id"`
	ModelMetadataID uuid.UUID  `json:"model_metadata_id" db:"model_metadata_id"`
	DeploymentID    *uuid.UUID `json:"deployment_id,omitempty" db:"deployment_id"`

	Timestamp time.Time `json:"timestamp" db:"timestamp"`

	// Performance Metrics
	LatencyP50Ms  *float64 `json:"latency_p50_ms,omitempty" db:"latency_p50_ms"`
	LatencyP95Ms  *float64 `json:"latency_p95_ms,omitempty" db:"latency_p95_ms"`
	LatencyP99Ms  *float64 `json:"latency_p99_ms,omitempty" db:"latency_p99_ms"`
	ThroughputQPS *int     `json:"throughput_qps,omitempty" db:"throughput_qps"`
	ErrorRate     *float64 `json:"error_rate,omitempty" db:"error_rate"`

	// Model Metrics
	Accuracy       *float64 `json:"accuracy,omitempty" db:"accuracy"`
	PrecisionScore *float64 `json:"precision_score,omitempty" db:"precision_score"`
	Recall         *float64 `json:"recall,omitempty" db:"recall"`
	F1Score        *float64 `json:"f1_score,omitempty" db:"f1_score"`

	// Resource Utilization
	CPUUtilizationPercent *float64 `json:"cpu_utilization_percent,omitempty" db:"cpu_utilization_percent"`
	MemoryUtilizationMB   *int     `json:"memory_utilization_mb,omitempty" db:"memory_utilization_mb"`
	GPUUtilizationPercent *float64 `json:"gpu_utilization_percent,omitempty" db:"gpu_utilization_percent"`
	GPUMemoryMB           *int     `json:"gpu_memory_mb,omitempty" db:"gpu_memory_mb"`

	// Data Drift Detection
	InputDistributionDrift *float64 `json:"input_distribution_drift,omitempty" db:"input_distribution_drift"`
	PredictionDrift        *float64 `json:"prediction_drift,omitempty" db:"prediction_drift"`
	DataQualityScore       *float64 `json:"data_quality_score,omitempty" db:"data_quality_score"`

	CustomMetrics *JSONBMap `json:"custom_metrics,omitempty" db:"custom_metrics"`
}

// AIModelFilter for filtering model queries
type AIModelFilter struct {
	ModelType        *string  `json:"model_type,omitempty"`
	Framework        *string  `json:"framework,omitempty"`
	DeploymentStatus *string  `json:"deployment_status,omitempty"`
	UseCase          *string  `json:"use_case,omitempty"`
	Domain           *string  `json:"domain,omitempty"`
	TaskType         *string  `json:"task_type,omitempty"`
	Tags             []string `json:"tags,omitempty"`
	Search           string   `json:"search,omitempty"`
	Limit            int      `json:"limit"`
	Offset           int      `json:"offset"`
}

// ModelVersionComparison represents comparison between two versions
type ModelVersionComparison struct {
	MetricName    string   `json:"metric_name"`
	Version1Value *float64 `json:"version1_value"`
	Version2Value *float64 `json:"version2_value"`
	Delta         *float64 `json:"delta"`
	DeltaPercent  *float64 `json:"delta_percent"`
}
