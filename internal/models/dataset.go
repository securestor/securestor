package models

import (
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

// DatasetMetadata represents comprehensive dataset metadata
type DatasetMetadata struct {
	// Identity
	ID         uuid.UUID `json:"id" db:"id"`
	TenantID   uuid.UUID `json:"tenant_id" db:"tenant_id"`
	ArtifactID uuid.UUID `json:"artifact_id" db:"artifact_id"`

	// Dataset Identity
	DatasetName    string `json:"dataset_name" db:"dataset_name"`
	DatasetVersion string `json:"dataset_version" db:"dataset_version"`
	DatasetType    string `json:"dataset_type" db:"dataset_type"` // tabular, time-series, image, text, audio, video, multimodal

	// Format Information
	FileFormat  string  `json:"file_format" db:"file_format"` // csv, parquet, json, jsonl, arrow, feather, tfrecord, zip, tar.gz
	Compression *string `json:"compression,omitempty" db:"compression"`
	Encoding    *string `json:"encoding,omitempty" db:"encoding"`
	Delimiter   *string `json:"delimiter,omitempty" db:"delimiter"`

	// Schema Information
	SchemaDefinition   *JSONBMap      `json:"schema_definition,omitempty" db:"schema_definition"`
	ColumnCount        *int           `json:"column_count,omitempty" db:"column_count"`
	TotalColumns       *int           `json:"total_columns,omitempty" db:"total_columns"`
	CategoricalColumns pq.StringArray `json:"categorical_columns,omitempty" db:"categorical_columns"`
	NumericalColumns   pq.StringArray `json:"numerical_columns,omitempty" db:"numerical_columns"`
	TextColumns        pq.StringArray `json:"text_columns,omitempty" db:"text_columns"`
	DatetimeColumns    pq.StringArray `json:"datetime_columns,omitempty" db:"datetime_columns"`

	// Data Statistics
	RowCount         int64          `json:"row_count" db:"row_count"`
	TotalRows        *int64         `json:"total_rows,omitempty" db:"total_rows"`
	TotalSizeBytes   int64          `json:"total_size_bytes" db:"total_size_bytes"`
	TotalSizeMB      *float64       `json:"total_size_mb,omitempty" db:"total_size_mb"`
	FileCount        *int           `json:"file_count,omitempty" db:"file_count"`
	IsPartitioned    bool           `json:"is_partitioned" db:"is_partitioned"`
	PartitionColumns pq.StringArray `json:"partition_columns,omitempty" db:"partition_columns"`

	// Data Quality Metrics
	CompletenessScore      *float64 `json:"completeness_score,omitempty" db:"completeness_score"`
	UniquenessScore        *float64 `json:"uniqueness_score,omitempty" db:"uniqueness_score"`
	ValidityScore          *float64 `json:"validity_score,omitempty" db:"validity_score"`
	ConsistencyScore       *float64 `json:"consistency_score,omitempty" db:"consistency_score"`
	AccuracyScore          *float64 `json:"accuracy_score,omitempty" db:"accuracy_score"`
	OverallQualityScore    *float64 `json:"overall_quality_score,omitempty" db:"overall_quality_score"`
	MissingValueCount      *int64   `json:"missing_value_count,omitempty" db:"missing_value_count"`
	MissingValuePercentage *float64 `json:"missing_value_percentage,omitempty" db:"missing_value_percentage"`
	DuplicateRowCount      *int64   `json:"duplicate_row_count,omitempty" db:"duplicate_row_count"`
	DuplicatePercentage    *float64 `json:"duplicate_percentage,omitempty" db:"duplicate_percentage"`

	// Statistical Summary
	StatisticalSummary *JSONBMap `json:"statistical_summary,omitempty" db:"statistical_summary"`
	ValueDistributions *JSONBMap `json:"value_distributions,omitempty" db:"value_distributions"`
	CorrelationMatrix  *JSONBMap `json:"correlation_matrix,omitempty" db:"correlation_matrix"`
	OutlierCount       *int64    `json:"outlier_count,omitempty" db:"outlier_count"`
	OutlierPercentage  *float64  `json:"outlier_percentage,omitempty" db:"outlier_percentage"`

	// Data Provenance and Lineage
	DataSource             *string    `json:"data_source,omitempty" db:"data_source"`
	SourceSystem           *string    `json:"source_system,omitempty" db:"source_system"`
	CollectionMethod       *string    `json:"collection_method,omitempty" db:"collection_method"`
	CollectionStartDate    *time.Time `json:"collection_start_date,omitempty" db:"collection_start_date"`
	CollectionEndDate      *time.Time `json:"collection_end_date,omitempty" db:"collection_end_date"`
	CollectionFrequency    *string    `json:"collection_frequency,omitempty" db:"collection_frequency"`
	ParentDatasetID        *uuid.UUID `json:"parent_dataset_id,omitempty" db:"parent_dataset_id"`
	DerivationMethod       *string    `json:"derivation_method,omitempty" db:"derivation_method"`
	TransformationPipeline *JSONBMap  `json:"transformation_pipeline,omitempty" db:"transformation_pipeline"`

	// Labeling Information
	IsLabeled                bool           `json:"is_labeled" db:"is_labeled"`
	LabelColumns             pq.StringArray `json:"label_columns,omitempty" db:"label_columns"`
	LabelType                *string        `json:"label_type,omitempty" db:"label_type"`
	LabelDistribution        *JSONBMap      `json:"label_distribution,omitempty" db:"label_distribution"`
	LabelingMethod           *string        `json:"labeling_method,omitempty" db:"labeling_method"`
	LabelingTool             *string        `json:"labeling_tool,omitempty" db:"labeling_tool"`
	LabelingQualityScore     *float64       `json:"labeling_quality_score,omitempty" db:"labeling_quality_score"`
	AnnotationAgreementScore *float64       `json:"annotation_agreement_score,omitempty" db:"annotation_agreement_score"`
	LabeledBy                pq.StringArray `json:"labeled_by,omitempty" db:"labeled_by"`

	// License and Usage Rights
	DataLicense         *string        `json:"data_license,omitempty" db:"data_license"`
	LicenseURL          *string        `json:"license_url,omitempty" db:"license_url"`
	LicenseRestrictions *JSONBMap      `json:"license_restrictions,omitempty" db:"license_restrictions"`
	AttributionRequired bool           `json:"attribution_required" db:"attribution_required"`
	AttributionText     *string        `json:"attribution_text,omitempty" db:"attribution_text"`
	UsageRestrictions   *string        `json:"usage_restrictions,omitempty" db:"usage_restrictions"`
	AllowedUseCases     pq.StringArray `json:"allowed_use_cases,omitempty" db:"allowed_use_cases"`
	ProhibitedUseCases  pq.StringArray `json:"prohibited_use_cases,omitempty" db:"prohibited_use_cases"`

	// Privacy and Compliance
	ContainsPII          bool           `json:"contains_pii" db:"contains_pii"`
	PIIColumns           pq.StringArray `json:"pii_columns,omitempty" db:"pii_columns"`
	AnonymizationApplied bool           `json:"anonymization_applied" db:"anonymization_applied"`
	AnonymizationMethod  *string        `json:"anonymization_method,omitempty" db:"anonymization_method"`
	PrivacyLevel         *string        `json:"privacy_level,omitempty" db:"privacy_level"`
	GDPRCompliant        bool           `json:"gdpr_compliant" db:"gdpr_compliant"`
	HIPAACompliant       bool           `json:"hipaa_compliant" db:"hipaa_compliant"`
	DataRetentionDays    *int           `json:"data_retention_days,omitempty" db:"data_retention_days"`
	DataResidency        *string        `json:"data_residency,omitempty" db:"data_residency"`

	// Security
	EncryptionAtRest      bool           `json:"encryption_at_rest" db:"encryption_at_rest"`
	EncryptionMethod      *string        `json:"encryption_method,omitempty" db:"encryption_method"`
	AccessClassification  *string        `json:"access_classification,omitempty" db:"access_classification"`
	SensitivityLevel      *string        `json:"sensitivity_level,omitempty" db:"sensitivity_level"`
	ContainsSensitiveData bool           `json:"contains_sensitive_data" db:"contains_sensitive_data"`
	SensitiveDataTypes    pq.StringArray `json:"sensitive_data_types,omitempty" db:"sensitive_data_types"`

	// Validation and Testing
	ValidationRules           *JSONBMap `json:"validation_rules,omitempty" db:"validation_rules"`
	ValidationStatus          *string   `json:"validation_status,omitempty" db:"validation_status"`
	ValidationErrors          *JSONBMap `json:"validation_errors,omitempty" db:"validation_errors"`
	TestSplitPercentage       *float64  `json:"test_split_percentage,omitempty" db:"test_split_percentage"`
	TrainSplitPercentage      *float64  `json:"train_split_percentage,omitempty" db:"train_split_percentage"`
	ValidationSplitPercentage *float64  `json:"validation_split_percentage,omitempty" db:"validation_split_percentage"`
	RandomSeed                *int      `json:"random_seed,omitempty" db:"random_seed"`
	StratifiedSplit           bool      `json:"stratified_split" db:"stratified_split"`

	// Version Control
	VersionNotes      *string    `json:"version_notes,omitempty" db:"version_notes"`
	SemanticVersion   *string    `json:"semantic_version,omitempty" db:"semantic_version"`
	IsSnapshot        bool       `json:"is_snapshot" db:"is_snapshot"`
	SnapshotTimestamp *time.Time `json:"snapshot_timestamp,omitempty" db:"snapshot_timestamp"`
	ChecksumSHA256    string     `json:"checksum_sha256" db:"checksum_sha256"`
	ChecksumSHA512    *string    `json:"checksum_sha512,omitempty" db:"checksum_sha512"`
	ChecksumAlgorithm string     `json:"checksum_algorithm" db:"checksum_algorithm"`

	// Usage and Access Tracking
	DownloadCount   int        `json:"download_count" db:"download_count"`
	ViewCount       int        `json:"view_count" db:"view_count"`
	LastAccessedAt  *time.Time `json:"last_accessed_at,omitempty" db:"last_accessed_at"`
	AccessFrequency *string    `json:"access_frequency,omitempty" db:"access_frequency"`
	PopularityScore *float64   `json:"popularity_score,omitempty" db:"popularity_score"`

	// Temporal Information
	TemporalCoverageStart *time.Time `json:"temporal_coverage_start,omitempty" db:"temporal_coverage_start"`
	TemporalCoverageEnd   *time.Time `json:"temporal_coverage_end,omitempty" db:"temporal_coverage_end"`
	TemporalGranularity   *string    `json:"temporal_granularity,omitempty" db:"temporal_granularity"`
	IsTimeSeries          bool       `json:"is_time_series" db:"is_time_series"`
	TimeSeriesFrequency   *string    `json:"time_series_frequency,omitempty" db:"time_series_frequency"`

	// Geospatial Information
	HasGeospatialData  bool           `json:"has_geospatial_data" db:"has_geospatial_data"`
	GeospatialColumns  pq.StringArray `json:"geospatial_columns,omitempty" db:"geospatial_columns"`
	GeographicCoverage *JSONBMap      `json:"geographic_coverage,omitempty" db:"geographic_coverage"`
	CoordinateSystem   *string        `json:"coordinate_system,omitempty" db:"coordinate_system"`
	SpatialResolution  *string        `json:"spatial_resolution,omitempty" db:"spatial_resolution"`

	// Tags and Classification
	Tags        pq.StringArray `json:"tags,omitempty" db:"tags"`
	UseCase     *string        `json:"use_case,omitempty" db:"use_case"`
	Domain      *string        `json:"domain,omitempty" db:"domain"`
	SubjectArea *string        `json:"subject_area,omitempty" db:"subject_area"`
	Keywords    pq.StringArray `json:"keywords,omitempty" db:"keywords"`

	// Metadata and Timestamps
	CreatedBy      *string    `json:"created_by,omitempty" db:"created_by"`
	CreatedAt      time.Time  `json:"created_at" db:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at" db:"updated_at"`
	PublishedAt    *time.Time `json:"published_at,omitempty" db:"published_at"`
	DeprecatedAt   *time.Time `json:"deprecated_at,omitempty" db:"deprecated_at"`
	ExpirationDate *time.Time `json:"expiration_date,omitempty" db:"expiration_date"`

	// References and Documentation
	DocumentationURL  *string        `json:"documentation_url,omitempty" db:"documentation_url"`
	DataDictionaryURL *string        `json:"data_dictionary_url,omitempty" db:"data_dictionary_url"`
	SampleNotebookURL *string        `json:"sample_notebook_url,omitempty" db:"sample_notebook_url"`
	SchemaRegistryURL *string        `json:"schema_registry_url,omitempty" db:"schema_registry_url"`
	RelatedPapers     pq.StringArray `json:"related_papers,omitempty" db:"related_papers"`

	// Additional metadata
	AdditionalMetadata *JSONBMap `json:"additional_metadata,omitempty" db:"additional_metadata"`
	CustomFields       *JSONBMap `json:"custom_fields,omitempty" db:"custom_fields"`
}

// CreateDatasetRequest represents the request to create dataset metadata
type CreateDatasetRequest struct {
	DatasetName    string `json:"dataset_name" binding:"required"`
	DatasetVersion string `json:"dataset_version" binding:"required"`
	DatasetType    string `json:"dataset_type" binding:"required"`
	FileFormat     string `json:"file_format" binding:"required"`

	Compression *string `json:"compression,omitempty"`
	Encoding    *string `json:"encoding,omitempty"`
	Delimiter   *string `json:"delimiter,omitempty"`

	SchemaDefinition   *JSONBMap `json:"schema_definition,omitempty"`
	ColumnCount        *int      `json:"column_count,omitempty"`
	TotalColumns       *int      `json:"total_columns,omitempty"`
	CategoricalColumns []string  `json:"categorical_columns,omitempty"`
	NumericalColumns   []string  `json:"numerical_columns,omitempty"`
	TextColumns        []string  `json:"text_columns,omitempty"`
	DatetimeColumns    []string  `json:"datetime_columns,omitempty"`

	RowCount         *int64   `json:"row_count,omitempty"`
	TotalRows        *int64   `json:"total_rows,omitempty"`
	FileCount        *int     `json:"file_count,omitempty"`
	IsPartitioned    bool     `json:"is_partitioned"`
	PartitionColumns []string `json:"partition_columns,omitempty"`

	CompletenessScore      *float64 `json:"completeness_score,omitempty"`
	UniquenessScore        *float64 `json:"uniqueness_score,omitempty"`
	ValidityScore          *float64 `json:"validity_score,omitempty"`
	ConsistencyScore       *float64 `json:"consistency_score,omitempty"`
	AccuracyScore          *float64 `json:"accuracy_score,omitempty"`
	MissingValueCount      *int64   `json:"missing_value_count,omitempty"`
	MissingValuePercentage *float64 `json:"missing_value_percentage,omitempty"`
	DuplicateRowCount      *int64   `json:"duplicate_row_count,omitempty"`
	DuplicatePercentage    *float64 `json:"duplicate_percentage,omitempty"`

	StatisticalSummary *JSONBMap `json:"statistical_summary,omitempty"`
	ValueDistributions *JSONBMap `json:"value_distributions,omitempty"`
	CorrelationMatrix  *JSONBMap `json:"correlation_matrix,omitempty"`
	OutlierCount       *int64    `json:"outlier_count,omitempty"`
	OutlierPercentage  *float64  `json:"outlier_percentage,omitempty"`

	DataSource             *string    `json:"data_source,omitempty"`
	SourceSystem           *string    `json:"source_system,omitempty"`
	CollectionMethod       *string    `json:"collection_method,omitempty"`
	CollectionStartDate    *time.Time `json:"collection_start_date,omitempty"`
	CollectionEndDate      *time.Time `json:"collection_end_date,omitempty"`
	CollectionFrequency    *string    `json:"collection_frequency,omitempty"`
	ParentDatasetID        *uuid.UUID `json:"parent_dataset_id,omitempty"`
	DerivationMethod       *string    `json:"derivation_method,omitempty"`
	TransformationPipeline *JSONBMap  `json:"transformation_pipeline,omitempty"`

	IsLabeled                bool      `json:"is_labeled"`
	LabelColumns             []string  `json:"label_columns,omitempty"`
	LabelType                *string   `json:"label_type,omitempty"`
	LabelDistribution        *JSONBMap `json:"label_distribution,omitempty"`
	LabelingMethod           *string   `json:"labeling_method,omitempty"`
	LabelingTool             *string   `json:"labeling_tool,omitempty"`
	LabelingQualityScore     *float64  `json:"labeling_quality_score,omitempty"`
	AnnotationAgreementScore *float64  `json:"annotation_agreement_score,omitempty"`
	LabeledBy                []string  `json:"labeled_by,omitempty"`

	DataLicense         *string   `json:"data_license,omitempty"`
	LicenseURL          *string   `json:"license_url,omitempty"`
	LicenseRestrictions *JSONBMap `json:"license_restrictions,omitempty"`
	AttributionRequired bool      `json:"attribution_required"`
	AttributionText     *string   `json:"attribution_text,omitempty"`
	UsageRestrictions   *string   `json:"usage_restrictions,omitempty"`
	AllowedUseCases     []string  `json:"allowed_use_cases,omitempty"`
	ProhibitedUseCases  []string  `json:"prohibited_use_cases,omitempty"`

	ContainsPII          bool     `json:"contains_pii"`
	PIIColumns           []string `json:"pii_columns,omitempty"`
	AnonymizationApplied bool     `json:"anonymization_applied"`
	AnonymizationMethod  *string  `json:"anonymization_method,omitempty"`
	PrivacyLevel         *string  `json:"privacy_level,omitempty"`
	GDPRCompliant        bool     `json:"gdpr_compliant"`
	HIPAACompliant       bool     `json:"hipaa_compliant"`
	DataRetentionDays    *int     `json:"data_retention_days,omitempty"`
	DataResidency        *string  `json:"data_residency,omitempty"`

	EncryptionAtRest      bool     `json:"encryption_at_rest"`
	EncryptionMethod      *string  `json:"encryption_method,omitempty"`
	AccessClassification  *string  `json:"access_classification,omitempty"`
	SensitivityLevel      *string  `json:"sensitivity_level,omitempty"`
	ContainsSensitiveData bool     `json:"contains_sensitive_data"`
	SensitiveDataTypes    []string `json:"sensitive_data_types,omitempty"`

	ValidationRules           *JSONBMap `json:"validation_rules,omitempty"`
	ValidationStatus          *string   `json:"validation_status,omitempty"`
	ValidationErrors          *JSONBMap `json:"validation_errors,omitempty"`
	TestSplitPercentage       *float64  `json:"test_split_percentage,omitempty"`
	TrainSplitPercentage      *float64  `json:"train_split_percentage,omitempty"`
	ValidationSplitPercentage *float64  `json:"validation_split_percentage,omitempty"`
	RandomSeed                *int      `json:"random_seed,omitempty"`
	StratifiedSplit           bool      `json:"stratified_split"`

	VersionNotes      *string    `json:"version_notes,omitempty"`
	SemanticVersion   *string    `json:"semantic_version,omitempty"`
	IsSnapshot        bool       `json:"is_snapshot"`
	SnapshotTimestamp *time.Time `json:"snapshot_timestamp,omitempty"`
	ChecksumSHA256    string     `json:"checksum_sha256" binding:"required"`
	ChecksumSHA512    *string    `json:"checksum_sha512,omitempty"`
	ChecksumAlgorithm *string    `json:"checksum_algorithm,omitempty"`

	AccessFrequency *string  `json:"access_frequency,omitempty"`
	PopularityScore *float64 `json:"popularity_score,omitempty"`

	TemporalCoverageStart *time.Time `json:"temporal_coverage_start,omitempty"`
	TemporalCoverageEnd   *time.Time `json:"temporal_coverage_end,omitempty"`
	TemporalGranularity   *string    `json:"temporal_granularity,omitempty"`
	IsTimeSeries          bool       `json:"is_time_series"`
	TimeSeriesFrequency   *string    `json:"time_series_frequency,omitempty"`

	HasGeospatialData  bool      `json:"has_geospatial_data"`
	GeospatialColumns  []string  `json:"geospatial_columns,omitempty"`
	GeographicCoverage *JSONBMap `json:"geographic_coverage,omitempty"`
	CoordinateSystem   *string   `json:"coordinate_system,omitempty"`
	SpatialResolution  *string   `json:"spatial_resolution,omitempty"`

	Tags        []string `json:"tags,omitempty"`
	UseCase     *string  `json:"use_case,omitempty"`
	Domain      *string  `json:"domain,omitempty"`
	SubjectArea *string  `json:"subject_area,omitempty"`
	Keywords    []string `json:"keywords,omitempty"`

	DocumentationURL  *string  `json:"documentation_url,omitempty"`
	DataDictionaryURL *string  `json:"data_dictionary_url,omitempty"`
	SampleNotebookURL *string  `json:"sample_notebook_url,omitempty"`
	SchemaRegistryURL *string  `json:"schema_registry_url,omitempty"`
	RelatedPapers     []string `json:"related_papers,omitempty"`

	AdditionalMetadata *JSONBMap `json:"additional_metadata,omitempty"`
	CustomFields       *JSONBMap `json:"custom_fields,omitempty"`
}

// UpdateDatasetRequest represents the request to update dataset metadata
type UpdateDatasetRequest struct {
	CompletenessScore   *float64 `json:"completeness_score,omitempty"`
	UniquenessScore     *float64 `json:"uniqueness_score,omitempty"`
	ValidityScore       *float64 `json:"validity_score,omitempty"`
	ConsistencyScore    *float64 `json:"consistency_score,omitempty"`
	AccuracyScore       *float64 `json:"accuracy_score,omitempty"`
	OverallQualityScore *float64 `json:"overall_quality_score,omitempty"`

	StatisticalSummary *JSONBMap `json:"statistical_summary,omitempty"`
	ValueDistributions *JSONBMap `json:"value_distributions,omitempty"`
	CorrelationMatrix  *JSONBMap `json:"correlation_matrix,omitempty"`

	ValidationStatus *string   `json:"validation_status,omitempty"`
	ValidationErrors *JSONBMap `json:"validation_errors,omitempty"`

	AccessFrequency *string  `json:"access_frequency,omitempty"`
	PopularityScore *float64 `json:"popularity_score,omitempty"`

	PublishedAt    *time.Time `json:"published_at,omitempty"`
	DeprecatedAt   *time.Time `json:"deprecated_at,omitempty"`
	ExpirationDate *time.Time `json:"expiration_date,omitempty"`

	DocumentationURL  *string  `json:"documentation_url,omitempty"`
	DataDictionaryURL *string  `json:"data_dictionary_url,omitempty"`
	SampleNotebookURL *string  `json:"sample_notebook_url,omitempty"`
	SchemaRegistryURL *string  `json:"schema_registry_url,omitempty"`
	RelatedPapers     []string `json:"related_papers,omitempty"`

	AdditionalMetadata *JSONBMap `json:"additional_metadata,omitempty"`
	CustomFields       *JSONBMap `json:"custom_fields,omitempty"`

	Tags     []string `json:"tags,omitempty"`
	Keywords []string `json:"keywords,omitempty"`
}

// DatasetVersionHistory tracks changes in dataset versions
type DatasetVersionHistory struct {
	ID                uuid.UUID `json:"id" db:"id"`
	TenantID          uuid.UUID `json:"tenant_id" db:"tenant_id"`
	DatasetName       string    `json:"dataset_name" db:"dataset_name"`
	FromVersion       *string   `json:"from_version,omitempty" db:"from_version"`
	ToVersion         string    `json:"to_version" db:"to_version"`
	VersionType       string    `json:"version_type" db:"version_type"` // major, minor, patch, snapshot
	ChangeSummary     string    `json:"change_summary" db:"change_summary"`
	SchemaChanges     *JSONBMap `json:"schema_changes,omitempty" db:"schema_changes"`
	DataChanges       *JSONBMap `json:"data_changes,omitempty" db:"data_changes"`
	BreakingChanges   bool      `json:"breaking_changes" db:"breaking_changes"`
	MigrationRequired bool      `json:"migration_required" db:"migration_required"`
	MigrationScript   *string   `json:"migration_script,omitempty" db:"migration_script"`
	ChangedBy         *string   `json:"changed_by,omitempty" db:"changed_by"`
	ChangedAt         time.Time `json:"changed_at" db:"changed_at"`
}

// DatasetQualityMetrics represents detailed quality measurements
type DatasetQualityMetrics struct {
	ID                uuid.UUID `json:"id" db:"id"`
	DatasetMetadataID uuid.UUID `json:"dataset_metadata_id" db:"dataset_metadata_id"`
	TenantID          uuid.UUID `json:"tenant_id" db:"tenant_id"`
	MeasuredAt        time.Time `json:"measured_at" db:"measured_at"`

	// Completeness Metrics
	TotalCells           *int64    `json:"total_cells,omitempty" db:"total_cells"`
	NonNullCells         *int64    `json:"non_null_cells,omitempty" db:"non_null_cells"`
	NullCells            *int64    `json:"null_cells,omitempty" db:"null_cells"`
	CompletenessByColumn *JSONBMap `json:"completeness_by_column,omitempty" db:"completeness_by_column"`

	// Uniqueness Metrics
	UniqueRows         *int64    `json:"unique_rows,omitempty" db:"unique_rows"`
	DuplicateRows      *int64    `json:"duplicate_rows,omitempty" db:"duplicate_rows"`
	UniquenessByColumn *JSONBMap `json:"uniqueness_by_column,omitempty" db:"uniqueness_by_column"`

	// Validity Metrics
	ValidValues      *int64    `json:"valid_values,omitempty" db:"valid_values"`
	InvalidValues    *int64    `json:"invalid_values,omitempty" db:"invalid_values"`
	ValidityByColumn *JSONBMap `json:"validity_by_column,omitempty" db:"validity_by_column"`
	ValidationErrors *JSONBMap `json:"validation_errors,omitempty" db:"validation_errors"`

	// Consistency Metrics
	ConsistencyViolations   *int      `json:"consistency_violations,omitempty" db:"consistency_violations"`
	ConsistencyRulesChecked *int      `json:"consistency_rules_checked,omitempty" db:"consistency_rules_checked"`
	ConsistencyByRule       *JSONBMap `json:"consistency_by_rule,omitempty" db:"consistency_by_rule"`

	// Accuracy Metrics
	AccurateValues   *int64    `json:"accurate_values,omitempty" db:"accurate_values"`
	InaccurateValues *int64    `json:"inaccurate_values,omitempty" db:"inaccurate_values"`
	AccuracyByColumn *JSONBMap `json:"accuracy_by_column,omitempty" db:"accuracy_by_column"`

	// Anomaly Detection
	AnomalyCount           *int      `json:"anomaly_count,omitempty" db:"anomaly_count"`
	AnomalyPercentage      *float64  `json:"anomaly_percentage,omitempty" db:"anomaly_percentage"`
	AnomaliesByColumn      *JSONBMap `json:"anomalies_by_column,omitempty" db:"anomalies_by_column"`
	AnomalyDetectionMethod *string   `json:"anomaly_detection_method,omitempty" db:"anomaly_detection_method"`

	// Timeliness
	FreshnessScore *float64 `json:"freshness_score,omitempty" db:"freshness_score"`
	LatencyMinutes *float64 `json:"latency_minutes,omitempty" db:"latency_minutes"`

	// Overall Scores
	OverallQualityScore *float64       `json:"overall_quality_score,omitempty" db:"overall_quality_score"`
	FitnessForUseScore  *float64       `json:"fitness_for_use_score,omitempty" db:"fitness_for_use_score"`
	QualityIssues       *JSONBMap      `json:"quality_issues,omitempty" db:"quality_issues"`
	Recommendations     pq.StringArray `json:"recommendations,omitempty" db:"recommendations"`

	MeasuredBy        *string `json:"measured_by,omitempty" db:"measured_by"`
	MeasurementMethod *string `json:"measurement_method,omitempty" db:"measurement_method"`
}

// DatasetLineage tracks data transformations and provenance
type DatasetLineage struct {
	ID                   uuid.UUID  `json:"id" db:"id"`
	TenantID             uuid.UUID  `json:"tenant_id" db:"tenant_id"`
	DatasetID            uuid.UUID  `json:"dataset_id" db:"dataset_id"`
	SourceDatasetID      *uuid.UUID `json:"source_dataset_id,omitempty" db:"source_dataset_id"`
	SourceDatasetName    *string    `json:"source_dataset_name,omitempty" db:"source_dataset_name"`
	SourceDatasetVersion *string    `json:"source_dataset_version,omitempty" db:"source_dataset_version"`

	TransformationType   string    `json:"transformation_type" db:"transformation_type"`
	TransformationCode   *string   `json:"transformation_code,omitempty" db:"transformation_code"`
	TransformationTool   *string   `json:"transformation_tool,omitempty" db:"transformation_tool"`
	TransformationParams *JSONBMap `json:"transformation_params,omitempty" db:"transformation_params"`

	LineageLevel     int     `json:"lineage_level" db:"lineage_level"`
	IsDirectParent   bool    `json:"is_direct_parent" db:"is_direct_parent"`
	RelationshipType *string `json:"relationship_type,omitempty" db:"relationship_type"`

	ExecutedAt               time.Time `json:"executed_at" db:"executed_at"`
	ExecutedBy               *string   `json:"executed_by,omitempty" db:"executed_by"`
	ExecutionDurationSeconds *int      `json:"execution_duration_seconds,omitempty" db:"execution_duration_seconds"`

	RowsInput    *int64         `json:"rows_input,omitempty" db:"rows_input"`
	RowsOutput   *int64         `json:"rows_output,omitempty" db:"rows_output"`
	RowsAffected *int64         `json:"rows_affected,omitempty" db:"rows_affected"`
	ColumnsUsed  pq.StringArray `json:"columns_used,omitempty" db:"columns_used"`

	Notes     *string   `json:"notes,omitempty" db:"notes"`
	CreatedAt time.Time `json:"created_at" db:"created_at"`
}

// DatasetAccessLog tracks dataset access for compliance
type DatasetAccessLog struct {
	ID                uuid.UUID  `json:"id" db:"id"`
	DatasetMetadataID uuid.UUID  `json:"dataset_metadata_id" db:"dataset_metadata_id"`
	TenantID          uuid.UUID  `json:"tenant_id" db:"tenant_id"`
	AccessedAt        time.Time  `json:"accessed_at" db:"accessed_at"`
	AccessedBy        string     `json:"accessed_by" db:"accessed_by"`
	UserID            *uuid.UUID `json:"user_id,omitempty" db:"user_id"`
	IPAddress         *string    `json:"ip_address,omitempty" db:"ip_address"`
	UserAgent         *string    `json:"user_agent,omitempty" db:"user_agent"`

	AccessType      string         `json:"access_type" db:"access_type"`               // view, download, query, preview, export
	AccessMethod    *string        `json:"access_method,omitempty" db:"access_method"` // api, ui, cli, sdk
	QueryExecuted   *string        `json:"query_executed,omitempty" db:"query_executed"`
	ColumnsAccessed pq.StringArray `json:"columns_accessed,omitempty" db:"columns_accessed"`
	RowsAccessed    *int64         `json:"rows_accessed,omitempty" db:"rows_accessed"`

	AccessPurpose     *string `json:"access_purpose,omitempty" db:"access_purpose"`
	ProjectName       *string `json:"project_name,omitempty" db:"project_name"`
	AccessApproved    bool    `json:"access_approved" db:"access_approved"`
	ApprovalReference *string `json:"approval_reference,omitempty" db:"approval_reference"`

	ResponseTimeMs       *int   `json:"response_time_ms,omitempty" db:"response_time_ms"`
	DataTransferredBytes *int64 `json:"data_transferred_bytes,omitempty" db:"data_transferred_bytes"`

	ComplianceAcknowledged bool       `json:"compliance_acknowledged" db:"compliance_acknowledged"`
	TermsAccepted          bool       `json:"terms_accepted" db:"terms_accepted"`
	DataUsageAgreementID   *uuid.UUID `json:"data_usage_agreement_id,omitempty" db:"data_usage_agreement_id"`

	AccessStatus string  `json:"access_status" db:"access_status"` // success, failed, partial, denied
	ErrorMessage *string `json:"error_message,omitempty" db:"error_message"`

	SessionID *uuid.UUID `json:"session_id,omitempty" db:"session_id"`
	RequestID *uuid.UUID `json:"request_id,omitempty" db:"request_id"`
}
