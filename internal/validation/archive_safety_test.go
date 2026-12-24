package validation

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestIsArchiveFile(t *testing.T) {
	tests := []struct {
		filename string
		expected bool
	}{
		{"test.zip", true},
		{"test.tar", true},
		{"test.tar.gz", true},
		{"test.tgz", true},
		{"test.gz", true},
		{"test.tar.bz2", true},
		{"test.txt", false},
		{"test.jpg", false},
		{"test", false},
	}

	for _, tt := range tests {
		t.Run(tt.filename, func(t *testing.T) {
			result := IsArchiveFile(tt.filename)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestDefaultDecompressionLimits(t *testing.T) {
	limits := DefaultDecompressionLimits()

	assert.Equal(t, int64(10*1024*1024*1024), limits.MaxDecompressedSize) // 10GB
	assert.Equal(t, 100, limits.MaxDecompressionRatio)
	assert.Equal(t, 10000, limits.MaxFiles)
	assert.Equal(t, int64(5*1024*1024*1024), limits.MaxFileSize) // 5GB
}
