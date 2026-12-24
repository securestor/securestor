package middleware

import (
	"fmt"
	"net/http"

	"github.com/gin-gonic/gin"
)

// ErrorResponse represents a standardized API error response
type ErrorResponse struct {
	Error   string                 `json:"error"`
	Message string                 `json:"message,omitempty"`
	Code    string                 `json:"code,omitempty"`
	Details map[string]interface{} `json:"details,omitempty"`
}

// RespondWithError sends a standardized error response
// This ensures all error fields are strings, not objects
func RespondWithError(c *gin.Context, statusCode int, err error, message string) {
	errorMsg := ""
	if err != nil {
		errorMsg = err.Error()
	}

	if message == "" {
		message = errorMsg
	}

	c.JSON(statusCode, ErrorResponse{
		Error:   errorMsg,
		Message: message,
	})
}

// RespondWithErrorDetails sends an error response with additional details
func RespondWithErrorDetails(c *gin.Context, statusCode int, err error, message string, details map[string]interface{}) {
	errorMsg := ""
	if err != nil {
		errorMsg = err.Error()
	}

	if message == "" {
		message = errorMsg
	}

	c.JSON(statusCode, ErrorResponse{
		Error:   errorMsg,
		Message: message,
		Details: details,
	})
}

// RespondWithValidationError sends a standardized validation error response
func RespondWithValidationError(c *gin.Context, field string, issue string) {
	c.JSON(http.StatusBadRequest, ErrorResponse{
		Error:   "Validation error",
		Message: fmt.Sprintf("Invalid %s: %s", field, issue),
		Code:    "VALIDATION_ERROR",
		Details: map[string]interface{}{
			"field": field,
			"issue": issue,
		},
	})
}

// RespondWithUnauthorized sends a standardized unauthorized response
func RespondWithUnauthorized(c *gin.Context, message string) {
	if message == "" {
		message = "Unauthorized access"
	}

	c.JSON(http.StatusUnauthorized, ErrorResponse{
		Error:   "Unauthorized",
		Message: message,
		Code:    "UNAUTHORIZED",
	})
}

// RespondWithForbidden sends a standardized forbidden response
func RespondWithForbidden(c *gin.Context, message string) {
	if message == "" {
		message = "Access forbidden"
	}

	c.JSON(http.StatusForbidden, ErrorResponse{
		Error:   "Forbidden",
		Message: message,
		Code:    "FORBIDDEN",
	})
}

// RespondWithNotFound sends a standardized not found response
func RespondWithNotFound(c *gin.Context, resource string) {
	c.JSON(http.StatusNotFound, ErrorResponse{
		Error:   "Not found",
		Message: fmt.Sprintf("%s not found", resource),
		Code:    "NOT_FOUND",
		Details: map[string]interface{}{
			"resource": resource,
		},
	})
}

// RespondWithSuccess sends a standardized success response
func RespondWithSuccess(c *gin.Context, data interface{}) {
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"data":    data,
	})
}

// RespondWithMessage sends a standardized message response
func RespondWithMessage(c *gin.Context, message string) {
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": message,
	})
}
