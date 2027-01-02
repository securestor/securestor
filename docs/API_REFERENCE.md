# SecureStor API Documentation

## Overview
SecureStor provides a comprehensive REST API for managing secure artifact storage with integrated Software Composition Analysis (SCA). All API endpoints use UUID strings for resource identification to ensure proper multi-tenancy and security.

## Base URL
```
https://your-domain.com/api
```

## Authentication
SecureStor supports multiple authentication methods:
- JWT Bearer tokens
- API Keys
- OIDC/OAuth2 integration

### JWT Authentication
Include the JWT token in the Authorization header:
```
Authorization: Bearer <jwt_token>
```

### API Key Authentication
Include the API key in the X-API-Key header:
```
X-API-Key: <api_key>
```

## Common Data Types

### UUID Format
All resource identifiers use UUID v4 format:
```
550e8400-e29b-41d4-a716-446655440000
```

### Timestamps
All timestamps are in ISO 8601 format:
```
2024-10-24T10:30:00Z
```

## Users API

### Get Current User
Get information about the authenticated user.

```http
GET /api/auth/me
```

**Response:**
```json
{
  "id": "550e8400-e29b-41d4-a716-446655440000",
  "username": "john.doe",
  "email": "john.doe@example.com",
  "first_name": "John",
  "last_name": "Doe",
  "is_active": true,
  "is_email_verified": true,
  "created_at": "2024-10-24T10:30:00Z",
  "updated_at": "2024-10-24T10:30:00Z"
}
```

### Get User by ID
Retrieve a specific user by their UUID.

```http
GET /api/users/{user_id}
```

**Parameters:**
- `user_id` (string, required): UUID of the user

**Response:**
```json
{
  "id": "550e8400-e29b-41d4-a716-446655440000",
  "username": "jane.smith",
  "email": "jane.smith@example.com",
  "first_name": "Jane",
  "last_name": "Smith",
  "is_active": true,
  "is_email_verified": true,
  "created_at": "2024-10-24T10:30:00Z",
  "updated_at": "2024-10-24T10:30:00Z",
  "roles": [
    {
      "id": "660f9500-f39c-52e5-b827-557766551111",
      "name": "developer",
      "displayName": "Developer",
      "description": "Standard developer access"
    }
  ]
}
```

### List Users
Retrieve a paginated list of users.

```http
GET /api/users?page=1&limit=20&search=john
```

**Query Parameters:**
- `page` (integer, optional): Page number (default: 1)
- `limit` (integer, optional): Items per page (default: 20)  
- `search` (string, optional): Search term for username/email
- `is_active` (boolean, optional): Filter by active status

**Response:**
```json
{
  "users": [
    {
      "id": "550e8400-e29b-41d4-a716-446655440000",
      "username": "john.doe",
      "email": "john.doe@example.com",
      "first_name": "John",
      "last_name": "Doe",
      "is_active": true,
      "created_at": "2024-10-24T10:30:00Z"
    }
  ],
  "total": 150,
  "page": 1,
  "limit": 20,
  "total_pages": 8
}
```

### Update User
Update user information.

```http
PUT /api/users/{user_id}
```

**Parameters:**
- `user_id` (string, required): UUID of the user

**Request Body:**
```json
{
  "first_name": "John",
  "last_name": "Doe",
  "email": "john.doe@newdomain.com",
  "is_active": true
}
```

**Response:**
```json
{
  "id": "550e8400-e29b-41d4-a716-446655440000",
  "username": "john.doe",
  "email": "john.doe@newdomain.com",
  "first_name": "John",
  "last_name": "Doe",
  "is_active": true,
  "updated_at": "2024-10-24T10:35:00Z"
}
```

### Delete User
Delete a user account.

```http
DELETE /api/users/{user_id}
```

**Parameters:**
- `user_id` (string, required): UUID of the user

**Response:**
```http
204 No Content
```

## User Roles API

### Get User Roles
Retrieve all roles assigned to a user.

```http
GET /api/users/{user_id}/roles
```

**Parameters:**
- `user_id` (string, required): UUID of the user

**Response:**
```json
{
  "roles": [
    {
      "id": "660f9500-f39c-52e5-b827-557766551111",
      "name": "developer",
      "displayName": "Developer",
      "description": "Standard developer access"
    },
    {
      "id": "770f9500-f39c-52e5-b827-557766552222",
      "name": "security_analyst",
      "displayName": "Security Analyst", 
      "description": "Security monitoring and analysis access"
    }
  ]
}
```

### Assign Role to User
Assign a role to a user.

```http
POST /api/users/{user_id}/roles
```

**Parameters:**
- `user_id` (string, required): UUID of the user

**Request Body:**
```json
{
  "role_id": "660f9500-f39c-52e5-b827-557766551111"
}
```

**Response:**
```http
204 No Content
```

### Remove Role from User
Remove a role from a user.

```http
DELETE /api/users/{user_id}/roles/{role_id}
```

**Parameters:**
- `user_id` (string, required): UUID of the user
- `role_id` (string, required): UUID of the role

**Response:**
```http
204 No Content
```

## User Invitations API

### Invite User
Send an invitation to a new user.

```http
POST /api/users/invite
```

**Request Body:**
```json
{
  "email": "newuser@example.com",
  "first_name": "New",
  "last_name": "User",
  "role_ids": [
    "660f9500-f39c-52e5-b827-557766551111",
    "770f9500-f39c-52e5-b827-557766552222"
  ]
}
```

**Response:**
```json
{
  "id": "880f9500-f39c-52e5-b827-557766553333",
  "email": "newuser@example.com",
  "first_name": "New",
  "last_name": "User",
  "role_ids": [
    "660f9500-f39c-52e5-b827-557766551111",
    "770f9500-f39c-52e5-b827-557766552222"
  ],
  "invited_by": "550e8400-e29b-41d4-a716-446655440000",
  "invite_token": "abc123def456",
  "expires_at": "2024-10-31T10:30:00Z",
  "created_at": "2024-10-24T10:30:00Z"
}
```

## Artifacts API

### Upload Artifact
Upload a new artifact to a repository.

```http
POST /api/repositories/{repository_id}/artifacts
Content-Type: multipart/form-data
```

**Parameters:**
- `repository_id` (string, required): UUID of the repository

**Form Data:**
- `file` (file, required): The artifact file
- `name` (string, required): Artifact name
- `version` (string, required): Artifact version
- `type` (string, required): Artifact type (jar, npm, pypi, etc.)

**Response:**
```json
{
  "artifact_id": "990f9500-f39c-52e5-b827-557766554444",
  "repository_id": "aa0f9500-f39c-52e5-b827-557766555555",
  "name": "my-library",
  "version": "1.2.3",
  "type": "jar",
  "size": 1024000,
  "checksum": "sha256:abc123def456...",
  "uploaded_by": "550e8400-e29b-41d4-a716-446655440000",
  "uploaded_at": "2024-10-24T10:30:00Z",
  "scan_status": "pending",
  "security_score": null
}
```

### Get Artifact
Retrieve artifact information including security scan results.

```http
GET /api/artifacts/{artifact_id}
```

**Parameters:**
- `artifact_id` (string, required): UUID of the artifact

**Response:**
```json
{
  "artifact_id": "990f9500-f39c-52e5-b827-557766554444",
  "repository_id": "aa0f9500-f39c-52e5-b827-557766555555",
  "name": "my-library",
  "version": "1.2.3",
  "type": "jar",
  "size": 1024000,
  "checksum": "sha256:abc123def456...",
  "uploaded_by": "550e8400-e29b-41d4-a716-446655440000",
  "uploaded_at": "2024-10-24T10:30:00Z",
  "scan_status": "completed",
  "security_score": 85,
  "vulnerabilities": [
    {
      "cve_id": "CVE-2024-1234",
      "severity": "medium",
      "component": "jackson-core:2.15.0",
      "description": "Deserialization vulnerability",
      "remediation": "Update to version 2.15.3 or later"
    }
  ]
}
```

## Repositories API

### List Repositories
Retrieve repositories for the current tenant.

```http
GET /api/repositories?type=maven&page=1&limit=20
```

**Query Parameters:**
- `type` (string, optional): Repository type (maven, npm, pypi, docker)
- `page` (integer, optional): Page number (default: 1)
- `limit` (integer, optional): Items per page (default: 20)

**Response:**
```json
{
  "repositories": [
    {
      "repository_id": "aa0f9500-f39c-52e5-b827-557766555555",
      "name": "my-maven-repo",
      "type": "maven",
      "description": "Main Maven repository",
      "created_at": "2024-10-24T10:30:00Z",
      "artifact_count": 150
    }
  ],
  "total": 5,
  "page": 1,
  "limit": 20
}
```

## CRA Reporting API

Records EU Cyber Resilience Act (Art. 14) reports for actively exploited vulnerabilities and severe incidents and tracks their deadlines. SecureStor stores what was reported to the CSIRT/ENISA platform; it does not submit anything itself. All routes require an admin and are scoped to the caller's tenant.

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/v1/cra/reports/summary` | Counts of open, overdue and due-within-24h reports |
| GET | `/api/v1/cra/reports?status=&kind=&limit=&offset=` | List reports with computed deadlines |
| POST | `/api/v1/cra/reports` | Create a report (`kind`, `title`, `severity`, `aware_at`; `cve_id` is optional: a CVE, EUVD or GHSA number) |
| GET | `/api/v1/cra/reports/{id}` | Get one report with submissions and deadlines |
| POST | `/api/v1/cra/reports/{id}/submissions` | Record `early_warning`, `notification` or `final_report` (in order, once each) |
| PUT | `/api/v1/cra/reports/{id}/submissions/{stage}` | Correct a recorded step (`submitted_at`, `platform_reference`, `summary`), also in a closed report |
| DELETE | `/api/v1/cra/reports/{id}/submissions/{stage}` | Remove the latest step of an open report |
| GET | `/api/v1/cra/reports/{id}/form` | The report in the order of the EU platform's form, with what is missing |
| PUT | `/api/v1/cra/reports/{id}/form` | Change the text: `values` (only the given fields change, an empty text clears one) and `release_ids` (the affected product releases) |
| PUT | `/api/v1/cra/reports/{id}/corrective-measure` | Record when a fix became available (vulnerabilities) |
| PUT | `/api/v1/cra/reports/{id}/vulnerability-id` | Add or correct the number of a vulnerability (`cve_id`), also in a closed report |
| POST | `/api/v1/cra/reports/{id}/notices` | Start a message to customers, written from the report. The answer to this and the next three is the report with its `notices` |
| PUT | `/api/v1/cra/reports/{id}/notices/{noticeId}` | Replace the text (`title`, `body`, and `not_yet_reason` if customers have to wait) |
| DELETE | `/api/v1/cra/reports/{id}/notices/{noticeId}` | Delete a message that customers did not get |
| PUT | `/api/v1/cra/reports/{id}/notices/{noticeId}/informed` | Record that customers were informed, or correct that (`informed_at`, `channel`, `audience`), see [Tell your customers](CRA_PRODUCTS_AND_TECHNICAL_FILE.md#tell-your-customers) |
| GET | `/api/v1/cra/reports/{id}/notices/{noticeId}/sending` | Who can get the message by email, and the result for each address |
| POST | `/api/v1/cra/reports/{id}/notices/{noticeId}/sending` | Send the message (`title`, `body`, `contacts`), see [Send it from SecureStor](CRA_PRODUCTS_AND_TECHNICAL_FILE.md#send-it-from-securestor) |
| GET, PUT | `/api/v1/products/{id}/user-information` | What the users of a product have to be told, and which [points](CRA_PRODUCTS_AND_TECHNICAL_FILE.md#user-information) are missing |
| GET | `/api/v1/products/{id}/releases/{releaseId}/user-information` | The page for the users of a release: `format` (`json` or `html`), `lang` (`en` or `da`), `download=true` |
| GET, POST | `/api/v1/products/{id}/contacts` | List the contacts for security messages, or add some |
| DELETE | `/api/v1/products/{id}/contacts/{contactId}` | Delete a contact |
| GET | `/api/v1/products/{id}/risk-assessment` | The versions of the [risk assessment](CRA_PRODUCTS_AND_TECHNICAL_FILE.md#risk-assessment), the newest content and what is open in it |
| POST | `/api/v1/products/{id}/risk-assessment` | Start the first or the next version |
| PUT | `/api/v1/products/{id}/risk-assessment` | Save the draft (`revision`, `changes`, `content`); `409` if somebody else changed it |
| DELETE | `/api/v1/products/{id}/risk-assessment?revision=` | Discard the draft |
| POST | `/api/v1/products/{id}/risk-assessment/approve` | Approve the draft (`revision`) |
| GET | `/api/v1/products/{id}/risk-assessment/versions/{version}?format=markdown` | Download a version |
| POST | `/api/v1/cra/reports/{id}/close` | Close after the final report |
| POST | `/api/v1/cra/reports/{id}/withdraw` | Withdraw with a `reason`, only before any submission |

Deadlines: early warning 24 h and notification 72 h after `aware_at`; final report 14 days after the corrective measure (vulnerability) or one month after the notification (incident). Conflicting or out-of-order actions return `409`.

## Error Responses

All error responses follow a consistent format:

```json
{
  "error": "error_code",
  "message": "Human-readable error message",
  "details": "Additional error details (optional)",
  "timestamp": "2024-10-24T10:30:00Z"
}
```

### Common HTTP Status Codes

- `200 OK` - Request successful
- `201 Created` - Resource created successfully
- `204 No Content` - Request successful, no response body
- `400 Bad Request` - Invalid request parameters or body
- `401 Unauthorized` - Authentication required or invalid credentials
- `403 Forbidden` - Insufficient permissions
- `404 Not Found` - Resource not found
- `409 Conflict` - Resource already exists or conflict
- `422 Unprocessable Entity` - Validation errors
- `500 Internal Server Error` - Server error

### Example Error Response

```json
{
  "error": "validation_error",
  "message": "Invalid user ID format",
  "details": "User ID must be a valid UUID string",
  "timestamp": "2024-10-24T10:30:00Z"
}
```

## Rate Limiting

API requests are rate limited to prevent abuse:

- **Authenticated users**: 1000 requests per hour
- **API key authentication**: 5000 requests per hour  
- **Administrative endpoints**: 100 requests per hour

Rate limit headers are included in all responses:

```
X-RateLimit-Limit: 1000
X-RateLimit-Remaining: 950
X-RateLimit-Reset: 2024-10-24T11:30:00Z
```

## Versioning

The API uses URL-based versioning:

```
/api/v1/users
/api/v2/users
```

Current version: `v1` (default when no version specified)

## SDK and Integration

### cURL Examples

**Get current user:**
```bash
curl -H "Authorization: Bearer YOUR_JWT_TOKEN" \
     https://api.securestor.com/api/auth/me
```

**Upload artifact:**
```bash
curl -X POST \
     -H "Authorization: Bearer YOUR_JWT_TOKEN" \
     -F "file=@my-artifact.jar" \
     -F "name=my-artifact" \
     -F "version=1.0.0" \
     -F "type=jar" \
     https://api.securestor.com/api/repositories/aa0f9500-f39c-52e5-b827-557766555555/artifacts
```

## Webhooks

SecureStor supports webhooks for real-time notifications:

### Security Scan Completed
Triggered when an artifact security scan completes.

```json
{
  "event": "scan.completed",
  "timestamp": "2024-10-24T10:30:00Z",
  "data": {
    "artifact_id": "990f9500-f39c-52e5-b827-557766554444",
    "scan_status": "completed",
    "security_score": 85,
    "vulnerability_count": 2,
    "critical_vulnerabilities": 0,
    "high_vulnerabilities": 0,
    "medium_vulnerabilities": 2,
    "low_vulnerabilities": 0
  }
}
```

### User Invited  
Triggered when a new user invitation is sent.

```json
{
  "event": "user.invited",
  "timestamp": "2024-10-24T10:30:00Z",
  "data": {
    "invite_id": "880f9500-f39c-52e5-b827-557766553333",
    "email": "newuser@example.com",
    "invited_by": "550e8400-e29b-41d4-a716-446655440000",
    "expires_at": "2024-10-31T10:30:00Z"
  }
}
```