package service

import "strings"

// sortClause builds an ORDER BY clause from a client's sort_by and sort_order.
//
// sort_by is never put into SQL as given: it must be a key of columns, whose
// value is the SQL expression to sort by. Anything else (unknown names,
// expressions, injected SQL) falls back to fallback, the endpoint's default
// order. The direction is ASC unless sort_order is "desc".
func sortClause(sortBy, sortOrder string, columns map[string]string, fallback string) string {
	column, ok := columns[strings.ToLower(strings.TrimSpace(sortBy))]
	if !ok {
		return fallback
	}
	direction := "ASC"
	if strings.EqualFold(strings.TrimSpace(sortOrder), "desc") {
		direction = "DESC"
	}
	return "ORDER BY " + column + " " + direction
}

// Sortable columns per list endpoint: the sort_by values each accepts.
var (
	userSortColumns = map[string]string{
		"username":      "username",
		"email":         "email",
		"first_name":    "first_name",
		"last_name":     "last_name",
		"display_name":  "display_name",
		"is_active":     "is_active",
		"last_login_at": "last_login_at",
		"created_at":    "created_at",
		"updated_at":    "updated_at",
	}
	tenantSortColumns = map[string]string{
		"name":          "t.name",
		"slug":          "t.slug",
		"plan":          "t.plan",
		"is_active":     "t.is_active",
		"status":        "status",
		"current_users": "current_users",
		"created_at":    "t.created_at",
		"updated_at":    "t.updated_at",
	}
	roleSortColumns = map[string]string{
		"name":           "r.name",
		"display_name":   "r.display_name",
		"is_system_role": "r.is_system_role",
		"user_count":     "user_count",
		"created_at":     "r.created_at",
		"updated_at":     "r.updated_at",
	}
	permissionSortColumns = map[string]string{
		"name":       "name",
		"resource":   "resource",
		"action":     "action",
		"created_at": "created_at",
	}
	apiKeySortColumns = map[string]string{
		"name":         "ak.name",
		"is_active":    "ak.is_active",
		"last_used_at": "ak.last_used_at",
		"usage_count":  "ak.usage_count",
		"expires_at":   "ak.expires_at",
		"created_at":   "ak.created_at",
		"updated_at":   "ak.updated_at",
	}
)
