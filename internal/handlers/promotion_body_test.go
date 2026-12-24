package handlers

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// A bad request body is explained by field, without the decoder's own text.
func TestBodyProblemNamesTheField(t *testing.T) {
	type stage struct {
		Approvals       int        `json:"approvals"`
		ApproverGroupID *uuid.UUID `json:"approver_group_id"`
	}
	for _, tc := range []struct{ body, want string }{
		{`{"approver_group_id": ""}`, "an ID field (such as approver_group_id) is empty or not a valid ID"},
		{`{"approvals": "one"}`, "approvals has the wrong type (expected int)"},
		{`{"approvals": 1,}`, "syntax error at byte"},
	} {
		var v stage
		err := json.Unmarshal([]byte(tc.body), &v)
		if err == nil {
			t.Fatalf("%s: no error", tc.body)
		}
		if got := bodyProblem(err); !strings.Contains(got, tc.want) {
			t.Errorf("%s: bodyProblem = %q, want it to contain %q", tc.body, got, tc.want)
		}
	}
}
