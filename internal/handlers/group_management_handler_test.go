package handlers

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/securestor/securestor/internal/repoaccess"
)

func TestRespondGroupError(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, tc := range []struct {
		err      error
		status   int
		contains string
	}{
		{repoaccess.ErrGroupNotFound, http.StatusNotFound, "Group not found"},
		{repoaccess.ErrGroupManaged, http.StatusConflict, "identity provider"},
		{repoaccess.ErrGroupSynced, http.StatusConflict, "group_synced_at_sign_in"},
		{repoaccess.ErrLocalGroupsOff, http.StatusConflict, "local_groups_off"},
		{fmt.Errorf("%w: a group with this name already exists", repoaccess.ErrGroupName), http.StatusBadRequest, "already exists"},
		{fmt.Errorf("%w: a user in the list does not exist in this tenant", repoaccess.ErrInvalid), http.StatusBadRequest, "does not exist"},
		{errors.New("pq: connection refused to 10.0.0.5"), http.StatusInternalServerError, ""},
	} {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/api/v1/groups", nil)
		respondGroupError(c, tc.err)
		if w.Code != tc.status || !strings.Contains(w.Body.String(), tc.contains) {
			t.Errorf("%v: %d %s", tc.err, w.Code, w.Body.String())
		}
		if strings.Contains(w.Body.String(), "10.0.0.5") {
			t.Errorf("internal error detail leaked: %s", w.Body.String())
		}
	}
}
