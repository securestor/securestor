package service

import "testing"

func TestCanTransitionTenant(t *testing.T) {
	ok := [][2]string{
		{TenantStatusActive, TenantStatusSuspended},
		{TenantStatusSuspended, TenantStatusActive},
		{TenantStatusActive, TenantStatusPendingDeletion},
		{TenantStatusSuspended, TenantStatusPendingDeletion},
		{TenantStatusPendingDeletion, TenantStatusActive},
	}
	for _, c := range ok {
		if !CanTransitionTenant(c[0], c[1]) {
			t.Errorf("%s -> %s should be allowed", c[0], c[1])
		}
	}
	bad := [][2]string{
		{TenantStatusActive, TenantStatusActive},
		{TenantStatusPendingDeletion, TenantStatusSuspended},
		{"purged", TenantStatusActive},
		{TenantStatusActive, "bogus"},
	}
	for _, c := range bad {
		if CanTransitionTenant(c[0], c[1]) {
			t.Errorf("%s -> %s should be rejected", c[0], c[1])
		}
	}
}
