package service

import (
	"context"
	"testing"
)

func TestPasswordResetPerIPLimit(t *testing.T) {
	s := NewPasswordResetService(nil, nil, nil, nil)
	for i := 0; i < resetPerIPPerHour; i++ {
		if !s.allowIP("203.0.113.7") {
			t.Fatalf("request %d refused below the limit", i+1)
		}
	}
	if s.allowIP("203.0.113.7") {
		t.Fatal("limit not applied")
	}
	if !s.allowIP("203.0.113.8") {
		t.Fatal("limit must be per address")
	}
}

func TestPasswordResetIgnoresEmptyIdentifier(t *testing.T) {
	s := NewPasswordResetService(nil, nil, nil, nil)
	if err := s.Request(context.Background(), "   ", "203.0.113.9"); err != nil {
		t.Fatal(err)
	}
}
