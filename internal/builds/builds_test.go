package builds

import (
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestStartValidate(t *testing.T) {
	in, err := StartInput{Name: " firmware/nightly ", Number: "20261220.1", Commit: "ABCdef1", RunURL: "https://ci.example.com/run/1"}.Validate()
	if err != nil || in.Name != "firmware/nightly" {
		t.Fatalf("valid input: %+v %v", in, err)
	}
	for _, bad := range []StartInput{
		{Name: "", Number: "1"},
		{Name: "-x", Number: "1"},
		{Name: "fw", Number: ""},
		{Name: "fw", Number: "1 2"},
		{Name: "fw", Number: "1", Commit: "main"},
		{Name: "fw", Number: "1", RunURL: "javascript:alert(1)"},
		{Name: "fw", Number: "1", RunURL: "https://x/\"<script>"},
		{Name: "fw", Number: "1", Version: strings.Repeat("v", 101)},
	} {
		if _, err := bad.Validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%+v: %v", bad, err)
		}
	}
	if err := (FinishInput{Status: "running"}).Validate(); !errors.Is(err, ErrInvalid) {
		t.Error("finishing as running")
	}
	if err := (FinishInput{Status: "passed", Tests: &Tests{Failed: -1}}).Validate(); !errors.Is(err, ErrInvalid) {
		t.Error("negative test counts")
	}
}

func TestWhoMayChangeABuild(t *testing.T) {
	policy, other, user, admin := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	verified := Build{CIVerified: true, trustPolicyID: policy}
	manual := Build{createdByID: user}
	ci := Actor{UserID: uuid.New(), CI: &CI{PolicyID: policy}}

	if !mayChange(verified, ci, StatusPassed) {
		t.Error("the CI pipeline finishes its own build")
	}
	if mayChange(verified, Actor{UserID: uuid.New(), CI: &CI{PolicyID: other}}, StatusPassed) {
		t.Error("another pipeline cannot")
	}
	if mayChange(verified, Actor{UserID: admin, Admin: true}, StatusPassed) {
		t.Error("an admin cannot declare a verified build passed")
	}
	if !mayChange(verified, Actor{UserID: admin, Admin: true}, StatusCancelled) {
		t.Error("an admin can cancel it")
	}
	if !mayChange(manual, Actor{UserID: user}, StatusFailed) || mayChange(manual, Actor{UserID: uuid.New()}, StatusFailed) {
		t.Error("an unverified build belongs to whoever started it")
	}
	if mayChange(manual, Actor{UserID: user, CI: &CI{PolicyID: policy}}, StatusPassed) {
		t.Error("a CI token does not take over a manual build")
	}
	if sameReporter(Build{CIVerified: true}, Actor{CI: &CI{}}) {
		t.Error("a verified build whose policy was deleted belongs to nobody")
	}
}
