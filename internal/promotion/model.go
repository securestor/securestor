// Package promotion moves builds through the stages of a lifecycle, for
// example nightly -> dev -> qa -> rc -> release (build promotion, phase 2 of
// docs/design/BUILD_PROMOTION_ARCHITECTURE.md).
//
// A stage is a state, not a location: artifacts never move or get copied.
// Entering a stage is a promotion, an append-only record of who asked, the
// checks that ran and the outcome. A stage's gate can ask for:
//
//   - the stages a build must have reached first (all of them, or any one);
//   - the policy check on every artifact of the build (scan, vulnerabilities,
//     and optionally signature, SBOM, provenance, a verified CI build);
//   - a soak time since the build reached the stage before;
//   - approvals from a group, never from the people who built or asked for it.
//
// A promotion that only waits (a scan still running, a soak time, approvals)
// is pending and completes by itself. Stages can promote automatically, and a
// stage can be rolled back to the build that was there before. Stage views
// are virtual repositories that serve only the artifacts of builds that
// reached a stage, through the native package protocols.
package promotion

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
)

// Errors. Messages wrapped in them are safe to show.
var (
	ErrInvalid   = errors.New("invalid request")
	ErrNotFound  = errors.New("not found")
	ErrConflict  = errors.New("conflict")
	ErrForbidden = errors.New("not allowed")
)

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

// Promotion kinds and statuses.
const (
	KindPromote  = "promote"
	KindOverride = "override"
	KindRollback = "rollback"
	KindAuto     = "auto"

	StatusPending   = "pending"
	StatusPromoted  = "promoted"
	StatusFailed    = "failed"
	StatusRejected  = "rejected"
	StatusCancelled = "cancelled"
)

// Check outcomes. Overridden: failed, but an administrator overrode it.
// Recorded: a finding that is only written down.
const (
	CheckPass       = "pass"
	CheckWarn       = "warn"
	CheckPending    = "pending"
	CheckFail       = "fail"
	CheckOverridden = "overridden"
	CheckRecorded   = "recorded"
)

// Limits.
const (
	MaxStages    = 20
	MaxApprovals = 5
	MaxSoak      = 90 * 24 * time.Hour
	// PendingExpiry counts from the end of the stage's soak time.
	PendingExpiry     = 14 * 24 * time.Hour
	MaxArtifactChecks = 200
)

// Requirements a stage can add to the policy check of each artifact.
var stageRequirements = map[string]bool{"signature": true, "sbom": true, "provenance": true, "ci": true}

var (
	lifecycleName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,99}$`)
	stageName     = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,49}$`)
	channelName   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,49}$`)
)

// Ref names a user or a group.
type Ref struct {
	ID   uuid.UUID `json:"id"`
	Name string    `json:"name"`
}

// Stage is a stage of a lifecycle and its gate.
type Stage struct {
	ID             uuid.UUID `json:"id"`
	Name           string    `json:"name"`
	Position       int       `json:"position"`
	Upstream       []string  `json:"upstream"`
	UpstreamMode   string    `json:"upstream_mode"`
	Requirements   []string  `json:"requirements"`
	MinSoakSeconds int       `json:"min_soak_seconds"`
	Approvals      int       `json:"approvals"`
	ApproverGroup  *Ref      `json:"approver_group,omitempty"`
	PromoterGroup  *Ref      `json:"promoter_group,omitempty"`
	SeparateDuties bool      `json:"separate_duties"`
	AutoPromote    bool      `json:"auto_promote"`
	// TeamApproves: the project's team approves; ApproverGroup counts for projects
	// without a team.
	TeamApproves bool `json:"team_approves"`
	// TeamPromotes: only the project's team promotes. For projects without a team
	// PromoterGroup does and, when there is none, only administrators.
	TeamPromotes bool `json:"team_promotes"`
	// ProductRelease: a build that enters makes a release of its project's product.
	ProductRelease bool `json:"product_release"`
	// OTAChannel: a build that enters is rolled out to devices in this channel,
	// starting with OTAStartPercentage of them (0: an administrator starts it).
	OTAChannel         string `json:"ota_channel"`
	OTAStartPercentage int    `json:"ota_start_percentage"`
	// noPromoters is set by forProject.
	noPromoters bool
	// Views are the virtual repositories that serve this stage.
	Views []Ref `json:"views"`
}

// Lifecycle is the path builds of a product take.
type Lifecycle struct {
	ID          uuid.UUID `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Stages      []Stage   `json:"stages"`
	BuildCount  int       `json:"build_count"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// StageNamed returns the stage with this name.
func (l *Lifecycle) StageNamed(name string) (*Stage, bool) {
	for i := range l.Stages {
		if l.Stages[i].Name == name {
			return &l.Stages[i], true
		}
	}
	return nil, false
}

// Downstream returns the stage and every stage after it in the graph.
func (l *Lifecycle) Downstream(name string) []Stage {
	in := map[string]bool{name: true}
	for changed := true; changed; {
		changed = false
		for _, s := range l.Stages {
			if in[s.Name] {
				continue
			}
			for _, u := range s.Upstream {
				if in[u] {
					in[s.Name], changed = true, true
					break
				}
			}
		}
	}
	var out []Stage
	for _, s := range l.Stages {
		if in[s.Name] {
			out = append(out, s)
		}
	}
	return out
}

// StageInput configures a stage.
type StageInput struct {
	Name            string     `json:"name"`
	Upstream        []string   `json:"upstream"`
	UpstreamMode    string     `json:"upstream_mode"`
	Requirements    []string   `json:"requirements"`
	MinSoakSeconds  int        `json:"min_soak_seconds"`
	Approvals       int        `json:"approvals"`
	ApproverGroupID *uuid.UUID `json:"approver_group_id"`
	PromoterGroupID *uuid.UUID `json:"promoter_group_id"`
	SeparateDuties  *bool      `json:"separate_duties"`
	AutoPromote     bool       `json:"auto_promote"`
	TeamApproves    bool       `json:"team_approves"`
	TeamPromotes    bool       `json:"team_promotes"`

	ProductRelease     bool   `json:"product_release"`
	OTAChannel         string `json:"ota_channel"`
	OTAStartPercentage int    `json:"ota_start_percentage"`
}

// LifecycleInput creates or replaces a lifecycle. Stages keep their identity
// (and history) by name.
type LifecycleInput struct {
	Name        string       `json:"name"`
	Description string       `json:"description"`
	Stages      []StageInput `json:"stages"`
}

// Normalize validates the input and fills in defaults.
func (in LifecycleInput) Normalize() (LifecycleInput, error) {
	in.Name = strings.ToLower(strings.TrimSpace(in.Name))
	if !lifecycleName.MatchString(in.Name) {
		return in, invalid("name must be 1 to 100 lower-case letters, digits, '.', '_' or '-'")
	}
	in.Description = strings.TrimSpace(in.Description)
	if utf8.RuneCountInString(in.Description) > 1000 {
		return in, invalid("description is longer than 1000 characters")
	}
	if len(in.Stages) == 0 || len(in.Stages) > MaxStages {
		return in, invalid("a lifecycle has 1 to %d stages", MaxStages)
	}
	seen, channels := map[string]bool{}, map[string]string{}
	for i := range in.Stages {
		s := &in.Stages[i]
		s.Name = strings.ToLower(strings.TrimSpace(s.Name))
		if !stageName.MatchString(s.Name) {
			return in, invalid("stage name %q must be 1 to 50 lower-case letters, digits, '_' or '-'", s.Name)
		}
		if seen[s.Name] {
			return in, invalid("stage %q appears twice", s.Name)
		}
		seen[s.Name] = true
	}
	for i := range in.Stages {
		s := &in.Stages[i]
		ups := map[string]bool{}
		for _, u := range s.Upstream {
			u = strings.ToLower(strings.TrimSpace(u))
			switch {
			case u == s.Name:
				return in, invalid("stage %q cannot come after itself", s.Name)
			case !seen[u]:
				return in, invalid("stage %q comes after %q, which is not a stage of this lifecycle", s.Name, u)
			}
			ups[u] = true
		}
		s.Upstream = sortedKeys(ups)
		s.UpstreamMode = strings.ToLower(strings.TrimSpace(s.UpstreamMode))
		if s.UpstreamMode == "" {
			s.UpstreamMode = "all"
		}
		if s.UpstreamMode != "all" && s.UpstreamMode != "any" {
			return in, invalid("upstream_mode of %q must be all or any", s.Name)
		}
		reqs := map[string]bool{}
		for _, r := range s.Requirements {
			r = strings.ToLower(strings.TrimSpace(r))
			if r == "build" {
				r = "ci"
			}
			if !stageRequirements[r] {
				return in, invalid("requirement %q of %q is unknown: use signature, sbom, provenance or ci", r, s.Name)
			}
			reqs[r] = true
		}
		s.Requirements = sortedKeys(reqs)
		if s.MinSoakSeconds < 0 || time.Duration(s.MinSoakSeconds)*time.Second > MaxSoak {
			return in, invalid("min_soak_seconds of %q must be between 0 and 90 days", s.Name)
		}
		if s.Approvals < 0 || s.Approvals > MaxApprovals {
			return in, invalid("approvals of %q must be between 0 and %d", s.Name, MaxApprovals)
		}
		s.OTAChannel = strings.TrimSpace(s.OTAChannel)
		switch other, twice := channels[s.OTAChannel]; {
		case s.OTAChannel == "":
			s.OTAStartPercentage = 0
		case !channelName.MatchString(s.OTAChannel):
			return in, invalid("ota_channel of %q must be 1 to 50 letters, digits, '.', '_' or '-'", s.Name)
		case twice:
			return in, invalid("stages %q and %q cannot both feed the channel %q", other, s.Name, s.OTAChannel)
		case s.OTAStartPercentage < 0 || s.OTAStartPercentage > 100:
			return in, invalid("ota_start_percentage of %q must be between 0 and 100", s.Name)
		default:
			channels[s.OTAChannel] = s.Name
		}
		if s.SeparateDuties == nil {
			t := true
			s.SeparateDuties = &t
		}
	}
	if cyclic(in.Stages) {
		return in, invalid("stages form a cycle: a stage cannot come after a stage that comes after it")
	}
	return in, nil
}

func cyclic(stages []StageInput) bool {
	ups := map[string][]string{}
	for _, s := range stages {
		ups[s.Name] = s.Upstream
	}
	const (
		visiting = 1
		done     = 2
	)
	state := map[string]int{}
	var visit func(string) bool
	visit = func(n string) bool {
		switch state[n] {
		case visiting:
			return true
		case done:
			return false
		}
		state[n] = visiting
		for _, u := range ups[n] {
			if visit(u) {
				return true
			}
		}
		state[n] = done
		return false
	}
	for _, s := range stages {
		if visit(s.Name) {
			return true
		}
	}
	return false
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// StartsRollouts reports whether the input sends builds to devices in a way the
// lifecycle (nil: a new one) does not yet. That takes an administrator, as starting a
// rollout does.
func (in LifecycleInput) StartsRollouts(l *Lifecycle) bool {
	for _, s := range in.Stages {
		channel := strings.TrimSpace(s.OTAChannel)
		if channel == "" {
			continue
		}
		if l != nil {
			if now, ok := l.StageNamed(strings.ToLower(strings.TrimSpace(s.Name))); ok && now.OTAChannel == channel && now.OTAStartPercentage == s.OTAStartPercentage {
				continue
			}
		}
		return true
	}
	return false
}

// ValidStageName reports whether a stage can have the name.
func ValidStageName(name string) bool { return stageName.MatchString(name) }

// Check is one condition of a stage's gate.
type Check struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
	// Source is what the check applied, for example a version of a policy.
	Source string `json:"source,omitempty"`
}

// BuildRef is a build as promotions show it.
type BuildRef struct {
	ID         uuid.UUID `json:"id"`
	Name       string    `json:"name"`
	Number     string    `json:"number"`
	Version    string    `json:"version,omitempty"`
	Status     string    `json:"status"`
	CIVerified bool      `json:"ci_verified"`
	StartedAt  time.Time `json:"started_at"`
}

// Approval is an approver's decision on a pending promotion.
type Approval struct {
	Approver  Ref       `json:"approver"`
	Decision  string    `json:"decision"`
	Comment   string    `json:"comment,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// Promotion is a request to move a build into a stage and its outcome.
type Promotion struct {
	ID          uuid.UUID  `json:"id"`
	Build       BuildRef   `json:"build"`
	Team        string     `json:"team,omitempty"` // the project's team
	LifecycleID uuid.UUID  `json:"lifecycle_id"`
	Lifecycle   string     `json:"lifecycle"`
	StageID     uuid.UUID  `json:"stage_id"`
	Stage       string     `json:"stage"`
	Kind        string     `json:"kind"`
	Status      string     `json:"status"`
	WaitingFor  []string   `json:"waiting_for,omitempty"`
	Checks      []Check    `json:"checks"`
	Reason      string     `json:"reason,omitempty"`
	RequestedBy *Ref       `json:"requested_by,omitempty"`
	Approvals   []Approval `json:"approvals,omitempty"`
	// ApprovalsNeeded is the stage's number of approvals.
	ApprovalsNeeded int        `json:"approvals_needed"`
	CreatedAt       time.Time  `json:"created_at"`
	DecidedAt       *time.Time `json:"decided_at,omitempty"`
	// HasProof: GET /promotions/:id/proof returns its signed proof.
	HasProof bool `json:"has_proof"`
}

// Actor is who acts. A zero UserID is SecureStor itself (auto-promotion).
type Actor struct {
	UserID uuid.UUID
	Admin  bool
	// Manager: administrators and artifact admins, who may roll back any stage.
	Manager bool
}

// RequestInput asks for a promotion.
type RequestInput struct {
	Stage string `json:"stage"`
	// Override promotes despite failing checks (not approvals); admins only,
	// with a reason.
	Override       bool   `json:"override"`
	Reason         string `json:"reason"`
	IdempotencyKey string `json:"idempotency_key"`
}

// Validate checks the input.
func (in RequestInput) Validate() (RequestInput, error) {
	in.Stage = strings.ToLower(strings.TrimSpace(in.Stage))
	in.Reason = strings.TrimSpace(in.Reason)
	in.IdempotencyKey = strings.TrimSpace(in.IdempotencyKey)
	switch {
	case !stageName.MatchString(in.Stage):
		return in, invalid("stage is required")
	case utf8.RuneCountInString(in.Reason) > 2000:
		return in, invalid("reason is longer than 2000 characters")
	case in.Override && in.Reason == "":
		return in, invalid("an override needs a reason")
	case len(in.IdempotencyKey) > 100:
		return in, invalid("idempotency_key is longer than 100 characters")
	}
	return in, nil
}

// Outcome sums up checks: any failure fails, else anything pending waits.
func Outcome(checks []Check) (status string, waiting []string) {
	failed := false
	seen := map[string]bool{}
	for _, c := range checks {
		switch c.Status {
		case CheckFail:
			failed = true
		case CheckPending:
			w := waitKind(c.Name)
			if !seen[w] {
				seen[w] = true
				waiting = append(waiting, w)
			}
		}
	}
	switch {
	case failed:
		return StatusFailed, nil
	case len(waiting) > 0:
		return StatusPending, waiting
	}
	return StatusPromoted, nil
}

func waitKind(check string) string {
	switch {
	case check == "approvals":
		return "approvals"
	case check == "soak":
		return "soak"
	case check == "build":
		return "build"
	}
	return "checks"
}
