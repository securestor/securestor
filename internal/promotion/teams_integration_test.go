package promotion

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/builds"
)

func (f *fixture) user(name string) uuid.UUID {
	f.t.Helper()
	var id uuid.UUID
	f.must(f.db.QueryRow(`INSERT INTO users (tenant_id, username, email) VALUES ($1, $2, $2::varchar || '@example.test') RETURNING user_id`,
		f.tenant, name+"-"+uuid.NewString()[:8]).Scan(&id))
	return id
}

func (f *fixture) group(name string, members ...uuid.UUID) *uuid.UUID {
	f.t.Helper()
	var id uuid.UUID
	f.must(f.db.QueryRow(`INSERT INTO user_groups (tenant_id, display_name) VALUES ($1, $2) RETURNING group_id`, f.tenant, name).Scan(&id))
	for _, m := range members {
		_, err := f.db.Exec(`INSERT INTO user_group_members (group_id, user_id, tenant_id) VALUES ($1, $2, $3)`, id, m, f.tenant)
		f.must(err)
	}
	return &id
}

func (f *fixture) team(name string, members, approvers *uuid.UUID, projects ...string) *Team {
	f.t.Helper()
	t, err := f.store.SaveTeam(f.ctx, f.tenant, f.dev, nil, TeamInput{Name: name, MemberGroupID: members, ApproverGroupID: approvers})
	f.must(err)
	if len(projects) > 0 {
		t, err = f.store.SetTeamProjects(f.ctx, f.tenant, t.ID, TeamProjectsInput{Add: projects})
		f.must(err)
	}
	return t
}

// Two teams share a lifecycle: each promotes, rolls back and approves its own projects.
func TestTeamsOwnTheirProjects(t *testing.T) {
	f := newFixture(t, StageInput{Name: "qa", Approvals: 1, TeamApproves: true, TeamPromotes: true})
	payDev, payLead, webDev := f.user("pay-dev"), f.user("pay-lead"), f.user("web-dev")
	f.team("Payments", f.group("pay", payDev), f.group("pay-leads", payLead), "payments")
	f.team("Web", f.group("web", webDev), nil, "portal")
	pay1, _ := f.build("payments", "1", "a.bin")
	loose, _ := f.build("loose", "1", "a.bin")
	ask := func(who Actor, b uuid.UUID) (*Promotion, error) {
		p, _, err := f.e.Request(f.ctx, f.tenant, who, b, RequestInput{Stage: "qa"})
		return p, err
	}
	if _, err := ask(Actor{UserID: webDev}, pay1); !errors.Is(err, ErrForbidden) || !strings.Contains(err.Error(), "group pay ") {
		t.Fatalf("another team promotes: %v", err)
	}
	if _, err := ask(Actor{UserID: payDev}, loose); !errors.Is(err, ErrForbidden) || !strings.Contains(err.Error(), "no team") {
		t.Fatalf("a project without a team is not open to everyone: %v", err)
	}
	if _, err := ask(Actor{UserID: f.dev, Admin: true}, loose); err != nil {
		t.Fatalf("an administrator promotes it: %v", err)
	}
	p, err := ask(Actor{UserID: payDev}, pay1)
	f.must(err)
	if p.Status != StatusPending || p.Team != "Payments" {
		t.Fatalf("%+v", p)
	}
	_, err = f.e.Check(f.ctx, f.tenant, pay1, "qa")
	f.must(err)
	if last := p.Checks[len(p.Checks)-1]; !strings.Contains(last.Detail, "group pay-leads") {
		t.Fatalf("the check names who approves: %+v", last)
	}
	f.must(f.e.Tick(context.Background()))
	if p, err = f.store.Promotion(f.ctx, f.tenant, p.ID); err != nil || !strings.Contains(p.Checks[len(p.Checks)-1].Detail, "group pay-leads") {
		t.Fatalf("also when the gate runs again: %+v %v", p, err)
	}
	if who, err := f.e.Approvers(f.ctx, f.tenant, p); err != nil || len(who) != 1 || who[0] != payLead {
		t.Fatalf("told: %v %v", who, err)
	}
	for _, who := range []Actor{{UserID: webDev}, {UserID: payDev}, {UserID: f.user("boss"), Admin: true}} {
		if _, err := f.e.Decide(f.ctx, f.tenant, who, p.ID, "approve", ""); !errors.Is(err, ErrForbidden) {
			t.Fatalf("%+v approves: %v", who, err)
		}
	}
	p, err = f.e.Decide(f.ctx, f.tenant, Actor{UserID: payLead}, p.ID, "approve", "")
	f.must(err)
	if p.Status != StatusPromoted {
		t.Fatalf("%+v", p)
	}
	pay2, _ := f.build("payments", "2", "a.bin")
	p, err = ask(Actor{UserID: payDev}, pay2)
	f.must(err)
	_, err = f.e.Decide(f.ctx, f.tenant, Actor{UserID: payLead}, p.ID, "approve", "")
	f.must(err)
	back := func(who uuid.UUID) error {
		_, err := f.e.Rollback(f.ctx, f.tenant, Actor{UserID: who}, "standard", "qa", RollbackInput{Build: "payments", Reason: "x"})
		return err
	}
	if err := back(webDev); !errors.Is(err, ErrForbidden) {
		t.Fatalf("another team rolls back: %v", err)
	}
	f.must(back(payDev))
}

// The inbox lists exactly what its owner may approve, for every kind of stage,
// team, approver and part they had in the build.
func TestInboxIsWhatMayBeApproved(t *testing.T) {
	f := newFixture(t, StageInput{Name: "s0"})
	users := map[string]uuid.UUID{}
	for _, n := range []string{"stage", "member", "approver", "nobody"} {
		users[n] = f.user(n)
	}
	stageG, memberG, approverG := f.group("stage", users["stage"]), f.group("member", users["member"]), f.group("approver", users["approver"])
	f.team("both", memberG, approverG, "both")
	f.team("members", memberG, nil, "members")
	f.team("empty", nil, nil, "empty")
	yes, no := true, false
	var stages []StageInput
	for _, team := range []bool{true, false} {
		for _, g := range []*uuid.UUID{stageG, nil} {
			for _, sep := range []*bool{&yes, &no} {
				stages = append(stages, StageInput{Name: fmt.Sprintf("g%d", len(stages)), Approvals: 5, TeamApproves: team, ApproverGroupID: g, SeparateDuties: sep})
			}
		}
	}
	_, err := f.store.Create(f.ctx, f.tenant, f.dev, LifecycleInput{Name: "gates", Stages: stages})
	f.must(err)
	bs := builds.NewStore(f.db)
	for _, project := range []string{"both", "members", "empty", "none"} {
		// who asks, who reports and who uploads: someone with approval rights each time
		for i, part := range [][3]string{{"nobody", "nobody", "nobody"}, {"stage", "member", "approver"}, {"member", "approver", "stage"}, {"approver", "stage", "member"}} {
			var artifact uuid.UUID
			f.must(f.db.QueryRow(`INSERT INTO artifacts (tenant_id, repository_id, name, version, type, size, checksum, uploaded_by)
				VALUES ($1, $2, $3, $4, 'generic', 1, 'sha256:x', $5) RETURNING artifact_id`, f.tenant, f.repo, project, fmt.Sprint(i), users[part[2]]).Scan(&artifact))
			actor := builds.Actor{UserID: users[part[1]]}
			b, _, err := bs.Start(f.ctx, f.tenant, actor, builds.StartInput{Name: project, Number: fmt.Sprint(i), Lifecycle: "gates"})
			f.must(err)
			_, err = bs.Link(f.ctx, f.tenant, b.ID, actor, []uuid.UUID{artifact}, nil)
			f.must(err)
			_, err = bs.Finish(f.ctx, f.tenant, b.ID, actor, builds.FinishInput{Status: builds.StatusPassed})
			f.must(err)
			for _, st := range stages {
				_, _, err := f.e.Request(f.ctx, f.tenant, Actor{UserID: users[part[0]]}, b.ID, RequestInput{Stage: st.Name})
				f.must(err)
			}
		}
	}
	all, err := f.store.Promotions(f.ctx, f.tenant, PromotionFilter{Status: StatusPending, Limit: 200})
	f.must(err)
	if len(all) != 4*4*8 {
		t.Fatalf("%d promotions", len(all))
	}
	l, err := f.store.Get(f.ctx, f.tenant, "gates")
	f.must(err)
	some := 0
	for name, id := range users {
		for _, admin := range []bool{false, true} {
			actor := Actor{UserID: id, Admin: admin}
			var want, got []string
			for _, p := range all {
				st, _ := l.StageNamed(p.Stage)
				st, err := st.forProject(f.ctx, f.db, f.tenant, p.Build.Name)
				f.must(err)
				b, err := loadBuild(f.ctx, f.db, f.tenant, p.Build.ID, false)
				f.must(err)
				if err := mayApprove(f.ctx, f.db, actor, st, b, uuid.NullUUID{UUID: p.RequestedBy.ID, Valid: true}); err == nil {
					want = append(want, p.Build.Name+p.Build.Number+p.Stage)
				} else if !errors.Is(err, ErrForbidden) {
					t.Fatal(err)
				}
			}
			for offset := 0; ; offset += 7 { // in pages
				page, total, err := f.e.AwaitingApproval(f.ctx, f.tenant, actor, AwaitingQuery{Limit: 7, Offset: offset})
				f.must(err)
				if total != len(want) {
					t.Fatalf("%s admin=%v: total %d, want %d", name, admin, total, len(want))
				}
				for _, p := range page {
					got = append(got, p.Build.Name+p.Build.Number+p.Stage)
				}
				if len(page) == 0 {
					break
				}
			}
			sort.Strings(want)
			sort.Strings(got)
			if strings.Join(got, " ") != strings.Join(want, " ") {
				t.Fatalf("%s admin=%v:\n got %v\nwant %v", name, admin, got, want)
			}
			some += len(want)
		}
	}
	if some == 0 {
		t.Fatal("nobody could approve anything")
	}

	// A decision takes it out of the inbox; the filters narrow it.
	actor := Actor{UserID: users["member"]}
	list, before, err := f.e.AwaitingApproval(f.ctx, f.tenant, actor, AwaitingQuery{Search: "MEMB"})
	f.must(err)
	for _, p := range list {
		if p.Build.Name != "members" || p.Team != "members" {
			t.Fatalf("%+v", p)
		}
	}
	_, err = f.e.Decide(f.ctx, f.tenant, actor, list[0].ID, "approve", "")
	f.must(err)
	if _, after, err := f.e.AwaitingApproval(f.ctx, f.tenant, actor, AwaitingQuery{Search: "memb"}); err != nil || after != before-1 {
		t.Fatalf("after deciding: %d of %d, %v", after, before, err)
	}
	other := uuid.New()
	if _, n, err := f.e.AwaitingApproval(f.ctx, f.tenant, actor, AwaitingQuery{Team: &other}); err != nil || n != 0 {
		t.Fatalf("another team's: %d %v", n, err)
	}
	if _, n, err := f.e.AwaitingApproval(f.ctx, f.tenant, Actor{}, AwaitingQuery{}); err != nil || n != 0 {
		t.Fatalf("nobody signed in: %d %v", n, err)
	}
}

func TestTeamStore(t *testing.T) {
	f := newFixture(t, StageInput{Name: "dev"})
	g := f.group("g")
	a := f.team("Payments", g, nil, "payments", " payments ", "billing")
	if strings.Join(a.Projects, " ") != "billing payments" || a.ProjectCount != 2 || a.Members.Name != "g" || a.Approvers != nil {
		t.Fatalf("%+v", a)
	}
	b := f.team("Web", nil, nil, "payments") // moves
	if a, err := f.store.Team(f.ctx, f.tenant, a.ID); err != nil || strings.Join(a.Projects, " ") != "billing" {
		t.Fatalf("%+v %v", a, err)
	}
	stranger := uuid.New()
	for name, tc := range map[string]struct {
		err  error
		want error
	}{
		"same name in another case": {func() error {
			_, err := f.store.SaveTeam(f.ctx, f.tenant, f.dev, nil, TeamInput{Name: "WEB"})
			return err
		}(), ErrConflict},
		"no name": {func() error {
			_, err := f.store.SaveTeam(f.ctx, f.tenant, f.dev, nil, TeamInput{Name: " "})
			return err
		}(), ErrInvalid},
		"unknown group": {func() error {
			_, err := f.store.SaveTeam(f.ctx, f.tenant, f.dev, nil, TeamInput{Name: "x", MemberGroupID: &stranger})
			return err
		}(), ErrInvalid},
		"unknown team": {func() error {
			_, err := f.store.SaveTeam(f.ctx, f.tenant, f.dev, &stranger, TeamInput{Name: "x"})
			return err
		}(), ErrNotFound},
		"team of another tenant": {func() error {
			_, err := f.store.SetTeamProjects(f.ctx, stranger, b.ID, TeamProjectsInput{Add: []string{"x"}})
			return err
		}(), ErrNotFound},
		"nothing to change": {func() error {
			_, err := f.store.SetTeamProjects(f.ctx, f.tenant, b.ID, TeamProjectsInput{})
			return err
		}(), ErrInvalid},
		"delete an unknown team": {f.store.DeleteTeam(f.ctx, f.tenant, stranger), ErrNotFound},
	} {
		if !errors.Is(tc.err, tc.want) {
			t.Errorf("%s: %v", name, tc.err)
		}
	}
	f.build("payments", "1", "a.bin")
	f.build("loose", "1", "a.bin")
	names := func(q ProjectQuery) string {
		page, err := f.store.Projects(f.ctx, f.tenant, q)
		f.must(err)
		var out []string
		for _, p := range page.Projects {
			s := p.Name
			if p.Team != nil {
				s += "@" + p.Team.Name
			}
			out = append(out, s)
		}
		return strings.Join(out, " ")
	}
	if got := names(ProjectQuery{Team: &b.ID}); got != "payments@Web" {
		t.Fatal(got)
	}
	if got := names(ProjectQuery{Status: ProjectsUnassigned}); got != "loose" {
		t.Fatal(got)
	}
	f.must(f.store.DeleteTeam(f.ctx, f.tenant, b.ID))
	if got := names(ProjectQuery{Status: ProjectsUnassigned}); got != "loose payments" {
		t.Fatal(got)
	}
	// Removing the group leaves the team without members, not open to everyone.
	_, err := f.db.ExecContext(context.Background(), `DELETE FROM user_groups WHERE group_id = $1`, *g)
	f.must(err)
	st, err := (&Stage{Name: "qa", TeamPromotes: true}).forProject(f.ctx, f.db, f.tenant, "billing")
	f.must(err)
	if err := mayPromote(f.ctx, f.db, Actor{UserID: f.dev}, st); !errors.Is(err, ErrForbidden) {
		t.Fatalf("a team without its group: %v", err)
	}
}
