package engine

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"

	"github.com/ledatu/csar-authz/internal/store"
	"github.com/ledatu/csar-authz/internal/store/memory"
)

type requestCountingStore struct {
	*countingStore
	assignmentReads int
	subjectReads    int
	failure         error
}

func (s *requestCountingStore) ListSubjectAssignments(ctx context.Context, subject string) ([]store.ScopedAssignment, error) {
	s.subjectReads++
	if s.failure != nil {
		return nil, s.failure
	}
	return s.Store.ListSubjectAssignments(ctx, subject)
}

func (s *requestCountingStore) GetSubjectRoles(ctx context.Context, subject, scopeType, scopeID string) ([]string, error) {
	s.assignmentReads++
	if s.failure != nil {
		return nil, s.failure
	}
	return s.Store.GetSubjectRoles(ctx, subject, scopeType, scopeID)
}

func requestTestEngine(t *testing.T) (*Engine, *requestCountingStore) {
	t.Helper()
	s := &requestCountingStore{countingStore: &countingStore{Store: memory.New()}}
	e := New(s)
	ctx := context.Background()
	for _, role := range []*store.Role{{Name: "reader"}, {Name: "editor", Parents: []string{"reader"}}} {
		if err := e.CreateRole(ctx, role); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.AddPermission(ctx, &store.Permission{Role: "reader", Resource: "report", Action: "read"}); err != nil {
		t.Fatal(err)
	}
	if err := e.AssignRole(ctx, "owner", "reader", ScopePlatform, ""); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 100; i += 2 {
		if err := e.AssignRole(ctx, "owner", "editor", ScopeTenant, fmt.Sprintf("workspace:%d", i)); err != nil {
			t.Fatal(err)
		}
	}
	return e, s
}

func TestRequestEvaluatorPreservesResultsAndBoundsRepeatedReads(t *testing.T) {
	e, s := requestTestEngine(t)
	ctx := context.Background()
	want := make([]*Result, 100)
	for i := range want {
		var err error
		want[i], err = e.CheckAccess(ctx, "owner", ScopeTenant, fmt.Sprintf("workspace:%d", i), "report", "read")
		if err != nil {
			t.Fatal(err)
		}
	}
	before := s.assignmentReads + s.listRoleClosureCalls + s.listPermissionsForRolesCalls
	if before != 400 {
		t.Fatalf("reference reads = %d, want 400", before)
	}
	s.assignmentReads, s.listRoleClosureCalls, s.listPermissionsForRolesCalls = 0, 0, 0
	request := e.NewRequestEvaluator(ctx)
	for i, expected := range want {
		got, err := request.CheckAccess(ctx, "owner", ScopeTenant, fmt.Sprintf("workspace:%d", i), "report", "read")
		if err != nil || !reflect.DeepEqual(got, expected) {
			t.Fatalf("scope %d changed: got=%+v want=%+v err=%v", i, got, expected, err)
		}
	}
	after := s.assignmentReads + s.subjectReads + s.listRoleClosureCalls + s.listPermissionsForRolesCalls
	if after != 3 || s.assignmentReads != 0 {
		t.Fatalf("batch reads = %d (individual=%d subject=%d closure=%d permissions=%d), want 3", after, s.assignmentReads, s.subjectReads, s.listRoleClosureCalls, s.listPermissionsForRolesCalls)
	}
	t.Logf("100 resources: reference=%d store reads; request evaluator=%d", before, after)
	for _, test := range []struct{ subject, scope, action string }{
		{"owner", "workspace:0", "write"}, {"other", "workspace:0", "read"},
	} {
		got, err := request.CheckAccess(ctx, test.subject, ScopeTenant, test.scope, "report", test.action)
		if err != nil || got.Allowed {
			t.Fatalf("cached roles broadened subject/action: %+v, %v", got, err)
		}
	}
}

func TestRequestEvaluatorFreshPolicyAndCancelledLifetime(t *testing.T) {
	e, _ := requestTestEngine(t)
	ctx, cancel := context.WithCancel(context.Background())
	request := e.NewRequestEvaluator(ctx)
	got, err := request.CheckAccess(ctx, "owner", ScopeTenant, "workspace:0", "report", "read")
	if err != nil || !got.Allowed {
		t.Fatal(got, err)
	}
	for _, grant := range []struct{ role, scope, id string }{{"reader", ScopePlatform, ""}, {"editor", ScopeTenant, "workspace:0"}} {
		if err := e.RevokeRole(ctx, "owner", grant.role, grant.scope, grant.id); err != nil {
			t.Fatal(err)
		}
	}
	fresh := e.NewRequestEvaluator(ctx)
	got, err = fresh.CheckAccess(ctx, "owner", ScopeTenant, "workspace:0", "report", "read")
	if err != nil || got.Allowed {
		t.Fatal("revocation hidden across requests", got, err)
	}
	cancel()
	if got, err := request.CheckAccess(context.Background(), "owner", ScopeTenant, "workspace:0", "report", "read"); got != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("ended request released cached authority", got, err)
	}
}

func TestRequestEvaluatorStoreFailureAndCallerCancellation(t *testing.T) {
	e, s := requestTestEngine(t)
	ctx := context.Background()
	s.failure = errors.New("store unavailable")
	request := e.NewRequestEvaluator(ctx)
	if got, err := request.CheckAccess(ctx, "owner", ScopeTenant, "workspace:0", "report", "read"); got != nil || !errors.Is(err, s.failure) {
		t.Fatal("store failure released authority", got, err)
	}
	s.failure = nil
	if got, err := request.CheckAccess(ctx, "owner", ScopeTenant, "workspace:0", "report", "read"); err != nil || !got.Allowed {
		t.Fatal("failed read was cached", got, err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if got, err := request.CheckAccess(cancelled, "owner", ScopeTenant, "workspace:0", "report", "read"); got != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled caller released cached authority", got, err)
	}
}

func TestRequestEvaluatorTenantOnlyAndFreshPermissions(t *testing.T) {
	e, _ := requestTestEngine(t)
	ctx := context.Background()
	if err := e.RevokeRole(ctx, "owner", "reader", ScopePlatform, ""); err != nil {
		t.Fatal(err)
	}
	request := e.NewRequestEvaluator(ctx)
	for i := 0; i < 100; i++ {
		scope := fmt.Sprintf("workspace:%d", i)
		want, err := e.CheckAccess(ctx, "owner", ScopeTenant, scope, "report", "read")
		if err != nil {
			t.Fatal(err)
		}
		got, err := request.CheckAccess(ctx, "owner", ScopeTenant, scope, "report", "read")
		if err != nil || !reflect.DeepEqual(got, want) || got.Allowed != (i%2 == 0) {
			t.Fatalf("tenant-only scope %d: got=%+v want=%+v err=%v", i, got, want, err)
		}
	}
	permissions, err := e.ListRolePermissions(ctx, "reader")
	if err != nil || len(permissions) != 1 {
		t.Fatal(permissions, err)
	}
	if err := e.RemovePermission(ctx, permissions[0].ID); err != nil {
		t.Fatal(err)
	}
	got, err := e.NewRequestEvaluator(ctx).CheckAccess(ctx, "owner", ScopeTenant, "workspace:0", "report", "read")
	if err != nil || got.Allowed {
		t.Fatal("permission revocation hidden across requests", got, err)
	}
}
