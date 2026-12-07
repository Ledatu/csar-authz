package engine

import (
	"context"
	"slices"
	"sync"

	"github.com/ledatu/csar-authz/internal/store"
)

type requestEvaluator struct {
	ctx    context.Context
	engine *Engine
}

// NewRequestEvaluator reuses policy reads during one bounded decision request.
// Every new evaluator reads current policy; access results are never cached.
func (e *Engine) NewRequestEvaluator(ctx context.Context) *requestEvaluator {
	return &requestEvaluator{ctx: ctx, engine: New(&requestPolicyStore{
		Store: e.store, assignments: make(map[assignmentKey][]string),
		subjects: make(map[string]bool),
		closures: make(map[string][]string), permissions: make(map[string][]*store.Permission),
	})}
}

func (e *requestEvaluator) CheckAccess(ctx context.Context, subject, scopeType, scopeID, resource, action string) (*Result, error) {
	if err := e.ctx.Err(); err != nil {
		return nil, err
	}
	result, err := e.engine.CheckAccess(ctx, subject, scopeType, scopeID, resource, action)
	if err != nil {
		return nil, err
	}
	if err := e.ctx.Err(); err != nil {
		return nil, err
	}
	return result, nil
}

type assignmentKey struct{ subject, scopeType, scopeID string }

type requestPolicyStore struct {
	store.Store
	mu          sync.Mutex
	assignments map[assignmentKey][]string
	subjects    map[string]bool
	closures    map[string][]string
	permissions map[string][]*store.Permission
}

func (s *requestPolicyStore) GetSubjectRoles(ctx context.Context, subject, scopeType, scopeID string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !s.subjects[subject] {
		// Reuse the canonical subject-assignment read rather than issuing one
		// database query per candidate tenant. This remains private to the
		// request and grants no authority outside the exact evaluated scope.
		rows, err := s.ListSubjectAssignments(ctx, subject)
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			if row.Subject != subject {
				continue
			}
			key := assignmentKey{subject, row.ScopeType, row.ScopeID}
			s.assignments[key] = append(s.assignments[key], row.Role)
		}
		s.subjects[subject] = true
	}
	return slices.Clone(s.assignments[assignmentKey{subject, scopeType, scopeID}]), nil
}

func (s *requestPolicyStore) ListRoleClosure(ctx context.Context, roles []string) (map[string][]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return readRoleRows(ctx, s.closures, roles, s.Store.ListRoleClosure, slices.Clone[[]string])
}

func (s *requestPolicyStore) ListPermissionsForRoles(ctx context.Context, roles []string) (map[string][]*store.Permission, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return readRoleRows(ctx, s.permissions, roles, s.Store.ListPermissionsForRoles, clonePermissions)
}

func clonePermissions(in []*store.Permission) []*store.Permission {
	out := make([]*store.Permission, len(in))
	for i, permission := range in {
		if permission != nil {
			copyOf := *permission
			out[i] = &copyOf
		}
	}
	return out
}

func readRoleRows[T any](ctx context.Context, cache map[string][]T, roles []string,
	read func(context.Context, []string) (map[string][]T, error), clone func([]T) []T,
) (map[string][]T, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var missing []string
	for _, role := range roles {
		if _, ok := cache[role]; !ok && !slices.Contains(missing, role) {
			missing = append(missing, role)
		}
	}
	if len(missing) > 0 {
		rows, err := read(ctx, missing)
		if err != nil {
			return nil, err
		}
		for _, role := range missing {
			cache[role] = clone(rows[role])
		}
	}
	out := make(map[string][]T, len(roles))
	for _, role := range roles {
		out[role] = clone(cache[role])
	}
	return out, nil
}
