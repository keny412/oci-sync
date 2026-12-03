// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"context"

	"ocisync/internal/audit"
	"ocisync/internal/db"
	"ocisync/internal/db/gen"
	"ocisync/internal/httpapi/oas"
)

// Directory groups give their members a role. Who is in a group is read from
// the directory when a member signs in and at every re-check.

func (s *server) ListGroupMembers(ctx context.Context, r oas.ListGroupMembersRequestObject) (oas.ListGroupMembersResponseObject, error) {
	rows, err := s.Store.ListGroupMembers(ctx, r.ProjectId)
	if err != nil {
		return nil, err
	}
	out := oas.ListGroupMembers200JSONResponse{}
	for _, g := range rows {
		out = append(out, oas.GroupMember{GroupId: g.GroupID, Name: g.Name, Dn: g.Dn, Role: oas.ProjectRole(g.Role)})
	}
	return out, nil
}

func (s *server) PutGroupMember(ctx context.Context, r oas.PutGroupMemberRequestObject) (oas.PutGroupMemberResponseObject, error) {
	g, err := s.Auth.FindGroup(ctx, r.Group)
	if err != nil {
		return nil, err
	}
	role := string(r.Body.Role)
	err = audit.Change(ctx, s.Store, func(q *gen.Queries) (*audit.Entry, error) {
		if _, err := lockActive(ctx, q, r.ProjectId); err != nil {
			return nil, err
		}
		old, err := q.GroupMemberRole(ctx, gen.GroupMemberRoleParams{ProjectID: r.ProjectId, GroupID: g.ID})
		if err != nil && !db.IsNotFound(err) {
			return nil, err
		}
		if old == role {
			return nil, nil
		}
		e := &audit.Entry{Project: &r.ProjectId, Action: "group_member.set", Target: g.Name, After: audit.State{"role": role, "dn": g.Dn}}
		if old != "" {
			e.Before = audit.State{"role": old}
		}
		return e, q.PutGroupMember(ctx, gen.PutGroupMemberParams{ProjectID: r.ProjectId, GroupID: g.ID, Role: role})
	})
	if err != nil {
		return nil, err
	}
	return oas.PutGroupMember204Response{}, nil
}

func (s *server) RemoveGroupMember(ctx context.Context, r oas.RemoveGroupMemberRequestObject) (oas.RemoveGroupMemberResponseObject, error) {
	err := audit.Change(ctx, s.Store, func(q *gen.Queries) (*audit.Entry, error) {
		if _, err := lockActive(ctx, q, r.ProjectId); err != nil {
			return nil, err
		}
		old, err := q.RemoveGroupMember(ctx, gen.RemoveGroupMemberParams{ProjectID: r.ProjectId, Name: r.Group})
		if err != nil {
			return nil, err
		}
		if len(old) == 0 {
			return nil, nil
		}
		return &audit.Entry{Project: &r.ProjectId, Action: "group_member.removed", Target: r.Group, Before: audit.State{"role": old[0]}}, nil
	})
	if err != nil {
		return nil, err
	}
	return oas.RemoveGroupMember204Response{}, nil
}

func (s *server) ListPlatformGroupRoles(ctx context.Context, _ oas.ListPlatformGroupRolesRequestObject) (oas.ListPlatformGroupRolesResponseObject, error) {
	rows, err := s.Store.ListPlatformGroupRoles(ctx)
	if err != nil {
		return nil, err
	}
	out := oas.ListPlatformGroupRoles200JSONResponse{}
	for _, g := range rows {
		out = append(out, oas.PlatformGroupRoleGrant{GroupId: g.GroupID, Name: g.Name, Dn: g.Dn, Role: oas.PlatformRole(g.Role)})
	}
	return out, nil
}

func (s *server) GrantPlatformGroupRole(ctx context.Context, r oas.GrantPlatformGroupRoleRequestObject) (oas.GrantPlatformGroupRoleResponseObject, error) {
	g, err := s.Auth.FindGroup(ctx, r.Group)
	if err == nil {
		err = s.grantChange(ctx, audit.Entry{Action: "platform_group_role.granted", Target: g.Name, After: audit.State{"role": r.Role, "dn": g.Dn}},
			func(q *gen.Queries) (int64, error) {
				return q.GrantPlatformGroupRole(ctx, gen.GrantPlatformGroupRoleParams{GroupID: g.ID, Role: string(r.Role)})
			})
	}
	if err != nil {
		return nil, err
	}
	return oas.GrantPlatformGroupRole204Response{}, nil
}

func (s *server) RevokePlatformGroupRole(ctx context.Context, r oas.RevokePlatformGroupRoleRequestObject) (oas.RevokePlatformGroupRoleResponseObject, error) {
	err := s.grantChange(ctx, audit.Entry{Action: "platform_group_role.revoked", Target: r.Group, Before: audit.State{"role": r.Role}},
		func(q *gen.Queries) (int64, error) {
			return q.RevokePlatformGroupRole(ctx, gen.RevokePlatformGroupRoleParams{Name: r.Group, Role: string(r.Role)})
		})
	if err != nil {
		return nil, err
	}
	return oas.RevokePlatformGroupRole204Response{}, nil
}
