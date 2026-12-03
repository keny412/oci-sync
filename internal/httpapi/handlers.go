// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"ocisync/api"
	"ocisync/internal/audit"
	"ocisync/internal/auth"
	"ocisync/internal/authz"
	"ocisync/internal/db"
	"ocisync/internal/db/gen"
	"ocisync/internal/httpapi/oas"
	"ocisync/internal/schedule"
)

// reservedSlugs are destination paths OCI Sync uses for itself.
var reservedSlugs = []string{"oci-sync", "oci-sync-db"}

// --- auth

func (s *server) Login(ctx context.Context, r oas.LoginRequestObject) (oas.LoginResponseObject, error) {
	secret, p, err := s.Auth.Login(ctx, r.Body.Username, r.Body.Password, audit.MetaFrom(ctx).RemoteIP)
	if err != nil {
		return nil, err
	}
	c := s.cookie(secret, int(auth.SessionMax.Seconds()))
	return oas.Login200JSONResponse{Body: toMe(p), Headers: oas.Login200ResponseHeaders{SetCookie: &c}}, nil
}

func (s *server) Logout(ctx context.Context, _ oas.LogoutRequestObject) (oas.LogoutResponseObject, error) {
	if secret := sessionSecret(ctx); secret != "" {
		if err := s.Auth.Logout(ctx, secret); err != nil {
			return nil, err
		}
	}
	c := s.cookie("", -1)
	return oas.Logout204Response{Headers: oas.Logout204ResponseHeaders{SetCookie: &c}}, nil
}

func (s *server) GetMe(ctx context.Context, _ oas.GetMeRequestObject) (oas.GetMeResponseObject, error) {
	return oas.GetMe200JSONResponse(toMe(principal(ctx))), nil
}

// GetSpec is for API clients, and for the documentation in the interface.
func (s *server) GetSpec(context.Context, oas.GetSpecRequestObject) (oas.GetSpecResponseObject, error) {
	raw := api.Raw()
	return oas.GetSpec200ApplicationyamlResponse{Body: strings.NewReader(raw), ContentLength: int64(len(raw))}, nil
}

func toMe(p *authz.Principal) oas.Me {
	me := oas.Me{Id: p.UserID, Username: p.Username, DisplayName: p.DisplayName,
		PlatformRoles: []oas.PlatformRole{}, Projects: []oas.ProjectAccess{}}
	if p.Admin {
		me.PlatformRoles = append(me.PlatformRoles, oas.PlatformRole("platform_admin"))
	}
	if p.Auditor {
		me.PlatformRoles = append(me.PlatformRoles, oas.PlatformRole("auditor"))
	}
	for id, role := range p.Roles {
		r := oas.ProjectRole(role)
		me.Projects = append(me.Projects, oas.ProjectAccess{ProjectId: id, Role: &r, RiskManager: p.RiskManager[id], CanEditRules: authz.Allowed(p, "createRule", id)})
	}
	for id := range p.RiskManager {
		if _, member := p.Roles[id]; !member {
			me.Projects = append(me.Projects, oas.ProjectAccess{ProjectId: id, RiskManager: true})
		}
	}
	return me
}

func toToken(t gen.ApiToken) oas.Token {
	return oas.Token{Id: t.ID, Name: t.Name, CreatedAt: t.CreatedAt, ExpiresAt: t.ExpiresAt, LastUsedAt: t.LastUsedAt}
}

func (s *server) ListTokens(ctx context.Context, _ oas.ListTokensRequestObject) (oas.ListTokensResponseObject, error) {
	rows, err := s.Store.ListTokens(ctx, principal(ctx).UserID)
	if err != nil {
		return nil, err
	}
	out := oas.ListTokens200JSONResponse{}
	for _, t := range rows {
		out = append(out, toToken(t))
	}
	return out, nil
}

func (s *server) CreateToken(ctx context.Context, r oas.CreateTokenRequestObject) (oas.CreateTokenResponseObject, error) {
	secret, t, err := s.Auth.CreateToken(ctx, principal(ctx).UserID, r.Body.Name, r.Body.ExpiresInDays)
	if err != nil {
		return nil, err
	}
	return oas.CreateToken201JSONResponse{Token: toToken(t), Secret: secret}, nil
}

func (s *server) RevokeToken(ctx context.Context, r oas.RevokeTokenRequestObject) (oas.RevokeTokenResponseObject, error) {
	if err := s.Auth.RevokeToken(ctx, principal(ctx).UserID, r.TokenId); err != nil {
		return nil, err
	}
	return oas.RevokeToken204Response{}, nil
}

// --- projects

func (s *server) toProject(p gen.Project) oas.Project {
	return oas.Project{Id: p.ID, Slug: p.Slug, DisplayName: p.DisplayName, Description: p.Description,
		Destination: s.RegistryHost + "/" + p.Slug, Archived: p.ArchivedAt != nil, CreatedAt: p.CreatedAt}
}

func (s *server) ListProjects(ctx context.Context, _ oas.ListProjectsRequestObject) (oas.ListProjectsResponseObject, error) {
	p := principal(ctx)
	var rows []gen.Project
	var err error
	if p.ViewsAll() {
		rows, err = s.Store.ListAllProjects(ctx)
	} else {
		ids := []uuid.UUID{}
		for id := range p.Roles {
			ids = append(ids, id)
		}
		for id := range p.RiskManager {
			ids = append(ids, id)
		}
		rows, err = s.Store.ListProjectsByIDs(ctx, ids)
	}
	if err != nil {
		return nil, err
	}
	out := oas.ListProjects200JSONResponse{}
	for _, row := range rows {
		out = append(out, s.toProject(row))
	}
	return out, nil
}

func (s *server) GetProject(ctx context.Context, r oas.GetProjectRequestObject) (oas.GetProjectResponseObject, error) {
	p, err := s.Store.ProjectByID(ctx, r.ProjectId)
	if err != nil {
		return nil, err
	}
	return oas.GetProject200JSONResponse(s.toProject(p)), nil
}

// --- project settings

// lockActive takes the project row lock, which serializes settings changes, and
// refuses archived projects.
func lockActive(ctx context.Context, q *gen.Queries, id uuid.UUID) (gen.Project, error) {
	p, err := q.LockProject(ctx, id)
	if err == nil && p.ArchivedAt != nil {
		err = errArchived
	}
	return p, err
}

func toWindow(w schedule.Window) oas.PullWindow {
	start, end := w.Bounds()
	return oas.PullWindow{Start: start, End: end}
}

func projectWindow(p gen.Project) *schedule.Window {
	if p.WindowStart == nil || p.WindowEnd == nil {
		return nil
	}
	return &schedule.Window{Start: int(*p.WindowStart), End: int(*p.WindowEnd)}
}

func platformWindow(p gen.PlatformSetting) schedule.Window {
	return schedule.Window{Start: int(p.WindowStart), End: int(p.WindowEnd)}
}

func (s *server) settings(ctx context.Context, p gen.Project) (oas.ProjectSettings, error) {
	members, err := s.Store.ListMembers(ctx, p.ID)
	if err != nil {
		return oas.ProjectSettings{}, err
	}
	platform, err := s.Store.PlatformSettings(ctx)
	if err != nil {
		return oas.ProjectSettings{}, err
	}
	out := oas.ProjectSettings{DisplayName: p.DisplayName, Description: p.Description,
		Destination: s.RegistryHost + "/" + p.Slug, Owners: []string{},
		OwnersOnlyRules: p.OwnersOnlyRules, PlatformPullWindow: toWindow(platformWindow(platform))}
	if w := projectWindow(p); w != nil {
		v := toWindow(*w)
		out.PullWindow = &v
	}
	for _, m := range members {
		if m.Role == string(authz.Owner) {
			out.Owners = append(out.Owners, m.Username)
		}
	}
	return out, nil
}

func (s *server) GetProjectSettings(ctx context.Context, r oas.GetProjectSettingsRequestObject) (oas.GetProjectSettingsResponseObject, error) {
	p, err := s.Store.ProjectByID(ctx, r.ProjectId)
	if err != nil {
		return nil, err
	}
	out, err := s.settings(ctx, p)
	return oas.GetProjectSettings200JSONResponse(out), err
}

// auditSettings leaves out settings that are at their default.
func auditSettings(p gen.Project) audit.State {
	st := audit.State{"displayName": p.DisplayName, "description": p.Description}
	if p.OwnersOnlyRules {
		st["ownersOnlyRules"] = true
	}
	if w := projectWindow(p); w != nil {
		st["pullWindow"] = toWindow(*w)
	}
	return st
}

func (s *server) UpdateProjectSettings(ctx context.Context, r oas.UpdateProjectSettingsRequestObject) (oas.UpdateProjectSettingsResponseObject, error) {
	var after gen.Project
	err := audit.Change(ctx, s.Store, func(q *gen.Queries) (*audit.Entry, error) {
		before, err := lockActive(ctx, q, r.ProjectId)
		if err != nil {
			return nil, err
		}
		p := gen.UpdateProjectParams{ID: r.ProjectId, DisplayName: r.Body.DisplayName, Description: r.Body.Description,
			OwnersOnlyRules: r.Body.OwnersOnlyRules}
		if b := r.Body.PullWindow; b != nil {
			w, err := schedule.ParseWindow(b.Start, b.End)
			if err != nil {
				return nil, unprocessable("invalid_window", err.Error())
			}
			platform, err := q.LockPlatformSettings(ctx)
			if err != nil {
				return nil, err
			}
			if !w.Within(platformWindow(platform)) {
				return nil, unprocessable("invalid_window", "a project may only narrow the platform's pull window")
			}
			start, end := int32(w.Start), int32(w.End)
			p.WindowStart, p.WindowEnd = &start, &end
		}
		if after, err = q.UpdateProject(ctx, p); err != nil {
			return nil, err
		}
		b, a := auditSettings(before), auditSettings(after)
		if reflect.DeepEqual(b, a) {
			return nil, nil
		}
		return &audit.Entry{Project: &r.ProjectId, Action: "project.settings_updated", Target: before.Slug, Before: b, After: a}, nil
	})
	if err != nil {
		return nil, err
	}
	out, err := s.settings(ctx, after)
	return oas.UpdateProjectSettings200JSONResponse(out), err
}

func (s *server) ListMembers(ctx context.Context, r oas.ListMembersRequestObject) (oas.ListMembersResponseObject, error) {
	rows, err := s.Store.ListMembers(ctx, r.ProjectId)
	if err != nil {
		return nil, err
	}
	out := oas.ListMembers200JSONResponse{}
	for _, m := range rows {
		out = append(out, oas.Member{UserId: m.UserID, Username: m.Username, DisplayName: m.DisplayName, Role: oas.ProjectRole(m.Role)})
	}
	return out, nil
}

// setMember changes one membership. An empty role removes it.
func (s *server) setMember(ctx context.Context, project uuid.UUID, u gen.User, role authz.Role) error {
	return audit.Change(ctx, s.Store, func(q *gen.Queries) (*audit.Entry, error) {
		if _, err := lockActive(ctx, q, project); err != nil {
			return nil, err
		}
		old, err := q.MemberRole(ctx, gen.MemberRoleParams{ProjectID: project, UserID: u.ID})
		if err != nil && !db.IsNotFound(err) {
			return nil, err
		}
		if old == string(role) {
			return nil, nil
		}
		if old == string(authz.Owner) {
			n, err := q.CountOwners(ctx, project)
			if err != nil {
				return nil, err
			}
			if n <= 1 {
				return nil, errLastOwner
			}
		}
		e := &audit.Entry{Project: &project, Action: "member.set", Target: u.Username}
		if old != "" {
			e.Before = audit.State{"role": old}
		}
		if role == "" {
			e.Action = "member.removed"
			return e, q.RemoveMember(ctx, gen.RemoveMemberParams{ProjectID: project, UserID: u.ID})
		}
		e.After = audit.State{"role": role}
		return e, q.PutMember(ctx, gen.PutMemberParams{ProjectID: project, UserID: u.ID, Role: string(role)})
	})
}

func (s *server) PutMember(ctx context.Context, r oas.PutMemberRequestObject) (oas.PutMemberResponseObject, error) {
	u, err := s.Auth.FindAssignable(ctx, r.Username)
	if err == nil {
		err = s.setMember(ctx, r.ProjectId, u, authz.Role(r.Body.Role))
	}
	if err != nil {
		return nil, err
	}
	return oas.PutMember204Response{}, nil
}

func (s *server) RemoveMember(ctx context.Context, r oas.RemoveMemberRequestObject) (oas.RemoveMemberResponseObject, error) {
	u, err := s.Auth.FindExisting(ctx, r.Username)
	if err == nil {
		err = s.setMember(ctx, r.ProjectId, u, "")
	}
	if err != nil {
		return nil, err
	}
	return oas.RemoveMember204Response{}, nil
}

// --- platform settings

func (s *server) ListAllProjects(ctx context.Context, _ oas.ListAllProjectsRequestObject) (oas.ListAllProjectsResponseObject, error) {
	rows, err := s.Store.ListAllProjects(ctx)
	if err != nil {
		return nil, err
	}
	out := oas.ListAllProjects200JSONResponse{}
	for _, row := range rows {
		out = append(out, s.toProject(row))
	}
	return out, nil
}

func (s *server) CreateProject(ctx context.Context, r oas.CreateProjectRequestObject) (oas.CreateProjectResponseObject, error) {
	if slices.Contains(reservedSlugs, r.Body.Slug) {
		return nil, apiError{http.StatusUnprocessableEntity, "reserved", "this name is reserved"}
	}
	owner, err := s.Auth.FindAssignable(ctx, r.Body.Owner)
	if err != nil {
		return nil, err
	}
	var desc string
	if r.Body.Description != nil {
		desc = *r.Body.Description
	}
	var p gen.Project
	err = audit.Change(ctx, s.Store, func(q *gen.Queries) (*audit.Entry, error) {
		if p, err = q.CreateProject(ctx, gen.CreateProjectParams{Slug: r.Body.Slug, DisplayName: r.Body.DisplayName, Description: desc}); err != nil {
			return nil, err
		}
		if err := q.PutMember(ctx, gen.PutMemberParams{ProjectID: p.ID, UserID: owner.ID, Role: string(authz.Owner)}); err != nil {
			return nil, err
		}
		return &audit.Entry{Action: "project.created", Target: p.Slug, After: audit.State{
			"slug": p.Slug, "displayName": p.DisplayName, "description": p.Description, "owner": owner.Username}}, nil
	})
	if db.IsConflict(err) {
		return nil, apiError{http.StatusConflict, "exists", "a project with this name already exists"}
	} else if err != nil {
		return nil, err
	}
	return oas.CreateProject201JSONResponse(s.toProject(p)), nil
}

func (s *server) SetProjectArchived(ctx context.Context, r oas.SetProjectArchivedRequestObject) (oas.SetProjectArchivedResponseObject, error) {
	var p gen.Project
	err := audit.Change(ctx, s.Store, func(q *gen.Queries) (*audit.Entry, error) {
		before, err := q.LockProject(ctx, r.ProjectId)
		if err != nil {
			return nil, err
		}
		p, err = q.SetProjectArchived(ctx, gen.SetProjectArchivedParams{ID: r.ProjectId, Archived: r.Body.Archived})
		was := before.ArchivedAt != nil
		if err != nil || was == r.Body.Archived {
			return nil, err
		}
		return &audit.Entry{Action: "project.archived_set", Target: p.Slug,
			Before: audit.State{"archived": was}, After: audit.State{"archived": r.Body.Archived}}, nil
	})
	if err != nil {
		return nil, err
	}
	return oas.SetProjectArchived200JSONResponse(s.toProject(p)), nil
}

func (s *server) AssignProjectOwner(ctx context.Context, r oas.AssignProjectOwnerRequestObject) (oas.AssignProjectOwnerResponseObject, error) {
	u, err := s.Auth.FindAssignable(ctx, r.Username)
	if err == nil {
		err = s.setMember(ctx, r.ProjectId, u, authz.Owner)
	}
	if err != nil {
		return nil, err
	}
	return oas.AssignProjectOwner204Response{}, nil
}

func (s *server) ListPlatformRoles(ctx context.Context, _ oas.ListPlatformRolesRequestObject) (oas.ListPlatformRolesResponseObject, error) {
	rows, err := s.Store.ListPlatformRoles(ctx)
	if err != nil {
		return nil, err
	}
	out := oas.ListPlatformRoles200JSONResponse{}
	for _, g := range rows {
		out = append(out, oas.PlatformRoleGrant{UserId: g.UserID, Username: g.Username, DisplayName: g.DisplayName, Role: oas.PlatformRole(g.Role)})
	}
	return out, nil
}

// grantChange audits an insert or delete, and records nothing when no row changed.
func (s *server) grantChange(ctx context.Context, e audit.Entry, fn func(*gen.Queries) (int64, error)) error {
	return audit.Change(ctx, s.Store, func(q *gen.Queries) (*audit.Entry, error) {
		n, err := fn(q)
		if err != nil || n == 0 {
			return nil, err
		}
		return &e, nil
	})
}

func (s *server) GrantPlatformRole(ctx context.Context, r oas.GrantPlatformRoleRequestObject) (oas.GrantPlatformRoleResponseObject, error) {
	u, err := s.Auth.FindAssignable(ctx, r.Username)
	if err == nil {
		err = s.grantChange(ctx, audit.Entry{Action: "platform_role.granted", Target: u.Username, After: audit.State{"role": r.Role}},
			func(q *gen.Queries) (int64, error) {
				return q.GrantPlatformRole(ctx, gen.GrantPlatformRoleParams{UserID: u.ID, Role: string(r.Role)})
			})
	}
	if err != nil {
		return nil, err
	}
	return oas.GrantPlatformRole204Response{}, nil
}

func (s *server) RevokePlatformRole(ctx context.Context, r oas.RevokePlatformRoleRequestObject) (oas.RevokePlatformRoleResponseObject, error) {
	u, err := s.Auth.FindExisting(ctx, r.Username)
	if err == nil {
		err = s.grantChange(ctx, audit.Entry{Action: "platform_role.revoked", Target: u.Username, Before: audit.State{"role": r.Role}},
			func(q *gen.Queries) (int64, error) {
				return q.RevokePlatformRole(ctx, gen.RevokePlatformRoleParams{UserID: u.ID, Role: string(r.Role)})
			})
	}
	if err != nil {
		return nil, err
	}
	return oas.RevokePlatformRole204Response{}, nil
}

func (s *server) ListRiskManagers(ctx context.Context, _ oas.ListRiskManagersRequestObject) (oas.ListRiskManagersResponseObject, error) {
	rows, err := s.Store.ListRiskManagers(ctx)
	if err != nil {
		return nil, err
	}
	out := oas.ListRiskManagers200JSONResponse{}
	for _, a := range rows {
		out = append(out, oas.RiskManagerAssignment{ProjectId: a.ProjectID, ProjectSlug: a.Slug, UserId: a.UserID, Username: a.Username, DisplayName: a.DisplayName})
	}
	return out, nil
}

func (s *server) AssignRiskManager(ctx context.Context, r oas.AssignRiskManagerRequestObject) (oas.AssignRiskManagerResponseObject, error) {
	u, err := s.Auth.FindAssignable(ctx, r.Username)
	if err == nil {
		err = s.grantChange(ctx, audit.Entry{Project: &r.ProjectId, Action: "risk_manager.assigned", Target: u.Username},
			func(q *gen.Queries) (int64, error) {
				if _, err := lockActive(ctx, q, r.ProjectId); err != nil {
					return 0, err
				}
				return q.AssignRiskManager(ctx, gen.AssignRiskManagerParams{ProjectID: r.ProjectId, UserID: u.ID})
			})
	}
	if err != nil {
		return nil, err
	}
	return oas.AssignRiskManager204Response{}, nil
}

func (s *server) UnassignRiskManager(ctx context.Context, r oas.UnassignRiskManagerRequestObject) (oas.UnassignRiskManagerResponseObject, error) {
	u, err := s.Auth.FindExisting(ctx, r.Username)
	if err == nil {
		err = s.grantChange(ctx, audit.Entry{Project: &r.ProjectId, Action: "risk_manager.unassigned", Target: u.Username},
			func(q *gen.Queries) (int64, error) {
				return q.UnassignRiskManager(ctx, gen.UnassignRiskManagerParams{ProjectID: r.ProjectId, UserID: u.ID})
			})
	}
	if err != nil {
		return nil, err
	}
	return oas.UnassignRiskManager204Response{}, nil
}

// --- audit log

func (s *server) ListAudit(ctx context.Context, r oas.ListAuditRequestObject) (oas.ListAuditResponseObject, error) {
	limit := 50
	if r.Params.Limit != nil {
		limit = *r.Params.Limit
	}
	p := r.Params
	rows, err := s.Store.ListAudit(ctx, gen.ListAuditParams{BeforeID: p.Before, Project: p.ProjectId, Actor: p.Actor,
		Action: p.Action, Since: p.Since, Until: p.Until, Search: p.Q, MaxRows: int32(limit)})
	if err != nil {
		return nil, err
	}
	page := oas.AuditPage{Entries: []oas.AuditEntry{}}
	for _, a := range rows {
		e := oas.AuditEntry{Id: a.ID, At: a.At, Actor: a.Actor, AuthMethod: a.AuthMethod, RemoteIp: a.RemoteIp,
			RequestId: a.RequestID, Scope: oas.AuditEntryScope(a.Scope), ProjectId: a.ProjectID, Action: a.Action, Target: a.Target}
		if a.BeforeState != nil {
			e.Before = json.RawMessage(a.BeforeState)
		}
		if a.AfterState != nil {
			e.After = json.RawMessage(a.AfterState)
		}
		page.Entries = append(page.Entries, e)
	}
	if len(rows) == limit {
		page.Next = &rows[len(rows)-1].ID
	}
	return oas.ListAudit200JSONResponse(page), nil
}

func (s *server) ExportAudit(ctx context.Context, r oas.ExportAuditRequestObject) (oas.ExportAuditResponseObject, error) {
	p := r.Params
	q := gen.ListAuditParams{BeforeID: p.Before, Project: p.ProjectId, Actor: p.Actor, Action: p.Action,
		Since: p.Since, Until: p.Until, Search: p.Q, MaxRows: 1000}
	pr, pw := io.Pipe()
	go func() {
		w := csv.NewWriter(pw)
		err := w.Write([]string{"id", "at", "actor", "auth_method", "remote_ip", "request_id", "scope", "project_id", "action", "target", "before", "after"})
		for err == nil {
			var rows []gen.AuditLog
			if rows, err = s.Store.ListAudit(ctx, q); err != nil || len(rows) == 0 {
				break
			}
			for _, a := range rows {
				project := ""
				if a.ProjectID != nil {
					project = a.ProjectID.String()
				}
				rec := []string{strconv.FormatInt(a.ID, 10), a.At.UTC().Format(time.RFC3339), a.Actor, a.AuthMethod, a.RemoteIp,
					a.RequestID, a.Scope, project, a.Action, a.Target, string(a.BeforeState), string(a.AfterState)}
				for i := range rec {
					rec[i] = csvSafe(rec[i])
				}
				if err = w.Write(rec); err != nil {
					break
				}
			}
			w.Flush()
			if err == nil {
				err = w.Error()
			}
			q.BeforeID = &rows[len(rows)-1].ID
			if len(rows) < int(q.MaxRows) {
				break
			}
		}
		w.Flush()
		pw.CloseWithError(err)
	}()
	return oas.ExportAudit200TextcsvResponse{Body: pr}, nil
}

// csvSafe stops spreadsheets from running a cell as a formula.
func csvSafe(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}
