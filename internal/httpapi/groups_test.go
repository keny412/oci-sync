// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"slices"
	"testing"

	"ocisync/internal/httpapi/oas"
)

func TestDirectoryGroups(t *testing.T) {
	e := newEnv(t)
	bg := e.login("breakglass")
	mine := e.project(bg, "mine", "olivia")
	o := e.login("olivia")
	role := func(cred string) oas.ProjectRole {
		t.Helper()
		me := decode[oas.Me](t, e.must(200, cred, "GET", "/me", nil))
		for _, p := range me.Projects {
			if p.ProjectId.String() == mine && p.Role != nil {
				return *p.Role
			}
		}
		return ""
	}

	// A group's members get its role, from their next request on.
	e.dir.join("dave", "Developers", "Unrelated")
	d := e.login("dave")
	e.must(403, d, "GET", "/projects/"+mine, nil)
	e.must(204, o, "PUT", "/projects/"+mine+"/groups/Developers", oas.MemberRoleRequest{Role: "developer"})
	e.must(200, d, "GET", "/projects/"+mine, nil)
	if r := role(d); r != "developer" {
		t.Errorf("dave is %q", r)
	}
	list := decode[[]oas.GroupMember](t, e.must(200, o, "GET", "/projects/"+mine+"/groups", nil))
	if len(list) != 1 || list[0].Name != "Developers" || list[0].Dn != "cn=developers,ou=groups,dc=test" || list[0].Role != "developer" {
		t.Errorf("%+v", list)
	}

	// The highest role counts, whether it is held directly or through a group.
	e.must(204, o, "PUT", "/projects/"+mine+"/members/dave", oas.MemberRoleRequest{Role: "read_only"})
	if r := role(d); r != "developer" {
		t.Errorf("read-only and a developer group: %q", r)
	}
	e.must(204, o, "PUT", "/projects/"+mine+"/groups/developers", oas.MemberRoleRequest{Role: "owner"})
	if r := role(d); r != "owner" {
		t.Errorf("read-only and an owner group: %q", r)
	}
	e.must(204, o, "DELETE", "/projects/"+mine+"/members/dave", nil)

	// Only owners manage groups, and only groups the directory has.
	e.must(204, o, "PUT", "/projects/"+mine+"/groups/Developers", oas.MemberRoleRequest{Role: "developer"})
	e.must(403, d, "PUT", "/projects/"+mine+"/groups/Readers", oas.MemberRoleRequest{Role: "read_only"})
	e.must(422, o, "PUT", "/projects/"+mine+"/groups/ghosts", oas.MemberRoleRequest{Role: "read_only"})

	// Leaving the group in the directory ends the access at the next sign-in.
	e.dir.join("dave")
	d = e.login("dave")
	e.must(403, d, "GET", "/projects/"+mine, nil)
	e.dir.join("dave", "developers")
	d = e.login("dave")
	e.must(200, d, "GET", "/projects/"+mine, nil)

	// Removing the group, by its name in any case, ends it at once.
	e.must(204, o, "DELETE", "/projects/"+mine+"/groups/DEVELOPERS", nil)
	e.must(403, d, "GET", "/projects/"+mine, nil)
	e.must(204, o, "DELETE", "/projects/"+mine+"/groups/DEVELOPERS", nil)
	if list := decode[[]oas.GroupMember](t, e.must(200, o, "GET", "/projects/"+mine+"/groups", nil)); len(list) != 0 {
		t.Errorf("%+v", list)
	}

	// Platform roles.
	e.dir.join("rob", "Auditors")
	r := e.login("rob")
	e.must(403, r, "GET", "/projects/"+mine, nil)
	e.must(403, o, "PUT", "/platform/group-roles/auditor/Auditors", nil)
	e.must(204, bg, "PUT", "/platform/group-roles/auditor/Auditors", nil)
	if me := decode[oas.Me](t, e.must(200, r, "GET", "/me", nil)); !slices.Contains(me.PlatformRoles, "auditor") {
		t.Errorf("rob has %v", me.PlatformRoles)
	}
	e.must(200, r, "GET", "/projects/"+mine, nil) // auditors see every project
	grants := decode[[]oas.PlatformGroupRoleGrant](t, e.must(200, bg, "GET", "/platform/group-roles", nil))
	if len(grants) != 1 || grants[0].Name != "Auditors" || grants[0].Role != "auditor" {
		t.Errorf("%+v", grants)
	}
	e.must(204, bg, "DELETE", "/platform/group-roles/auditor/auditors", nil)
	e.must(403, r, "GET", "/projects/"+mine, nil)

	// Every change is on record.
	audit := decode[oas.AuditPage](t, e.must(200, bg, "GET", "/platform/audit?q=group", nil))
	var actions []string
	for _, a := range audit.Entries {
		actions = append(actions, a.Action)
	}
	for _, want := range []string{"group_member.set", "group_member.removed", "platform_group_role.granted", "platform_group_role.revoked"} {
		if !slices.Contains(actions, want) {
			t.Errorf("no %s in %v", want, actions)
		}
	}
}
