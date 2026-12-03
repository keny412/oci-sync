// SPDX-License-Identifier: Apache-2.0

package authz

import (
	"testing"

	"github.com/google/uuid"
)

var mine, other = uuid.New(), uuid.New()

var personas = map[string]*Principal{
	"anonymous":  nil,
	"admin":      {Method: "session", Admin: true},
	"auditor":    {Method: "session", Auditor: true},
	"riskmgr":    {Method: "session", RiskManager: map[uuid.UUID]bool{mine: true}},
	"owner":      {Method: "session", Roles: map[uuid.UUID]Role{mine: Owner}},
	"restricted": {Method: "session", Roles: map[uuid.UUID]Role{mine: Developer}, OwnersOnly: map[uuid.UUID]bool{mine: true}},
	"ownerOnly":  {Method: "session", Roles: map[uuid.UUID]Role{mine: Owner}, OwnersOnly: map[uuid.UUID]bool{mine: true}},
	"developer":  {Method: "session", Roles: map[uuid.UUID]Role{mine: Developer}},
	"readonly":   {Method: "session", Roles: map[uuid.UUID]Role{mine: ReadOnly}},
	"nobody":     {Method: "session"},
	"ownerToken": {Method: "token", Roles: map[uuid.UUID]Role{mine: Owner}},
}

var (
	view       = []string{"admin", "auditor", "riskmgr", "owner", "developer", "readonly", "ownerToken"}
	contribute = []string{"admin", "owner", "developer", "ownerToken"}
)

// Written from the spec, independently of Operations.
var expected = map[string][]string{
	"login":       {"anonymous", "admin", "auditor", "riskmgr", "owner", "developer", "readonly", "nobody", "ownerToken"},
	"logout":      {"admin", "auditor", "riskmgr", "owner", "developer", "readonly", "nobody", "ownerToken"},
	"getMe":       {"admin", "auditor", "riskmgr", "owner", "developer", "readonly", "nobody", "ownerToken"},
	"getSpec":     {"admin", "auditor", "riskmgr", "owner", "developer", "readonly", "nobody", "ownerToken"},
	"listTokens":  {"admin", "auditor", "riskmgr", "owner", "developer", "readonly", "nobody", "ownerToken"},
	"revokeToken": {"admin", "auditor", "riskmgr", "owner", "developer", "readonly", "nobody", "ownerToken"},
	"createToken": {"admin", "auditor", "riskmgr", "owner", "developer", "readonly", "nobody"},

	"listProjects": {"admin", "auditor", "riskmgr", "owner", "developer", "readonly", "nobody", "ownerToken"},
	"getProject":   {"admin", "auditor", "riskmgr", "owner", "developer", "readonly", "ownerToken"},

	"getProjectSettings":    {"admin", "riskmgr", "owner", "ownerToken"},
	"listMembers":           {"admin", "riskmgr", "owner", "ownerToken"},
	"updateProjectSettings": {"admin", "owner", "ownerToken"},
	"putMember":             {"admin", "owner", "ownerToken"},
	"removeMember":          {"admin", "owner", "ownerToken"},
	"listGroupMembers":      {"admin", "riskmgr", "owner", "ownerToken"},
	"putGroupMember":        {"admin", "owner", "ownerToken"},
	"removeGroupMember":     {"admin", "owner", "ownerToken"},

	"listProjectRegistries": {"admin", "auditor", "riskmgr", "owner", "developer", "readonly", "ownerToken"},
	"getRegistryTags":       {"admin", "owner", "developer", "ownerToken"},
	"listRegistryChoices":   {"admin", "riskmgr", "owner", "ownerToken"},
	"allowRegistry":         {"admin", "owner", "ownerToken"},
	"disallowRegistry":      {"admin", "owner", "ownerToken"},

	"listRules": view, "getRule": view, "listRuleVersions": view, "listRuleRuns": view, "getRuleRun": view,
	"previewRule": contribute, "proposeSchedule": contribute, "describeSchedule": contribute,
	"createRule": contribute, "updateRule": contribute, "deleteRule": contribute, "restoreRule": contribute, "runRule": contribute,
	"getRiskInbox": view, "listRisks": view, "getRisk": view, "exportRegisterCSV": view, "exportRegisterPDF": view,
	"submitRisk": contribute, "renewRisk": contribute, "withdrawRisk": contribute, "decideRisk": {"riskmgr"},
	"listMyDecisions":  {"admin", "auditor", "riskmgr", "owner", "developer", "readonly", "nobody", "ownerToken"},
	"bulkValidate":     {"admin", "auditor", "riskmgr", "owner", "developer", "readonly", "nobody", "ownerToken"},
	"getProjectPolicy": {"admin", "riskmgr", "owner", "ownerToken"}, "setProjectPolicy": {"admin", "owner", "ownerToken"}, "clearProjectPolicy": {"admin", "owner", "ownerToken"},
	"getNotifications": {"admin", "riskmgr", "owner", "ownerToken"}, "setNotifications": {"admin", "owner", "ownerToken"},
	"getPlatformPolicy": {"admin"}, "setPlatformPolicy": {"admin"},
	"listImages": view, "getImage": view, "getSBOM": view, "listPushes": view, "getDashboard": view, "getPipeline": view, "search": {"admin", "auditor", "riskmgr", "owner", "developer", "readonly", "nobody", "ownerToken"},
	"listFeeds": {"admin"}, "updateFeed": {"admin"}, "refreshFeeds": {"admin"}, "getCache": {"admin"}, "updateCache": {"admin"}, "purgeCache": {"admin"},
	"getFirewall": {"admin"}, "exportFirewall": {"admin"},
	"getPullWindow": {"admin"}, "setPullWindow": {"admin"}, "getSigning": {"admin"}, "setSigning": {"admin"},
	"startSigningTest": {"admin"}, "getSigningTest": {"admin"}, "listSigningKeys": {"admin"}, "createSigningKey": {"admin"}, "activateSigningKey": {"admin"}, "deleteSigningKey": {"admin"},
	"startTrustTest": {"admin"}, "getTrustTest": {"admin"}, "listTrustPolicies": {"admin"}, "createTrustPolicy": {"admin"}, "updateTrustPolicy": {"admin"}, "deleteTrustPolicy": {"admin"}, "exportTrust": {"admin"},

	"listRegistries": {"admin"}, "startRegistryTest": {"admin"}, "getRegistryTest": {"admin"},
	"createRegistry": {"admin"}, "updateRegistry": {"admin"}, "deleteRegistry": {"admin"},
	"listAllProjects": {"admin"}, "createProject": {"admin"}, "setProjectArchived": {"admin"},
	"assignProjectOwner": {"admin"}, "listPlatformRoles": {"admin"}, "grantPlatformRole": {"admin"},
	"revokePlatformRole": {"admin"}, "listPlatformGroupRoles": {"admin"}, "grantPlatformGroupRole": {"admin"}, "revokePlatformGroupRole": {"admin"}, "listRiskManagers": {"admin"}, "assignRiskManager": {"admin"},
	"unassignRiskManager": {"admin"}, "listAudit": {"admin"}, "exportAudit": {"admin"},
}

func TestMatrix(t *testing.T) {
	for op := range Operations {
		if _, ok := expected[op]; !ok {
			t.Errorf("%s has no expectation", op)
		}
	}
	for op, allowed := range expected {
		want := map[string]bool{}
		for _, name := range allowed {
			want[name] = true
		}
		want["ownerOnly"] = want["owner"]
		want["restricted"] = want["developer"] && Operations[op] != RuleEdit
		for name, p := range personas {
			if got := Allowed(p, op, mine); got != want[name] {
				t.Errorf("%s as %s: got %v, want %v", op, name, got, want[name])
			}
		}
	}
}

// A grant on one project gives nothing on another. Platform admins own them all,
// but decide on the risks of none.
func TestProjectIsolation(t *testing.T) {
	for op, need := range Operations {
		if need != ProjectView && need != Contribute && need != RuleEdit && need != RiskDecide && need != SettingsRead && need != SettingsWrite {
			continue
		}
		for name, p := range personas {
			if name == "auditor" && need == ProjectView {
				continue
			}
			for _, id := range []uuid.UUID{other, uuid.Nil} {
				want := name == "admin" && need != RiskDecide && id == other
				if Allowed(p, op, id) != want {
					t.Errorf("%s as %s on project %s: want %v", op, name, id, want)
				}
			}
		}
	}
}

func TestUnknownOperationDenied(t *testing.T) {
	for name, p := range personas {
		if Allowed(p, "notListed", mine) {
			t.Errorf("%s allowed on an unlisted operation", name)
		}
	}
}

// Only these operations change rules, so only these are restricted to owners.
func TestOwnersOnlyRules(t *testing.T) {
	for _, op := range []string{"createRule", "updateRule", "deleteRule", "restoreRule", "runRule"} {
		if Operations[op] != RuleEdit || Allowed(personas["restricted"], op, mine) || !Allowed(personas["developer"], op, mine) || !Allowed(personas["ownerOnly"], op, mine) {
			t.Errorf("%s is wrong", op)
		}
	}
}
