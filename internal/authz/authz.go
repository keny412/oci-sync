// SPDX-License-Identifier: Apache-2.0

// Package authz is the role matrix. It is pure: no I/O, and deny by default.
package authz

import "github.com/google/uuid"

type Role string

const (
	Owner     Role = "owner"
	Developer Role = "developer"
	ReadOnly  Role = "read_only"
)

// Principal is the authenticated caller and everything they were granted.
type Principal struct {
	UserID      uuid.UUID
	Username    string
	DisplayName string
	Method      string // session, token or break-glass
	Local       bool   // the break-glass account, also when it uses a token
	Admin       bool
	Auditor     bool
	Roles       map[uuid.UUID]Role
	RiskManager map[uuid.UUID]bool
	OwnersOnly  map[uuid.UUID]bool // projects where only owners edit rules
}

// Need is what an operation requires of the caller. Platform admins count as
// owners of every project, see Owns.
type Need int

const (
	deny Need = iota // the zero value, so an unlisted operation is refused
	Public
	SignedIn
	SessionOnly   // signed in interactively: tokens cannot mint tokens
	ProjectView   // any member, the project's risk managers, auditors, platform admins
	Contribute    // project owner, developer
	RuleEdit      // project owner, and developer unless the project restricts it
	RiskDecide    // the project's risk managers
	SettingsRead  // project owner, the project's risk managers
	SettingsWrite // project owner
	PlatformAdmin
)

// Operations maps every OpenAPI operationId to its requirement.
var Operations = map[string]Need{
	"login": Public,

	"logout":      SignedIn,
	"getMe":       SignedIn,
	"getSpec":     SignedIn,
	"listTokens":  SignedIn,
	"revokeToken": SignedIn,
	"createToken": SessionOnly,

	"listProjects": SignedIn, // returns only projects the caller can open
	"getProject":   ProjectView,

	"listProjectRegistries": ProjectView,
	"getRegistryTags":       Contribute, // makes outbound requests

	"listRules":        ProjectView,
	"getRule":          ProjectView,
	"listRuleVersions": ProjectView,
	"listRuleRuns":     ProjectView,
	"getRuleRun":       ProjectView,
	"listImages":       ProjectView,

	"getRiskInbox":      ProjectView,
	"listRisks":         ProjectView,
	"getRisk":           ProjectView,
	"exportRegisterCSV": ProjectView,
	"exportRegisterPDF": ProjectView,
	"submitRisk":        Contribute,
	"renewRisk":         Contribute,
	"withdrawRisk":      Contribute,
	"decideRisk":        RiskDecide,
	"listMyDecisions":   SignedIn, // lists only projects the caller manages risks of
	"bulkValidate":      SignedIn, // checked for every entry

	"getProjectPolicy":   SettingsRead,
	"setProjectPolicy":   SettingsWrite,
	"clearProjectPolicy": SettingsWrite,
	"getNotifications":   SettingsRead,
	"setNotifications":   SettingsWrite,

	"getImage":         ProjectView,
	"getSBOM":          ProjectView,
	"listPushes":       ProjectView,
	"getDashboard":     ProjectView,
	"getPipeline":      ProjectView,
	"search":           SignedIn, // finds only what the caller can open
	"previewRule":      Contribute,
	"proposeSchedule":  Contribute,
	"describeSchedule": Contribute,
	"createRule":       RuleEdit,
	"updateRule":       RuleEdit,
	"deleteRule":       RuleEdit,
	"restoreRule":      RuleEdit,
	"runRule":          RuleEdit,

	"getProjectSettings":    SettingsRead,
	"listMembers":           SettingsRead,
	"listRegistryChoices":   SettingsRead,
	"updateProjectSettings": SettingsWrite,
	"allowRegistry":         SettingsWrite,
	"disallowRegistry":      SettingsWrite,
	"putMember":             SettingsWrite,
	"removeMember":          SettingsWrite,
	"listGroupMembers":      SettingsRead,
	"putGroupMember":        SettingsWrite,
	"removeGroupMember":     SettingsWrite,

	"listAllProjects":         PlatformAdmin,
	"createProject":           PlatformAdmin,
	"setProjectArchived":      PlatformAdmin,
	"assignProjectOwner":      PlatformAdmin,
	"listPlatformRoles":       PlatformAdmin,
	"grantPlatformRole":       PlatformAdmin,
	"revokePlatformRole":      PlatformAdmin,
	"listPlatformGroupRoles":  PlatformAdmin,
	"grantPlatformGroupRole":  PlatformAdmin,
	"revokePlatformGroupRole": PlatformAdmin,
	"listRiskManagers":        PlatformAdmin,
	"assignRiskManager":       PlatformAdmin,
	"unassignRiskManager":     PlatformAdmin,
	"getPlatformPolicy":       PlatformAdmin,
	"setPlatformPolicy":       PlatformAdmin,
	"listFeeds":               PlatformAdmin,
	"updateFeed":              PlatformAdmin,
	"refreshFeeds":            PlatformAdmin,
	"getCache":                PlatformAdmin,
	"updateCache":             PlatformAdmin,
	"purgeCache":              PlatformAdmin,
	"getPullWindow":           PlatformAdmin,
	"getFirewall":             PlatformAdmin,
	"exportFirewall":          PlatformAdmin,
	"startSigningTest":        PlatformAdmin,
	"getSigningTest":          PlatformAdmin,
	"listSigningKeys":         PlatformAdmin,
	"createSigningKey":        PlatformAdmin,
	"activateSigningKey":      PlatformAdmin,
	"deleteSigningKey":        PlatformAdmin,
	"startTrustTest":          PlatformAdmin,
	"getTrustTest":            PlatformAdmin,
	"listTrustPolicies":       PlatformAdmin,
	"createTrustPolicy":       PlatformAdmin,
	"updateTrustPolicy":       PlatformAdmin,
	"deleteTrustPolicy":       PlatformAdmin,
	"exportTrust":             PlatformAdmin,
	"setPullWindow":           PlatformAdmin,
	"getSigning":              PlatformAdmin,
	"setSigning":              PlatformAdmin,
	"listRegistries":          PlatformAdmin,
	"startRegistryTest":       PlatformAdmin,
	"getRegistryTest":         PlatformAdmin,
	"createRegistry":          PlatformAdmin,
	"updateRegistry":          PlatformAdmin,
	"deleteRegistry":          PlatformAdmin,
	"listAudit":               PlatformAdmin,
	"exportAudit":             PlatformAdmin,
}

// Allowed decides one operation. project is uuid.Nil when the operation has
// none. p is nil for anonymous callers.
func Allowed(p *Principal, operation string, project uuid.UUID) bool {
	need := Operations[operation]
	if need == Public {
		return true
	}
	if p == nil {
		return false
	}
	switch need {
	case SignedIn:
		return true
	case SessionOnly:
		return p.Method != "token"
	case ProjectView:
		return p.CanView(project)
	case Contribute:
		return p.Owns(project) || p.Roles[project] == Developer
	case RuleEdit:
		return p.Owns(project) || p.Roles[project] == Developer && !p.OwnersOnly[project]
	case RiskDecide:
		return p.RiskManager[project]
	case SettingsRead:
		return p.Owns(project) || p.RiskManager[project]
	case SettingsWrite:
		return p.Owns(project)
	case PlatformAdmin:
		return p.Admin
	default:
		return false
	}
}

// Owns reports whether the caller has an owner's rights in the project. Platform
// admins have them in every project. Deciding on risks is not one of them.
func (p *Principal) Owns(project uuid.UUID) bool {
	return project != uuid.Nil && (p.Admin || p.Roles[project] == Owner)
}

// ViewsAll reports whether the caller may open every project.
func (p *Principal) ViewsAll() bool { return p.Admin || p.Auditor }

// CanView reports whether the caller may open the project at all.
func (p *Principal) CanView(project uuid.UUID) bool {
	_, member := p.Roles[project]
	return project != uuid.Nil && (member || p.RiskManager[project] || p.ViewsAll())
}
