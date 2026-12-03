// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ocisync/internal/audit"
	"ocisync/internal/db"
	"ocisync/internal/db/gen"
	"ocisync/internal/httpapi/oas"
	"ocisync/internal/jobs"
	"ocisync/internal/pipeline"
	"ocisync/internal/signing"
	"ocisync/internal/trust"
)

// expiryWarning is how long before it expires a key is flagged.
const expiryWarning = 60 * 24 * time.Hour

const noBuilder = "the builder did not answer"

// --- signing keys

func (s *server) StartSigningTest(ctx context.Context, r oas.StartSigningTestRequestObject) (oas.StartSigningTestResponseObject, error) {
	if err := signing.CheckRef(string(r.Body.Source), r.Body.Ref); err != nil {
		return nil, unprocessable("invalid_key", err.Error())
	}
	if _, err := signing.ParseChain(r.Body.Chain, time.Now()); err != nil {
		return nil, unprocessable("invalid_key", err.Error())
	}
	var t gen.SigningTest
	err := s.Store.InTxRaw(ctx, func(tx pgx.Tx, q *gen.Queries) (err error) {
		if t, err = q.CreateSigningTest(ctx, gen.CreateSigningTestParams{RequestedBy: principal(ctx).UserID, Source: string(r.Body.Source), Ref: r.Body.Ref, Chain: r.Body.Chain}); err != nil {
			return err
		}
		_, err = s.Jobs.InsertTx(ctx, tx, jobs.SigningTest{TestID: t.ID}, nil)
		return err
	})
	if err != nil {
		return nil, err
	}
	return oas.StartSigningTest202JSONResponse(toSigningTest(t)), nil
}

func toSigningTest(t gen.SigningTest) oas.SigningTest {
	out := oas.SigningTest{Id: t.ID, Status: oas.SigningTestStatus(t.Status), Message: t.Message}
	if t.Status == "pending" && time.Since(t.CreatedAt) > jobs.TestDeadline {
		out.Status, out.Message = "failed", noBuilder
	}
	return out
}

func (s *server) GetSigningTest(ctx context.Context, r oas.GetSigningTestRequestObject) (oas.GetSigningTestResponseObject, error) {
	t, err := s.Store.SigningTestByID(ctx, r.TestId)
	if err != nil {
		return nil, err
	}
	if t.RequestedBy != principal(ctx).UserID {
		return nil, errNotFound
	}
	return oas.GetSigningTest200JSONResponse(toSigningTest(t)), nil
}

func toKey(k gen.SigningKey, signed, pending int64) (oas.SigningKey, error) {
	chain, err := signing.ParseStored(k.Chain)
	if err != nil {
		return oas.SigningKey{}, err
	}
	return oas.SigningKey{Id: k.ID, Name: k.Name, Source: oas.SigningSource(k.Source), Ref: k.Ref, Chain: k.Chain, Subject: chain[0].Subject.String(), Thumbprint: k.Thumbprint,
		State: oas.SigningKeyState(k.State), ValidFrom: k.NotBefore, ValidUntil: k.NotAfter, ExpiresSoon: time.Until(k.NotAfter) < expiryWarning,
		Signed: signed, Pending: pending, TestedAt: k.TestedAt, CreatedAt: k.CreatedAt, ActivatedAt: k.ActivatedAt}, nil
}

func auditKey(k gen.SigningKey) audit.State {
	return audit.State{"name": k.Name, "source": k.Source, "ref": k.Ref, "thumbprint": k.Thumbprint, "validUntil": k.NotAfter, "state": k.State}
}

func (s *server) ListSigningKeys(ctx context.Context, _ oas.ListSigningKeysRequestObject) (oas.ListSigningKeysResponseObject, error) {
	rows, err := s.Store.ListSigningKeys(ctx)
	if err != nil {
		return nil, err
	}
	out := oas.ListSigningKeys200JSONResponse{}
	for _, r := range rows {
		k, err := toKey(r.SigningKey, r.Signed, r.Pending)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, nil
}

var errKeyTest = apiError{http.StatusConflict, "test_required", "run a successful test signature first; a test can be used once, within an hour, by the person who ran it"}

func (s *server) CreateSigningKey(ctx context.Context, r oas.CreateSigningKeyRequestObject) (oas.CreateSigningKeyResponseObject, error) {
	var key gen.SigningKey
	err := audit.ChangeTx(ctx, s.Store, func(tx pgx.Tx, q *gen.Queries) (*audit.Entry, error) {
		t, err := q.ClaimSigningTest(ctx, gen.ClaimSigningTestParams{ID: r.Body.TestId, RequestedBy: principal(ctx).UserID})
		if db.IsNotFound(err) {
			err = errKeyTest
		}
		if err != nil {
			return nil, err
		}
		chain, err := signing.ParseChain(t.Chain, time.Now())
		if err != nil {
			return nil, unprocessable("invalid_key", err.Error())
		}
		from, until := signing.Validity(chain)
		if key, err = q.CreateSigningKey(ctx, gen.CreateSigningKeyParams{Name: r.Body.Name, Source: t.Source, Ref: t.Ref, Chain: t.Chain,
			Thumbprint: signing.Thumbprint(chain[0]), NotBefore: from, NotAfter: until, TestedAt: *t.FinishedAt}); err != nil {
			return nil, err
		}
		if r.Body.Activate {
			if key, err = s.activate(ctx, tx, q, key); err != nil {
				return nil, err
			}
		}
		return &audit.Entry{Action: "signing_key.created", Target: key.Name, After: auditKey(key)}, nil
	})
	if db.IsConflict(err) {
		err = apiError{http.StatusConflict, "exists", "a key with this name or certificate already exists"}
	}
	if err != nil {
		return nil, err
	}
	out, err := toKey(key, 0, 0)
	return oas.CreateSigningKey201JSONResponse(out), err
}

// activate makes a key the only active one, and queues the re-signing.
func (s *server) activate(ctx context.Context, tx pgx.Tx, q *gen.Queries, key gen.SigningKey) (gen.SigningKey, error) {
	if err := q.LockSigning(ctx); err != nil {
		return key, err
	}
	if _, err := signing.ParseChain(key.Chain, time.Now()); err != nil {
		return key, unprocessable("invalid_key", err.Error())
	}
	if err := q.RetireActiveKey(ctx); err != nil {
		return key, err
	}
	key, err := q.ActivateSigningKey(ctx, key.ID)
	if err != nil {
		return key, err
	}
	_, err = s.Jobs.InsertTx(ctx, tx, jobs.Resign{}, nil)
	return key, err
}

func (s *server) GetSigning(ctx context.Context, _ oas.GetSigningRequestObject) (oas.GetSigningResponseObject, error) {
	set, err := s.Store.PlatformSettings(ctx)
	return oas.GetSigning200JSONResponse{Enabled: set.SignImages}, err
}

// SetSigning waits for pushes that are being signed, so that none of them
// finishes under a setting that no longer holds.
func (s *server) SetSigning(ctx context.Context, r oas.SetSigningRequestObject) (oas.SetSigningResponseObject, error) {
	err := audit.ChangeTx(ctx, s.Store, func(tx pgx.Tx, q *gen.Queries) (*audit.Entry, error) {
		if err := q.LockSigning(ctx); err != nil {
			return nil, err
		}
		old, err := q.LockPlatformSettings(ctx)
		if err != nil || old.SignImages == r.Body.Enabled {
			return nil, err
		}
		if err := q.SetSignImages(ctx, r.Body.Enabled); err != nil {
			return nil, err
		}
		if r.Body.Enabled {
			// A key may have been rotated meanwhile.
			if _, err := s.Jobs.InsertTx(ctx, tx, jobs.Resign{}, nil); err != nil {
				return nil, err
			}
		}
		return &audit.Entry{Action: "signing.set", Target: "platform", Before: oas.Signing{Enabled: old.SignImages}, After: *r.Body}, nil
	})
	if err != nil {
		return nil, err
	}
	return oas.SetSigning200JSONResponse(*r.Body), nil
}

func (s *server) ActivateSigningKey(ctx context.Context, r oas.ActivateSigningKeyRequestObject) (oas.ActivateSigningKeyResponseObject, error) {
	var key gen.SigningKey
	err := audit.ChangeTx(ctx, s.Store, func(tx pgx.Tx, q *gen.Queries) (*audit.Entry, error) {
		if err := q.LockSigning(ctx); err != nil {
			return nil, err
		}
		before, err := q.SigningKeyByID(ctx, r.KeyId)
		if err != nil {
			return nil, err
		}
		switch before.State {
		case "active":
			key = before
			return nil, nil
		case "verify_only":
			return nil, apiError{http.StatusConflict, "key_retired", "a retired key cannot sign again; add it as a new key"}
		}
		if key, err = s.activate(ctx, tx, q, before); err != nil {
			return nil, err
		}
		return &audit.Entry{Action: "signing_key.activated", Target: key.Name, Before: auditKey(before), After: auditKey(key)}, nil
	})
	if err != nil {
		return nil, err
	}
	out, err := toKey(key, 0, 0)
	return oas.ActivateSigningKey200JSONResponse(out), err
}

func (s *server) DeleteSigningKey(ctx context.Context, r oas.DeleteSigningKeyRequestObject) (oas.DeleteSigningKeyResponseObject, error) {
	err := audit.Change(ctx, s.Store, func(q *gen.Queries) (*audit.Entry, error) {
		if err := q.LockSigning(ctx); err != nil {
			return nil, err
		}
		k, err := q.SigningKeyByID(ctx, r.KeyId)
		if err != nil {
			return nil, err
		}
		if k.State == "active" {
			return nil, apiError{http.StatusConflict, "key_active", "the active key cannot be deleted; activate another one first"}
		}
		n, err := q.PendingResign(ctx, k.ID)
		if err != nil {
			return nil, err
		}
		if n > 0 {
			return nil, apiError{http.StatusConflict, "key_in_use", "images in the internal registry are still vouched for only by this key"}
		}
		return &audit.Entry{Action: "signing_key.deleted", Target: k.Name, Before: auditKey(k)}, q.DeleteSigningKey(ctx, k.ID)
	})
	if err != nil {
		return nil, err
	}
	return oas.DeleteSigningKey204Response{}, nil
}

// --- trust policies

func fromTrust(t oas.TrustSpec) trust.Policy {
	p := trust.Policy{Method: string(t.Method), Scope: t.Scope, Enforcement: string(t.Enforcement)}
	// Only what the method uses is kept, so a leftover field cannot mislead.
	switch p.Method {
	case trust.CosignKey:
		p.PublicKey = str(t.PublicKey)
	case trust.CosignKeyless:
		p.Identity, p.Issuer, p.TrustedRoot = str(t.Identity), str(t.Issuer), str(t.TrustedRoot)
	case trust.Notation:
		p.CA = str(t.Ca)
		if t.Identities != nil {
			p.Identities = *t.Identities
		}
	}
	return p
}

func toTrustSpec(raw []byte) (oas.TrustSpec, error) {
	var p trust.Policy
	err := json.Unmarshal(raw, &p)
	out := oas.TrustSpec{Method: oas.TrustSpecMethod(p.Method), Scope: p.Scope, Enforcement: oas.TrustSpecEnforcement(p.Enforcement), PublicKey: opt(p.PublicKey),
		Identity: opt(p.Identity), Issuer: opt(p.Issuer), TrustedRoot: opt(p.TrustedRoot), Ca: opt(p.CA)}
	if len(p.Identities) > 0 {
		out.Identities = &p.Identities
	}
	return out, err
}

func (s *server) StartTrustTest(ctx context.Context, r oas.StartTrustTestRequestObject) (oas.StartTrustTestResponseObject, error) {
	spec := fromTrust(r.Body.Spec)
	if _, err := trust.Compile(spec); err != nil {
		return nil, unprocessable("invalid_policy", err.Error())
	}
	raw, err := json.Marshal(spec)
	if err != nil {
		return nil, err
	}
	var t gen.TrustTest
	err = s.Store.InTxRaw(ctx, func(tx pgx.Tx, q *gen.Queries) (err error) {
		if t, err = q.CreateTrustTest(ctx, gen.CreateTrustTestParams{RequestedBy: principal(ctx).UserID, PolicyID: r.Body.PolicyId, Spec: raw}); err != nil {
			return err
		}
		_, err = s.Jobs.InsertTx(ctx, tx, jobs.TrustTest{TestID: t.ID}, nil)
		return err
	})
	if err != nil {
		return nil, err
	}
	out, err := toTrustTest(t)
	return oas.StartTrustTest202JSONResponse(out), err
}

func toTrustTest(t gen.TrustTest) (oas.TrustTest, error) {
	out := oas.TrustTest{Id: t.ID, Status: oas.TrustTestStatus(t.Status), Message: t.Message, Samples: []oas.TrustSample{}}
	if t.Status == "pending" && time.Since(t.CreatedAt) > jobs.TestDeadline {
		out.Status, out.Message = "failed", noBuilder
	}
	var list []pipeline.Sample
	err := json.Unmarshal(t.Samples, &list)
	for _, x := range list {
		out.Samples = append(out.Samples, oas.TrustSample{Image: x.Image, Ok: x.OK, Detail: x.Detail})
	}
	return out, err
}

func (s *server) GetTrustTest(ctx context.Context, r oas.GetTrustTestRequestObject) (oas.GetTrustTestResponseObject, error) {
	t, err := s.Store.TrustTestByID(ctx, r.TestId)
	if err != nil {
		return nil, err
	}
	if t.RequestedBy != principal(ctx).UserID {
		return nil, errNotFound
	}
	out, err := toTrustTest(t)
	return oas.GetTrustTest200JSONResponse(out), err
}

func toTrust(p gen.TrustPolicy) (oas.TrustPolicy, error) {
	spec, err := toTrustSpec(p.Spec)
	return oas.TrustPolicy{Id: p.ID, Name: p.Name, Spec: spec, Enabled: p.Enabled, TestedAt: p.TestedAt}, err
}

func auditTrust(p gen.TrustPolicy) audit.State {
	return audit.State{"name": p.Name, "spec": json.RawMessage(p.Spec), "enabled": p.Enabled}
}

func (s *server) ListTrustPolicies(ctx context.Context, _ oas.ListTrustPoliciesRequestObject) (oas.ListTrustPoliciesResponseObject, error) {
	rows, err := s.Store.ListTrustPolicies(ctx)
	if err != nil {
		return nil, err
	}
	out := oas.ListTrustPolicies200JSONResponse{}
	for _, r := range rows {
		p, err := toTrust(r)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

func claimTrust(ctx context.Context, q *gen.Queries, test uuid.UUID, policy *uuid.UUID) (gen.TrustTest, error) {
	t, err := q.ClaimTrustTest(ctx, gen.ClaimTrustTestParams{ID: test, RequestedBy: principal(ctx).UserID, PolicyID: policy})
	if db.IsNotFound(err) {
		err = apiError{http.StatusConflict, "test_required", "verify a sample first; a test can be used once, within an hour, by the person who ran it"}
	}
	return t, err
}

var errTrustName = apiError{http.StatusConflict, "exists", "a trust policy with this name already exists"}

func (s *server) CreateTrustPolicy(ctx context.Context, r oas.CreateTrustPolicyRequestObject) (oas.CreateTrustPolicyResponseObject, error) {
	var p gen.TrustPolicy
	err := audit.Change(ctx, s.Store, func(q *gen.Queries) (*audit.Entry, error) {
		t, err := claimTrust(ctx, q, r.Body.TestId, nil)
		if err != nil {
			return nil, err
		}
		p, err = q.CreateTrustPolicy(ctx, gen.CreateTrustPolicyParams{Name: r.Body.Name, Spec: t.Spec, TestedAt: *t.FinishedAt})
		return &audit.Entry{Action: "trust_policy.created", Target: r.Body.Name, After: auditTrust(p)}, err
	})
	if db.IsConflict(err) {
		err = errTrustName
	}
	if err != nil {
		return nil, err
	}
	out, err := toTrust(p)
	return oas.CreateTrustPolicy201JSONResponse(out), err
}

func (s *server) UpdateTrustPolicy(ctx context.Context, r oas.UpdateTrustPolicyRequestObject) (oas.UpdateTrustPolicyResponseObject, error) {
	var after gen.TrustPolicy
	err := audit.Change(ctx, s.Store, func(q *gen.Queries) (*audit.Entry, error) {
		before, err := q.LockTrustPolicy(ctx, r.PolicyId)
		if err != nil {
			return nil, err
		}
		p := gen.UpdateTrustPolicyParams{ID: before.ID, Name: r.Body.Name, Spec: before.Spec, Enabled: r.Body.Enabled, TestedAt: before.TestedAt}
		if r.Body.TestId != nil {
			t, err := claimTrust(ctx, q, *r.Body.TestId, &before.ID)
			if err != nil {
				return nil, err
			}
			p.Spec, p.TestedAt = t.Spec, *t.FinishedAt
		}
		if after, err = q.UpdateTrustPolicy(ctx, p); err != nil {
			return nil, err
		}
		if before.Name == after.Name && before.Enabled == after.Enabled && string(before.Spec) == string(after.Spec) {
			return nil, nil
		}
		return &audit.Entry{Action: "trust_policy.updated", Target: before.Name, Before: auditTrust(before), After: auditTrust(after)}, nil
	})
	if db.IsConflict(err) {
		err = errTrustName
	}
	if err != nil {
		return nil, err
	}
	out, err := toTrust(after)
	return oas.UpdateTrustPolicy200JSONResponse(out), err
}

func (s *server) DeleteTrustPolicy(ctx context.Context, r oas.DeleteTrustPolicyRequestObject) (oas.DeleteTrustPolicyResponseObject, error) {
	err := audit.Change(ctx, s.Store, func(q *gen.Queries) (*audit.Entry, error) {
		p, err := q.LockTrustPolicy(ctx, r.PolicyId)
		if err != nil {
			return nil, err
		}
		return &audit.Entry{Action: "trust_policy.deleted", Target: p.Name, Before: auditTrust(p)}, q.DeleteTrustPolicy(ctx, p.ID)
	})
	if err != nil {
		return nil, err
	}
	return oas.DeleteTrustPolicy204Response{}, nil
}

func (s *server) ExportTrust(ctx context.Context, r oas.ExportTrustRequestObject) (oas.ExportTrustResponseObject, error) {
	rows, err := s.Store.ListSigningKeys(ctx)
	if err != nil {
		return nil, err
	}
	var chains []string
	for _, k := range rows {
		// Staged too, so that a cluster can be ready before the rotation.
		chains = append(chains, k.SigningKey.Chain)
	}
	if len(chains) == 0 {
		return nil, apiError{http.StatusConflict, "no_key", "add a signing key first"}
	}
	doc, err := signing.Export(string(r.Format), s.RegistryHost, chains)
	if err != nil {
		return nil, err
	}
	return oas.ExportTrust200ApplicationyamlResponse{Body: strings.NewReader(doc), ContentLength: int64(len(doc))}, nil
}

// --- push history and signatures

func (s *server) ListPushes(ctx context.Context, r oas.ListPushesRequestObject) (oas.ListPushesResponseObject, error) {
	p := gen.PushHistoryParams{ProjectID: r.ProjectId, Before: math.MaxInt64, Max: 50, Search: str(r.Params.Search)}
	if r.Params.Before != nil {
		p.Before = *r.Params.Before
	}
	if r.Params.Limit != nil {
		p.Max = int32(*r.Params.Limit)
	}
	if r.Params.Result != nil {
		p.Result = string(*r.Params.Result)
	}
	limit := int(p.Max)
	p.Max++
	rows, err := s.Store.PushHistory(ctx, p)
	if err != nil {
		return nil, err
	}
	out := oas.ListPushes200JSONResponse{Items: []oas.Push{}}
	for i, h := range rows {
		if i == limit {
			out.Next = &rows[limit-1].ID
			break
		}
		v := oas.Push{Id: h.ID, Registry: h.Registry, Repository: h.Repository, Tag: h.Tag, Source: h.Source, Result: oas.PushResult(h.Result), Reason: h.Reason,
			Destination: opt(h.Destination), Digest: opt(h.Digest), Key: opt(h.KeyName), Signature: opt(h.Signature), Upstream: opt(h.Upstream), RunId: h.RunID, CreatedAt: h.CreatedAt}
		if h.Repackaged {
			v.Repackaged = &h.Repackaged
		}
		out.Items = append(out.Items, v)
	}
	return out, nil
}

func (s *server) signatures(ctx context.Context, project uuid.UUID, i gen.Image) ([]oas.ImageSignature, error) {
	digests, err := s.Store.ItemDigestsOfImage(ctx, gen.ItemDigestsOfImageParams{ImageID: i.ID, ProjectID: project})
	if err != nil {
		return nil, err
	}
	rows, err := s.Store.ImageSignatures(ctx, gen.ImageSignaturesParams{ProjectID: project, RegistryID: i.RegistryID, Repository: i.Repository, Sources: digests})
	out := []oas.ImageSignature{}
	for _, r := range rows {
		out = append(out, oas.ImageSignature{Destination: s.RegistryHost + "/" + r.Destination + ":" + r.Tag, Digest: r.Digest, Key: r.KeyName,
			KeyState: oas.ImageSignatureKeyState(r.KeyState), Signature: r.Signature, SignedAt: r.SignedAt})
	}
	return out, err
}
