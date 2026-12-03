// SPDX-License-Identifier: Apache-2.0

// Package httpapi implements api/openapi.yaml.
package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"
	"github.com/getkin/kin-openapi/routers"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"

	"ocisync/api"
	"ocisync/internal/audit"
	"ocisync/internal/auth"
	"ocisync/internal/authz"
	"ocisync/internal/db"
	"ocisync/internal/httpapi/oas"
	"ocisync/internal/jobs"
	"ocisync/internal/secrets"
)

const (
	basePath = "/api/v1"
	maxBody  = 1 << 20
)

type Options struct {
	Store          *db.Store
	Auth           *auth.Service
	Secrets        secrets.Encrypter
	Jobs           *jobs.Client
	TagTTL         time.Duration
	RegistryHost   string
	InsecureHTTP   bool
	TrustedProxies []netip.Prefix
	Metrics        prometheus.Registerer
}

type server struct {
	Options
	routes   map[string]routers.Route // "METHOD /path" to its operation
	requests *prometheus.HistogramVec
}

type (
	principalKey struct{}
	requestIDKey struct{}
	sessionKey   struct{}
)

func principal(ctx context.Context) *authz.Principal {
	p, _ := ctx.Value(principalKey{}).(*authz.Principal)
	return p
}

// New builds the public handler. It fails if any operation in the spec has no
// entry in the role matrix.
func New(o Options) (http.Handler, error) {
	s := &server{Options: o, routes: map[string]routers.Route{}}
	s.requests = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name: "ocisync_http_request_seconds", Help: "API request duration.", Buckets: prometheus.DefBuckets,
	}, []string{"operation", "status"})
	if err := o.Metrics.Register(s.requests); err != nil {
		return nil, err
	}

	spec, err := api.Spec()
	if err != nil {
		return nil, err
	}
	for path, item := range spec.Paths.Map() {
		for method, op := range item.Operations() {
			if _, ok := authz.Operations[op.OperationID]; !ok {
				return nil, fmt.Errorf("operation %q is missing from the role matrix", op.OperationID)
			}
			s.routes[method+" "+basePath+path] = routers.Route{Spec: spec, Path: path, PathItem: item, Method: method, Operation: op}
		}
	}

	r := chi.NewRouter()
	r.Use(s.observe)
	r.NotFound(func(w http.ResponseWriter, r *http.Request) { writeError(w, r, errNotFound) })
	r.MethodNotAllowed(func(w http.ResponseWriter, r *http.Request) {
		writeError(w, r, apiError{http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed"})
	})
	bad := func(w http.ResponseWriter, r *http.Request, err error) {
		writeError(w, r, apiError{http.StatusBadRequest, "bad_request", err.Error()})
	}
	strict := oas.NewStrictHandlerWithOptions(s, nil, oas.StrictHTTPServerOptions{RequestErrorHandlerFunc: bad, ResponseErrorHandlerFunc: writeError})
	oas.HandlerWithOptions(strict, oas.ChiServerOptions{BaseURL: basePath, BaseRouter: r, ErrorHandlerFunc: s.badParam,
		Middlewares: []oas.MiddlewareFunc{s.guard}})
	// Rejects cross-site state changes made with a victim's cookie.
	return http.NewCrossOriginProtection().Handler(r), nil
}

// observe assigns the request ID and remote address, recovers panics, and logs.
func (s *server) observe(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		id := uuid.NewString()
		ip := remoteIP(r, s.TrustedProxies)
		ctx := context.WithValue(r.Context(), requestIDKey{}, id)
		ctx = audit.WithMeta(ctx, audit.Meta{RemoteIP: ip, RequestID: id})
		r = r.WithContext(ctx)
		rec := &recorder{ResponseWriter: w, status: http.StatusOK}
		h := w.Header()
		h.Set("X-Request-Id", id)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Cache-Control", "no-store")
		defer func() {
			if v := recover(); v != nil {
				slog.ErrorContext(ctx, "panic", "request_id", id, "panic", v, "stack", string(debug.Stack()))
				if !rec.wrote {
					writeError(rec, r, errInternal)
				}
			}
			op := "none"
			if rt, ok := s.route(r); ok {
				op = rt.Operation.OperationID
			}
			s.requests.WithLabelValues(op, strconv.Itoa(rec.status)).Observe(time.Since(start).Seconds())
			slog.InfoContext(ctx, "request", "request_id", id, "operation", op, "method", r.Method,
				"path", r.URL.Path, "status", rec.status, "remote_ip", ip, "ms", time.Since(start).Milliseconds())
		}()
		next.ServeHTTP(rec, r)
	})
}

func (s *server) route(r *http.Request) (routers.Route, bool) {
	rc := chi.RouteContext(r.Context())
	if rc == nil {
		return routers.Route{}, false
	}
	rt, ok := s.routes[r.Method+" "+rc.RoutePattern()]
	return rt, ok
}

// access authenticates and authorizes a request. It returns the request with
// the caller attached.
func (s *server) access(r *http.Request) (*http.Request, routers.Route, map[string]string, error) {
	params := map[string]string{}
	rt, ok := s.route(r)
	if !ok {
		return r, rt, params, errForbidden
	}
	op := rt.Operation.OperationID
	ctx := r.Context()

	var p *authz.Principal
	if authz.Operations[op] != authz.Public {
		var err error
		if p, err = s.authenticate(r); err != nil {
			return r, rt, params, err
		}
		m := audit.MetaFrom(ctx)
		m.ActorID, m.Actor, m.AuthMethod = &p.UserID, p.Username, p.Method
		ctx = context.WithValue(audit.WithMeta(ctx, m), principalKey{}, p)
		if c, err := r.Cookie(s.cookieName()); err == nil && r.Header.Get("Authorization") == "" {
			ctx = context.WithValue(ctx, sessionKey{}, c.Value)
		}
		r = r.WithContext(ctx)
	}

	project := uuid.Nil
	rc := chi.RouteContext(ctx)
	for i, k := range rc.URLParams.Keys {
		if k != "*" {
			params[k] = rc.URLParams.Values[i]
		}
	}
	if raw, ok := params["projectId"]; ok {
		var err error
		if project, err = uuid.Parse(raw); err != nil {
			return r, rt, params, errForbidden
		}
	}
	if !authz.Allowed(p, op, project) {
		return r, rt, params, errForbidden
	}
	// Anyone else has access through a row of the project, so it exists.
	if p != nil && p.Admin && project != uuid.Nil {
		if _, err := s.Store.ProjectByID(ctx, project); err != nil {
			return r, rt, params, err
		}
	}
	return r, rt, params, nil
}

// guard checks access, then validates, in that order, so a caller without
// access learns nothing about what a valid request looks like.
func (s *server) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r, rt, params, err := s.access(r)
		if err != nil {
			writeError(w, r, err)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		err = openapi3filter.ValidateRequest(r.Context(), &openapi3filter.RequestValidationInput{
			Request: r, PathParams: params, Route: &rt,
			Options: &openapi3filter.Options{AuthenticationFunc: openapi3filter.NoopAuthenticationFunc},
		})
		if err != nil {
			writeError(w, r, apiError{http.StatusBadRequest, "bad_request", describe(err)})
			return
		}
		next.ServeHTTP(w, r)
	})
}

// badParam handles path and query parameters that do not parse. Generated code
// binds them before guard runs, so access has to be checked here as well.
func (s *server) badParam(w http.ResponseWriter, r *http.Request, err error) {
	if _, _, _, denied := s.access(r); denied != nil {
		err = denied
	} else {
		err = apiError{http.StatusBadRequest, "bad_request", err.Error()}
	}
	writeError(w, r, err)
}

// describe explains a validation failure without echoing the submitted value,
// which may be a password.
func describe(err error) string {
	var se *openapi3.SchemaError
	if errors.As(err, &se) {
		return strings.TrimPrefix(strings.Join(se.JSONPointer(), ".")+": "+se.Reason, ": ")
	}
	return "the request does not match the API specification"
}

func (s *server) cookieName() string {
	if s.InsecureHTTP {
		return "ocisync"
	}
	return "__Host-ocisync"
}

func (s *server) cookie(value string, maxAge int) string {
	return (&http.Cookie{Name: s.cookieName(), Value: value, Path: "/", MaxAge: maxAge,
		HttpOnly: true, Secure: !s.InsecureHTTP, SameSite: http.SameSiteStrictMode}).String()
}

func (s *server) authenticate(r *http.Request) (*authz.Principal, error) {
	if h := r.Header.Get("Authorization"); h != "" {
		t, ok := strings.CutPrefix(h, "Bearer ")
		if !ok {
			return nil, auth.ErrUnauthenticated
		}
		return s.Auth.Token(r.Context(), t)
	}
	c, err := r.Cookie(s.cookieName())
	if err != nil {
		return nil, auth.ErrUnauthenticated
	}
	return s.Auth.Session(r.Context(), c.Value)
}

// remoteIP trusts X-Forwarded-For only from configured proxies, reading it from
// the right so a client cannot prepend a forged address.
func remoteIP(r *http.Request, trusted []netip.Prefix) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	isTrusted := func(a netip.Addr) bool {
		for _, p := range trusted {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	addr = addr.Unmap()
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0 && isTrusted(addr); i-- {
		next, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}
		addr = next.Unmap()
	}
	return addr.String()
}

type recorder struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func (r *recorder) WriteHeader(code int) {
	if !r.wrote {
		r.status, r.wrote = code, true
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *recorder) Write(b []byte) (int, error) {
	r.wrote = true
	return r.ResponseWriter.Write(b)
}

func (r *recorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

type apiError struct {
	status        int
	code, message string
}

func (e apiError) Error() string { return e.message }

var (
	errForbidden = apiError{http.StatusForbidden, "forbidden", "you do not have access to this"}
	errNotFound  = apiError{http.StatusNotFound, "not_found", "not found"}
	errInternal  = apiError{http.StatusInternalServerError, "internal", "internal error"}
	errArchived  = apiError{http.StatusConflict, "archived", "this project is archived"}
	errLastOwner = apiError{http.StatusConflict, "last_owner", "a project needs at least one owner"}
)

// classify maps domain errors to responses. Anything unknown is an internal
// error whose detail is logged, never returned.
func classify(err error) apiError {
	var a apiError
	switch {
	case errors.As(err, &a):
		return a
	case errors.Is(err, auth.ErrUnauthenticated), errors.Is(err, auth.ErrBadCredentials):
		return apiError{http.StatusUnauthorized, "unauthenticated", err.Error()}
	case errors.Is(err, auth.ErrTooManyAttempts):
		return apiError{http.StatusTooManyRequests, "too_many_attempts", err.Error()}
	case errors.Is(err, auth.ErrUnknownUser), errors.Is(err, auth.ErrLocalAccount), errors.Is(err, auth.ErrDisabledUser):
		return apiError{http.StatusUnprocessableEntity, "invalid_user", err.Error()}
	case errors.Is(err, auth.ErrUnknownGroup), errors.Is(err, auth.ErrAmbiguousGroup):
		return apiError{http.StatusUnprocessableEntity, "invalid_group", err.Error()}
	case errors.Is(err, auth.ErrGroupsOff):
		return apiError{http.StatusUnprocessableEntity, "groups_off", err.Error()}
	case db.IsNotFound(err):
		return errNotFound
	}
	return errInternal
}

func writeError(w http.ResponseWriter, r *http.Request, err error) {
	a := classify(err)
	id, _ := r.Context().Value(requestIDKey{}).(string)
	if a.status == http.StatusInternalServerError {
		slog.ErrorContext(r.Context(), "request failed", "request_id", id, "error", err)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(a.status)
	_ = json.NewEncoder(w).Encode(oas.Error{Code: a.code, Message: a.message, RequestId: &id})
}

// sessionSecret is the caller's session cookie, empty when they used a token.
func sessionSecret(ctx context.Context) string {
	v, _ := ctx.Value(sessionKey{}).(string)
	return v
}
