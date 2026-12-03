// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"context"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/prometheus/client_golang/prometheus"

	"ocisync/internal/httpapi/oas"
)

func TestSpecIsServed(t *testing.T) {
	want, err := os.ReadFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	r, err := (&server{}).GetSpec(context.Background(), oas.GetSpecRequestObject{})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	if err := r.VisitGetSpecResponse(w); err != nil || w.Code != 200 || w.Body.String() != string(want) || w.Header().Get("Content-Type") != "application/yaml" {
		t.Errorf("%d %v %v", w.Code, w.Header(), err)
	}
	// Without signing in, nobody learns what the API can do.
	h, err := New(Options{RegistryHost: "r", Metrics: prometheus.NewRegistry()})
	if err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/openapi.yaml", nil))
	if w.Code != 401 || w.Body.Len() > 500 {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}
