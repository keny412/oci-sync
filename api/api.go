// SPDX-License-Identifier: Apache-2.0

// Package api embeds the OpenAPI spec, the source of truth for the server.
package api

import (
	_ "embed"

	"github.com/getkin/kin-openapi/openapi3"
)

//go:embed openapi.yaml
var raw string

// Raw is the spec as written, for clients.
func Raw() string { return raw }

// Spec parses the spec as written, keeping operationIds exactly as authored.
func Spec() (*openapi3.T, error) { return openapi3.NewLoader().LoadFromData([]byte(raw)) }
