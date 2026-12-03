// SPDX-License-Identifier: Apache-2.0

//go:build !cgo

package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "oci-sync-p11 must be built with cgo: CGO_ENABLED=1 go build ./cmd/oci-sync-p11")
	os.Exit(1)
}
