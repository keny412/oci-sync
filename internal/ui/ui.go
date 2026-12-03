// SPDX-License-Identifier: Apache-2.0

// Package ui serves the web interface, which is built into the binary. It loads
// nothing from anywhere else, and the browser is told to enforce that.
package ui

import (
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"embed"
	"encoding/base64"
	"errors"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strconv"
	"strings"
)

//go:embed all:dist
var dist embed.FS

const placeholder = "__CSP_NONCE__"

// Handler serves the interface. Every path that is not a file is a page of the
// application. It fails if the interface was not built into this binary.
func Handler(https bool) (http.Handler, error) {
	files, err := fs.Sub(dist, "dist")
	if err != nil {
		return nil, err
	}
	return handler(files, https)
}

func handler(files fs.FS, https bool) (http.Handler, error) {
	index, err := fs.ReadFile(files, "index.html")
	if errors.Is(err, fs.ErrNotExist) {
		return nil, errors.New("the web interface is not part of this build (run make web)")
	} else if err != nil {
		return nil, err
	}
	packed, err := compress(files)
	if err != nil {
		return nil, err
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), geolocation=(), microphone=(), payment=(), usb=()")
		if https {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
		if b, err := fs.ReadFile(files, name); err == nil && name != "index.html" && !strings.HasPrefix(path.Base(name), ".") {
			h.Set("Content-Type", contentType(name))
			h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; style-src 'unsafe-inline'")
			// Their names contain a hash of their content.
			if strings.HasPrefix(name, "assets/") {
				h.Set("Cache-Control", "public, max-age=31536000, immutable")
			} else {
				h.Set("Cache-Control", "no-cache")
			}
			if z, ok := packed[name]; ok {
				h.Add("Vary", "Accept-Encoding")
				if acceptsGzip(r.Header.Get("Accept-Encoding")) {
					h.Set("Content-Encoding", "gzip")
					b = z
				}
			}
			write(w, r, b)
			return
		}
		// A missing script must not be answered with a page.
		if strings.HasPrefix(name, "assets/") {
			http.NotFound(w, r)
			return
		}
		nonce := make([]byte, 18)
		if _, err := rand.Read(nonce); err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		n := base64.RawURLEncoding.EncodeToString(nonce)
		h.Set("Content-Type", "text/html; charset=utf-8")
		h.Set("Cache-Control", "no-store")
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self' 'nonce-"+n+"'; img-src 'self' data:; font-src 'self'; connect-src 'self'; "+
			"base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
		write(w, r, bytes.ReplaceAll(index, []byte(placeholder), []byte(n)))
	}), nil
}

// compress packs the assets once. Only they are: compressing answers that mix
// secrets with input of others could reveal the secrets.
func compress(files fs.FS) (map[string][]byte, error) {
	out := map[string][]byte{}
	err := fs.WalkDir(files, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasPrefix(name, "assets/") {
			return err
		}
		raw, err := fs.ReadFile(files, name)
		if err != nil {
			return err
		}
		var b bytes.Buffer
		z, _ := gzip.NewWriterLevel(&b, gzip.BestCompression)
		_, _ = z.Write(raw)
		_ = z.Close()
		if b.Len() < len(raw) {
			out[name] = b.Bytes()
		}
		return nil
	})
	return out, err
}

func acceptsGzip(header string) bool {
	for _, e := range strings.Split(header, ",") {
		name, q, _ := strings.Cut(strings.TrimSpace(e), ";")
		if strings.TrimSpace(name) == "gzip" {
			v, err := strconv.ParseFloat(strings.TrimPrefix(strings.ReplaceAll(q, " ", ""), "q="), 64)
			return q == "" || err == nil && v > 0
		}
	}
	return false
}

func write(w http.ResponseWriter, r *http.Request, b []byte) {
	if r.Method == http.MethodGet {
		_, _ = w.Write(b)
	}
}

// contentType does not depend on what the system knows about extensions.
func contentType(name string) string {
	switch path.Ext(name) {
	case ".js":
		return "text/javascript; charset=utf-8"
	case ".css":
		return "text/css; charset=utf-8"
	case ".svg":
		return "image/svg+xml"
	}
	if t := mime.TypeByExtension(path.Ext(name)); t != "" {
		return t
	}
	return "application/octet-stream"
}
