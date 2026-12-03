// SPDX-License-Identifier: Apache-2.0

//go:build cgo

// Command oci-sync-p11 signs digests with a PKCS#11 HSM for the builder, over a
// Unix socket in a shared volume. It is a separate program because loading the
// vendor's library needs cgo, while OCI Sync itself is a static binary.
package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"encoding/asn1"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ThalesGroup/crypto11"

	"ocisync/internal/signing"
)

var hashes = map[string]crypto.Hash{"sha2-256": crypto.SHA256, "sha2-384": crypto.SHA384, "sha2-512": crypto.SHA512}

type server struct {
	module, pin string
	mu          sync.Mutex
	tokens      map[string]*crypto11.Context
}

func (s *server) open(token string) (*crypto11.Context, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c := s.tokens[token]; c != nil {
		return c, nil
	}
	c, err := crypto11.Configure(&crypto11.Config{Path: s.module, TokenLabel: token, Pin: s.pin})
	if err != nil {
		return nil, errors.New("the token cannot be opened")
	}
	s.tokens[token] = c
	return c, nil
}

func (s *server) sign(r signing.SocketRequest) ([]byte, error) {
	h, ok := hashes[r.Hash]
	if !ok || len(r.Digest) != h.Size() {
		return nil, errors.New("not a digest")
	}
	if err := signing.CheckRef(signing.PKCS11, r.Ref); err != nil {
		return nil, err
	}
	token, label, _ := strings.Cut(r.Ref, "/")
	ctx, err := s.open(token)
	if err != nil {
		return nil, err
	}
	key, err := ctx.FindKeyPair(nil, []byte(label))
	if err != nil || key == nil {
		return nil, errors.New("there is no such key on the token")
	}
	switch pub := key.Public().(type) {
	case *rsa.PublicKey:
		if !r.PSS {
			return nil, errors.New("the key is RSA")
		}
		return key.Sign(rand.Reader, r.Digest, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: h})
	case *ecdsa.PublicKey:
		if r.PSS {
			return nil, errors.New("the key is ECDSA")
		}
		der, err := key.Sign(rand.Reader, r.Digest, h)
		if err != nil {
			return nil, err
		}
		var sig struct{ R, S *big.Int }
		if _, err := asn1.Unmarshal(der, &sig); err != nil {
			return nil, err
		}
		n := (pub.Curve.Params().BitSize + 7) / 8
		out := make([]byte, 2*n)
		sig.R.FillBytes(out[:n])
		sig.S.FillBytes(out[n:])
		return out, nil
	}
	return nil, errors.New("the key type is not supported")
}

func run() error {
	path, module, pinFile := os.Getenv("OCISYNC_P11_SOCKET"), os.Getenv("OCISYNC_P11_MODULE"), os.Getenv("OCISYNC_P11_PIN_FILE")
	if path == "" || module == "" || pinFile == "" {
		return errors.New("OCISYNC_P11_SOCKET, _MODULE and _PIN_FILE are required")
	}
	pin, err := os.ReadFile(pinFile)
	if err != nil {
		return err
	}
	s := &server{module: module, pin: strings.TrimSpace(string(pin)), tokens: map[string]*crypto11.Context{}}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	// Whoever can open the socket can sign: the user and nobody else.
	old := syscall.Umask(0o177)
	ln, err := net.Listen("unix", path)
	syscall.Umask(old)
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /sign", func(w http.ResponseWriter, r *http.Request) {
		var in signing.SocketRequest
		var out signing.SocketResponse
		err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&in)
		if err == nil {
			out.Signature, err = s.sign(in)
		}
		if err != nil {
			slog.Warn("signing failed", "error", err)
			out = signing.SocketResponse{Error: err.Error()}
		}
		_ = json.NewEncoder(w).Encode(out)
	})
	slog.Info("started", "socket", path)
	return (&http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second}).Serve(ln)
}

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	if err := run(); err != nil {
		slog.Error("failed", "error", err)
		os.Exit(1)
	}
}
