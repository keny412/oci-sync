// SPDX-License-Identifier: Apache-2.0

// Package notify sends project notifications by email and webhook. Only the
// builder sends: it alone may reach the network and decrypt webhook URLs.
package notify

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	mail "github.com/wneessen/go-mail"

	"ocisync/internal/db"
	"ocisync/internal/db/gen"
	"ocisync/internal/egress"
	"ocisync/internal/secrets"
)

// Events a project can subscribe to.
const (
	RiskSubmitted = "risk_submitted"
	RiskValidated = "risk_validated"
	RiskRejected  = "risk_rejected"
	RiskExpiring  = "risk_expiring"
	ImageBlocked  = "image_blocked"
)

var Events = []string{RiskSubmitted, RiskValidated, RiskRejected, RiskExpiring, ImageBlocked}

// Body is what a notification says. It never holds secrets.
type Body struct {
	Project string `json:"project"`
	Title   string `json:"title"`
	Text    string `json:"text"`
}

// Sender delivers one notification.
type Sender struct {
	Store   *db.Store
	Secrets secrets.Decrypter
	Egress  *egress.Factory
	Options egress.Options // how to reach webhooks
	// Mail is nil when no mail server is configured.
	Mail *mail.Client
	From string
}

// CheckWebhook validates a webhook URL before it is stored.
func CheckWebhook(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" || len(raw) > 2000 {
		return errors.New("a webhook needs an https URL without user name or fragment")
	}
	return nil
}

// NewMail prepares a mail client that always uses TLS: a server that does not
// offer it gets nothing.
func NewMail(host string, port int, user, password string, implicit bool, ca []byte) (*mail.Client, error) {
	t := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
	if len(ca) > 0 {
		t.RootCAs = x509.NewCertPool()
		if !t.RootCAs.AppendCertsFromPEM(ca) {
			return nil, errors.New("the CA is not a PEM certificate")
		}
	}
	opts := []mail.Option{mail.WithPort(port), mail.WithTLSConfig(t), mail.WithTLSPolicy(mail.TLSMandatory), mail.WithTimeout(20 * time.Second)}
	if implicit {
		opts = append(opts, mail.WithSSL())
	}
	if user != "" {
		opts = append(opts, mail.WithSMTPAuth(mail.SMTPAuthAutoDiscover), mail.WithUsername(user), mail.WithPassword(password))
	}
	return mail.NewClient(host, opts...)
}

// Send delivers to every channel. A failed channel is reported by name, never
// with its address: a webhook URL is a credential.
func (s *Sender) Send(ctx context.Context, n gen.Notification) error {
	set, err := s.Store.NotificationSettings(ctx, n.ProjectID)
	if db.IsNotFound(err) {
		return nil
	} else if err != nil {
		return err
	}
	var b Body
	if err := json.Unmarshal(n.Body, &b); err != nil {
		return err
	}
	var errs []error
	if len(set.Emails) > 0 {
		if err := s.email(ctx, set.Emails, b); err != nil {
			errs = append(errs, err)
		}
	}
	if set.WebhookID != nil {
		if err := s.webhook(ctx, set, n, b); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (s *Sender) email(ctx context.Context, to []string, b Body) error {
	if s.Mail == nil {
		return errors.New("email: no mail server is configured")
	}
	m := mail.NewMsg()
	if err := m.From(s.From); err != nil {
		return errors.New("email: the sender address is not valid")
	}
	// Blind copies: recipients need not learn each other's addresses.
	if err := m.Bcc(to...); err != nil {
		return errors.New("email: a recipient is not valid")
	}
	m.Subject(oneLine("[OCI Sync] " + b.Project + ": " + b.Title))
	m.SetBodyString(mail.TypeTextPlain, b.Text)
	if err := s.Mail.DialAndSendWithContext(ctx, m); err != nil {
		return errors.New("email: the mail server did not accept the message")
	}
	return nil
}

func oneLine(s string) string {
	return strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}

func (s *Sender) webhook(ctx context.Context, set gen.NotificationSetting, n gen.Notification, b Body) error {
	ct, err := s.Store.SecretByID(ctx, *set.WebhookID)
	if err != nil {
		return err
	}
	raw, err := s.Secrets.Decrypt(ctx, set.WebhookID.String(), ct)
	if err != nil {
		return errors.New("webhook: the URL cannot be decrypted")
	}
	payload, err := json.Marshal(map[string]any{"id": n.ID, "event": n.Event, "time": n.CreatedAt.UTC().Format(time.RFC3339),
		"project": b.Project, "title": b.Title, "text": b.Text})
	if err != nil {
		return err
	}
	o := s.Options
	o.MaxBytes = 1 << 20
	c, err := s.Egress.Client(o)
	if err != nil {
		return errors.New("webhook: " + err.Error())
	}
	// A redirect could take the message somewhere else.
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, string(raw), bytes.NewReader(payload))
	if err != nil {
		return errors.New("webhook: the URL is not valid")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "oci-sync")
	resp, err := c.Do(req)
	if errors.Is(err, egress.ErrBlocked) {
		return errors.New("webhook: this address is not allowed")
	} else if err != nil {
		return errors.New("webhook: the request failed")
	}
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("webhook: the receiver answered %d", resp.StatusCode)
	}
	return nil
}
