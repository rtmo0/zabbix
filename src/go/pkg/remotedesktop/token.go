/*
** Copyright (C) 2001-2026 Zabbix SIA
**
** This program is free software: you can redistribute it and/or modify it under the terms of
** the GNU Affero General Public License as published by the Free Software Foundation, version 3.
**
** This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY;
** without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.
** See the GNU Affero General Public License for more details.
**
** You should have received a copy of the GNU Affero General Public License along with this program.
** If not, see <https://www.gnu.org/licenses/>.
**/

// Package remotedesktop contains the session token format and the wire protocol shared by
// zabbix_remote_gateway and the Zabbix agent 2 RemoteDesktop plugin.
package remotedesktop

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"

	"golang.zabbix.com/sdk/errs"
)

// Session modes carried in the token.
const (
	ModeView    = "view"
	ModeControl = "control"
)

// Token verification errors. Verify wraps them, check with errors.Is.
var (
	ErrTokenMalformed = errors.New("malformed token")
	ErrTokenSignature = errors.New("invalid token signature")
	ErrTokenExpired   = errors.New("token expired")
	ErrTokenPayload   = errors.New("invalid token payload")
	ErrNoSecret       = errors.New("token secret is empty")
)

var nonceRe = regexp.MustCompile(`^[0-9a-f]{32}$`)

// TokenPayload is the JSON payload of a remote desktop session token.
type TokenPayload struct {
	HostID   string `json:"hostid"`
	Host     string `json:"host"`
	UserID   string `json:"userid"`
	Username string `json:"username"`
	Mode     string `json:"mode"`
	Exp      int64  `json:"exp"`
	Nonce    string `json:"nonce"`
}

// Sign builds a token: base64url(payloadJSON) + "." + base64url(HMAC-SHA256(secret, first part)).
// base64url is used without padding (RFC 4648 section 5, as in JWT).
func Sign(p *TokenPayload, secret []byte) (string, error) {
	if len(secret) == 0 {
		return "", ErrNoSecret
	}

	data, err := json.Marshal(p)
	if err != nil {
		return "", errs.Wrap(err, "failed to marshal token payload")
	}

	body := base64.RawURLEncoding.EncodeToString(data)

	return body + "." + base64.RawURLEncoding.EncodeToString(mac(secret, body)), nil
}

// Verify checks the token signature (in constant time) and expiration against now and returns
// the validated payload. Nonce reuse is not checked here: it requires state and is the caller's job.
func Verify(token string, secret []byte, now time.Time) (*TokenPayload, error) {
	if len(secret) == 0 {
		return nil, ErrNoSecret
	}

	body, sigPart, ok := strings.Cut(token, ".")
	if !ok || body == "" || sigPart == "" || strings.Contains(sigPart, ".") {
		return nil, ErrTokenMalformed
	}

	sig, err := decodeB64URL(sigPart)
	if err != nil {
		return nil, errs.WrapConst(err, ErrTokenMalformed)
	}

	if !hmac.Equal(sig, mac(secret, body)) {
		return nil, ErrTokenSignature
	}

	data, err := decodeB64URL(body)
	if err != nil {
		return nil, errs.WrapConst(err, ErrTokenMalformed)
	}

	var p TokenPayload

	err = json.Unmarshal(data, &p)
	if err != nil {
		return nil, errs.WrapConst(err, ErrTokenPayload)
	}

	err = p.validate()
	if err != nil {
		return nil, err
	}

	if now.Unix() >= p.Exp {
		return nil, ErrTokenExpired
	}

	return &p, nil
}

func (p *TokenPayload) validate() error {
	switch {
	case p.Host == "":
		return errs.WrapConst(errors.New("host is empty"), ErrTokenPayload)
	case p.Mode != ModeView && p.Mode != ModeControl:
		return errs.WrapConst(errs.Errorf("unknown mode %q", p.Mode), ErrTokenPayload)
	case p.Exp <= 0:
		return errs.WrapConst(errors.New("exp is not set"), ErrTokenPayload)
	case !nonceRe.MatchString(p.Nonce):
		return errs.WrapConst(errors.New("nonce must be 32 lowercase hex characters"), ErrTokenPayload)
	}

	return nil
}

func mac(secret []byte, body string) []byte {
	h := hmac.New(sha256.New, secret)
	h.Write([]byte(body)) //nolint:errcheck // hash.Hash.Write never returns an error

	return h.Sum(nil)
}

// decodeB64URL decodes base64url, tolerating trailing '=' padding.
func decodeB64URL(s string) ([]byte, error) {
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
	if err != nil {
		return nil, errs.Wrap(err, "failed to decode base64url")
	}

	return b, nil
}
