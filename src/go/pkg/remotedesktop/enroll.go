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

package remotedesktop

import (
	"crypto/hmac"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"golang.zabbix.com/sdk/errs"
)

// enrollContext separates the MAC of enrollment tokens from the MAC of session tokens, so one kind
// can never be accepted as the other even though both are signed with the same secret.
const enrollContext = "zabbix-mobile-enroll\n"

// EnrollPayload is the JSON payload of a one-time mobile device enrollment token.
type EnrollPayload struct {
	HostID   string `json:"hostid"`
	Host     string `json:"host"`
	UserID   string `json:"userid"`
	Username string `json:"username"`
	Exp      int64  `json:"exp"`
	Nonce    string `json:"nonce"`
	// Replace allows the token to take over a host that already has an enrolled device,
	// revoking the key of that device.
	Replace bool `json:"replace,omitempty"`
}

// SignEnroll builds an enrollment token, same layout as Sign but with a separate MAC context.
func SignEnroll(p *EnrollPayload, secret []byte) (string, error) {
	if len(secret) == 0 {
		return "", ErrNoSecret
	}

	data, err := json.Marshal(p)
	if err != nil {
		return "", errs.Wrap(err, "failed to marshal token payload")
	}

	body := base64.RawURLEncoding.EncodeToString(data)

	return body + "." + base64.RawURLEncoding.EncodeToString(mac(secret, enrollContext+body)), nil
}

// VerifyEnroll checks signature and expiration of an enrollment token. Nonce reuse is the caller's job.
func VerifyEnroll(token string, secret []byte, now time.Time) (*EnrollPayload, error) {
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

	if !hmac.Equal(sig, mac(secret, enrollContext+body)) {
		return nil, ErrTokenSignature
	}

	data, err := decodeB64URL(body)
	if err != nil {
		return nil, errs.WrapConst(err, ErrTokenMalformed)
	}

	var p EnrollPayload

	err = json.Unmarshal(data, &p)
	if err != nil {
		return nil, errs.WrapConst(err, ErrTokenPayload)
	}

	switch {
	case p.Host == "":
		return nil, errs.WrapConst(errors.New("host is empty"), ErrTokenPayload)
	case p.Exp <= 0:
		return nil, errs.WrapConst(errors.New("exp is not set"), ErrTokenPayload)
	case !nonceRe.MatchString(p.Nonce):
		return nil, errs.WrapConst(errors.New("nonce must be 32 lowercase hex characters"), ErrTokenPayload)
	}

	if now.Unix() >= p.Exp {
		return nil, ErrTokenExpired
	}

	return &p, nil
}
