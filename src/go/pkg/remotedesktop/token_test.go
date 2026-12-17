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
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
)

var (
	testSecret = []byte("0123456789abcdef0123456789abcdef")
	testNow    = time.Unix(1_800_000_000, 0)
)

func testPayload() *TokenPayload {
	return &TokenPayload{
		HostID:   "10084",
		Host:     "Zabbix server",
		UserID:   "1",
		Username: "Admin",
		Mode:     ModeControl,
		Exp:      testNow.Unix() + 60,
		Nonce:    "0123456789abcdef0123456789abcdef",
	}
}

// phpToken builds a token the way the PHP frontend is expected to:
// rtrim(strtr(base64_encode($json), '+/', '-_'), '=') . '.' . <same for hash_hmac('sha256', $first, $secret, true)>.
func phpToken(json string, secret []byte) string {
	body := base64.RawURLEncoding.EncodeToString([]byte(json))
	h := hmac.New(sha256.New, secret)
	h.Write([]byte(body))

	return body + "." + base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

func TestVerify(t *testing.T) {
	t.Parallel()

	valid, err := Sign(testPayload(), testSecret)
	if err != nil {
		t.Fatal(err)
	}

	body, sig, _ := strings.Cut(valid, ".")

	expired := testPayload()
	expired.Exp = testNow.Unix()
	expiredTok, _ := Sign(expired, testSecret)

	badMode := testPayload()
	badMode.Mode = "admin"
	badModeTok, _ := Sign(badMode, testSecret)

	badNonce := testPayload()
	badNonce.Nonce = "0123456789ABCDEF0123456789ABCDEF"
	badNonceTok, _ := Sign(badNonce, testSecret)

	noHost := testPayload()
	noHost.Host = ""
	noHostTok, _ := Sign(noHost, testSecret)

	// Payload swapped, signature kept.
	other := testPayload()
	other.Mode = ModeView
	otherTok, _ := Sign(other, testSecret)
	otherBody, _, _ := strings.Cut(otherTok, ".")

	tamperedSig := []byte(sig)
	if tamperedSig[0] == 'A' {
		tamperedSig[0] = 'B'
	} else {
		tamperedSig[0] = 'A'
	}

	tests := []struct {
		name    string
		token   string
		secret  []byte
		want    *TokenPayload
		wantErr error
	}{
		{"+valid", valid, testSecret, testPayload(), nil},
		{
			"+phpFormat",
			phpToken(`{"hostid":"10084","host":"Zabbix server","userid":"1","username":"Admin",`+
				`"mode":"control","exp":1800000060,"nonce":"0123456789abcdef0123456789abcdef"}`, testSecret),
			testSecret, testPayload(), nil,
		},
		{"+signaturePaddingTolerated", body + "." + sig + "=", testSecret, testPayload(), nil},
		{"-expired", expiredTok, testSecret, nil, ErrTokenExpired},
		{"-wrongSecret", valid, []byte("another secret"), nil, ErrTokenSignature},
		{"-tamperedPayload", otherBody + "." + sig, testSecret, nil, ErrTokenSignature},
		{"-tamperedSignature", body + "." + string(tamperedSig), testSecret, nil, ErrTokenSignature},
		{"-noSignature", body, testSecret, nil, ErrTokenMalformed},
		{"-emptySignature", body + ".", testSecret, nil, ErrTokenMalformed},
		{"-threeParts", valid + ".x", testSecret, nil, ErrTokenMalformed},
		{"-badBase64", "!!!." + sig, testSecret, nil, ErrTokenSignature},
		{"-noSecret", valid, nil, nil, ErrNoSecret},
		{"-badMode", badModeTok, testSecret, nil, ErrTokenPayload},
		{"-upperNonce", badNonceTok, testSecret, nil, ErrTokenPayload},
		{"-noHost", noHostTok, testSecret, nil, ErrTokenPayload},
		{"-notJSON", phpToken("not json", testSecret), testSecret, nil, ErrTokenPayload},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := Verify(tt.token, tt.secret, testNow)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("Verify() error = %v, want %v", err, tt.wantErr)
			}

			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Fatalf("Verify() payload mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestFrameRoundTrip(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer

	in := Hello{Host: "h1", AgentKey: "k", Version: ProtocolVersion}
	if err := WriteFrame(&buf, in); err != nil {
		t.Fatal(err)
	}

	buf.WriteString("RFB") // bytes after the frame must stay unread

	var out Hello
	if err := ReadFrame(&buf, &out); err != nil {
		t.Fatal(err)
	}

	if out != in {
		t.Fatalf("got %+v, want %+v", out, in)
	}

	if buf.String() != "RFB" {
		t.Fatalf("ReadFrame consumed trailing data, left %q", buf.String())
	}
}

func TestReadFrameTooLarge(t *testing.T) {
	t.Parallel()

	var out Hello

	err := ReadFrame(bytes.NewReader([]byte{0xff, 0xff, 0xff, 0xff}), &out)
	if err == nil {
		t.Fatal("expected error for oversized frame")
	}
}
