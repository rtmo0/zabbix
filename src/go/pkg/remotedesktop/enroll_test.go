package remotedesktop

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestEnrollToken(t *testing.T) {
	secret := []byte(strings.Repeat("s", 32))
	now := time.Unix(1000, 0)
	p := &EnrollPayload{HostID: "7", Host: "phone", UserID: "1", Username: "u", Exp: 1600, Nonce: strings.Repeat("a", 32)}

	tok, err := SignEnroll(p, secret)
	if err != nil {
		t.Fatal(err)
	}

	got, err := VerifyEnroll(tok, secret, now)
	if err != nil || got.Host != "phone" {
		t.Fatalf("verify: %v %v", got, err)
	}

	if _, err = VerifyEnroll(tok, []byte(strings.Repeat("x", 32)), now); !errors.Is(err, ErrTokenSignature) {
		t.Fatalf("wrong secret: %v", err)
	}

	if _, err = VerifyEnroll(tok, secret, time.Unix(1600, 0)); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("expired: %v", err)
	}

	// A session token must not pass as an enrollment token and vice versa.
	session, err := Sign(&TokenPayload{HostID: "7", Host: "phone", Mode: ModeControl, Exp: 1600, Nonce: p.Nonce}, secret)
	if err != nil {
		t.Fatal(err)
	}

	if _, err = VerifyEnroll(session, secret, now); !errors.Is(err, ErrTokenSignature) {
		t.Fatalf("session token accepted as enrollment: %v", err)
	}

	if _, err = Verify(tok, secret, now); !errors.Is(err, ErrTokenSignature) {
		t.Fatalf("enrollment token accepted as session: %v", err)
	}
}
