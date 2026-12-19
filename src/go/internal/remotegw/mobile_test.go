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

package remotegw

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.zabbix.com/agent2/pkg/remotedesktop"
)

func (e *testEnv) enrollToken(t *testing.T, host string, exp time.Time) string {
	t.Helper()

	tok, err := remotedesktop.SignEnroll(&remotedesktop.EnrollPayload{
		HostID: "10100", Host: host, UserID: "1", Username: "Admin",
		Exp: exp.Unix(), Nonce: fmt.Sprintf("%032x", nonceCounter.Add(1)),
	}, []byte(testSecret))
	if err != nil {
		t.Fatal(err)
	}

	return tok
}

func (e *testEnv) enroll(t *testing.T, host, token string) remotedesktop.Response {
	t.Helper()

	return e.enrollHello(t, remotedesktop.Hello{
		Host: host, Type: remotedesktop.ClientAndroid, EnrollToken: token, Version: remotedesktop.ProtocolVersion,
	})
}

// enrollHello sends an enrollment Hello. The gateway answers once and closes the connection.
func (e *testEnv) enrollHello(t *testing.T, hello remotedesktop.Hello) remotedesktop.Response {
	t.Helper()

	gwSide, devSide := net.Pipe()
	done := make(chan struct{})

	e.s.wg.Add(1)

	go func() {
		defer e.s.wg.Done()
		defer close(done)

		e.s.serveAgent(gwSide)
	}()

	if err := remotedesktop.WriteFrame(devSide, hello); err != nil {
		t.Fatal(err)
	}

	var resp remotedesktop.Response
	if err := remotedesktop.ReadFrame(devSide, &resp); err != nil {
		t.Fatal(err)
	}

	devSide.Close()

	select {
	case <-done:
	case <-time.After(waitTimeout):
		t.Fatal("gateway did not close the connection")
	}

	return resp
}

func TestMobileEnrollAndSession(t *testing.T) {
	t.Parallel()

	file := filepath.Join(t.TempDir(), "devices.json")
	e := newTestEnv(t, func(o *Options) { o.DeviceKeyFile = file })

	var err error

	e.s.devices, err = openDeviceKeyStore(file)
	if err != nil {
		t.Fatal(err)
	}

	token := e.enrollToken(t, "phone1", time.Now().Add(time.Minute))
	first := e.enroll(t, "phone1", token)

	if first.Status != remotedesktop.StatusOK || len(first.DeviceKey) != 64 {
		t.Fatalf("enrollment failed: %+v", first)
	}

	// The token is one-time.
	if resp := e.enroll(t, "phone1", token); resp.Status != remotedesktop.StatusError || resp.Error != "token already used" {
		t.Fatalf("token reuse: %+v", resp)
	}

	// The key is stored hashed and survives a restart.
	key := e.enroll(t, "phone2", e.enrollToken(t, "phone2", time.Now().Add(time.Minute))).DeviceKey
	if reopened, err := openDeviceKeyStore(file); err != nil || !reopened.check("phone2", key) || reopened.check("phone1", key) || !reopened.check("phone1", first.DeviceKey) {
		t.Fatalf("persisted keys: %v", err)
	}

	// The device connects with its key; the gateway passes the confirmed mode to it.
	dev, resp := e.connectHello(t, remotedesktop.Hello{
		Host: "phone2", AgentKey: key, Type: remotedesktop.ClientAndroid, Version: remotedesktop.ProtocolVersion,
	}, echoVNC)
	if resp.Status != remotedesktop.StatusOK {
		t.Fatalf("device rejected: %+v", resp)
	}

	if a := e.s.agents.get("phone2"); a == nil || a.kind != remotedesktop.ClientAndroid {
		t.Fatal("device is not registered as android")
	}

	for _, mode := range []string{remotedesktop.ModeView, remotedesktop.ModeControl} {
		ws, _, err := e.dial(e.token(t, "phone2", mode, time.Now().Add(time.Minute)))
		if err != nil {
			t.Fatal(err)
		}

		select {
		case req := <-dev.requests:
			if req.Mode != mode || req.Target != remotedesktop.TargetVNC || req.SessionID == "" {
				t.Fatalf("session request %+v, want mode %s", req, mode)
			}
		case <-time.After(waitTimeout):
			t.Fatal("no session request")
		}

		ws.Close()
	}
}

func TestMobileAuthRejects(t *testing.T) {
	t.Parallel()

	file := filepath.Join(t.TempDir(), "devices.json")
	e := newTestEnv(t, func(o *Options) { o.DeviceKeyFile = file })

	var err error

	if e.s.devices, err = openDeviceKeyStore(file); err != nil {
		t.Fatal(err)
	}

	key := e.enroll(t, "phone", e.enrollToken(t, "phone", time.Now().Add(time.Minute))).DeviceKey

	hello := func(host, key, typ string) remotedesktop.Hello {
		return remotedesktop.Hello{Host: host, AgentKey: key, Type: typ, Version: remotedesktop.ProtocolVersion}
	}

	cases := map[string]struct {
		hello remotedesktop.Hello
		want  string
	}{
		"wrong key":                     {hello("phone", strings.Repeat("0", 64), remotedesktop.ClientAndroid), "authentication failed"},
		"device key as agent":           {hello("phone", key, ""), "authentication failed"},
		"static agent key as android":   {hello("host1", testAgentKey, remotedesktop.ClientAndroid), "authentication failed"},
		"another host with device key":  {hello("host2", key, remotedesktop.ClientAndroid), "authentication failed"},
		"unknown client type":           {hello("phone", key, "ios"), "unsupported client type"},
		"expired enrollment token":      {remotedesktop.Hello{Host: "x", Type: remotedesktop.ClientAndroid, Version: 1, EnrollToken: e.enrollToken(t, "x", time.Now().Add(-time.Minute))}, "invalid enrollment token"},
		"session token as enrollment":   {remotedesktop.Hello{Host: "x", Type: remotedesktop.ClientAndroid, Version: 1, EnrollToken: e.token(t, "x", remotedesktop.ModeControl, time.Now().Add(time.Minute))}, "invalid enrollment token"},
		"enrollment of an agent host":   {remotedesktop.Hello{Host: "host1", Type: remotedesktop.ClientAndroid, Version: 1, EnrollToken: e.enrollToken(t, "host1", time.Now().Add(time.Minute))}, "invalid host name"},
		"enrollment by a non-android":   {remotedesktop.Hello{Host: "y", Version: 1, EnrollToken: e.enrollToken(t, "y", time.Now().Add(time.Minute))}, "enrollment is for mobile devices only"},
		"enrollment with wrong version": {remotedesktop.Hello{Host: "y", Type: remotedesktop.ClientAndroid, Version: 2, EnrollToken: e.enrollToken(t, "y", time.Now().Add(time.Minute))}, "unsupported protocol version"},
	}

	for name, tc := range cases {
		var resp remotedesktop.Response
		if tc.hello.EnrollToken != "" {
			resp = e.enrollHello(t, tc.hello)
		} else {
			_, resp = e.connectHello(t, tc.hello, echoVNC)
		}

		if resp.Status != remotedesktop.StatusError || resp.Error != tc.want || resp.DeviceKey != "" {
			t.Errorf("%s: got %+v, want error %q", name, resp, tc.want)
		}
	}

	// Enrollment is off without DeviceKeyFile.
	off := newTestEnv(t, nil)
	if resp := off.enroll(t, "z", off.enrollToken(t, "z", time.Now().Add(time.Minute))); resp.Error != "enrollment is disabled" {
		t.Errorf("enrollment without DeviceKeyFile: %+v", resp)
	}
}

// A spent enrollment token stays spent after the gateway restarts, and it is spent together with the key.
func TestMobileEnrollTokenSurvivesRestart(t *testing.T) {
	t.Parallel()

	file := filepath.Join(t.TempDir(), "devices.json")
	open := func() *testEnv {
		e := newTestEnv(t, func(o *Options) { o.DeviceKeyFile = file })

		var err error
		if e.s.devices, err = openDeviceKeyStore(file); err != nil {
			t.Fatal(err)
		}

		return e
	}

	first := open()
	token := first.enrollToken(t, "phone", time.Now().Add(10*time.Minute))

	resp := first.enroll(t, "phone", token)
	if resp.Status != remotedesktop.StatusOK {
		t.Fatalf("enrollment failed: %+v", resp)
	}

	// A new gateway process reads the same file: the token must be refused, the key must keep working.
	second := open()

	if again := second.enroll(t, "phone", token); again.Status != remotedesktop.StatusError || again.Error != "token already used" || again.DeviceKey != "" {
		t.Fatalf("token reused after restart: %+v", again)
	}

	if !second.s.devices.check("phone", resp.DeviceKey) {
		t.Fatal("device key lost after restart")
	}

	if _, hello := second.connectHello(t, remotedesktop.Hello{
		Host: "phone", AgentKey: resp.DeviceKey, Type: remotedesktop.ClientAndroid, Version: remotedesktop.ProtocolVersion,
	}, echoVNC); hello.Status != remotedesktop.StatusOK {
		t.Fatalf("device rejected after restart: %+v", hello)
	}
}

func TestDeviceKeyStoreSpendsTokenWithKey(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	file := filepath.Join(dir, "devices.json")
	now := time.Unix(1000, 0)

	st, err := openDeviceKeyStore(file)
	if err != nil {
		t.Fatal(err)
	}

	// A failed write changes nothing: neither the key nor the token is stored.
	st.path = filepath.Join(dir, "missing", "devices.json")

	if _, err = st.issue("phone", "n1", 2000, false, now); err == nil {
		t.Fatal("issue must fail when the file cannot be written")
	}

	if st.check("phone", "anything") || len(st.hashes) != 0 || len(st.used) != 0 {
		t.Fatalf("failed issue left state behind: %v %v", st.hashes, st.used)
	}

	// After the write works again, the same token is still usable once.
	st.path = file

	key, err := st.issue("phone", "n1", 2000, false, now)
	if err != nil || !st.check("phone", key) {
		t.Fatalf("issue: %v", err)
	}

	if _, err = st.issue("phone", "n1", 2000, false, now); !errors.Is(err, errTokenUsed) {
		t.Fatalf("second use: %v", err)
	}

	if info, err := os.Stat(file); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode: %v %v", info, err)
	}

	reopened, err := openDeviceKeyStore(file)
	if err != nil || !reopened.check("phone", key) {
		t.Fatalf("reopen: %v", err)
	}

	if _, err = reopened.issue("other", "n1", 2000, false, now); !errors.Is(err, errTokenUsed) {
		t.Fatalf("token reuse after reopen: %v", err)
	}

	// Records of expired tokens are dropped (their signatures no longer verify anyway).
	if _, err = reopened.issue("other", "n2", 3000, false, time.Unix(2000, 0)); err != nil || len(reopened.used) != 1 {
		t.Fatalf("expired records kept: %v %v", err, reopened.used)
	}

	// The file is not silently accepted in a format this version does not know.
	if err = os.WriteFile(file, []byte(`{"phone":"abc"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err = openDeviceKeyStore(file); err == nil {
		t.Fatal("unknown file format accepted")
	}
}

func TestDeviceKeyStoreReplaceNeedsConsent(t *testing.T) {
	t.Parallel()

	st, err := openDeviceKeyStore(filepath.Join(t.TempDir(), "devices.json"))
	if err != nil {
		t.Fatal(err)
	}

	now := time.Unix(1000, 0)

	first, err := st.issue("phone", "n1", 2000, false, now)
	if err != nil {
		t.Fatal(err)
	}

	// A plain enrollment of an enrolled host keeps the old key and leaves its token unspent.
	if _, err = st.issue("phone", "n2", 2000, false, now); !errors.Is(err, errAlreadyEnrolled) {
		t.Fatalf("re-enroll without replace: %v", err)
	}

	if !st.check("phone", first) {
		t.Fatal("old key lost after rejected re-enrollment")
	}

	// A replacement token revokes the old key.
	second, err := st.issue("phone", "n2", 2000, true, now)
	if err != nil || !st.check("phone", second) || st.check("phone", first) {
		t.Fatalf("replace: %v", err)
	}
}
