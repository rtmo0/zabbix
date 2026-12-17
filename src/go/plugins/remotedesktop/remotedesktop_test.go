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
	"crypto/tls"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/yamux"
	"golang.zabbix.com/agent2/pkg/remotedesktop"
	"golang.zabbix.com/sdk/plugin"
	"golang.zabbix.com/sdk/zbxerr"
)

// fakeGateway accepts agent connections like zabbix_remote_gateway does.
type fakeGateway struct {
	ln       net.Listener
	reject   atomic.Pointer[string] // Response.Error to reject hellos with, nil to accept
	hellos   chan remotedesktop.Hello
	sessions chan *yamux.Session
}

func newFakeGateway(t *testing.T, cert *testCert) *fakeGateway {
	t.Helper()

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert.tls},
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatal(err)
	}

	g := &fakeGateway{
		ln:       ln,
		hellos:   make(chan remotedesktop.Hello, 100),
		sessions: make(chan *yamux.Session, 100),
	}

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}

			go g.serve(conn)
		}
	}()

	t.Cleanup(func() { ln.Close() })

	return g
}

func (g *fakeGateway) addr() string { return g.ln.Addr().String() }

func (g *fakeGateway) serve(conn net.Conn) {
	var hello remotedesktop.Hello

	if err := remotedesktop.ReadFrame(conn, &hello); err != nil {
		conn.Close()

		return
	}

	g.hellos <- hello

	if reason := g.reject.Load(); reason != nil {
		_ = remotedesktop.WriteFrame(conn, remotedesktop.Response{Status: remotedesktop.StatusError, Error: *reason})
		conn.Close()

		return
	}

	if err := remotedesktop.WriteFrame(conn, remotedesktop.Response{Status: remotedesktop.StatusOK}); err != nil {
		conn.Close()

		return
	}

	session, err := yamux.Server(conn, remotedesktop.NewYamuxConfig(nil))
	if err != nil {
		conn.Close()

		return
	}

	g.sessions <- session
}

func (g *fakeGateway) nextSession(t *testing.T) *yamux.Session {
	t.Helper()

	select {
	case s := <-g.sessions:
		t.Cleanup(func() { s.Close() })

		return s
	case <-time.After(waitTimeout):
		t.Fatal("timed out waiting for the agent to connect")

		return nil
	}
}

// openSession opens a stream to the agent and sends a session request for target.
func openSession(t *testing.T, s *yamux.Session, target string) (net.Conn, remotedesktop.Response) {
	t.Helper()

	stream, err := s.Open()
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { stream.Close() })

	err = remotedesktop.WriteFrame(stream, remotedesktop.SessionRequest{SessionID: "0123abcd", Target: target})
	if err != nil {
		t.Fatal(err)
	}

	var resp remotedesktop.Response

	stream.SetDeadline(time.Now().Add(waitTimeout))

	if err = remotedesktop.ReadFrame(stream, &resp); err != nil {
		t.Fatal(err)
	}

	stream.SetDeadline(time.Time{})

	return stream, resp
}

func TestHelloAndStatus(t *testing.T) {
	t.Parallel()

	cert := newTestCert(t)
	gw := newFakeGateway(t, cert)
	p := newTestPlugin(t, gw.addr(), cert.certFile, closedPort(t))

	if p.status(t) != 0 {
		t.Fatal("status 1 before Start")
	}

	p.Start()

	hello := <-gw.hellos
	if hello != (remotedesktop.Hello{Host: testHost, AgentKey: testAgentKey, Version: remotedesktop.ProtocolVersion}) {
		t.Fatalf("unexpected hello %+v", hello)
	}

	s := gw.nextSession(t)

	waitFor(t, "status 1", func() bool { return p.status(t) == 1 })

	p.Stop()

	if p.status(t) != 0 {
		t.Fatal("status 1 after Stop")
	}

	waitFor(t, "gateway sees the connection closed", s.IsClosed)
}

func TestReconnect(t *testing.T) {
	t.Parallel()

	cert := newTestCert(t)
	gw := newFakeGateway(t, cert)
	p := newTestPlugin(t, gw.addr(), cert.certFile, closedPort(t))

	p.Start()

	for i := range 3 {
		s := gw.nextSession(t)

		waitFor(t, "status 1", func() bool { return p.status(t) == 1 })

		s.Close()

		waitFor(t, "status 0", func() bool { return p.status(t) == 0 })

		t.Logf("connection %d dropped", i)
	}

	gw.nextSession(t)
	waitFor(t, "status 1", func() bool { return p.status(t) == 1 })
}

func TestRejectedRetries(t *testing.T) {
	t.Parallel()

	cert := newTestCert(t)
	gw := newFakeGateway(t, cert)

	reason := "authentication failed"
	gw.reject.Store(&reason)

	p := newTestPlugin(t, gw.addr(), cert.certFile, closedPort(t))
	p.Start()

	for range 3 {
		select {
		case <-gw.hellos:
		case <-time.After(waitTimeout):
			t.Fatal("plugin does not retry after rejection")
		}

		if p.status(t) != 0 {
			t.Fatal("status 1 while rejected")
		}
	}

	gw.reject.Store(nil)
	gw.nextSession(t)
	waitFor(t, "status 1", func() bool { return p.status(t) == 1 })
}

func TestUntrustedGateway(t *testing.T) {
	t.Parallel()

	gw := newFakeGateway(t, newTestCert(t))
	p := newTestPlugin(t, gw.addr(), newTestCert(t).certFile, closedPort(t)) // another CA

	p.Start()

	select {
	case <-gw.hellos:
		t.Fatal("hello sent to a gateway with an untrusted certificate")
	case <-time.After(300 * time.Millisecond):
	}

	if p.status(t) != 0 {
		t.Fatal("status 1 with an untrusted gateway")
	}
}

func TestStopWithBlockedVNC(t *testing.T) {
	cert := newTestCert(t)
	gw := newFakeGateway(t, cert)
	release := make(chan struct{})
	defer close(release)
	vnc := newFakeVNC(t, func(net.Conn) { <-release })
	p := newTestPlugin(t, gw.addr(), cert.certFile, vnc.port())
	p.acquire() // service starts without an item
	s := gw.nextSession(t)
	p.Start()
	p.Stop() // removing the item must not close the service
	stream, resp := openSession(t, s, remotedesktop.TargetVNC)
	if resp.Status != remotedesktop.StatusOK {
		t.Fatal("service lost its connection")
	}
	defer stream.Close()
	if err := stream.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	var timeout net.Error
	if _, err := stream.Write(make([]byte, 16<<20)); !errors.As(err, &timeout) || !timeout.Timeout() {
		t.Fatalf("expected backpressure, got %v", err)
	}
	done := make(chan struct{})
	go func() {
		p.release()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(waitTimeout):
		t.Fatal("stop blocked by VNC")
	}
}

func TestSessionProxy(t *testing.T) {
	t.Parallel()

	cert := newTestCert(t)
	gw := newFakeGateway(t, cert)
	vnc := newFakeVNC(t, echo)
	p := newTestPlugin(t, gw.addr(), cert.certFile, vnc.port())

	p.Start()

	s := gw.nextSession(t)

	// several concurrent sessions over one connection
	streams := make([]net.Conn, 3)

	for i := range streams {
		var resp remotedesktop.Response

		streams[i], resp = openSession(t, s, remotedesktop.TargetVNC)
		if resp.Status != remotedesktop.StatusOK {
			t.Fatalf("session refused: %+v", resp)
		}
	}

	for i, stream := range streams {
		msg := bytes.Repeat([]byte{byte(i + 1)}, 300000)

		go stream.Write(msg) //nolint:errcheck

		got := make([]byte, len(msg))

		stream.SetReadDeadline(time.Now().Add(waitTimeout))

		if _, err := io.ReadFull(stream, got); err != nil {
			t.Fatal(err)
		}

		if !bytes.Equal(got, msg) {
			t.Fatalf("stream %d: echo mismatch", i)
		}
	}

	// the gateway closing a stream closes the VNC connection
	streams[0].Close()

	vncConn := <-vnc.conns
	vncConn.SetReadDeadline(time.Now().Add(waitTimeout))

	if _, err := vncConn.Read(make([]byte, 1)); !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
		t.Fatalf("VNC connection not closed: %v", err)
	}

	// Stop ends the remaining sessions
	p.Stop()

	streams[1].SetReadDeadline(time.Now().Add(waitTimeout))

	if _, err := streams[1].Read(make([]byte, 1)); err == nil {
		t.Fatal("stream still open after Stop")
	}
}

func TestVNCClosesSession(t *testing.T) {
	t.Parallel()

	cert := newTestCert(t)
	gw := newFakeGateway(t, cert)
	vnc := newFakeVNC(t, func(c net.Conn) { c.Write([]byte("RFB 003.008\n")) }) //nolint:errcheck
	p := newTestPlugin(t, gw.addr(), cert.certFile, vnc.port())

	p.Start()

	stream, resp := openSession(t, gw.nextSession(t), remotedesktop.TargetVNC)
	if resp.Status != remotedesktop.StatusOK {
		t.Fatalf("session refused: %+v", resp)
	}

	stream.SetReadDeadline(time.Now().Add(waitTimeout))

	data, err := io.ReadAll(stream)
	if err != nil || string(data) != "RFB 003.008\n" {
		t.Fatalf("got %q, %v; want server version and EOF", data, err)
	}
}

func TestSessionErrors(t *testing.T) {
	t.Parallel()

	cert := newTestCert(t)
	gw := newFakeGateway(t, cert)
	p := newTestPlugin(t, gw.addr(), cert.certFile, closedPort(t))

	p.Start()

	s := gw.nextSession(t)

	for target, want := range map[string]string{
		remotedesktop.TargetVNC: "cannot connect to vnc server",
		"ssh":                   `unsupported target "ssh"`,
	} {
		stream, resp := openSession(t, s, target)
		if resp.Status != remotedesktop.StatusError || !strings.Contains(strings.ToLower(resp.Error), want) {
			t.Fatalf("target %q: response %+v, want error containing %q", target, resp, want)
		}

		stream.SetReadDeadline(time.Now().Add(waitTimeout))

		if _, err := stream.Read(make([]byte, 1)); err == nil {
			t.Fatalf("target %q: stream left open", target)
		}
	}

	// a failed session does not affect the connection
	if p.status(t) != 1 || s.IsClosed() {
		t.Fatal("connection lost after a failed session")
	}
}

func TestDisabled(t *testing.T) {
	t.Parallel()

	p := newPlugin()
	p.Init(pluginName)
	p.Configure(&plugin.GlobalOptions{Timeout: 3}, []byte("Gateway=127.0.0.1:1\n"))

	p.Start()
	p.Stop()

	if p.cancel != nil || p.status(t) != 0 {
		t.Fatal("disabled plugin started")
	}
}

func TestExportParams(t *testing.T) {
	t.Parallel()

	p := newPlugin()

	if _, err := p.Export("remote.desktop.status", []string{"x"}, nil); !errors.Is(err, zbxerr.ErrorTooManyParameters) {
		t.Fatalf("error %v, want too many parameters", err)
	}
}

func TestValidate(t *testing.T) {
	t.Parallel()

	cert := newTestCert(t)
	key := "AgentKey=" + testAgentKey + "\n"

	for name, tc := range map[string]struct {
		conf string
		err  string
	}{
		"empty":            {conf: ""},
		"disabled":         {conf: "Enabled=0\nGateway=bad\n"},
		"enabled":          {conf: "Enabled=1\nGateway=gw.example.com:10060\n" + key},
		"with CA":          {conf: "Enabled=1\nGateway=gw:10060\nTLSCAFile=" + cert.certFile + "\n" + key},
		"no gateway":       {conf: "Enabled=1\n" + key, err: "Gateway must be set"},
		"no port":          {conf: "Enabled=1\nGateway=gw\n" + key, err: "expected <host>:<port>"},
		":10060":           {conf: "Enabled=1\nGateway=:10060\n" + key, err: "expected <host>:<port>"},
		"gw:":              {conf: "Enabled=1\nGateway=gw:\n" + key, err: "expected <host>:<port>"},
		"gw:0":             {conf: "Enabled=1\nGateway=gw:0\n" + key, err: "expected <host>:<port>"},
		"gw:65536":         {conf: "Enabled=1\nGateway=gw:65536\n" + key, err: "expected <host>:<port>"},
		"gw:abc":           {conf: "Enabled=1\nGateway=gw:abc\n" + key, err: "expected <host>:<port>"},
		"short key":        {conf: "Enabled=1\nGateway=gw:10060\nAgentKey=short\n", err: "at least 16"},
		"missing CA":       {conf: "Enabled=1\nGateway=gw:10060\nTLSCAFile=/nonexistent\n" + key, err: "TLSCAFile"},
		"CA without certs": {conf: "Enabled=1\nGateway=gw:10060\nTLSCAFile=" + cert.keyFile + "\n" + key, err: "no certificates"},
		"bad enabled":      {conf: "Enabled=2\n", err: "Enabled"},
		"bad port":         {conf: "TargetPort=0\n", err: "TargetPort"},
		"bad timeout":      {conf: "Timeout=31\n", err: "Timeout"},
		"unknown option":   {conf: "Foo=1\n", err: "Foo"},
	} {
		err := (&Plugin{}).Validate([]byte(tc.conf))

		switch {
		case tc.err == "" && err != nil:
			t.Errorf("%s: unexpected error %v", name, err)
		case tc.err != "" && (err == nil || !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.err))):
			t.Errorf("%s: error %v, want %q", name, err, tc.err)
		}
	}
}

func TestConfigureDefaults(t *testing.T) {
	t.Parallel()

	p := newPlugin()
	p.Init(pluginName)
	p.Configure(&plugin.GlobalOptions{Timeout: 7}, []byte("Enabled=1\nGateway=gw:10060\nAgentKey="+testAgentKey+"\n"))

	if p.options.Timeout != 7 || p.options.TargetPort != 5900 {
		t.Fatalf("unexpected options %+v", p.options)
	}

	if p.tlsConfig == nil || p.tlsConfig.ServerName != "gw" || p.tlsConfig.RootCAs != nil {
		t.Fatalf("unexpected TLS config %+v", p.tlsConfig)
	}
}

func TestBackoff(t *testing.T) {
	t.Parallel()

	delays := []time.Duration{}

	for d := minReconnectDelay; len(delays) < 9; d = nextDelay(d, maxReconnectDelay) {
		delays = append(delays, d)
	}

	want := []time.Duration{1, 2, 4, 8, 16, 32, 60, 60, 60}
	for i := range want {
		if delays[i] != want[i]*time.Second {
			t.Fatalf("delays %v", delays)
		}
	}

	for range 1000 {
		if j := jitter(time.Second); j < 500*time.Millisecond || j > time.Second {
			t.Fatalf("jitter %s out of range", j)
		}
	}
}
