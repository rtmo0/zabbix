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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"golang.zabbix.com/sdk/log"
	"golang.zabbix.com/sdk/plugin"
)

const (
	testAgentKey = "agent-key-0123456789"
	testHost     = "host1"
	waitTimeout  = 10 * time.Second
)

func TestMain(m *testing.M) {
	err := log.Open(log.Console, log.Warning, "", 0)
	if err != nil {
		panic(err)
	}

	os.Exit(m.Run())
}

// testCert is a self-signed certificate for 127.0.0.1 and localhost.
type testCert struct {
	certFile string
	keyFile  string
	tls      tls.Certificate
}

func newTestCert(t *testing.T) *testCert {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test gateway"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
		DNSNames:              []string{"localhost"},
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}

	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	c := &testCert{certFile: filepath.Join(dir, "gw.crt"), keyFile: filepath.Join(dir, "gw.key")}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err = os.WriteFile(c.certFile, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	if err = os.WriteFile(c.keyFile, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	c.tls, err = tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}

	return c
}

// newTestPlugin returns a configured plugin with short reconnect delays. Stop is called on cleanup.
func newTestPlugin(t *testing.T, gateway, caFile string, targetPort int) *Plugin {
	t.Helper()

	p := newPlugin()
	p.Init(pluginName)
	p.hostname = func() string { return testHost }
	p.minDelay = 20 * time.Millisecond
	p.maxDelay = 200 * time.Millisecond

	opts := []byte("Enabled=1\nGateway=" + gateway + "\nAgentKey=" + testAgentKey +
		"\nTLSCAFile=" + caFile + "\nTargetPort=" + strconv.Itoa(targetPort) + "\n")

	if err := p.Validate(opts); err != nil {
		t.Fatal(err)
	}

	p.Configure(&plugin.GlobalOptions{Timeout: 3}, opts)

	if p.tlsConfig == nil {
		t.Fatal("plugin is not configured")
	}

	t.Cleanup(p.Stop)

	return p
}

func (p *Plugin) status(t *testing.T) int {
	t.Helper()

	v, err := p.Export("remote.desktop.status", nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	n, ok := v.(int)
	if !ok {
		t.Fatalf("status is %T, want int", v)
	}

	return n
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()

	deadline := time.Now().Add(waitTimeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}

		time.Sleep(10 * time.Millisecond)
	}
}

// fakeVNC is a local TCP server standing in for the VNC server.
type fakeVNC struct {
	ln    net.Listener
	conns chan net.Conn
}

// newFakeVNC listens on 127.0.0.1 and runs serve for every connection.
func newFakeVNC(t *testing.T, serve func(net.Conn)) *fakeVNC {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	v := &fakeVNC{ln: ln, conns: make(chan net.Conn, 10)}

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}

			v.conns <- c

			go func() {
				defer c.Close()

				serve(c)
			}()
		}
	}()

	t.Cleanup(func() { ln.Close() })

	return v
}

func (v *fakeVNC) port() int {
	return v.ln.Addr().(*net.TCPAddr).Port //nolint:forcetypeassert // TCP listener
}

func echo(c net.Conn) { io.Copy(c, c) } //nolint:errcheck

// closedPort returns a 127.0.0.1 port nothing listens on.
func closedPort(t *testing.T) int {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	port := ln.Addr().(*net.TCPAddr).Port //nolint:forcetypeassert // TCP listener
	ln.Close()

	return port
}
