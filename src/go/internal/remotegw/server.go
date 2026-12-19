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
	"context"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/yamux"
	"golang.zabbix.com/agent2/pkg/remotedesktop"
	"golang.zabbix.com/sdk/errs"
	"golang.zabbix.com/sdk/log"
)

const (
	handshakeTimeout  = 10 * time.Second
	shutdownTimeout   = 5 * time.Second
	acceptRetryDelay  = 100 * time.Millisecond
	maxHostNameLength = 128
)

// Server is the remote desktop gateway.
type Server struct {
	opts      Options
	secret    []byte
	agentKeys map[string][]byte
	tlsConfig *tls.Config

	agents  *registry
	devices *deviceKeyStore
	nonces  *nonceStore
	slots   chan struct{} // MaxSessions semaphore

	closing   chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup

	// overridable in tests
	now          func() time.Time
	pingInterval time.Duration
}

// New validates the options, loads the TLS certificate and returns a gateway ready to Run.
func New(opts Options) (*Server, error) {
	err := opts.Validate()
	if err != nil {
		return nil, err
	}

	cert, err := tls.LoadX509KeyPair(opts.TLSCertFile, opts.TLSKeyFile)
	if err != nil {
		return nil, errs.Wrap(err, "failed to load TLS certificate")
	}

	s := newServer(opts)

	s.devices, err = openDeviceKeyStore(opts.DeviceKeyFile)
	if err != nil {
		return nil, err
	}

	s.tlsConfig = &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}

	return s, nil
}

func newServer(opts Options) *Server {
	keys := make(map[string][]byte, len(opts.AgentKey))
	for _, entry := range opts.AgentKey {
		host, key, _ := strings.Cut(entry, ":")
		keys[host] = []byte(key)
	}

	return &Server{
		opts:         opts,
		secret:       []byte(opts.TokenSecret),
		agentKeys:    keys,
		agents:       newRegistry(),
		devices:      newDeviceKeyStore(""),
		nonces:       newNonceStore(),
		slots:        make(chan struct{}, opts.MaxSessions),
		closing:      make(chan struct{}),
		now:          time.Now,
		pingInterval: 30 * time.Second,
	}
}

// Run serves agents and web clients until ctx is cancelled or a listener fails.
func (s *Server) Run(ctx context.Context) error {
	agentLn, err := tls.Listen("tcp", s.opts.ListenAgents, s.tlsConfig)
	if err != nil {
		return errs.Wrap(err, "failed to listen for agents")
	}

	defer agentLn.Close() //nolint:errcheck // closed explicitly below, repeated close is harmless

	webLn, err := net.Listen("tcp", s.opts.ListenWeb)
	if err != nil {
		return errs.Wrap(err, "failed to listen for web clients")
	}

	httpSrv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: handshakeTimeout,
		ErrorLog:          log.DefaultLogger,
	}

	log.Infof("listening for agents on %s, web clients on %s", s.opts.ListenAgents, s.opts.ListenWeb)

	webErr := make(chan error, 1)
	acceptDone := make(chan struct{})

	go func() {
		defer close(acceptDone)

		s.acceptAgents(agentLn)
	}()

	go func() { webErr <- errs.Wrap(httpSrv.Serve(webLn), "web listener failed") }()

	select {
	case <-ctx.Done():
	case err = <-webErr:
	}

	agentLn.Close() //nolint:errcheck,gosec // shutting down

	// No wg.Add from the accept loop may race with wg.Wait below.
	<-acceptDone

	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()

	httpSrv.Shutdown(shutdownCtx) //nolint:errcheck,gosec,contextcheck // shutting down

	s.close()
	s.wg.Wait()

	return err
}

// close ends all web sessions and agent connections.
func (s *Server) close() {
	s.closeOnce.Do(func() { close(s.closing) })
	s.agents.closeAll()
}

func (s *Server) acceptAgents(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}

			log.Warningf("failed to accept agent connection: %s", err)
			time.Sleep(acceptRetryDelay)

			continue
		}

		s.wg.Add(1)

		go func() {
			defer s.wg.Done()

			s.serveAgent(conn)
		}()
	}
}

// serveAgent authenticates an agent connection and keeps it registered until it is closed.
func (s *Server) serveAgent(conn net.Conn) {
	addr := conn.RemoteAddr().String()

	// Until the agent is registered, closeAll does not reach it: close it here on shutdown.
	handshakeDone := make(chan struct{})

	go func() {
		select {
		case <-s.closing:
			conn.Close() //nolint:errcheck,gosec // shutting down
		case <-handshakeDone:
		}
	}()

	hello, err := s.agentHandshake(conn)
	close(handshakeDone)
	if errors.Is(err, errEnrolled) {
		// Enrollment finished: the device reconnects with its new key.
		conn.Close() //nolint:errcheck,gosec // done

		return
	}

	if err != nil {
		log.Warningf("rejected agent connection from %s: %s", addr, err)
		conn.Close() //nolint:errcheck,gosec // rejected

		return
	}

	session, err := yamux.Server(conn, remotedesktop.NewYamuxConfig(&yamuxLog{host: hello.Host}))
	if err != nil {
		log.Errf("cannot start yamux for agent %q from %s: %s", hello.Host, addr, err)
		conn.Close() //nolint:errcheck,gosec // failed

		return
	}

	a := &agentConn{
		host:        hello.Host,
		version:     hello.Version,
		kind:        clientKind(hello),
		addr:        addr,
		connectedAt: s.now(),
		session:     session,
	}

	if old := s.agents.register(a); old != nil {
		log.Warningf("agent %q from %s replaces connection from %s", a.host, addr, old.addr)
		old.session.Close() //nolint:errcheck,gosec // replaced
	}

	log.Infof("agent %q connected from %s", a.host, addr)

	select {
	case <-s.closing:
		// Run may have closed the registry before this agent registered.
		session.Close() //nolint:errcheck,gosec // shutting down
	default:
	}

	// The agent must not open streams; reset any it does. Returns when the session is closed.
	for {
		stream, err := session.AcceptStream()
		if err != nil {
			break
		}

		log.Warningf("agent %q opened an unexpected stream, closing it", a.host)
		stream.Close() //nolint:errcheck,gosec // unexpected stream
	}

	s.agents.unregister(a)
	session.Close() //nolint:errcheck,gosec // already closed or closing

	log.Infof("agent %q from %s disconnected", a.host, addr)
}

func (s *Server) agentHandshake(conn net.Conn) (*remotedesktop.Hello, error) {
	err := conn.SetDeadline(s.now().Add(handshakeTimeout))
	if err != nil {
		return nil, errs.Wrap(err, "failed to set deadline")
	}

	var hello remotedesktop.Hello

	err = remotedesktop.ReadFrame(conn, &hello)
	if err != nil {
		return nil, errs.Wrap(err, "failed to read hello")
	}

	var reject string

	switch {
	case hello.Type != "" && hello.Type != remotedesktop.ClientAgent && hello.Type != remotedesktop.ClientAndroid:
		reject = "unsupported client type"
	case hello.EnrollToken != "":
		return nil, s.enroll(conn, &hello)
	case !s.authenticated(&hello):
		reject = "authentication failed"
	case hello.Version != remotedesktop.ProtocolVersion:
		reject = "unsupported protocol version"
	case hello.Host == "" || len(hello.Host) > maxHostNameLength || strings.ContainsAny(hello.Host, "\r\n"):
		reject = "invalid host name"
	}

	if reject != "" {
		// Best effort: the agent learns why it was rejected.
		_ = remotedesktop.WriteFrame(conn, remotedesktop.Response{Status: remotedesktop.StatusError, Error: reject})

		return nil, errs.Errorf("host %q, version %d: %s", hello.Host, hello.Version, reject)
	}

	err = remotedesktop.WriteFrame(conn, remotedesktop.Response{Status: remotedesktop.StatusOK})
	if err != nil {
		return nil, err
	}

	err = conn.SetDeadline(time.Time{})
	if err != nil {
		return nil, errs.Wrap(err, "failed to clear deadline")
	}

	return &hello, nil
}

// authenticated checks the key of the host: a static AgentKey for agents, an enrolled device key
// for mobile devices. The two never mix.
func (s *Server) authenticated(hello *remotedesktop.Hello) bool {
	if hello.Type == remotedesktop.ClientAndroid {
		return s.devices.check(hello.Host, hello.AgentKey)
	}

	return len(s.agentKeys[hello.Host]) != 0 &&
		subtle.ConstantTimeCompare([]byte(hello.AgentKey), s.agentKeys[hello.Host]) == 1
}

func clientKind(hello *remotedesktop.Hello) string {
	if hello.Type == "" {
		return remotedesktop.ClientAgent
	}

	return hello.Type
}

// enroll handles a Hello with EnrollToken: it verifies the one-time token, issues the device key
// and answers with it. It returns errEnrolled after a successful enrollment, another error otherwise.
func (s *Server) enroll(conn net.Conn, hello *remotedesktop.Hello) error {
	reject := func(reason string) error {
		_ = remotedesktop.WriteFrame(conn, remotedesktop.Response{Status: remotedesktop.StatusError, Error: reason})

		return errs.Errorf("enrollment rejected: %s", reason)
	}

	now := s.now()

	switch {
	case hello.Type != remotedesktop.ClientAndroid:
		return reject("enrollment is for mobile devices only")
	case !s.devices.enabled():
		return reject("enrollment is disabled")
	case hello.Version != remotedesktop.ProtocolVersion:
		return reject("unsupported protocol version")
	}

	p, err := remotedesktop.VerifyEnroll(hello.EnrollToken, s.secret, now)
	if err != nil {
		return reject("invalid enrollment token")
	}

	if len(p.Host) > maxHostNameLength || strings.ContainsAny(p.Host, "\r\n") || len(s.agentKeys[p.Host]) != 0 {
		return reject("invalid host name")
	}

	// The token is spent in the same persisted write that stores the key, so a restart of the
	// gateway cannot make an already used token valid again.
	key, err := s.devices.issue(p.Host, p.Nonce, p.Exp, p.Replace, now)
	if errors.Is(err, errTokenUsed) {
		return reject("token already used")
	}

	if errors.Is(err, errAlreadyEnrolled) {
		return reject("device already enrolled: create a replacement code in the portal")
	}

	if err != nil {
		log.Errf("cannot issue device key for host %q: %s", p.Host, err)

		return reject("internal error")
	}

	err = remotedesktop.WriteFrame(conn, remotedesktop.Response{Status: remotedesktop.StatusOK, DeviceKey: key})
	if err != nil {
		return err
	}

	if p.Replace {
		// The replaced device loses its key: drop its connection and the sessions on it now.
		if old := s.agents.get(p.Host); old != nil && old.kind == remotedesktop.ClientAndroid {
			old.session.Close() //nolint:errcheck,gosec // the device is being replaced
		}

		log.Warningf("device %q replaced by user %q: the previous device key is revoked", p.Host, p.Username)
	} else {
		log.Infof("device %q enrolled by user %q", p.Host, p.Username)
	}

	return errEnrolled
}

var errEnrolled = errors.New("enrolled")

// yamuxLog sends yamux internal messages to the debug log.
type yamuxLog struct {
	host string
}

func (l *yamuxLog) Write(p []byte) (int, error) {
	log.Debugf("yamux, agent %q: %s", l.host, strings.TrimSpace(string(p)))

	return len(p), nil
}
