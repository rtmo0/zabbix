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
	"context"
	"crypto/tls"
	"io"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/hashicorp/yamux"
	"golang.zabbix.com/agent2/pkg/remotedesktop"
	"golang.zabbix.com/sdk/errs"
)

// serve connects to the gateway and serves its sessions until the connection is lost or ctx is
// done. It returns how long the connection was established and why it ended.
func (p *Plugin) serve(ctx context.Context, host string) (time.Duration, error) {
	timeout := time.Duration(p.options.Timeout) * time.Second

	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	dialer := &tls.Dialer{Config: p.tlsConfig}
	conn, err := dialer.DialContext(dialCtx, "tcp", p.options.Gateway)

	cancel()

	if err != nil {
		return 0, errs.Wrap(err, "failed to connect")
	}

	// Closing the connection interrupts the handshake and ends the yamux session.
	stop := context.AfterFunc(ctx, func() { conn.Close() }) //nolint:errcheck,gosec // stopping
	defer stop()

	err = handshake(conn, host, p.options.AgentKey, timeout)
	if err != nil {
		conn.Close() //nolint:errcheck,gosec // failed

		return 0, err
	}

	session, err := yamux.Client(conn, remotedesktop.NewYamuxConfig(&yamuxLog{p: p}))
	if err != nil {
		conn.Close() //nolint:errcheck,gosec // failed

		return 0, errs.Wrap(err, "failed to start yamux")
	}

	start := time.Now()

	p.connected.Store(true)
	p.Infof("connected to gateway %s as host %q", p.options.Gateway, host)

	// Cancelling sessionCtx closes the local VNC connections too: a VNC server that stopped reading
	// would otherwise keep the copies blocked after the yamux streams are closed.
	sessionCtx, cancelSessions := context.WithCancel(ctx)
	defer cancelSessions()

	var sessions sync.WaitGroup

	for {
		var stream net.Conn

		stream, err = session.AcceptStream()
		if err != nil {
			break
		}

		sessions.Go(func() { p.handleStream(sessionCtx, stream, timeout) })
	}

	p.connected.Store(false)

	cancelSessions()
	session.Close() //nolint:errcheck,gosec // already closed or closing
	sessions.Wait()

	return time.Since(start), errs.Wrap(err, "connection lost")
}

// handshake sends Hello and checks the gateway Response.
func handshake(conn net.Conn, host, agentKey string, timeout time.Duration) error {
	err := conn.SetDeadline(time.Now().Add(timeout))
	if err != nil {
		return errs.Wrap(err, "failed to set deadline")
	}

	err = remotedesktop.WriteFrame(conn, remotedesktop.Hello{
		Host:     host,
		AgentKey: agentKey,
		Version:  remotedesktop.ProtocolVersion,
	})
	if err != nil {
		return errs.Wrap(err, "failed to send hello")
	}

	var resp remotedesktop.Response

	err = remotedesktop.ReadFrame(conn, &resp)
	if err != nil {
		return errs.Wrap(err, "failed to read hello response")
	}

	if resp.Status != remotedesktop.StatusOK {
		return errs.Errorf("rejected by gateway: %s", resp.Error)
	}

	err = conn.SetDeadline(time.Time{})
	if err != nil {
		return errs.Wrap(err, "failed to clear deadline")
	}

	return nil
}

// handleStream answers a gateway session request and forwards the stream to the local VNC server.
// Cancelling ctx closes the stream and the VNC connection, which ends the session.
func (p *Plugin) handleStream(ctx context.Context, stream net.Conn, timeout time.Duration) {
	defer stream.Close() //nolint:errcheck // closed by proxy as well

	stopStream := context.AfterFunc(ctx, func() { stream.Close() }) //nolint:errcheck,gosec // ending
	defer stopStream()

	err := stream.SetDeadline(time.Now().Add(timeout))
	if err != nil {
		p.Warningf("cannot set session request deadline: %s", err)

		return
	}

	var req remotedesktop.SessionRequest

	err = remotedesktop.ReadFrame(stream, &req)
	if err != nil {
		p.Warningf("cannot read session request: %s", err)

		return
	}

	target, err := p.connectTarget(ctx, &req, timeout)
	if err != nil {
		p.Warningf("session %q: %s", req.SessionID, err)

		// Best effort: the gateway learns why the session failed.
		_ = remotedesktop.WriteFrame(stream, remotedesktop.Response{Status: remotedesktop.StatusError, Error: err.Error()})

		return
	}

	defer target.Close() //nolint:errcheck // closed by proxy as well

	stopTarget := context.AfterFunc(ctx, func() { target.Close() }) //nolint:errcheck,gosec // ending
	defer stopTarget()

	err = remotedesktop.WriteFrame(stream, remotedesktop.Response{Status: remotedesktop.StatusOK})
	if err != nil {
		p.Warningf("session %q: cannot send response: %s", req.SessionID, err)

		return
	}

	err = stream.SetDeadline(time.Time{})
	if err != nil {
		p.Warningf("session %q: cannot clear deadline: %s", req.SessionID, err)

		return
	}

	p.Infof("session %q started", req.SessionID)

	start := time.Now()

	proxy(stream, target)

	p.Infof("session %q ended, duration %s", req.SessionID, time.Since(start).Round(time.Second))
}

func (p *Plugin) connectTarget(
	ctx context.Context, req *remotedesktop.SessionRequest, timeout time.Duration,
) (net.Conn, error) {
	if req.Target != remotedesktop.TargetVNC {
		return nil, errs.Errorf("unsupported target %q", req.Target)
	}

	addr := net.JoinHostPort(targetHost, strconv.Itoa(p.options.TargetPort))
	dialer := &net.Dialer{Timeout: timeout}

	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, errs.Wrap(err, "cannot connect to VNC server")
	}

	return conn, nil
}

// proxy copies bytes both ways until either side closes or fails, then closes both.
func proxy(a, b net.Conn) {
	done := make(chan struct{}, 2)

	pipe := func(dst, src net.Conn) {
		io.Copy(dst, src) //nolint:errcheck,gosec // either error ends the session
		done <- struct{}{}
	}

	go pipe(a, b)
	go pipe(b, a)

	<-done

	a.Close() //nolint:errcheck,gosec // ends the other direction
	b.Close() //nolint:errcheck,gosec // ends the other direction

	<-done
}
