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

// Package remotedesktop implements the RemoteDesktop plugin: it keeps an outgoing TLS connection
// to zabbix_remote_gateway and forwards the remote desktop sessions the gateway opens over it to
// the local VNC server. The wire protocol is in golang.zabbix.com/agent2/pkg/remotedesktop.
package remotedesktop

import (
	"context"
	"crypto/tls"
	"math/rand/v2"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.zabbix.com/agent2/internal/agent"
	"golang.zabbix.com/sdk/errs"
	"golang.zabbix.com/sdk/plugin"
	"golang.zabbix.com/sdk/zbxerr"
)

const (
	pluginName = "RemoteDesktop"
	targetHost = "127.0.0.1"

	minReconnectDelay = time.Second
	maxReconnectDelay = time.Minute
)

var impl = newPlugin()

// Plugin is the RemoteDesktop plugin.
type Plugin struct {
	plugin.Base

	options   Options
	tlsConfig *tls.Config // nil if the plugin is disabled or misconfigured

	connected atomic.Bool

	mu      sync.Mutex // guards the fields below and options, tlsConfig while held
	holders int        // the scheduler (Start) and StartService
	cancel  context.CancelFunc
	done    chan struct{}

	// overridable in tests
	hostname func() string
	minDelay time.Duration
	maxDelay time.Duration
}

func newPlugin() *Plugin {
	return &Plugin{
		hostname: agentHostname,
		minDelay: minReconnectDelay,
		maxDelay: maxReconnectDelay,
	}
}

func init() {
	err := plugin.RegisterMetrics(
		impl, pluginName,
		"remote.desktop.status", "Returns 1 if the agent is connected to the remote desktop gateway, 0 otherwise.",
	)
	if err != nil {
		panic(errs.Wrap(err, "failed to register metrics"))
	}
}

// Export returns the gateway connection status.
func (p *Plugin) Export(_ string, params []string, _ plugin.ContextProvider) (any, error) {
	if len(params) > 0 {
		return nil, zbxerr.ErrorTooManyParameters
	}

	if p.connected.Load() {
		return 1, nil
	}

	return 0, nil
}

// StartService configures the plugin from the agent options and keeps the gateway connection up
// until StopService, whether or not remote.desktop.status is monitored: the scheduler starts a
// Runner only while it has items.
func StartService(options *agent.AgentOptions) {
	impl.Configure(agent.GlobalOptions(options), options.Plugins[pluginName])
	impl.acquire()
}

// StopService releases the connection held by StartService and waits for it to close unless the
// scheduler still holds it.
func StopService() {
	impl.release()
}

// Start is called by the scheduler while the plugin has items.
func (p *Plugin) Start() {
	p.acquire()
}

// Stop is called by the scheduler when the plugin has no items left.
func (p *Plugin) Stop() {
	p.release()
}

// acquire connects to the gateway in the background if the plugin is enabled and nobody holds the
// connection yet.
func (p *Plugin) acquire() {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.holders++
	if p.holders > 1 {
		return
	}

	if p.options.Enabled == 0 {
		p.Debugf("plugin is disabled")

		return
	}

	if p.tlsConfig == nil {
		// Configure has already logged the reason.
		return
	}

	host := p.hostname()

	ctx, cancel := context.WithCancel(context.Background())
	p.cancel = cancel
	p.done = make(chan struct{})

	go func() {
		defer close(p.done)

		p.run(ctx, host)
	}()
}

// release closes the gateway connection and all sessions and waits for them to end when the last
// holder releases it.
func (p *Plugin) release() {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.holders == 0 {
		return
	}

	p.holders--
	if p.holders > 0 || p.cancel == nil {
		return
	}

	p.cancel()
	<-p.done

	p.cancel = nil
	p.done = nil
}

// run keeps the gateway connection up, reconnecting with exponential backoff, until ctx is done.
func (p *Plugin) run(ctx context.Context, host string) {
	delay := p.minDelay

	for {
		uptime, err := p.serve(ctx, host)
		if ctx.Err() != nil {
			return
		}

		// A connection that stayed up resets the backoff; one dropped right after the handshake
		// (e.g. another agent with the same host name) does not.
		if uptime >= p.maxDelay {
			delay = p.minDelay
		}

		wait := jitter(delay)

		p.Warningf("gateway %s: %s, reconnecting in %s", p.options.Gateway, err, wait.Round(time.Millisecond))

		t := time.NewTimer(wait)

		select {
		case <-ctx.Done():
			t.Stop()

			return
		case <-t.C:
		}

		delay = nextDelay(delay, p.maxDelay)
	}
}

// nextDelay doubles the reconnect delay up to maxDelay.
func nextDelay(delay, maxDelay time.Duration) time.Duration {
	return min(2*delay, maxDelay)
}

// jitter returns a random duration in [delay/2, delay], so agents do not reconnect in lockstep
// after a gateway restart.
func jitter(delay time.Duration) time.Duration {
	half := delay / 2

	return half + rand.N(delay-half+1) //nolint:gosec // not security sensitive
}

// agentHostname returns the first agent host name: the gateway identifies an agent by one name.
func agentHostname() string {
	return agent.ExtractHostnames(agent.Options.Hostname)[0]
}

// yamuxLog sends yamux internal messages to the plugin debug log.
type yamuxLog struct {
	p *Plugin
}

func (l *yamuxLog) Write(b []byte) (int, error) {
	l.p.Debugf("yamux: %s", strings.TrimSpace(string(b)))

	return len(b), nil
}
