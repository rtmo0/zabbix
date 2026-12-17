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
	"crypto/tls"
	"crypto/x509"
	"net"
	"os"
	"strconv"

	"golang.zabbix.com/agent2/pkg/remotedesktop"
	"golang.zabbix.com/sdk/conf"
	"golang.zabbix.com/sdk/errs"
	"golang.zabbix.com/sdk/plugin"
)

// Options are the Plugins.RemoteDesktop.* configuration parameters.
type Options struct {
	Enabled    int    `conf:"optional,range=0:1,default=0"`
	Gateway    string `conf:"optional"`
	AgentKey   string `conf:"optional"`
	TLSCAFile  string `conf:"optional"`
	TargetPort int    `conf:"optional,range=1:65535,default=5900"`
	Timeout    int    `conf:"optional,range=1:30"`
}

// Configure applies the plugin options. Timeout defaults to the global agent Timeout.
// The options of a held connection are not changed: StartService and the scheduler pass the same
// agent options.
func (p *Plugin) Configure(global *plugin.GlobalOptions, options any) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.holders > 0 {
		return
	}

	p.options = Options{}
	p.tlsConfig = nil

	err := conf.UnmarshalStrict(options, &p.options)
	if err != nil {
		p.Errf("cannot unmarshal configuration options: %s", err)

		return
	}

	if p.options.Timeout == 0 {
		p.options.Timeout = global.Timeout
	}

	if p.options.Enabled == 0 {
		return
	}

	p.tlsConfig, err = newTLSConfig(&p.options)
	if err != nil {
		p.Errf("cannot configure TLS, remote desktop is disabled: %s", err)
	}
}

// Validate checks the plugin options. Gateway and AgentKey are checked only if the plugin is enabled.
func (*Plugin) Validate(options any) error {
	var o Options

	err := conf.UnmarshalStrict(options, &o)
	if err != nil {
		return errs.Wrap(err, "plugin config validation failed")
	}

	if o.Enabled == 0 {
		return nil
	}

	_, err = newTLSConfig(&o)

	return err
}

// newTLSConfig validates the enabled plugin options and returns the TLS configuration for the
// gateway connection. Without TLSCAFile the system certificate pool is used.
func newTLSConfig(o *Options) (*tls.Config, error) {
	if o.Gateway == "" {
		return nil, errs.New("Plugins.RemoteDesktop.Gateway must be set")
	}

	host, port, err := net.SplitHostPort(o.Gateway)
	if err != nil || host == "" || !validPort(port) {
		return nil, errs.Errorf("invalid Plugins.RemoteDesktop.Gateway %q, expected <host>:<port>", o.Gateway)
	}

	if len(o.AgentKey) < remotedesktop.MinAgentKeyLength {
		return nil, errs.Errorf(
			"Plugins.RemoteDesktop.AgentKey must be at least %d characters long", remotedesktop.MinAgentKeyLength,
		)
	}

	cfg := &tls.Config{
		ServerName: host,
		MinVersion: tls.VersionTLS12,
	}

	if o.TLSCAFile == "" {
		return cfg, nil
	}

	pem, err := os.ReadFile(o.TLSCAFile)
	if err != nil {
		return nil, errs.Wrap(err, "failed to read Plugins.RemoteDesktop.TLSCAFile")
	}

	cfg.RootCAs = x509.NewCertPool()
	if !cfg.RootCAs.AppendCertsFromPEM(pem) {
		return nil, errs.Errorf("no certificates found in Plugins.RemoteDesktop.TLSCAFile %q", o.TLSCAFile)
	}

	return cfg, nil
}

// validPort reports whether port is a decimal TCP port number in 1..65535.
func validPort(port string) bool {
	n, err := strconv.ParseUint(port, 10, 16)

	return err == nil && n > 0
}
