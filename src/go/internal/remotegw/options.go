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

// Package remotegw implements zabbix_remote_gateway: it accepts Zabbix agent 2 RemoteDesktop
// connections and bridges browser (noVNC) WebSocket sessions to them.
package remotegw

import (
	"strings"

	"golang.zabbix.com/agent2/pkg/remotedesktop"
	"golang.zabbix.com/sdk/errs"
)

const minTokenSecretLen = 32

// Options is the zabbix_remote_gateway configuration file.
type Options struct {
	ListenAgents   string   `conf:"optional,default=:10060"`
	TLSCertFile    string   `conf:"nonempty"`
	TLSKeyFile     string   `conf:"nonempty"`
	AgentKey       []string `conf:"optional"`
	DeviceKeyFile  string   `conf:"optional"`
	ListenWeb      string   `conf:"optional,default=127.0.0.1:10061"`
	TokenSecret    string   `conf:"nonempty"`
	MaxSessions    int      `conf:"optional,range=1:1000,default=10"`
	SessionTimeout int      `conf:"optional,range=0:86400,default=3600"`
	IdleTimeout    int      `conf:"optional,range=0:86400,default=600"`
	LogType        string   `conf:"optional,default=file"`
	LogFile        string   `conf:"optional,default=/tmp/zabbix_remote_gateway.log"`
	LogFileSize    int      `conf:"optional,range=0:1024,default=1"`
	DebugLevel     int      `conf:"optional,range=0:5,default=3"`
}

// Validate checks the values the configuration parser cannot.
func (o *Options) Validate() error {
	switch {
	case o.ListenAgents == "":
		return errs.New("ListenAgents must not be empty")
	case o.ListenWeb == "":
		return errs.New("ListenWeb must not be empty")
	case o.TLSCertFile == "" || o.TLSKeyFile == "":
		return errs.New("TLSCertFile and TLSKeyFile are mandatory")
	case len(o.AgentKey) == 0 && o.DeviceKeyFile == "":
		return errs.New("at least one AgentKey or DeviceKeyFile is required")
	case len(o.TokenSecret) < minTokenSecretLen:
		return errs.Errorf("TokenSecret must be at least %d characters long", minTokenSecretLen)
	}

	hosts := make(map[string]bool)
	keys := make(map[string]bool)
	for _, entry := range o.AgentKey {
		host, key, ok := strings.Cut(entry, ":")
		if !ok || host == "" || len(host) > maxHostNameLength || strings.TrimSpace(host) != host ||
			len(key) < remotedesktop.MinAgentKeyLength || strings.TrimSpace(key) != key || key == o.TokenSecret {
			return errs.New("invalid AgentKey, expected host:unique-key")
		}
		if hosts[host] || keys[key] {
			return errs.New("duplicate host or secret in AgentKey")
		}
		hosts[host], keys[key] = true, true
	}

	switch o.LogType {
	case "file", "console", "system":
	default:
		return errs.Errorf("invalid LogType %q", o.LogType)
	}

	return nil
}
