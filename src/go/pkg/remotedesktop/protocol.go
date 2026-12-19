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

// Agent <-> gateway protocol.
//
//  1. The agent opens a TLS connection to the gateway (ListenAgents, default port 10060).
//  2. The agent writes a Hello frame, the gateway answers with a Response frame. On "error" the
//     gateway closes the connection.
//  3. Both sides start yamux over the same TLS connection: the agent is the yamux client, the
//     gateway is the yamux server. Keepalive is done by yamux (see NewYamuxConfig).
//  4. For each remote desktop session the gateway opens a yamux stream and writes a
//     SessionRequest frame. The agent connects to the target (TargetVNC: 127.0.0.1:5900) and
//     answers with a Response frame. After "ok" the stream carries raw RFB bytes both ways
//     until either side closes it.
//
// Mobile devices (Hello.Type "android") use the same protocol. A device is enrolled once with a
// Hello that carries EnrollToken instead of AgentKey: the gateway answers with the device key in
// Response.DeviceKey and closes the connection. Later connections authenticate with that key.
// SessionRequest.Mode carries the session mode confirmed by the gateway (the operator token is
// verified by the gateway only); the device must enforce it too.
//
// The agent never opens streams; the gateway resets any stream the agent opens.
//
// Frame: 4-byte big-endian unsigned payload length followed by a JSON payload of that length,
// at most MaxFrameSize bytes.

import (
	"encoding/binary"
	"encoding/json"
	"io"
	"time"

	"github.com/hashicorp/yamux"
	"golang.zabbix.com/sdk/errs"
)

const (
	// ProtocolVersion is the version sent in Hello.
	ProtocolVersion = 1
	// MaxFrameSize is the maximum JSON payload size of a frame.
	MaxFrameSize = 64 * 1024
	// TargetVNC is the session target for the local VNC server.
	TargetVNC = "vnc"
	// MinAgentKeyLength is the minimum length of the shared agent key.
	MinAgentKeyLength = 16

	// ClientAgent and ClientAndroid are values of Hello.Type; empty means ClientAgent.
	ClientAgent   = "agent"
	ClientAndroid = "android"

	// StatusOK and StatusError are values of Response.Status.
	StatusOK    = "ok"
	StatusError = "error"

	// KeepAliveInterval is the yamux keepalive ping interval used by both sides.
	KeepAliveInterval = 30 * time.Second
	// ConnectionWriteTimeout is the yamux write timeout, also bounds keepalive replies.
	ConnectionWriteTimeout = 10 * time.Second
	// StreamOpenTimeout is how long an opened stream waits for the peer's acknowledgement.
	StreamOpenTimeout = 10 * time.Second
)

// Hello is the first frame sent by the agent.
type Hello struct {
	Host     string `json:"host"`
	AgentKey string `json:"agent_key"`
	Version  int    `json:"version"`
	// Type is the client type, ClientAgent if empty.
	Type string `json:"type,omitempty"`
	// EnrollToken is set instead of AgentKey to enroll a new mobile device.
	EnrollToken string `json:"enroll_token,omitempty"`
}

// SessionRequest is the first frame the gateway writes to a new stream.
type SessionRequest struct {
	SessionID string `json:"session_id"`
	Target    string `json:"target"`
	// Mode is the session mode (ModeView or ModeControl) confirmed by the gateway.
	Mode string `json:"mode,omitempty"`
}

// Response answers Hello (gateway -> agent) and SessionRequest (agent -> gateway).
type Response struct {
	Status string `json:"status"`
	Error  string `json:"error,omitempty"`
	// DeviceKey is the key issued to a mobile device on enrollment.
	DeviceKey string `json:"device_key,omitempty"`
}

// WriteFrame marshals v to JSON and writes it as one frame.
func WriteFrame(w io.Writer, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return errs.Wrap(err, "failed to marshal frame")
	}

	if len(data) > MaxFrameSize {
		return errs.Errorf("frame size %d exceeds limit %d", len(data), MaxFrameSize)
	}

	buf := make([]byte, 4+len(data))
	binary.BigEndian.PutUint32(buf, uint32(len(data))) //nolint:gosec // bounded by MaxFrameSize
	copy(buf[4:], data)

	_, err = w.Write(buf)
	if err != nil {
		return errs.Wrap(err, "failed to write frame")
	}

	return nil
}

// ReadFrame reads one frame and unmarshals its JSON payload into v. It does not read past the
// frame, so the reader can be handed over to yamux or RFB afterwards.
func ReadFrame(r io.Reader, v any) error {
	var hdr [4]byte

	_, err := io.ReadFull(r, hdr[:])
	if err != nil {
		return errs.Wrap(err, "failed to read frame header")
	}

	size := binary.BigEndian.Uint32(hdr[:])
	if size > MaxFrameSize {
		return errs.Errorf("frame size %d exceeds limit %d", size, MaxFrameSize)
	}

	data := make([]byte, size)

	_, err = io.ReadFull(r, data)
	if err != nil {
		return errs.Wrap(err, "failed to read frame payload")
	}

	err = json.Unmarshal(data, v)
	if err != nil {
		return errs.Wrap(err, "failed to unmarshal frame")
	}

	return nil
}

// NewYamuxConfig returns the yamux configuration both sides must use. yamux log output goes to
// logOutput (io.Discard if nil).
func NewYamuxConfig(logOutput io.Writer) *yamux.Config {
	if logOutput == nil {
		logOutput = io.Discard
	}

	cfg := yamux.DefaultConfig()
	cfg.EnableKeepAlive = true
	cfg.KeepAliveInterval = KeepAliveInterval
	cfg.ConnectionWriteTimeout = ConnectionWriteTimeout
	cfg.StreamOpenTimeout = StreamOpenTimeout
	cfg.LogOutput = logOutput

	return cfg
}
