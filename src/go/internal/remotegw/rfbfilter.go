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
	"bytes"
	"encoding/binary"
	"errors"
	"sync"

	"golang.zabbix.com/sdk/errs"
)

// RFB (RFC 6143) client-to-server message types.
const (
	rfbSetPixelFormat           = 0
	rfbSetEncodings             = 2
	rfbFramebufferUpdateRequest = 3
	rfbKeyEvent                 = 4
	rfbPointerEvent             = 5
	rfbClientCutText            = 6
	rfbEnableContinuousUpdates  = 150
	rfbClientFence              = 248
	rfbXvp                      = 250
	rfbSetDesktopSize           = 251
	rfbGii                      = 253
	rfbQemuClientMessage        = 255
)

// RFB security types the view filter can follow. Other types carry client data of a length
// that cannot be known from the client stream (or is encrypted), so they are rejected.
const (
	rfbSecInvalid = 0
	rfbSecNone    = 1
	rfbSecVNCAuth = 2

	rfbVNCAuthResponseLen = 16
	rfbVersionLen         = 12
)

const (
	stVersion = iota
	stSecurityType
	stSecurityType33
	stClientInit
	stMessages
)

var errRFBUnsupported = errors.New("unsupported RFB stream in view mode")

// rfbViewFilter removes input from the client-to-server RFB stream of a view-only session.
//
// It follows the handshake (protocol version, security type, VNC authentication response,
// ClientInit) and then parses client messages, dropping KeyEvent, PointerEvent, ClientCutText
// and the extension messages that also inject input or change the remote machine (xvp,
// SetDesktopSize, GII, QEMU key/audio). ClientInit is forced to shared so a viewer cannot
// disconnect other clients, and the ExtendedMouseButtons pseudo-encoding is removed from
// SetEncodings so PointerEvent keeps its fixed length. Anything it cannot parse is an error: the session must be closed
// rather than pass bytes it does not understand.
//
// Data may arrive split at any byte. filterClient and observeServer may be called from different
// goroutines.
type rfbViewFilter struct {
	mu sync.Mutex

	// serverHead holds the first bytes from the server: version (12) + RFB 3.3 security type (4).
	serverHead []byte

	state     int
	buf       []byte
	remaining int64
	dropping  bool
}

func newRFBViewFilter() *rfbViewFilter {
	return &rfbViewFilter{buf: make([]byte, 0, rfbVersionLen)}
}

// observeServer records server-to-client data; the data is not modified.
func (f *rfbViewFilter) observeServer(p []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if need := rfbVersionLen + 4 - len(f.serverHead); need > 0 {
		f.serverHead = append(f.serverHead, p[:min(need, len(p))]...)
	}
}

// filterClient returns the part of client-to-server data p that may be forwarded to the server.
func (f *rfbViewFilter) filterClient(p []byte) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	out := make([]byte, 0, len(p))

	for len(p) > 0 {
		if f.remaining > 0 {
			n := int(min(f.remaining, int64(len(p))))
			if !f.dropping {
				out = append(out, p[:n]...)
			}

			p = p[n:]
			f.remaining -= int64(n)

			continue
		}

		var err error

		switch f.state {
		case stVersion:
			p = f.collect(p, rfbVersionLen)
			if len(f.buf) == rfbVersionLen {
				err = f.handleVersion()
				out = append(out, f.buf...)
				f.buf = f.buf[:0]
			}
		case stSecurityType:
			p = f.collect(p, 1)
			out = append(out, f.buf[0])
			err = f.startSecurity(int(f.buf[0]))
			f.buf = f.buf[:0]
		case stSecurityType33:
			// In RFB 3.3 the server picks the type; the client sends nothing before receiving it.
			if len(f.serverHead) < rfbVersionLen+4 {
				return nil, errs.WrapConst(errors.New("client data before server security type"), errRFBUnsupported)
			}

			err = f.startSecurity(int(binary.BigEndian.Uint32(f.serverHead[rfbVersionLen:])))
		case stClientInit:
			p = p[1:]
			out = append(out, 1) // shared-flag: keep other clients connected
			f.state = stMessages
		case stMessages:
			p, err = f.message(p, &out)
		}

		if err != nil {
			return nil, err
		}
	}

	return out, nil
}

// collect appends to f.buf up to n bytes in total and returns the rest of p.
func (f *rfbViewFilter) collect(p []byte, n int) []byte {
	take := min(n-len(f.buf), len(p))
	f.buf = append(f.buf, p[:take]...)

	return p[take:]
}

// handleVersion checks the client version in f.buf against the version the server announced.
// The handshake that follows is decided by the server's behaviour, so the client must not pick a
// different one (3.3 vs 3.7+): otherwise the filter would follow a handshake the server is not in.
func (f *rfbViewFilter) handleVersion() error {
	if len(f.serverHead) < rfbVersionLen {
		return errs.WrapConst(errors.New("client version before server version"), errRFBUnsupported)
	}

	clientMinor, err := rfbMinorVersion(f.buf)
	if err != nil {
		return err
	}

	serverMinor, err := rfbMinorVersion(f.serverHead[:rfbVersionLen])
	if err != nil {
		return err
	}

	if (clientMinor >= 7) != (serverMinor >= 7) {
		return errs.WrapConst(errs.Errorf("client version %q does not match server version %q",
			f.buf, f.serverHead[:rfbVersionLen]), errRFBUnsupported)
	}

	if clientMinor >= 7 {
		f.state = stSecurityType
	} else {
		f.state = stSecurityType33
	}

	return nil
}

// rfbMinorVersion parses "RFB 003.xxx\n" and returns xxx.
func rfbMinorVersion(v []byte) (int, error) {
	if !bytes.HasPrefix(v, []byte("RFB 003.")) || v[rfbVersionLen-1] != '\n' {
		return 0, errs.WrapConst(errs.Errorf("bad protocol version %q", v), errRFBUnsupported)
	}

	minor := 0

	for _, c := range v[8:11] {
		if c < '0' || c > '9' {
			return 0, errs.WrapConst(errs.Errorf("bad protocol version %q", v), errRFBUnsupported)
		}

		minor = minor*10 + int(c-'0')
	}

	return minor, nil
}

func (f *rfbViewFilter) startSecurity(secType int) error {
	switch secType {
	case rfbSecNone:
	case rfbSecVNCAuth:
		f.remaining = rfbVNCAuthResponseLen
		f.dropping = false
	case rfbSecInvalid:
		return errs.WrapConst(errors.New("server refused the connection"), errRFBUnsupported)
	default:
		return errs.WrapConst(errs.Errorf("security type %d", secType), errRFBUnsupported)
	}

	f.state = stClientInit

	return nil
}

// message collects a message header in f.buf; once the message length is known it forwards or
// drops the header and arranges the rest of the message to be forwarded or dropped. A header that
// is complete is handled at once, even when p ends with it, so a message without a body (e.g. an
// empty Fence) is not held back until the client sends something else.
func (f *rfbViewFilter) message(p []byte, out *[]byte) ([]byte, error) {
	for {
		need, total, drop, err := rfbMessageInfo(f.buf)
		if err != nil {
			return nil, err
		}

		if need > 0 {
			if len(p) == 0 {
				return p, nil
			}

			p = f.collect(p, len(f.buf)+need)

			continue
		}

		f.remaining = total - int64(len(f.buf))
		f.dropping = drop

		if !drop {
			if f.buf[0] == rfbSetEncodings {
				f.buf = stripEncodings(f.buf)
			}

			*out = append(*out, f.buf...)
		}

		f.buf = f.buf[:0]

		return p, nil
	}
}

// rfbEncExtendedMouseButtons is the pseudo-encoding that makes PointerEvent 7 bytes long when the
// button mask has the marker bit set. Whether the server confirmed it can only be seen by decoding
// every FramebufferUpdate, so in view mode the client must not offer it.
const rfbEncExtendedMouseButtons = -316

// stripEncodings removes the encodings the view filter cannot follow from a complete SetEncodings
// message and returns the message with the count adjusted.
func stripEncodings(m []byte) []byte {
	out := m[:4]

	for i := 4; i+4 <= len(m); i += 4 {
		if int32(binary.BigEndian.Uint32(m[i:])) == rfbEncExtendedMouseButtons { //nolint:gosec // RFB S32
			continue
		}

		out = append(out, m[i:i+4]...)
	}

	binary.BigEndian.PutUint16(out[2:4], uint16((len(out)-4)/4)) //nolint:gosec // not above the original

	return out
}

// rfbMessageInfo inspects the collected beginning of a client message. If more header bytes are
// needed to know the message length it returns need > 0. Otherwise it returns the total message
// length and whether the message must be dropped in view mode.
func rfbMessageInfo(h []byte) (need int, total int64, drop bool, err error) {
	if len(h) == 0 {
		return 1, 0, false, nil
	}

	atLeast := func(n int) int { return max(n-len(h), 0) }

	switch h[0] {
	case rfbSetPixelFormat:
		return 0, 20, false, nil
	case rfbSetEncodings:
		if n := atLeast(4); n > 0 {
			return n, 0, false, nil
		}

		// The whole message (at most 256 KiB) is collected so that stripEncodings can rewrite it.
		total := 4 + 4*int(binary.BigEndian.Uint16(h[2:4]))
		if n := atLeast(total); n > 0 {
			return n, 0, false, nil
		}

		return 0, int64(total), false, nil
	case rfbFramebufferUpdateRequest, rfbEnableContinuousUpdates:
		return 0, 10, false, nil
	case rfbKeyEvent:
		return 0, 8, true, nil
	case rfbPointerEvent:
		return 0, 6, true, nil
	case rfbClientCutText:
		if n := atLeast(8); n > 0 {
			return n, 0, false, nil
		}

		// Negative length means the extended clipboard format with abs(length) bytes.
		l := int64(int32(binary.BigEndian.Uint32(h[4:8]))) //nolint:gosec // RFB defines it as S32
		if l < 0 {
			l = -l
		}

		return 0, 8 + l, true, nil
	case rfbClientFence:
		if n := atLeast(9); n > 0 {
			return n, 0, false, nil
		}

		return 0, 9 + int64(h[8]), false, nil
	case rfbXvp:
		return 0, 4, true, nil
	case rfbSetDesktopSize:
		if n := atLeast(8); n > 0 {
			return n, 0, false, nil
		}

		return 0, 8 + 16*int64(h[6]), true, nil
	case rfbGii:
		if n := atLeast(4); n > 0 {
			return n, 0, false, nil
		}

		var l uint16
		if h[1]&0x80 != 0 {
			l = binary.BigEndian.Uint16(h[2:4])
		} else {
			l = binary.LittleEndian.Uint16(h[2:4])
		}

		return 0, 4 + int64(l), true, nil
	case rfbQemuClientMessage:
		return qemuMessageInfo(h, atLeast)
	default:
		return 0, 0, false, errs.WrapConst(errs.Errorf("client message type %d", h[0]), errRFBUnsupported)
	}
}

func qemuMessageInfo(h []byte, atLeast func(int) int) (int, int64, bool, error) {
	if n := atLeast(2); n > 0 {
		return n, 0, false, nil
	}

	switch h[1] {
	case 0: // extended key event
		return 0, 12, true, nil
	case 1: // audio
		if n := atLeast(4); n > 0 {
			return n, 0, false, nil
		}

		switch binary.BigEndian.Uint16(h[2:4]) {
		case 0, 1: // enable, disable
			return 0, 4, true, nil
		case 2: // set format
			return 0, 10, true, nil
		}
	}

	return 0, 0, false, errs.WrapConst(errs.Errorf("QEMU client message %v", h), errRFBUnsupported)
}
