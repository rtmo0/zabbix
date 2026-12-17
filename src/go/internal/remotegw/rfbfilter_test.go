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
	"errors"
	"testing"

	"github.com/google/go-cmp/cmp"
)

func cat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

var (
	rfbV38      = []byte("RFB 003.008\n")
	rfbV33      = []byte("RFB 003.003\n")
	msgPixelFmt = cat([]byte{0, 0, 0, 0}, bytes.Repeat([]byte{7}, 16))
	msgEncs     = []byte{2, 0, 0, 2, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0x21}
	msgFBUR     = []byte{3, 1, 0, 0, 0, 0, 0x04, 0x00, 0x03, 0x00}
	msgKey      = []byte{4, 1, 0, 0, 0, 0, 0xff, 0x0d}
	msgPointer  = []byte{5, 1, 0, 10, 0, 20}
	msgCut      = []byte{6, 0, 0, 0, 0, 0, 0, 3, 'a', 'b', 'c'}
	msgCutExt   = []byte{6, 0, 0, 0, 0xff, 0xff, 0xff, 0xfc, 1, 2, 3, 4} // length -4
	msgFence    = []byte{248, 0, 0, 0, 0, 0, 0, 3, 2, 'x', 'y'}
	msgContUpd  = []byte{150, 1, 0, 0, 0, 0, 0x04, 0x00, 0x03, 0x00}
	msgXvp      = []byte{250, 0, 1, 4}
	msgDesktop  = cat([]byte{251, 0, 4, 0, 3, 0, 1, 0}, make([]byte, 16))
	msgQemuKey  = []byte{255, 0, 0, 1, 0, 0, 0, 0x61, 0, 0, 0, 0x1e}
	msgQemuAud  = []byte{255, 1, 0, 2, 3, 2, 0, 0, 0xac, 0x44}
	msgGiiLE    = []byte{253, 0x00, 2, 0, 9, 9}
	msgGiiBE    = []byte{253, 0x80, 0, 2, 9, 9}

	msgPointerB8    = []byte{5, 0x80, 0, 10, 0, 20} // button 8: the marker bit of an extended event
	msgFenceEmpty   = []byte{248, 0, 0, 0, 0, 0, 0, 0, 0}
	msgEncsEmpty    = []byte{2, 0, 0, 0}
	msgEncsExtMouse = []byte{2, 0, 0, 3, 0, 0, 0, 7, 0xff, 0xff, 0xfe, 0xc4, 0xff, 0xff, 0xff, 0x21}
	msgEncsStripped = []byte{2, 0, 0, 2, 0, 0, 0, 7, 0xff, 0xff, 0xff, 0x21}
)

func TestRFBViewFilter(t *testing.T) {
	t.Parallel()

	server38 := cat([]byte("RFB 003.008\n"))
	server33None := cat([]byte("RFB 003.003\n"), []byte{0, 0, 0, 1})
	server33Auth := cat([]byte("RFB 003.003\n"), []byte{0, 0, 0, 2})
	authResp := bytes.Repeat([]byte{0xaa}, 16)

	tests := []struct {
		name    string
		server  []byte
		client  []byte
		want    []byte
		wantErr bool
	}{
		{
			name:   "+v38NoneDropsInput",
			server: server38,
			client: cat(rfbV38, []byte{1}, []byte{0}, msgPixelFmt, msgEncs, msgKey, msgFBUR, msgPointer,
				msgCut, msgCutExt, msgFence, msgContUpd, msgFBUR),
			want: cat(rfbV38, []byte{1}, []byte{1}, msgPixelFmt, msgEncs, msgFBUR, msgFence, msgContUpd, msgFBUR),
		},
		{
			name:   "+v38VNCAuthResponsePassed",
			server: server38,
			// auth response starts with byte 4/5 to make sure it is not parsed as a message
			client: cat(rfbV38, []byte{2}, []byte{4, 5, 6}, authResp[3:], []byte{1}, msgKey, msgFBUR),
			want:   cat(rfbV38, []byte{2}, []byte{4, 5, 6}, authResp[3:], []byte{1}, msgFBUR),
		},
		{
			name:   "+extensionsDropped",
			server: server38,
			client: cat(rfbV38, []byte{1, 1}, msgXvp, msgDesktop, msgQemuKey, msgQemuAud, msgGiiLE, msgGiiBE, msgFBUR),
			want:   cat(rfbV38, []byte{1, 1}, msgFBUR),
		},
		{
			// noVNC offers ExtendedMouseButtons (-316); if the server confirmed it, noVNC would send
			// 7-byte PointerEvents the filter cannot tell from 6-byte ones
			name:   "+setEncodingsStripsExtendedMouseButtons",
			server: server38,
			client: cat(rfbV38, []byte{1, 1}, msgEncsExtMouse, msgPointerB8, msgFBUR),
			want:   cat(rfbV38, []byte{1, 1}, msgEncsStripped, msgFBUR),
		},
		{
			name:   "+setEncodingsOnlyExtendedMouseButtons",
			server: server38,
			client: cat(rfbV38, []byte{1, 1}, []byte{2, 0, 0, 1, 0xff, 0xff, 0xfe, 0xc4}, msgFBUR),
			want:   cat(rfbV38, []byte{1, 1}, []byte{2, 0, 0, 0}, msgFBUR),
		},
		{
			name:   "+emptyBodies",
			server: server38,
			client: cat(rfbV38, []byte{1, 1}, msgFenceEmpty, msgEncsEmpty, msgPointer, msgFBUR),
			want:   cat(rfbV38, []byte{1, 1}, msgFenceEmpty, msgEncsEmpty, msgFBUR),
		},
		{
			name:   "+v33None",
			server: server33None,
			client: cat(rfbV33, []byte{1}, msgPointer, msgFBUR),
			want:   cat(rfbV33, []byte{1}, msgFBUR),
		},
		{
			name:   "+v33VNCAuth",
			server: server33Auth,
			client: cat(rfbV33, authResp, []byte{0}, msgKey, msgFBUR),
			want:   cat(rfbV33, authResp, []byte{1}, msgFBUR),
		},
		{
			name:    "-unknownMessageType",
			server:  server38,
			client:  cat(rfbV38, []byte{1, 1}, []byte{99, 0, 0, 0}),
			wantErr: true,
		},
		{
			name:    "-unsupportedSecurityType",
			server:  server38,
			client:  cat(rfbV38, []byte{30}, make([]byte, 300)),
			wantErr: true,
		},
		{
			name:    "-v33ServerRefused",
			server:  cat([]byte("RFB 003.003\n"), []byte{0, 0, 0, 0}),
			client:  cat(rfbV33, []byte{1}),
			wantErr: true,
		},
		{
			name:   "+appleServerVersion",
			server: []byte("RFB 003.889\n"),
			client: cat(rfbV38, []byte{1, 1}, msgKey, msgFBUR),
			want:   cat(rfbV38, []byte{1, 1}, msgFBUR),
		},
		{
			// the server runs the 3.3 handshake; following the client's 3.8 would forward
			// KeyEvents as a VNC auth response
			name:    "-clientNewerThan33Server",
			server:  server33None,
			client:  cat(rfbV38, []byte{2}, msgKey, msgKey),
			wantErr: true,
		},
		{
			name:    "-client33With38Server",
			server:  server38,
			client:  cat(rfbV33, []byte{1}),
			wantErr: true,
		},
		{
			name:    "-clientBeforeServerVersion",
			server:  nil,
			client:  rfbV38,
			wantErr: true,
		},
		{
			name:    "-badVersion",
			server:  server38,
			client:  []byte("HTTP/1.1 200\n"),
			wantErr: true,
		},
	}

	for _, tt := range tests {
		for _, chunk := range []int{0, 1, 3, 7} {
			t.Run(tt.name, func(t *testing.T) {
				t.Parallel()

				f := newRFBViewFilter()

				// server data arrives in pieces too
				for i := 0; i < len(tt.server); i += 5 {
					f.observeServer(tt.server[i:min(i+5, len(tt.server))])
				}

				got, err := feed(f, tt.client, chunk)
				if tt.wantErr {
					if !errors.Is(err, errRFBUnsupported) {
						t.Fatalf("chunk %d: error = %v, want errRFBUnsupported", chunk, err)
					}

					return
				}

				if err != nil {
					t.Fatalf("chunk %d: unexpected error: %v", chunk, err)
				}

				if diff := cmp.Diff(tt.want, got); diff != "" {
					t.Fatalf("chunk %d: output mismatch (-want +got):\n%s", chunk, diff)
				}
			})
		}
	}
}

// TestRFBViewFilterLargeCutText checks that a dropped message longer than a chunk is skipped
// without buffering and parsing resumes after it.
func TestRFBViewFilterLargeCutText(t *testing.T) {
	t.Parallel()

	f := newRFBViewFilter()
	f.observeServer([]byte("RFB 003.008\n"))

	text := bytes.Repeat([]byte{4}, 100000) // looks like KeyEvents if misparsed
	client := cat(rfbV38, []byte{1, 1}, []byte{6, 0, 0, 0, 0, 1, 0x86, 0xa0}, text, msgFBUR)

	got, err := feed(f, client, 4096)
	if err != nil {
		t.Fatal(err)
	}

	if diff := cmp.Diff(cat(rfbV38, []byte{1, 1}, msgFBUR), got); diff != "" {
		t.Fatalf("output mismatch (-want +got):\n%s", diff)
	}
}

// TestRFBViewFilterNoHoldBack checks that a message is forwarded as soon as its last byte arrives,
// also when the input block ends right after a header and the message has no body, since the
// client may wait for the server's answer before sending anything else.
func TestRFBViewFilterNoHoldBack(t *testing.T) {
	t.Parallel()

	msgs := [][]byte{msgFenceEmpty, msgEncsEmpty, msgEncsExtMouse, msgFence, msgFBUR, msgPixelFmt}
	wants := [][]byte{msgFenceEmpty, msgEncsEmpty, msgEncsStripped, msgFence, msgFBUR, msgPixelFmt}

	for _, chunk := range []int{0, 1, 2, 5} {
		f := newRFBViewFilter()
		f.observeServer([]byte("RFB 003.008\n"))

		got, err := feed(f, cat(rfbV38, []byte{1, 1}), chunk)
		if err != nil || !bytes.Equal(got, cat(rfbV38, []byte{1, 1})) {
			t.Fatalf("chunk %d: handshake: %q, %v", chunk, got, err)
		}

		for i, m := range msgs {
			got, err := feed(f, m, chunk)
			if err != nil {
				t.Fatalf("chunk %d, message %d: %v", chunk, i, err)
			}

			if diff := cmp.Diff(wants[i], got); diff != "" {
				t.Fatalf("chunk %d, message %d not forwarded at once (-want +got):\n%s", chunk, i, diff)
			}
		}
	}
}

func TestRFBViewFilterClientBeforeServer33(t *testing.T) {
	t.Parallel()

	f := newRFBViewFilter()
	f.observeServer([]byte("RFB 003.003\n")) // security type not received yet

	_, err := f.filterClient(cat(rfbV33, []byte{1}))
	if !errors.Is(err, errRFBUnsupported) {
		t.Fatalf("error = %v, want errRFBUnsupported", err)
	}
}

// feed passes data to the filter in chunks of the given size (0 - all at once).
func feed(f *rfbViewFilter, data []byte, chunk int) ([]byte, error) {
	if chunk == 0 {
		chunk = len(data)
	}

	var out []byte

	for i := 0; i < len(data); i += chunk {
		got, err := f.filterClient(data[i:min(i+chunk, len(data))])
		if err != nil {
			return nil, err
		}

		out = append(out, got...)
	}

	return out, nil
}
