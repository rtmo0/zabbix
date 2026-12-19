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
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.zabbix.com/sdk/errs"
)

// errTokenUsed is returned when an enrollment token has already been exchanged for a key.
var errTokenUsed = errors.New("enrollment token already used")

// errAlreadyEnrolled is returned when the host has a device key and the token does not allow replacing it.
var errAlreadyEnrolled = errors.New("device already enrolled")

// deviceKeyFile is the content of DeviceKeyFile. Keys and spent enrollment tokens live in one file
// so that both change in one atomic write: a token is never spent without its key being stored,
// and a stored key never leaves its token reusable, whatever happens to the gateway in between.
type deviceKeyFile struct {
	Version int               `json:"version"`
	Keys    map[string]string `json:"keys"`        // host -> hex SHA-256 of the key
	Used    map[string]int64  `json:"used_tokens"` // enrollment token nonce -> token expiry (unix)
}

const deviceKeyFileVersion = 1

// deviceKeyStore keeps the keys issued to enrolled mobile devices, one per host, and the enrollment
// tokens already spent. Only SHA-256 digests of the keys are stored, the key itself is shown to the
// device once.
type deviceKeyStore struct {
	mu     sync.Mutex
	path   string
	hashes map[string]string // host -> hex SHA-256 of the key
	used   map[string]int64  // spent enrollment token nonce -> token expiry
}

func newDeviceKeyStore(path string) *deviceKeyStore {
	return &deviceKeyStore{path: path, hashes: make(map[string]string), used: make(map[string]int64)}
}

// openDeviceKeyStore loads the key file; a missing file is an empty store.
func openDeviceKeyStore(path string) (*deviceKeyStore, error) {
	st := newDeviceKeyStore(path)
	if path == "" {
		return st, nil
	}

	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return st, nil
	}

	if err != nil {
		return nil, errs.Wrap(err, "failed to read DeviceKeyFile")
	}

	var file deviceKeyFile

	err = json.Unmarshal(data, &file)
	if err != nil {
		return nil, errs.Wrap(err, "failed to parse DeviceKeyFile")
	}

	if file.Version != deviceKeyFileVersion {
		return nil, errs.Errorf("unsupported DeviceKeyFile version %d", file.Version)
	}

	if file.Keys != nil {
		st.hashes = file.Keys
	}

	if file.Used != nil {
		st.used = file.Used
	}

	return st, nil
}

func (st *deviceKeyStore) enabled() bool { return st.path != "" }

func hashKey(key string) string {
	sum := sha256.Sum256([]byte(key))

	return hex.EncodeToString(sum[:])
}

// check reports whether key is the current key of host.
func (st *deviceKeyStore) check(host, key string) bool {
	st.mu.Lock()
	want, ok := st.hashes[host]
	st.mu.Unlock()

	if !ok || key == "" {
		return false
	}

	return subtle.ConstantTimeCompare([]byte(hashKey(key)), []byte(want)) == 1
}

// issue spends the enrollment token (nonce, valid until exp) and creates a new key for host in a
// single persisted write. A host that already has a key keeps it unless replace is set: then the old
// key stops working. On any error nothing has changed: the token is not spent and the old key stays.
// It returns errTokenUsed for a token spent before, including before a restart, and
// errAlreadyEnrolled for an enrolled host without replace.
func (st *deviceKeyStore) issue(host, nonce string, exp int64, replace bool, now time.Time) (string, error) {
	var raw [32]byte

	_, err := rand.Read(raw[:])
	if err != nil {
		return "", errs.Wrap(err, "failed to generate device key")
	}

	key := hex.EncodeToString(raw[:])

	st.mu.Lock()
	defer st.mu.Unlock()

	// Tokens past their expiry are rejected by signature checks anyway, so their records can go.
	unix := now.Unix()
	expired := make(map[string]int64)

	for n, e := range st.used {
		if unix >= e {
			expired[n] = e
			delete(st.used, n)
		}
	}

	if _, spent := st.used[nonce]; spent {
		for n, e := range expired {
			st.used[n] = e
		}

		return "", errTokenUsed
	}

	old, had := st.hashes[host]
	if had && !replace {
		for n, e := range expired {
			st.used[n] = e
		}

		return "", errAlreadyEnrolled
	}

	st.hashes[host] = hashKey(key)
	st.used[nonce] = exp

	err = st.save()
	if err != nil {
		if had {
			st.hashes[host] = old
		} else {
			delete(st.hashes, host)
		}

		delete(st.used, nonce)

		for n, e := range expired {
			st.used[n] = e
		}

		return "", err
	}

	return key, nil
}

// save writes the file atomically with mode 0600 and flushes it to disk before the rename.
// Caller holds st.mu.
func (st *deviceKeyStore) save() error {
	data, err := json.Marshal(deviceKeyFile{Version: deviceKeyFileVersion, Keys: st.hashes, Used: st.used})
	if err != nil {
		return errs.Wrap(err, "failed to marshal device keys")
	}

	tmp, err := os.CreateTemp(filepath.Dir(st.path), ".devicekeys-*")
	if err != nil {
		return errs.Wrap(err, "failed to create temporary key file")
	}

	_, werr := tmp.Write(data)
	serr := tmp.Sync()
	cerr := tmp.Close()

	if werr != nil || serr != nil || cerr != nil {
		os.Remove(tmp.Name()) //nolint:errcheck,gosec // failed anyway

		return errs.Wrap(errors.Join(werr, serr, cerr), "failed to write device keys")
	}

	err = os.Rename(tmp.Name(), st.path)
	if err != nil {
		os.Remove(tmp.Name()) //nolint:errcheck,gosec // failed anyway

		return errs.Wrap(err, "failed to replace DeviceKeyFile")
	}

	// Make the rename durable too; not every platform can sync a directory, so this is best effort.
	if dir, derr := os.Open(filepath.Dir(st.path)); derr == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}

	return nil
}
