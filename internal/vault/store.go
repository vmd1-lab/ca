package vault

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"

	"github.com/vmd1-lab/ca/caclient"
)

const (
	bundleFile = "bundle.enc"
	ledgerFile = "revocations.enc"
)

var (
	ErrInitialized    = errors.New("already initialised")
	ErrNotInitialized = errors.New("not initialised")
	ErrAuth           = errors.New("unauthorised")
)

type bundle struct {
	AdminHash []byte            `json:"admin_hash"`
	Files     map[string][]byte `json:"files"`
}

// Store keeps the bundle and ledger in dir, encrypted with kek.
type Store struct {
	dir string
	kek []byte
	mu  sync.Mutex
}

// HasData reports whether dir already holds ciphertext, in which case a new KEK must never be generated for it.
func HasData(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, bundleFile))
	return !errors.Is(err, fs.ErrNotExist)
}

// Open returns the store, failing if existing data does not decrypt with kek.
func Open(dir string, kek []byte) (*Store, error) {
	if len(kek) != keyLen {
		return nil, errors.New("KEK must be 32 bytes")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &Store{dir: dir, kek: kek}
	if HasData(dir) {
		if _, err := s.bundle(); err != nil {
			return nil, errors.New("existing data does not decrypt with this KEK: " + err.Error())
		}
	}
	return s, nil
}

func (s *Store) read(name string, v any) error {
	sealed, err := os.ReadFile(filepath.Join(s.dir, name))
	if err != nil {
		return err
	}
	plain, err := open(s.kek, sealed, name)
	if err != nil {
		return err
	}
	return json.Unmarshal(plain, v)
}

func (s *Store) write(name string, v any) error {
	plain, err := json.Marshal(v)
	if err != nil {
		return err
	}
	sealed, err := seal(s.kek, plain, name)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(s.dir, ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(sealed); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), filepath.Join(s.dir, name))
}

func (s *Store) bundle() (*bundle, error) {
	var b bundle
	if err := s.read(bundleFile, &b); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, ErrNotInitialized
		}
		return nil, err
	}
	return &b, nil
}

func (s *Store) Initialized() bool { return HasData(s.dir) }

// Init stores the material. It works once; afterwards only the current admin token may replace it.
func (s *Store) Init(token string, req caclient.InitRequest) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch cur, err := s.bundle(); {
	case err == nil:
		if !matches(cur.AdminHash, token) {
			return ErrInitialized
		}
	case !errors.Is(err, ErrNotInitialized):
		return err
	}
	if len(req.AdminToken) < 32 || len(req.Files) == 0 {
		return errors.New("need an admin token of at least 32 characters and the key files")
	}
	h := sha256.Sum256([]byte(req.AdminToken))
	return s.write(bundleFile, bundle{AdminHash: h[:], Files: req.Files})
}

func matches(hash []byte, token string) bool {
	h := sha256.Sum256([]byte(token))
	return subtle.ConstantTimeCompare(hash, h[:]) == 1
}

func (s *Store) CheckAdmin(token string) error {
	b, err := s.bundle()
	if err != nil {
		return err
	}
	if !matches(b.AdminHash, token) {
		return ErrAuth
	}
	return nil
}

// Files returns the stored files under prefix, with the prefix removed.
func (s *Store) Files(prefix string) (map[string][]byte, error) {
	b, err := s.bundle()
	if err != nil {
		return nil, err
	}
	out := map[string][]byte{}
	for k, v := range b.Files {
		if len(k) > len(prefix) && k[:len(prefix)] == prefix {
			out[k[len(prefix):]] = v
		}
	}
	return out, nil
}

func (s *Store) Revocations() ([]caclient.Revocation, error) {
	list := []caclient.Revocation{}
	if err := s.read(ledgerFile, &list); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	return list, nil
}

// Revoke adds an entry; revoking a serial twice keeps the first entry.
func (s *Store) Revoke(r caclient.Revocation) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	list, err := s.Revocations()
	if err != nil {
		return err
	}
	for _, e := range list {
		if e.Serial == r.Serial {
			return nil
		}
	}
	return s.write(ledgerFile, append(list, r))
}
