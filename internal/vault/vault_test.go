package vault

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vmd1-lab/ca/caclient"
)

var (
	kek       = bytes.Repeat([]byte{1}, 32)
	admin     = strings.Repeat("a", 40)
	other     = strings.Repeat("b", 40)
	bundleReq = caclient.InitRequest{AdminToken: admin, Files: map[string][]byte{"stepca/key": []byte("PRIVATE"), "ocsp/key": []byte("OCSP")}}
)

func TestInitOnceAndReplaceOnlyWithTheAdminToken(t *testing.T) {
	s, err := Open(t.TempDir(), kek)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Init("", bundleReq); err != nil {
		t.Fatal(err)
	}
	for _, tok := range []string{"", other} {
		if err := s.Init(tok, bundleReq); !errors.Is(err, ErrInitialized) {
			t.Errorf("replace with %q: %v", tok, err)
		}
	}
	if err := s.Init(admin, bundleReq); err != nil {
		t.Error(err)
	}
}

func TestEncryptedAtRestAndBoundToKEK(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir, kek)
	s.Init("", bundleReq)
	s.Revoke(caclient.Revocation{Serial: "987654321"})
	for _, f := range []string{bundleFile, ledgerFile} {
		b, _ := os.ReadFile(filepath.Join(dir, f))
		if bytes.Contains(b, []byte("PRIVATE")) || bytes.Contains(b, []byte("987654321")) {
			t.Error(f + " is readable")
		}
	}
	if _, err := Open(dir, bytes.Repeat([]byte{2}, 32)); err == nil {
		t.Error("opened with the wrong KEK")
	}
	b, _ := os.ReadFile(filepath.Join(dir, ledgerFile))
	os.WriteFile(filepath.Join(dir, bundleFile), b, 0o600) // swapped files must not decrypt
	if _, err := Open(dir, kek); err == nil {
		t.Error("accepted a swapped file")
	}
}

func TestRevokeIsIdempotent(t *testing.T) {
	s, _ := Open(t.TempDir(), kek)
	s.Revoke(caclient.Revocation{Serial: "1", Reason: 1})
	s.Revoke(caclient.Revocation{Serial: "1", Reason: 4})
	list, _ := s.Revocations()
	if len(list) != 1 || list[0].Reason != 1 {
		t.Error(list)
	}
}

func TestEachTokenReadsOnlyItsOwnMaterial(t *testing.T) {
	s, _ := Open(t.TempDir(), kek)
	s.Init("", bundleReq)
	h := Handler(s, Tokens{StepCA: "st", OCSP: "oc"})
	get := func(method, path, tok, body string) (int, string) {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	for _, c := range []struct {
		method, path, token string
		want                int
	}{
		{"GET", "/v1/material/stepca", "st", 200},
		{"GET", "/v1/material/stepca", "oc", 401},
		{"GET", "/v1/material/stepca", admin, 401},
		{"GET", "/v1/material/ocsp", "st", 401},
		{"GET", "/v1/material/ocsp", "", 401},
		{"GET", "/v1/revocations", "oc", 200},
		{"GET", "/v1/revocations", "st", 401},
		{"POST", "/v1/revocations", "oc", 401},
	} {
		if code, _ := get(c.method, c.path, c.token, `{"serial":"5"}`); code != c.want {
			t.Errorf("%s %s with %q: %d, want %d", c.method, c.path, c.token, code, c.want)
		}
	}
	if _, body := get("GET", "/v1/material/ocsp", "oc", ""); strings.Contains(body, "UFJJVkFURQ") {
		t.Error("OCSP received the step-ca key")
	}
	if code, _ := get("POST", "/v1/revocations", admin, `{"serial":"-3"}`); code != 400 {
		t.Error("negative serial accepted", code)
	}
}

func TestSecretKeysGeneratedOnceAndNeverOverExistingData(t *testing.T) {
	var secret = map[string]any{"metadata": map[string]any{"name": "k", "resourceVersion": "1"}}
	puts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			puts++
			b, _ := io.ReadAll(r.Body)
			secret = map[string]any{}
			json.Unmarshal(b, &secret)
		}
		json.NewEncoder(w).Encode(secret)
	}))
	defer srv.Close()
	api := &API{URL: srv.URL, Client: srv.Client()}
	data := t.TempDir()
	first, err := api.SecretKeys(context.Background(), "pki", "k", data)
	if err != nil {
		t.Fatal(err)
	}
	second, err := api.SecretKeys(context.Background(), "pki", "k", data)
	if err != nil || !bytes.Equal(first.KEK, second.KEK) || puts != 1 {
		t.Fatal(err, puts)
	}
	os.WriteFile(filepath.Join(data, bundleFile), []byte("x"), 0o600)
	delete(secret, "data")
	if _, err := api.SecretKeys(context.Background(), "pki", "k", data); !errors.Is(err, errNewKEK) || puts != 1 {
		t.Error("generated a new KEK over existing data:", err)
	}
}
