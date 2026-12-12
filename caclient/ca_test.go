package caclient

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func command(t *testing.T, cmds []Command, path ...string) Command {
	t.Helper()
	for _, c := range cmds {
		if c.Name == path[0] {
			if len(path) == 1 {
				return c
			}
			return command(t, c.Commands, path[1:]...)
		}
	}
	t.Fatal("no command " + path[0])
	return Command{}
}

type fake struct{ calls []string }

func (f *fake) run(_ context.Context, out, _ io.Writer, name string, args ...string) error {
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	if len(args) > 1 && args[1] == "token" {
		io.WriteString(out, "TOKEN\n")
	}
	return nil
}

func runCmd(t *testing.T, f *fake, dir string, args []string, path ...string) error {
	t.Helper()
	env := &Env{Out: io.Discard, Err: io.Discard, Getenv: func(string) string { return dir }}
	return command(t, Commands(f.run), path...).Run(context.Background(), env, args)
}

func configured(t *testing.T, vault string) string {
	d := t.TempDir()
	os.WriteFile(filepath.Join(d, "config.json"), []byte(`{"vault_url":"`+vault+`","ca_url":"https://ca.example"}`), 0o600)
	os.WriteFile(filepath.Join(d, "admin.token"), []byte("admintoken"), 0o600)
	return d
}

func TestNamesCannotEscapeTheDirectoryOrBecomeFlags(t *testing.T) {
	d := configured(t, "http://127.0.0.1:1")
	for _, bad := range []string{"../x", "a/b", "..", "-x"} {
		f := &fake{}
		var ue UsageError
		if err := runCmd(t, f, d, []string{bad}, "issue", "tls"); !errors.As(err, &ue) || len(f.calls) != 0 {
			t.Errorf("%q: err=%v calls=%v", bad, err, f.calls)
		}
	}
}

func TestIssueUsesTheRightProvisioner(t *testing.T) {
	d := configured(t, "http://127.0.0.1:1")
	for cmd, want := range map[string]string{"tls": "--provisioner vmd1 ", "code-signing": "--provisioner vmd1-codesign "} {
		f := &fake{}
		if err := runCmd(t, f, d, []string{"x"}, "issue", cmd); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(f.calls[0], want) {
			t.Errorf("%s: %s", cmd, f.calls[0])
		}
	}
}

func TestSSHHostKeyHasNoPassphraseButUserKeyDoes(t *testing.T) {
	d := configured(t, "http://127.0.0.1:1")
	f := &fake{}
	runCmd(t, f, d, []string{"h"}, "issue", "ssh-host")
	runCmd(t, f, d, []string{"u"}, "issue", "ssh-user")
	if !strings.Contains(f.calls[0], "--no-password") || strings.Contains(f.calls[1], "--no-password") {
		t.Error(f.calls)
	}
}

func TestRevokeRecordsInVaultThenTellsStepCA(t *testing.T) {
	var body, auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		body, auth = string(b), r.Header.Get("Authorization")
	}))
	defer srv.Close()
	f := &fake{}
	if err := runCmd(t, f, configured(t, srv.URL), []string{"12345", "--reason", "4"}, "revoke"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(body, `"serial":"12345"`) || auth != "Bearer admintoken" {
		t.Error(body, auth)
	}
	if len(f.calls) != 2 || !strings.Contains(f.calls[1], "ca revoke 12345 --token TOKEN --reasonCode 4") {
		t.Error(f.calls)
	}
}

func TestSecretsNeverGoOverPlainHTTP(t *testing.T) {
	if checkURL("http://ca-vault.example.ts.net") == nil {
		t.Error("plain http accepted")
	}
	for _, ok := range []string{"https://x.ts.net", "http://127.0.0.1:8080", "http://localhost"} {
		if err := checkURL(ok); err != nil {
			t.Error(ok, err)
		}
	}
}

func TestCompactJWERejectsPlaintextKeys(t *testing.T) {
	if _, err := compactJWE([]byte(`{"kty":"EC","d":"secret"}`)); err == nil {
		t.Error("plaintext JWK accepted")
	}
}

func TestGPGSubkeyCurveFollowsUsage(t *testing.T) {
	f := &fake{}
	runCmd(t, f, "", []string{"K", "sign"}, "gpg", "subkey-add")
	runCmd(t, f, "", []string{"K", "encrypt"}, "gpg", "subkey-add")
	if !strings.Contains(f.calls[0], "ed25519 sign") || !strings.Contains(f.calls[1], "cv25519 encr") {
		t.Error(f.calls)
	}
}
