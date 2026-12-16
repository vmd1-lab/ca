//go:build e2e

// The end-to-end test: real step and step-ca (STEPCA_BIN, or step-ca on PATH), real vault and OCSP processes,
// throwaway keys in a temporary directory.
package e2e

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vmd1-lab/ca/caclient"
)

var work string

func freeAddr(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func start(t *testing.T, addr, name string, args ...string) {
	t.Helper()
	log, err := os.Create(filepath.Join(work, filepath.Base(name)+"-"+strings.ReplaceAll(addr, ":", "_")+".log"))
	if err != nil {
		t.Fatal(err)
	}
	c := exec.Command(name, args...)
	c.Stdout, c.Stderr = log, log
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		c.Process.Kill()
		c.Wait()
		if t.Failed() {
			b, _ := os.ReadFile(log.Name())
			t.Logf("--- %s\n%s", log.Name(), b)
		}
	})
	for range 100 {
		if conn, err := net.Dial("tcp", addr); err == nil {
			conn.Close()
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	b, _ := os.ReadFile(log.Name())
	t.Fatalf("%s did not listen on %s:\n%s", name, addr, b)
}

// ca runs one `vmd1 ca` command, returning its output.
func ca(args ...string) (string, error) {
	cmds := caclient.Commands(nil)
	var out bytes.Buffer
	env := &caclient.Env{Out: &out, Err: &out, Getenv: func(k string) string {
		if k == "VMD1_CA_DIR" {
			return filepath.Join(work, "ca")
		}
		return ""
	}}
	for len(args) > 0 {
		var next *caclient.Command
		for i := range cmds {
			if cmds[i].Name == args[0] {
				next = &cmds[i]
			}
		}
		if next == nil {
			return "", errors.New("no command " + args[0])
		}
		args = args[1:]
		if next.Run != nil {
			err := next.Run(context.Background(), env, args)
			return out.String(), err
		}
		cmds = next.Commands
	}
	return "", errors.New("no command")
}

func must(t *testing.T, args ...string) string {
	t.Helper()
	out, err := ca(args...)
	if err != nil {
		t.Fatalf("ca %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

func sh(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return string(out)
}

func contains(t *testing.T, got string, wants ...string) {
	t.Helper()
	for _, w := range wants {
		if !strings.Contains(got, w) {
			t.Errorf("missing %q in:\n%s", w, got)
		}
	}
}

func TestEverything(t *testing.T) {
	work = t.TempDir()
	t.Setenv("STEPPATH", filepath.Join(work, "steppath"))
	stepca := os.Getenv("STEPCA_BIN")
	if stepca == "" {
		stepca = "step-ca"
	}
	p := func(parts ...string) string { return filepath.Join(append([]string{work}, parts...)...) }
	write := func(name, s string) string {
		if err := os.WriteFile(p(name), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		return p(name)
	}
	pw := write("provisioner.pw", "test-provisioner-password")
	rootPW := write("root.pw", "test-root-password")

	server := p("vmd1-ca")
	sh(t, "go", "build", "-o", server, "../cmd/vmd1-ca")
	vaultAddr, caAddr, ocspAddr := freeAddr(t), freeAddr(t), freeAddr(t)
	vaultURL, caURL, ocspURL := "http://"+vaultAddr, "https://"+caAddr, "http://"+ocspAddr
	vaultArgs := []string{"vault", "--listen", vaultAddr, "--data", p("data"), "--key-dir", p("keys")}
	start(t, vaultAddr, server, vaultArgs...)

	initArgs := []string{"init", "--vault", vaultURL, "--ca-url", caURL, "--ocsp-url", ocspURL, "--dns", "localhost",
		"--password-file", pw, "--root-password-file", rootPW}
	must(t, initArgs...)
	if _, err := ca(initArgs...); err == nil || !strings.Contains(err.Error(), "already holds") {
		t.Errorf("second init: %v", err)
	}

	// Nothing on the vault's volume is readable.
	filepath.WalkDir(p("data"), func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			b, _ := os.ReadFile(path)
			for _, secret := range []string{"PRIVATE KEY", "BEGIN CERTIFICATE", "stepca/", "admin_hash"} {
				if bytes.Contains(b, []byte(secret)) {
					t.Errorf("%s contains plaintext %q", path, secret)
				}
			}
		}
		return nil
	})

	if err := os.Mkdir(p("run"), 0o700); err != nil {
		t.Fatal(err)
	}
	sh(t, server, "fetch", "--vault", vaultURL, "--token-file", p("keys", "stepca-token"), "--out", p("run"), "--db", p("db"))
	cfg, err := os.ReadFile(p("run", "ca.json"))
	if err != nil {
		t.Fatal(err)
	}
	os.Remove(p("run", "ca.json"))
	write("run/ca.json", strings.Replace(string(cfg), `":9000"`, `"`+caAddr+`"`, 1))
	password := p("run", "password")
	start(t, caAddr, stepca, p("run", "ca.json"), "--password-file", password, "--ssh-host-password-file", password, "--ssh-user-password-file", password)
	start(t, ocspAddr, server, "ocsp", "--listen", ocspAddr, "--vault", vaultURL, "--token-file", p("keys", "ocsp-token"), "--refresh", "500ms")

	cadir := func(parts ...string) string { return p(append([]string{"ca"}, parts...)...) }
	chain := func(crt string) {
		sh(t, "openssl", "verify", "-CAfile", cadir("root.crt"), "-untrusted", cadir("intermediate.crt"), crt)
	}

	t.Run("tls", func(t *testing.T) {
		must(t, "issue", "tls", "localhost", "--san", "localhost", "--san", "edge.vmd1.lab", "--password-file", pw)
		crt := cadir("certs", "localhost.crt")
		chain(crt)
		contains(t, sh(t, "openssl", "x509", "-in", crt, "-noout", "-text"),
			"TLS Web Server Authentication", "TLS Web Client Authentication", "DNS:edge.vmd1.lab", "OCSP - URI:"+ocspURL)
	})

	t.Run("signing", func(t *testing.T) {
		must(t, "issue", "code-signing", "edge-node-image", "--password-file", pw)
		crt, key := cadir("certs", "edge-node-image.crt"), cadir("certs", "edge-node-image.key")
		contains(t, sh(t, "openssl", "x509", "-in", crt, "-noout", "-text"), "Code Signing")
		image := write("image.raw", "pretend OS image")
		must(t, "sign-image", image, "--key", key)
		must(t, "verify-image", image, image+".sig", "--crt", crt)
		write("image.raw", "tampered")
		if _, err := ca("verify-image", image, image+".sig", "--crt", crt); err == nil {
			t.Error("tampered image verified")
		}
	})

	t.Run("ssh", func(t *testing.T) {
		must(t, "issue", "ssh-host", "zeus-01", "--password-file", pw)
		must(t, "issue", "ssh-user", "vivaan", "--principal", "root", "--principal", "vivaan", "--no-password", "--password-file", pw)
		host := sh(t, "ssh-keygen", "-L", "-f", cadir("ssh", "zeus-01-cert.pub"))
		contains(t, host, "host certificate", "zeus-01")
		user := sh(t, "ssh-keygen", "-L", "-f", cadir("ssh", "vivaan-cert.pub"))
		contains(t, user, "user certificate", "root", "vivaan")
		for cert, caPub := range map[string]string{host: "ssh_host_ca.pub", user: "ssh_user_ca.pub"} {
			fields := strings.Fields(sh(t, "ssh-keygen", "-lf", cadir(caPub)))
			contains(t, cert, fields[1]) // signed by the CA key init published
		}
	})

	ocsp := func(t *testing.T, crt string) string {
		return sh(t, "openssl", "ocsp", "-issuer", cadir("intermediate.crt"), "-cert", crt, "-url", ocspURL,
			"-CAfile", cadir("root.crt"), "-verify_other", cadir("intermediate.crt"), "-no_nonce")
	}

	t.Run("revocation", func(t *testing.T) {
		crt := cadir("certs", "localhost.crt")
		contains(t, ocsp(t, crt), "Response verify OK", ": good")
		must(t, "revoke", crt, "--reason", "1", "--password-file", pw)
		time.Sleep(2 * time.Second)
		contains(t, ocsp(t, crt), "Response verify OK", ": revoked", "keyCompromise")
		contains(t, ocsp(t, cadir("certs", "edge-node-image.crt")), ": good")
		out, err := exec.Command("step", "ca", "renew", "--force", "--ca-url", caURL, "--root", cadir("root.crt"),
			crt, cadir("certs", "localhost.key")).CombinedOutput()
		if err == nil {
			t.Errorf("step-ca renewed a revoked certificate: %s", out)
		}
	})

	t.Run("acme", func(t *testing.T) {
		l, err := net.Listen("tcp", ":80")
		if err != nil {
			t.Skip("port 80 is busy, cannot answer http-01: ", err)
		}
		l.Close()
		crt, key := p("acme.crt"), p("acme.key")
		c := exec.Command("step", "ca", "certificate", "localhost", crt, key, "--provisioner", "acme",
			"--ca-url", caURL, "--root", cadir("root.crt"), "--http-listen", ":80", "--standalone")
		c.Stdin = io.LimitReader(nil, 0)
		out, err := c.CombinedOutput()
		if err != nil {
			t.Fatalf("acme: %v\n%s", err, out)
		}
		chain(crt)
		contains(t, sh(t, "openssl", "x509", "-in", crt, "-noout", "-text"), "OCSP - URI:"+ocspURL)
		contains(t, ocsp(t, crt), ": good")
	})

	t.Run("fingerprint", func(t *testing.T) {
		gnupg, err := os.MkdirTemp("/tmp", "gpg") // gpg-agent's socket path must be short
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			exec.Command("gpgconf", "--homedir", gnupg, "--kill", "all").Run()
			os.RemoveAll(gnupg)
		})
		t.Setenv("GNUPGHOME", gnupg)
		sh(t, "gpg", "--batch", "--passphrase", "", "--quick-gen-key", "e2e@example.invalid", "ed25519", "cert", "1d")
		contains(t, must(t, "trust", "fingerprint"), "vmd1 X.509 root CA", "SSH host CA", "SSH user CA", "e2e@example.invalid")
	})
}
