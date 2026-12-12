package caclient

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"slices"
	"strings"
)

type config struct {
	VaultURL string `json:"vault_url"`
	CAURL    string `json:"ca_url"`
}

func secret() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// init runs every ceremony locally and uploads only the server's keys to ca-vault. Files already made are reused, so
// a failed upload can be retried.
func (c *ca) init(ctx context.Context, env *Env, args []string) error {
	d, args := dir(env, args)
	var cfg config
	cfg.VaultURL, args = flagValue(args, "--vault")
	cfg.CAURL, args = flagValue(args, "--ca-url")
	ocspURL, args := flagValue(args, "--ocsp-url")
	password, args := flagValue(args, "--password-file")
	rootPassword, args := flagValue(args, "--root-password-file")
	name, args := flagValue(args, "--name")
	email, args := flagValue(args, "--email")
	dns, args := repeated(args, "--dns")
	replace := slices.Contains(args, "--replace")
	args = slices.DeleteFunc(args, func(a string) bool { return a == "--replace" })
	if len(args) != 0 || cfg.VaultURL == "" || cfg.CAURL == "" || ocspURL == "" || (name == "") != (email == "") {
		return UsageError{Msg: "need --vault, --ca-url and --ocsp-url (and --name with --email for the GPG key)"}
	}
	caHost, err := url.Parse(cfg.CAURL)
	if err != nil || caHost.Scheme != "https" {
		return UsageError{Msg: "--ca-url must be an https URL"}
	}
	if err := checkURL(cfg.VaultURL); err != nil {
		return UsageError{Msg: err.Error()}
	}

	// Fail before any ceremony if the vault is unreachable or already holds a CA.
	var st Status
	if err := call(ctx, "GET", cfg.VaultURL, "/v1/status", "", nil, &st); err != nil {
		return fmt.Errorf("ca-vault: %w", err)
	}
	if st.Initialized && !replace {
		return errors.New("ca-vault already holds a CA; use --replace to rotate the intermediate and SSH keys")
	}
	if replace {
		if err := os.RemoveAll(path(d, "server")); err != nil {
			return err
		}
	}
	srv := path(d, "server")
	if err := mkdir(srv); err != nil {
		return err
	}

	if !exists(path(d, "root.key")) {
		if err := c.createRoot(ctx, env, d, rootName, rootPassword); err != nil {
			return err
		}
	}
	keyPassword := path(srv, "password")
	if !exists(keyPassword) {
		if err := os.WriteFile(keyPassword, []byte(secret()), 0o600); err != nil {
			return err
		}
	}
	step := func(argv ...string) error { return c.run(ctx, env.Out, env.Err, "step", argv...) }
	if !exists(path(srv, "intermediate.key")) {
		argv := []string{"certificate", "create", "vmd1 Intermediate CA", path(d, "intermediate.crt"), path(srv, "intermediate.key"),
			"--profile", "intermediate-ca", "--ca", path(d, "root.crt"), "--ca-key", path(d, "root.key"),
			"--not-after", "43800h", "--password-file", keyPassword, "--force"} // 5 years
		if rootPassword != "" {
			argv = append(argv, "--ca-password-file", rootPassword)
		}
		if err := step(argv...); err != nil {
			return err
		}
	}
	for _, kind := range []string{"host", "user"} {
		key, pub := path(srv, "ssh_"+kind+"_ca_key"), path(srv, "ssh_"+kind+"_ca_key.pem")
		if !exists(key) {
			if err := step("crypto", "keypair", pub, key, "--kty", "EC", "--crv", "P-256", "--password-file", keyPassword, "--force"); err != nil {
				return err
			}
		}
		var out strings.Builder
		if err := c.run(ctx, &out, env.Err, "step", "crypto", "key", "format", "--ssh", pub); err != nil {
			return err
		}
		if err := os.WriteFile(path(d, "ssh_"+kind+"_ca.pub"), []byte(out.String()), 0o644); err != nil {
			return err
		}
	}
	if !exists(path(srv, "jwk.json")) {
		argv := []string{"crypto", "jwk", "create", path(srv, "jwk.pub.json"), path(srv, "jwk.json"), "--force"}
		if password != "" {
			argv = append(argv, "--password-file", password)
		}
		fmt.Fprintln(env.Out, "Choose the provisioner password: you will type it each time you issue or revoke.")
		if err := step(argv...); err != nil {
			return err
		}
	}
	if !exists(path(srv, "ocsp.key")) {
		tpl := path(srv, "ocsp.tpl")
		if err := os.WriteFile(tpl, []byte(ocspTemplate), 0o600); err != nil {
			return err
		}
		if err := step("certificate", "create", "vmd1 OCSP Responder", path(srv, "ocsp.crt"), path(srv, "ocsp.key"),
			"--template", tpl, "--ca", path(d, "intermediate.crt"), "--ca-key", path(srv, "intermediate.key"),
			"--ca-password-file", keyPassword, "--not-after", "43799h", "--no-password", "--insecure", "--force"); err != nil {
			return err
		}
	}

	names := append([]string{caHost.Hostname(), "localhost", "step-ca.pki.svc", "step-ca.pki.svc.cluster.local"}, dns...)
	files, err := serverFiles(d, names, ocspURL)
	if err != nil {
		return err
	}

	// The token is written before the upload, so a lost response cannot lock us out of the vault.
	tokenFile := path(d, "admin.token")
	old := readToken(tokenFile)
	token := old
	if token == "" {
		token = secret()
		if err := os.WriteFile(tokenFile, []byte(token), 0o600); err != nil {
			return err
		}
	}
	if err := call(ctx, "POST", cfg.VaultURL, "/v1/init", old, InitRequest{AdminToken: token, Files: files}, nil); err != nil {
		return fmt.Errorf("upload to ca-vault: %w", err)
	}

	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(path(d, "config.json"), b, 0o600); err != nil {
		return err
	}
	if err := writeClusterIssuer(d); err != nil {
		return err
	}
	if name != "" && !exists(path(d, "gpg-master.pub.asc")) {
		if err := c.gpgInit(ctx, env, []string{name, email, "--dir", d}); err != nil {
			return err
		}
	}
	fmt.Fprintf(env.Out, `
CA initialised; server keys uploaded to %s.
Files in %s:
  clusterissuer.yaml   apply to the cluster for cert-manager
  ssh_*_ca.pub         add to TrustedUserCAKeys / @cert-authority
  root.key             MOVE OFFLINE (with server/, the only other copy of the server keys)
Next: vmd1 ca trust install
`, cfg.VaultURL, d)
	if replace {
		fmt.Fprintln(env.Out, "Rotated: restart the step-ca and ocsp deployments. OCSP no longer answers for the old intermediate.")
	}
	return nil
}

func readToken(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}
