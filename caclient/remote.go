package caclient

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// checkURL refuses to send tokens or keys in clear text over a network.
func checkURL(s string) error {
	u, err := url.Parse(s)
	if err != nil {
		return err
	}
	local := u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost" || u.Hostname() == "::1"
	if u.Scheme != "https" && !(u.Scheme == "http" && local) {
		return errors.New("--vault must be an https URL")
	}
	return nil
}

var httpClient = &http.Client{Timeout: 30 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func call(ctx context.Context, method, base, p, token string, in, out any) error {
	if err := checkURL(base); err != nil {
		return err
	}
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(base, "/")+p, body)
	if err != nil {
		return err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(res.Body, 512))
		return fmt.Errorf("%s: %s", res.Status, strings.TrimSpace(string(msg)))
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(res.Body).Decode(out)
}

// load reads the config `init` wrote and returns the flags step needs to reach step-ca.
func load(d string) (config, []string, error) {
	var cfg config
	b, err := os.ReadFile(path(d, "config.json"))
	if err != nil {
		return cfg, nil, fmt.Errorf("no CA configured in %s (run `vmd1 ca init`): %w", d, err)
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		return cfg, nil, err
	}
	return cfg, []string{"--ca-url", cfg.CAURL, "--root", path(d, "root.crt")}, nil
}

// revoke records the serial in ca-vault (which OCSP serves) and tells step-ca to stop renewing it.
func (c *ca) revoke(ctx context.Context, env *Env, args []string) error {
	d, args := dir(env, args)
	password, args := flagValue(args, "--password-file")
	reason, args := flagValue(args, "--reason")
	if len(args) != 1 {
		return UsageError{Msg: "need exactly one argument: a certificate file or a decimal serial number"}
	}
	code := 0
	if reason != "" {
		n, err := strconv.Atoi(reason)
		if err != nil || n < 0 || n > 10 || n == 7 {
			return UsageError{Msg: "--reason is an RFC 5280 code: 0-10, not 7"}
		}
		code = n
	}
	serial := args[0]
	if _, ok := new(big.Int).SetString(serial, 10); !ok {
		b, err := os.ReadFile(serial)
		if err != nil {
			return err
		}
		p, _ := pem.Decode(b)
		if p == nil {
			return errors.New(serial + " is not a PEM certificate")
		}
		crt, err := x509.ParseCertificate(p.Bytes)
		if err != nil {
			return err
		}
		serial = crt.SerialNumber.String()
	}
	cfg, remote, err := load(d)
	if err != nil {
		return err
	}
	rev := Revocation{Serial: serial, Reason: code}
	if err := call(ctx, "POST", cfg.VaultURL, "/v1/revocations", readToken(path(d, "admin.token")), rev, nil); err != nil {
		return fmt.Errorf("record revocation in ca-vault: %w", err)
	}
	fmt.Fprintf(env.Out, "serial %s recorded; OCSP reports it revoked within a minute.\n", serial)

	argv := append([]string{"ca", "token", serial, "--revoke", "--provisioner", provisioner}, remote...)
	if password != "" {
		argv = append(argv, "--password-file", password)
	}
	var token strings.Builder
	if err := c.run(ctx, &token, env.Err, "step", argv...); err != nil {
		return fmt.Errorf("recorded for OCSP, but step-ca was not told: %w", err)
	}
	argv = append([]string{"ca", "revoke", serial, "--token", strings.TrimSpace(token.String()), "--reasonCode", strconv.Itoa(code)}, remote...)
	if err := c.run(ctx, env.Out, env.Err, "step", argv...); err != nil {
		return fmt.Errorf("recorded for OCSP, but step-ca refused: %w", err)
	}
	return nil
}
