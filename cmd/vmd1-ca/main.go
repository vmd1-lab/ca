// Command vmd1-ca is the server side of the vmd1 CA: `vault` (key store), `ocsp` (public responder) and `fetch`
// (step-ca's init container: writes its keys into a memory-backed directory).
package main

import (
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/vmd1-lab/ca/caclient"
	"github.com/vmd1-lab/ca/internal/ocspd"
	"github.com/vmd1-lab/ca/internal/vault"
)

func main() {
	if len(os.Args) < 2 {
		log.Fatal("usage: vmd1-ca vault|ocsp|fetch [flags]")
	}
	run := map[string]func([]string) error{"vault": runVault, "ocsp": runOCSP, "fetch": runFetch}[os.Args[1]]
	if run == nil {
		log.Fatalf("unknown command %q", os.Args[1])
	}
	if err := run(os.Args[2:]); err != nil {
		log.Fatal(err)
	}
}

func serve(addr string, h http.Handler) error {
	s := &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second}
	log.Printf("listening on %s", addr)
	return s.ListenAndServe()
}

func runVault(args []string) error {
	fs := flag.NewFlagSet("vault", flag.ExitOnError)
	listen := fs.String("listen", ":8080", "address")
	health := fs.String("health-listen", "", "extra address serving only /healthz, for probes")
	data := fs.String("data", "/data", "directory for the encrypted files")
	secret := fs.String("secret", "ca-vault-keys", "Secret holding the KEK and tokens")
	keyDir := fs.String("key-dir", "", "keep keys as files here instead of in a Kubernetes Secret (testing only)")
	fs.Parse(args)

	var keys vault.Keys
	var err error
	if *keyDir != "" {
		keys, err = vault.FileKeys(*keyDir, *data)
	} else {
		api, ns, e := vault.InCluster()
		if e != nil {
			return e
		}
		keys, err = api.SecretKeys(context.Background(), ns, *secret, *data)
	}
	if err != nil {
		return err
	}
	store, err := vault.Open(*data, keys.KEK)
	if err != nil {
		return err
	}
	if *health != "" {
		mux := http.NewServeMux()
		mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) })
		go func() { log.Fatal(serve(*health, mux)) }()
	}
	return serve(*listen, vault.Handler(store, keys.Tokens))
}

// get fetches JSON from ca-vault, retrying until it is initialised and reachable.
func get(vaultURL, path, tokenFile string, v any) error {
	token, err := os.ReadFile(tokenFile)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodGet, strings.TrimRight(vaultURL, "/")+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: %s", path, res.Status)
	}
	return json.NewDecoder(res.Body).Decode(v)
}

func wait(what string, f func() error) {
	for {
		err := f()
		if err == nil {
			return
		}
		log.Printf("waiting for %s: %v", what, err)
		time.Sleep(5 * time.Second)
	}
}

func runFetch(args []string) error {
	fs := flag.NewFlagSet("fetch", flag.ExitOnError)
	vaultURL := fs.String("vault", "http://ca-vault:8080", "ca-vault URL")
	tokenFile := fs.String("token-file", "/keys/stepca-token", "bearer token")
	out := fs.String("out", "/run/ca", "memory-backed directory to write into")
	db := fs.String("db", "/var/lib/step/db", "step-ca database directory")
	fs.Parse(args)

	var files map[string][]byte
	wait("ca-vault material", func() error { return get(*vaultURL, "/v1/material/stepca", *tokenFile, &files) })
	for name, data := range files {
		if name != filepath.Base(name) {
			return errors.New("bad file name " + name)
		}
		if name == "ca.json" {
			data = []byte(strings.NewReplacer(caclient.DirPlaceholder, *out, caclient.DBPlaceholder, *db).Replace(string(data)))
		}
		p := filepath.Join(*out, name)
		os.Remove(p) // a restarted init container finds its own read-only files
		if err := os.WriteFile(p, data, 0o400); err != nil {
			return err
		}
	}
	log.Printf("wrote %d files to %s", len(files), *out)
	return nil
}

func pemDER(b []byte) ([]byte, error) {
	p, _ := pem.Decode(b)
	if p == nil {
		return nil, errors.New("not PEM")
	}
	return p.Bytes, nil
}

func runOCSP(args []string) error {
	fs := flag.NewFlagSet("ocsp", flag.ExitOnError)
	listen := fs.String("listen", ":8081", "address")
	vaultURL := fs.String("vault", "http://ca-vault:8080", "ca-vault URL")
	tokenFile := fs.String("token-file", "/keys/ocsp-token", "bearer token")
	every := fs.Duration("refresh", 30*time.Second, "how often to re-read the revocation ledger")
	fs.Parse(args)

	var files map[string][]byte
	wait("ca-vault material", func() error { return get(*vaultURL, "/v1/material/ocsp", *tokenFile, &files) })
	pair, err := tls.X509KeyPair(files["ocsp.crt"], files["ocsp.key"])
	if err != nil {
		return err
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return err
	}
	der, err := pemDER(files["intermediate.crt"])
	if err != nil {
		return err
	}
	issuer, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	key, ok := pair.PrivateKey.(crypto.Signer)
	if !ok {
		return errors.New("OCSP key cannot sign")
	}
	r := &ocspd.Responder{Issuer: issuer, Cert: cert, Key: key}
	refresh := func() error {
		var list []caclient.Revocation
		if err := get(*vaultURL, "/v1/revocations", *tokenFile, &list); err != nil {
			return err
		}
		r.Update(list)
		return nil
	}
	wait("revocation ledger", refresh)
	go func() {
		for range time.Tick(*every) {
			if err := refresh(); err != nil {
				log.Print("refresh: ", err)
			}
		}
	}()
	return serve(*listen, r)
}
