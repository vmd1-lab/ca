package vault

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
)

// Keys are generated on first boot and live only in one Kubernetes Secret.
type Keys struct {
	KEK    []byte
	Tokens Tokens
}

const (
	kekName    = "kek"
	stepcaName = "stepca-token"
	ocspName   = "ocsp-token"
)

func randomToken() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func generate() map[string][]byte {
	kek := make([]byte, keyLen)
	rand.Read(kek)
	return map[string][]byte{kekName: kek, stepcaName: []byte(randomToken()), ocspName: []byte(randomToken())}
}

func parse(data map[string][]byte) (Keys, error) {
	k := Keys{KEK: data[kekName], Tokens: Tokens{StepCA: string(data[stepcaName]), OCSP: string(data[ocspName])}}
	if len(k.KEK) != keyLen || k.Tokens.StepCA == "" || k.Tokens.OCSP == "" {
		return Keys{}, errors.New("key set is incomplete")
	}
	return k, nil
}

var errNewKEK = errors.New("the volume already holds data but there is no KEK: restore the Secret, a new key cannot read it")

// FileKeys loads or creates the keys as files in dir (for running outside Kubernetes).
func FileKeys(dir, dataDir string) (Keys, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return Keys{}, err
	}
	if _, err := os.Stat(dir + "/" + kekName); errors.Is(err, os.ErrNotExist) {
		if HasData(dataDir) {
			return Keys{}, errNewKEK
		}
		for name, v := range generate() {
			if err := os.WriteFile(dir+"/"+name, v, 0o600); err != nil {
				return Keys{}, err
			}
		}
	}
	data := map[string][]byte{}
	for _, name := range []string{kekName, stepcaName, ocspName} {
		v, err := os.ReadFile(dir + "/" + name)
		if err != nil {
			return Keys{}, err
		}
		data[name] = v
	}
	return parse(data)
}

// API is just enough of the Kubernetes API to fill one pre-created Secret.
type API struct {
	URL, Token string
	Client     *http.Client
}

// InCluster reads the pod's service account.
func InCluster() (*API, string, error) {
	const sa = "/var/run/secrets/kubernetes.io/serviceaccount/"
	read := func(n string) (string, error) {
		b, err := os.ReadFile(sa + n)
		return strings.TrimSpace(string(b)), err
	}
	token, err := read("token")
	if err != nil {
		return nil, "", err
	}
	ns, err := read("namespace")
	if err != nil {
		return nil, "", err
	}
	ca, err := read("ca.crt")
	if err != nil {
		return nil, "", err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(ca)) {
		return nil, "", errors.New("bad cluster CA")
	}
	return &API{URL: "https://kubernetes.default.svc", Token: token,
		Client: &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}}, ns, nil
}

// SecretKeys loads the keys from the Secret, generating them if it is still empty.
func (a *API) SecretKeys(ctx context.Context, namespace, name, dataDir string) (Keys, error) {
	url := fmt.Sprintf("%s/api/v1/namespaces/%s/secrets/%s", a.URL, namespace, name)
	var secret map[string]any
	do := func(method string, body io.Reader) error {
		req, err := http.NewRequestWithContext(ctx, method, url, body)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+a.Token)
		req.Header.Set("Content-Type", "application/json")
		res, err := a.Client.Do(req)
		if err != nil {
			return err
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK {
			return fmt.Errorf("%s secret %s: %s", method, name, res.Status)
		}
		return json.NewDecoder(res.Body).Decode(&secret)
	}
	if err := do(http.MethodGet, nil); err != nil {
		return Keys{}, err
	}
	data := map[string][]byte{}
	if raw, ok := secret["data"].(map[string]any); ok {
		for k, v := range raw {
			s, _ := v.(string)
			b, err := base64.StdEncoding.DecodeString(s)
			if err != nil {
				return Keys{}, err
			}
			data[k] = b
		}
	}
	if len(data[kekName]) == 0 {
		if HasData(dataDir) {
			return Keys{}, errNewKEK
		}
		data = generate()
		secret["data"] = data
		body, err := json.Marshal(secret) // carries resourceVersion, so a concurrent writer gets a conflict
		if err != nil {
			return Keys{}, err
		}
		if err := do(http.MethodPut, bytes.NewReader(body)); err != nil {
			return Keys{}, err
		}
	}
	return parse(data)
}
