package caclient

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

const (
	provisioner        = "vmd1"
	codeSignProvisoner = "vmd1-codesign"
)

const ocspTemplate = `{
  "subject": {{ toJson .Subject }},
  "keyUsage": ["digitalSignature"],
  "extKeyUsage": ["ocspSigning"],
  "extensions": [{"id": "1.3.6.1.5.5.7.48.1.5", "value": "BQA="}]
}
`

func leafTemplate(ocspURL string, usages ...string) map[string]any {
	u, _ := json.Marshal(usages)
	o, _ := json.Marshal([]string{ocspURL})
	return map[string]any{"x509": map[string]any{"template": fmt.Sprintf(
		`{"subject": {{ toJson .Subject }}, "sans": {{ toJson .SANs }}, "keyUsage": ["digitalSignature"], "extKeyUsage": %s, "ocspServer": %s}`, u, o)}}
}

// compactJWE converts the JSON serialisation `step crypto jwk create` writes into the compact form ca.json holds.
func compactJWE(b []byte) (string, error) {
	var j struct {
		Protected    string `json:"protected"`
		EncryptedKey string `json:"encrypted_key"`
		IV           string `json:"iv"`
		Ciphertext   string `json:"ciphertext"`
		Tag          string `json:"tag"`
	}
	if err := json.Unmarshal(b, &j); err != nil {
		return "", fmt.Errorf("provisioner key: %w", err)
	}
	if j.Protected == "" || j.Ciphertext == "" {
		return "", fmt.Errorf("provisioner key is not encrypted")
	}
	return strings.Join([]string{j.Protected, j.EncryptedKey, j.IV, j.Ciphertext, j.Tag}, "."), nil
}

// serverFiles assembles what ca-vault stores: step-ca's config and keys, and the OCSP responder's.
func serverFiles(d string, dnsNames []string, ocspURL string) (map[string][]byte, error) {
	files := map[string][]byte{}
	for name, p := range map[string]string{
		"stepca/root.crt":         path(d, "root.crt"),
		"stepca/intermediate.crt": path(d, "intermediate.crt"),
		"stepca/intermediate.key": path(d, "server", "intermediate.key"),
		"stepca/password":         path(d, "server", "password"),
		"stepca/ssh_host_ca_key":  path(d, "server", "ssh_host_ca_key"),
		"stepca/ssh_user_ca_key":  path(d, "server", "ssh_user_ca_key"),
		"ocsp/intermediate.crt":   path(d, "intermediate.crt"),
		"ocsp/ocsp.crt":           path(d, "server", "ocsp.crt"),
		"ocsp/ocsp.key":           path(d, "server", "ocsp.key"),
	} {
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		files[name] = b
	}
	pub, err := os.ReadFile(path(d, "server", "jwk.pub.json"))
	if err != nil {
		return nil, err
	}
	priv, err := os.ReadFile(path(d, "server", "jwk.json"))
	if err != nil {
		return nil, err
	}
	encrypted, err := compactJWE(priv)
	if err != nil {
		return nil, err
	}
	jwk := func(name string, claims, options map[string]any) map[string]any {
		return map[string]any{"type": "JWK", "name": name, "key": json.RawMessage(pub), "encryptedKey": encrypted,
			"claims": claims, "options": options}
	}
	f := DirPlaceholder + "/"
	cfg := map[string]any{
		"root": f + "root.crt", "crt": f + "intermediate.crt", "key": f + "intermediate.key",
		"address": ":9000", "dnsNames": dnsNames, "logger": map[string]any{"format": "text"},
		"db":  map[string]any{"type": "badgerv2", "dataSource": DBPlaceholder},
		"ssh": map[string]any{"hostKey": f + "ssh_host_ca_key", "userKey": f + "ssh_user_ca_key"},
		"authority": map[string]any{"provisioners": []any{
			jwk(provisioner, map[string]any{
				"defaultTLSCertDuration": "720h", "maxTLSCertDuration": "8760h", "enableSSHCA": true,
				"defaultHostSSHCertDuration": "8760h", "maxHostSSHCertDuration": "8760h",
				"defaultUserSSHCertDuration": "16h", "maxUserSSHCertDuration": "168h",
			}, leafTemplate(ocspURL, "serverAuth", "clientAuth")),
			jwk(codeSignProvisoner, map[string]any{"defaultTLSCertDuration": "8760h", "maxTLSCertDuration": "17520h"},
				leafTemplate(ocspURL, "codeSigning")),
			map[string]any{"type": "ACME", "name": "acme",
				"claims":  map[string]any{"defaultTLSCertDuration": "2160h", "maxTLSCertDuration": "2160h"},
				"options": leafTemplate(ocspURL, "serverAuth", "clientAuth")},
		}},
	}
	if files["stepca/ca.json"], err = json.MarshalIndent(cfg, "", "  "); err != nil {
		return nil, err
	}
	return files, nil
}

func writeClusterIssuer(d string) error {
	root, err := os.ReadFile(path(d, "root.crt"))
	if err != nil {
		return err
	}
	return os.WriteFile(path(d, "clusterissuer.yaml"), []byte(fmt.Sprintf(`apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata:
  name: vmd1-ca
spec:
  acme:
    server: https://step-ca.pki.svc.cluster.local:9000/acme/acme/directory
    caBundle: %s
    email: ca@vmd1.dev
    privateKeySecretRef:
      name: vmd1-ca-acme-account
    solvers:
      - http01:
          ingress:
            ingressClassName: traefik
`, base64.StdEncoding.EncodeToString(root))), 0o644)
}
