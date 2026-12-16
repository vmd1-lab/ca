package ocspd

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"math/big"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"

	"github.com/vmd1-lab/ca/caclient"
)

func issuer(t *testing.T, name string) (*x509.Certificate, crypto.Signer) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c, k
}

func ask(t *testing.T, r *Responder, ca *x509.Certificate, serial int64, get bool) (*ocsp.Response, error) {
	q, err := ocsp.CreateRequest(&x509.Certificate{SerialNumber: big.NewInt(serial)}, ca, nil)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/", bytes.NewReader(q))
	if get {
		req = httptest.NewRequest("GET", "/"+url.PathEscape(base64.StdEncoding.EncodeToString(q)), nil)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return ocsp.ParseResponse(w.Body.Bytes(), ca)
}

func TestResponder(t *testing.T) {
	ca, key := issuer(t, "ca")
	stranger, _ := issuer(t, "stranger")
	now := time.Now()
	r := &Responder{Issuer: ca, Cert: ca, Key: key, Now: func() time.Time { return now }}
	r.Update([]caclient.Revocation{{Serial: "7", RevokedAt: now.UTC().Truncate(time.Second), Reason: 1}})
	for _, get := range []bool{false, true} {
		if res, err := ask(t, r, ca, 7, get); err != nil || res.Status != ocsp.Revoked || res.RevocationReason != 1 {
			t.Fatal("revoked:", res, err)
		}
		if res, err := ask(t, r, ca, 8, get); err != nil || res.Status != ocsp.Good {
			t.Fatal("good:", res, err)
		}
	}
	var re ocsp.ResponseError
	if _, err := ask(t, r, stranger, 8, false); !errors.As(err, &re) || re.Status != ocsp.Unauthorized {
		t.Error("another issuer:", err)
	}
	now = now.Add(time.Hour)
	if _, err := ask(t, r, ca, 8, false); !errors.As(err, &re) || re.Status != ocsp.TryLater {
		t.Error("stale ledger must not answer good:", err)
	}
}
