// Package ocspd is the public OCSP responder for certificates issued by the vmd1 intermediate. It answers "good"
// for any serial not in the revocation ledger (CRL semantics: it has no list of issued certificates).
package ocspd

import (
	"bytes"
	"crypto"
	_ "crypto/sha1"
	_ "crypto/sha256"
	_ "crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ocsp"

	"github.com/vmd1-lab/ca/caclient"
)

const (
	validity = 10 * time.Minute // NextUpdate: how long a client may cache an answer
	maxStale = 15 * time.Minute // beyond this without a ledger refresh, refuse to answer
)

type Responder struct {
	Issuer, Cert *x509.Certificate
	Key          crypto.Signer

	mu      sync.RWMutex
	revoked map[string]caclient.Revocation
	fetched time.Time
	Now     func() time.Time
}

func (r *Responder) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// Update replaces the cached ledger.
func (r *Responder) Update(list []caclient.Revocation) {
	m := make(map[string]caclient.Revocation, len(list))
	for _, e := range list {
		m[e.Serial] = e
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.revoked, r.fetched = m, r.now()
}

func (r *Responder) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if req.URL.Path == "/healthz" {
		r.mu.RLock()
		defer r.mu.RUnlock()
		if r.now().Sub(r.fetched) > maxStale {
			http.Error(w, "revocation ledger is stale", http.StatusServiceUnavailable)
			return
		}
		w.Write([]byte("ok"))
		return
	}
	var der []byte
	var err error
	switch req.Method {
	case http.MethodPost:
		der, err = io.ReadAll(http.MaxBytesReader(w, req.Body, 4096))
	case http.MethodGet: // RFC 6960 A.1: base64 of the request in the path
		var p string
		if p, err = url.PathUnescape(strings.TrimPrefix(req.URL.EscapedPath(), "/")); err == nil {
			der, err = base64.StdEncoding.DecodeString(p)
		}
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/ocsp-response")
	if err != nil {
		w.Write(ocsp.MalformedRequestErrorResponse)
		return
	}
	w.Write(r.respond(der))
}

func (r *Responder) respond(der []byte) []byte {
	q, err := ocsp.ParseRequest(der)
	if err != nil {
		return ocsp.MalformedRequestErrorResponse
	}
	if !r.ours(q) {
		return ocsp.UnauthorizedErrorResponse
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	now := r.now()
	if now.Sub(r.fetched) > maxStale {
		return ocsp.TryLaterErrorResponse
	}
	t := ocsp.Response{Status: ocsp.Good, SerialNumber: q.SerialNumber, Certificate: r.Cert, IssuerHash: q.HashAlgorithm,
		ThisUpdate: r.fetched.UTC(), NextUpdate: now.Add(validity).UTC()}
	if e, ok := r.revoked[q.SerialNumber.String()]; ok {
		t.Status, t.RevokedAt, t.RevocationReason = ocsp.Revoked, e.RevokedAt, e.Reason
	}
	out, err := ocsp.CreateResponse(r.Issuer, r.Cert, t, r.Key)
	if err != nil {
		log.Print(err)
		return ocsp.InternalErrorErrorResponse
	}
	return out
}

func (r *Responder) ours(q *ocsp.Request) bool {
	if !q.HashAlgorithm.Available() {
		return false
	}
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(r.Issuer.RawSubjectPublicKeyInfo, &spki); err != nil {
		return false
	}
	h := q.HashAlgorithm.New()
	h.Write(spki.PublicKey.RightAlign())
	key := h.Sum(nil)
	h.Reset()
	h.Write(r.Issuer.RawSubject)
	return bytes.Equal(key, q.IssuerKeyHash) && bytes.Equal(h.Sum(nil), q.IssuerNameHash)
}
