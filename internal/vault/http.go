package vault

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log"
	"math/big"
	"net/http"
	"strings"
	"time"

	"github.com/vmd1-lab/ca/caclient"
)

// Tokens authenticate the in-cluster readers; each is mounted only into its own pod.
type Tokens struct{ StepCA, OCSP string }

// Handler is the ca-vault API. It serves plain HTTP: TLS is terminated by the Tailscale ingress in front of it, and
// a NetworkPolicy limits who can reach it inside the cluster.
func Handler(s *Store, t Tokens) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) })
	mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, caclient.Status{Initialized: s.Initialized()}, nil)
	})
	mux.HandleFunc("POST /v1/init", func(w http.ResponseWriter, r *http.Request) {
		var req caclient.InitRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		err := s.Init(bearer(r), req)
		if err == nil {
			log.Printf("initialised with %d files", len(req.Files))
		}
		reply(w, caclient.Status{Initialized: err == nil}, err)
	})
	material := func(prefix, token string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if !equal(bearer(r), token) {
				reply(w, nil, ErrAuth)
				return
			}
			files, err := s.Files(prefix)
			reply(w, files, err)
		}
	}
	mux.HandleFunc("GET /v1/material/stepca", material("stepca/", t.StepCA))
	mux.HandleFunc("GET /v1/material/ocsp", material("ocsp/", t.OCSP))
	mux.HandleFunc("GET /v1/revocations", func(w http.ResponseWriter, r *http.Request) {
		if tok := bearer(r); !equal(tok, t.OCSP) {
			if err := s.CheckAdmin(tok); err != nil {
				reply(w, nil, err)
				return
			}
		}
		list, err := s.Revocations()
		reply(w, list, err)
	})
	mux.HandleFunc("POST /v1/revocations", func(w http.ResponseWriter, r *http.Request) {
		if err := s.CheckAdmin(bearer(r)); err != nil {
			reply(w, nil, err)
			return
		}
		var rev caclient.Revocation
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&rev); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if n, ok := new(big.Int).SetString(rev.Serial, 10); !ok || n.Sign() <= 0 {
			http.Error(w, "serial must be a positive decimal number", http.StatusBadRequest)
			return
		}
		rev.RevokedAt = time.Now().UTC().Truncate(time.Second)
		err := s.Revoke(rev)
		if err == nil {
			log.Printf("revoked serial %s", rev.Serial)
		}
		reply(w, rev, err)
	})
	return mux
}

func bearer(r *http.Request) string {
	t, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	return t
}

func equal(got, want string) bool {
	return want != "" && subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

func reply(w http.ResponseWriter, v any, err error) {
	switch {
	case err == nil:
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(v)
	case errors.Is(err, ErrAuth):
		http.Error(w, err.Error(), http.StatusUnauthorized)
	case errors.Is(err, ErrInitialized):
		http.Error(w, err.Error(), http.StatusConflict)
	case errors.Is(err, ErrNotInitialized):
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
	default:
		log.Print(err)
		http.Error(w, "internal error", http.StatusInternalServerError)
	}
}
