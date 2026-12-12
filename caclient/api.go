package caclient

import "time"

// The ca-vault API, shared by the CLI and the servers.

// InitRequest uploads the server's key material. Files are keyed "stepca/<name>" or "ocsp/<name>".
type InitRequest struct {
	AdminToken string            `json:"admin_token"`
	Files      map[string][]byte `json:"files"`
}

type Status struct {
	Initialized bool `json:"initialized"`
}

// Revocation is one ledger entry; Serial is the certificate serial number in decimal.
type Revocation struct {
	Serial    string    `json:"serial"`
	RevokedAt time.Time `json:"revoked_at"`
	Reason    int       `json:"reason"` // RFC 5280 CRLReason
}

// Placeholders in the uploaded ca.json, filled in where step-ca runs.
const (
	DirPlaceholder = "__DIR__"
	DBPlaceholder  = "__DB__"
)
