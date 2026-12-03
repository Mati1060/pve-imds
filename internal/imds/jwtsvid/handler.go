package jwtsvid

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"

	"github.com/wyattanderson/pve-imds/internal/imds"
	"github.com/wyattanderson/pve-imds/internal/imds/openstack"
)

// NewIssueHandler returns an http.HandlerFunc that serves POST /pve-imds/jwtsvid.
//
// The request must be an application/x-www-form-urlencoded POST with a
// non-empty "audience" field. An optional "csr_sha256" field holds the
// SHA-256 of a DER certificate request, as 64 hex digits or base64url (with
// or without padding); the token then carries it in the cnf claim as
// x5rt#S256, which binds it to that request. On success the response body is
// the raw compact-serialized JWT token with Content-Type text/plain.
//
// When the signer has a pool lookup or tag registry, failing to read them
// fails the request (503) rather than issuing a token with fewer claims. A
// <!--#services block in the VM's Notes that cannot be parsed fails it too
// (422).
func NewIssueHandler(signer *Signer, resolver imds.Resolver, name string, ifindex int32) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		audience := r.FormValue("audience")
		if audience == "" {
			http.Error(w, `"audience" form field is required`, http.StatusBadRequest)
			return
		}

		var csrSum []byte
		if v := r.FormValue("csr_sha256"); v != "" {
			sum, err := parseCSRSHA256(v)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			csrSum = sum
		}

		rec, err := resolver.RecordByName(name, ifindex)
		if err != nil {
			http.Error(w, fmt.Sprintf("identity lookup failed: %v", err), http.StatusServiceUnavailable)
			return
		}

		md := openstack.MetadataFromRecord(rec)
		ic := IssueClaims{
			VMID:     rec.VMID,
			UUID:     md.UUID,
			Name:     md.Name,
			Hostname: md.Hostname,
			Meta:     md.Meta,

			CSRSHA256: csrSum,
		}

		if signer.pools != nil {
			pool, ok, err := signer.pools.PoolOf(rec.VMID)
			if err != nil {
				http.Error(w, "pool lookup failed", http.StatusServiceUnavailable)
				return
			}
			if ok {
				ic.Pool = pool
			}
		}
		if signer.tags != nil && len(rec.Config.Tags) > 0 {
			tags, err := signer.tags.Registered(rec.Config.Tags)
			if err != nil {
				http.Error(w, "registered tag lookup failed", http.StatusServiceUnavailable)
				return
			}
			ic.RegisteredTags = tags
		}
		services, err := imds.ParseServicesBlock(rec.Config.Description)
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
			return
		}
		ic.Services = services

		token, err := signer.Issue(ic, audience)
		if err != nil {
			http.Error(w, "token issuance failed", http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, token) //nolint:errcheck
	}
}

// parseCSRSHA256 decodes a SHA-256 digest given as hex or base64url.
func parseCSRSHA256(v string) ([]byte, error) {
	var sum []byte
	var err error
	switch len(v) {
	case 64:
		sum, err = hex.DecodeString(v)
	case 43:
		sum, err = base64.RawURLEncoding.DecodeString(v)
	case 44:
		sum, err = base64.URLEncoding.DecodeString(v)
	default:
		err = errors.New("wrong length")
	}
	if err != nil || len(sum) != sha256.Size {
		return nil, errors.New(`"csr_sha256" must be a SHA-256 digest as 64 hex digits or base64url`)
	}
	return sum, nil
}
