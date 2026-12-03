package jwtsvid

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	josejwt "github.com/go-jose/go-jose/v4/jwt"
	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/wyattanderson/pve-imds/internal/config"
	"github.com/wyattanderson/pve-imds/internal/identity"
	"github.com/wyattanderson/pve-imds/internal/pvepool"
	"github.com/wyattanderson/pve-imds/internal/pvetags"
	"github.com/wyattanderson/pve-imds/internal/vmconfig"
)

// fakeResolver returns a fixed VMRecord, or an error when rec is nil.
type fakeResolver struct {
	rec *identity.VMRecord
	err error
}

func (f *fakeResolver) RecordByName(_ string, _ int32) (*identity.VMRecord, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.rec, nil
}

func testRecord() *identity.VMRecord {
	return &identity.VMRecord{
		Node:     "pve-node1",
		VMID:     100,
		NetIndex: 0,
		IfIndex:  3,
		Config: &vmconfig.VMConfig{
			Name: "test-vm",
			SMBIOS: map[string]string{
				"uuid": "86f5aa5e-08a3-40cb-a642-efad20b5b061",
			},
			Tags: []string{"prod"},
			Raw:  map[string]string{},
		},
	}
}

func testHandlerSigner(t *testing.T) (*Signer, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	cfg := config.JWTSVIDConfig{TrustDomain: "pve.example.com", TokenTTL: 5 * time.Minute}
	s, err := newSignerFromKey(cfg, key)
	require.NoError(t, err)
	return s, key
}

func postForm(t *testing.T, handler http.Handler, form url.Values) *http.Response {
	t.Helper()
	req := httptest.NewRequestWithContext(
		context.Background(),
		http.MethodPost,
		"/pve-imds/jwtsvid",
		strings.NewReader(form.Encode()),
	)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	return w.Result()
}

func TestIssueHandlerRejectsGET(t *testing.T) {
	s, _ := testHandlerSigner(t)
	handler := NewIssueHandler(s, &fakeResolver{rec: testRecord()}, "tap100i0", 3)

	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/pve-imds/jwtsvid", nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	assert.Equal(t, http.StatusMethodNotAllowed, w.Code)
}

func TestIssueHandlerMissingAudience(t *testing.T) {
	s, _ := testHandlerSigner(t)
	handler := NewIssueHandler(s, &fakeResolver{rec: testRecord()}, "tap100i0", 3)

	resp := postForm(t, handler, url.Values{})
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

func TestIssueHandlerEmptyAudience(t *testing.T) {
	s, _ := testHandlerSigner(t)
	handler := NewIssueHandler(s, &fakeResolver{rec: testRecord()}, "tap100i0", 3)

	resp := postForm(t, handler, url.Values{"audience": {""}})
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

func TestIssueHandlerSuccess(t *testing.T) {
	s, key := testHandlerSigner(t)
	handler := NewIssueHandler(s, &fakeResolver{rec: testRecord()}, "tap100i0", 3)

	resp := postForm(t, handler, url.Values{"audience": {"https://example.com"}})
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "text/plain", resp.Header.Get("Content-Type"))

	// Read and parse the raw token.
	body := make([]byte, 4096)
	n, _ := resp.Body.Read(body)
	token := strings.TrimSpace(string(body[:n]))

	tok, err := josejwt.ParseSigned(token, []jose.SignatureAlgorithm{jose.RS256})
	require.NoError(t, err)

	var claims map[string]any
	require.NoError(t, tok.Claims(&key.PublicKey, &claims))

	assert.Equal(t, "spiffe://pve.example.com/100", claims["sub"])
	assert.Equal(t, "86f5aa5e-08a3-40cb-a642-efad20b5b061", claims["uuid"])
	assert.Equal(t, "test-vm", claims["name"])
}

func TestIssueHandlerResolverError(t *testing.T) {
	s, _ := testHandlerSigner(t)
	handler := NewIssueHandler(s, &fakeResolver{err: errors.New("not found")}, "tap100i0", 3)

	resp := postForm(t, handler, url.Values{"audience": {"https://example.com"}})
	assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
}

// issueClaims posts form to handler and returns the verified claims.
func issueClaims(t *testing.T, handler http.Handler, key *rsa.PrivateKey, form url.Values) map[string]any {
	t.Helper()
	resp := postForm(t, handler, form)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(body))

	tok, err := josejwt.ParseSigned(string(body), []jose.SignatureAlgorithm{jose.RS256})
	require.NoError(t, err)
	var claims map[string]any
	require.NoError(t, tok.Claims(&key.PublicKey, &claims))
	return claims
}

// lookupSigner returns a signer that reads pools and registered tags from an
// in-memory /etc/pve.
func lookupSigner(t *testing.T, userCfg, datacenterCfg string) (*Signer, *rsa.PrivateKey) {
	t.Helper()
	fs := afero.NewMemMapFs()
	require.NoError(t, afero.WriteFile(fs, pvepool.DefaultUserCfgPath, []byte(userCfg), 0o640))
	require.NoError(t, afero.WriteFile(fs, pvetags.DefaultDatacenterCfgPath, []byte(datacenterCfg), 0o640))

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	cfg := config.JWTSVIDConfig{TrustDomain: "px.example.com", TokenTTL: 5 * time.Minute}
	s, err := newSignerFromKey(cfg, key,
		WithPools(pvepool.New(fs, pvepool.DefaultUserCfgPath)),
		WithTagRegistry(pvetags.New(fs, pvetags.DefaultDatacenterCfgPath)))
	require.NoError(t, err)
	return s, key
}

func TestIssueHandlerPVEProvisionerClaims(t *testing.T) {
	s, key := lookupSigner(t,
		"pool:relay::100,101::\n",
		"registered-tags: netbird;pve-imds-k8s\n")
	rec := testRecord()
	rec.Config.Tags = []string{"prod", "netbird"}
	rec.Config.Description = "Relay VM\n<!--#services\n- relay.anycast\n-->\n"
	handler := NewIssueHandler(s, &fakeResolver{rec: rec}, "tap100i0", 3)

	csr := []byte("a DER certificate request")
	sum := sha256.Sum256(csr)
	claims := issueClaims(t, handler, key, url.Values{
		"audience":   {"https://ca.example.com/1.0/sign#pve/px"},
		"csr_sha256": {hex.EncodeToString(sum[:])},
	})

	assert.Equal(t, "spiffe://px.example.com/100", claims["sub"])
	assert.Equal(t, "relay", claims["pool"])
	assert.Equal(t, []any{"netbird"}, claims["registered_tags"])
	assert.Equal(t, []any{"relay.anycast"}, claims["services"])
	assert.Equal(t, map[string]any{"x5rt#S256": base64.RawURLEncoding.EncodeToString(sum[:])}, claims["cnf"])

	// The existing claims OpenBao roles bind to are unchanged.
	assert.Equal(t, map[string]any{"pve:vmid": "100", "pve:node": "pve-node1", "prod": "", "netbird": ""}, claims["meta"])
}

func TestIssueHandlerOmitsEmptyClaims(t *testing.T) {
	s, key := lookupSigner(t, "pool:other::200::\n", "")
	handler := NewIssueHandler(s, &fakeResolver{rec: testRecord()}, "tap100i0", 3)

	claims := issueClaims(t, handler, key, url.Values{"audience": {"https://example.com"}})
	for _, c := range []string{"pool", "registered_tags", "services", "cnf"} {
		assert.NotContains(t, claims, c)
	}
}

func TestIssueHandlerCSRSHA256Encodings(t *testing.T) {
	s, key := testHandlerSigner(t)
	handler := NewIssueHandler(s, &fakeResolver{rec: testRecord()}, "tap100i0", 3)
	sum := sha256.Sum256([]byte("csr"))
	want := map[string]any{"x5rt#S256": base64.RawURLEncoding.EncodeToString(sum[:])}

	for _, v := range []string{
		hex.EncodeToString(sum[:]),
		strings.ToUpper(hex.EncodeToString(sum[:])),
		base64.RawURLEncoding.EncodeToString(sum[:]),
		base64.URLEncoding.EncodeToString(sum[:]),
	} {
		claims := issueClaims(t, handler, key, url.Values{"audience": {"a"}, "csr_sha256": {v}})
		assert.Equal(t, want, claims["cnf"], v)
	}
}

func TestIssueHandlerRejectsBadCSRSHA256(t *testing.T) {
	s, _ := testHandlerSigner(t)
	handler := NewIssueHandler(s, &fakeResolver{rec: testRecord()}, "tap100i0", 3)
	sum := sha256.Sum256([]byte("csr"))

	for _, v := range []string{
		"abc",
		hex.EncodeToString(sum[:31]),
		strings.Repeat("z", 64),
		base64.StdEncoding.EncodeToString(append(sum[:31], 0xfb)), // '+' or '/' is not base64url
	} {
		resp := postForm(t, handler, url.Values{"audience": {"a"}, "csr_sha256": {v}})
		assert.Equal(t, http.StatusBadRequest, resp.StatusCode, v)
	}
}

func TestIssueHandlerInvalidServicesBlock(t *testing.T) {
	s, _ := testHandlerSigner(t)
	rec := testRecord()
	rec.Config.Description = "<!--#services\n- '*.example.com'\n-->"
	handler := NewIssueHandler(s, &fakeResolver{rec: rec}, "tap100i0", 3)

	resp := postForm(t, handler, url.Values{"audience": {"a"}})
	assert.Equal(t, http.StatusUnprocessableEntity, resp.StatusCode)
}

type failingPools struct{}

func (failingPools) PoolOf(int) (string, bool, error) { return "", false, errors.New("boom") }

func TestIssueHandlerPoolLookupFails(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	s, err := newSignerFromKey(config.JWTSVIDConfig{TrustDomain: "px", TokenTTL: time.Minute}, key, WithPools(failingPools{}))
	require.NoError(t, err)
	handler := NewIssueHandler(s, &fakeResolver{rec: testRecord()}, "tap100i0", 3)

	resp := postForm(t, handler, url.Values{"audience": {"a"}})
	assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
}
