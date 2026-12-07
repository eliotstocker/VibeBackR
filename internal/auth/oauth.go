package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/eliotstocker/vibebackr/internal/domain"
	"github.com/google/uuid"
)

// CIMDCacheTTL defines how long fetched Client ID Metadata Documents are cached before re-fetching.
const CIMDCacheTTL = 5 * time.Minute

// CIMDHTTPClient allows overriding the HTTP client in tests (e.g. httptest.NewTLSServer).
// When nil, FetchCIMDClient uses a default client with SSRF protection and a 5s timeout.
var CIMDHTTPClient *http.Client

var defaultCIMDHTTPClient = &http.Client{
	Timeout: 5 * time.Second,
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

// DCRRegistrationRequest represents RFC 7591 client metadata.
type DCRRegistrationRequest struct {
	ClientName              string   `json:"client_name"`
	RedirectURIs            []string `json:"redirect_uris"`
	GrantTypes              []string `json:"grant_types"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
}

// CIMDMetadata represents an OAuth Client ID Metadata Document (draft-ietf-oauth-client-id-metadata-document).
type CIMDMetadata struct {
	ClientID                string   `json:"client_id"`
	ClientName              string   `json:"client_name"`
	ClientURI               string   `json:"client_uri,omitempty"`
	LogoURI                 string   `json:"logo_uri,omitempty"`
	RedirectURIs            []string `json:"redirect_uris"`
	GrantTypes              []string `json:"grant_types,omitempty"`
	ResponseTypes           []string `json:"response_types,omitempty"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method,omitempty"`
	ClientSecret            string   `json:"client_secret,omitempty"`
}

// IsCIMDClientID returns true if the client_id is formatted as a URL rather than an opaque DCR identifier.
func IsCIMDClientID(clientID string) bool {
	return strings.HasPrefix(clientID, "https://") || strings.HasPrefix(clientID, "http://")
}

// ValidateCIMDURL validates that a client_id URL conforms to draft-ietf-oauth-client-id-metadata-document.
func ValidateCIMDURL(rawURL string) (*url.URL, error) {
	if strings.Contains(rawURL, "#") {
		return nil, errors.New("cimd client_id must not contain a fragment")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, errors.New("invalid cimd client_id url")
	}
	if u.Scheme != "https" {
		return nil, errors.New("cimd client_id must use https scheme")
	}
	if u.Host == "" || u.Hostname() == "" {
		return nil, errors.New("cimd client_id must include a host")
	}
	if u.User != nil {
		return nil, errors.New("cimd client_id must not contain userinfo")
	}
	if u.Path == "" || u.Path == "/" {
		return nil, errors.New("cimd client_id must contain a non-root path")
	}
	for _, seg := range strings.Split(u.Path, "/") {
		if seg == "." || seg == ".." {
			return nil, errors.New("cimd client_id must not contain dot path segments")
		}
	}
	return u, nil
}

func validatePublicCIMDHost(ctx context.Context, host string) error {
	lower := strings.ToLower(host)
	if lower == "localhost" || strings.HasSuffix(lower, ".localhost") || strings.HasSuffix(lower, ".local") {
		return errors.New("cimd host cannot be localhost or local domain")
	}
	if ip := net.ParseIP(host); ip != nil {
		if isNonPublicIP(ip) {
			return errors.New("cimd host cannot be a private or loopback IP")
		}
		return nil
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil || len(addrs) < 1 {
		return errors.New("failed resolving cimd host")
	}
	for _, addr := range addrs {
		if isNonPublicIP(addr.IP) {
			return errors.New("cimd host resolved to a private or loopback IP")
		}
	}
	return nil
}

func isNonPublicIP(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified()
}

// FetchCIMDClient fetches and validates an OAuth Client ID Metadata Document from the given HTTPS URL.
func FetchCIMDClient(ctx context.Context, clientID string) (*domain.OAuthClient, error) {
	u, err := ValidateCIMDURL(clientID)
	if err != nil {
		return nil, err
	}

	httpClient := CIMDHTTPClient
	if httpClient == nil {
		if err := validatePublicCIMDHost(ctx, u.Hostname()); err != nil {
			return nil, err
		}
		httpClient = defaultCIMDHTTPClient
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, clientID, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed fetching cimd document: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("cimd endpoint returned status %d", resp.StatusCode)
	}

	var meta CIMDMetadata
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64*1024)).Decode(&meta); err != nil {
		return nil, errors.New("invalid cimd json document")
	}

	if meta.ClientID != clientID {
		return nil, errors.New("cimd client_id does not match document url")
	}
	if meta.ClientSecret != "" {
		return nil, errors.New("cimd document must not include client_secret")
	}

	authMethod := strings.ToLower(strings.TrimSpace(meta.TokenEndpointAuthMethod))
	if authMethod == "client_secret_post" || authMethod == "client_secret_basic" || authMethod == "client_secret_jwt" {
		return nil, errors.New("cimd document cannot use symmetric secret authentication method")
	}

	if len(meta.RedirectURIs) < 1 {
		return nil, errors.New("cimd document must specify at least one redirect_uri")
	}
	for _, rURI := range meta.RedirectURIs {
		parsedR, rErr := url.Parse(rURI)
		if rErr != nil || parsedR.Scheme == "" {
			return nil, errors.New("cimd document contains invalid redirect_uri")
		}
		scheme := strings.ToLower(parsedR.Scheme)
		if scheme == "javascript" || scheme == "data" || scheme == "vbscript" {
			return nil, errors.New("cimd document contains forbidden redirect_uri scheme")
		}
	}

	grantTypes := meta.GrantTypes
	if len(grantTypes) < 1 {
		grantTypes = []string{"authorization_code", "refresh_token"}
	}
	name := strings.TrimSpace(meta.ClientName)
	if name == "" {
		name = u.Hostname()
	}

	return &domain.OAuthClient{
		ID:           clientID,
		ClientSecret: "",
		ClientName:   name,
		RedirectURIs: meta.RedirectURIs,
		GrantTypes:   grantTypes,
		CreatedAt:    time.Now().UTC(),
	}, nil
}

// GenerateRandomString generates a secure crypto-random hex string.
func GenerateRandomString(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// VerifyPKCE validates code_verifier against code_challenge using S256 or plain.
func VerifyPKCE(verifier, challenge, method string) bool {
	if verifier == "" || challenge == "" {
		return false
	}
	switch strings.ToUpper(method) {
	case "S256":
		h := sha256.Sum256([]byte(verifier))
		computed := base64.RawURLEncoding.EncodeToString(h[:])
		return subtle.ConstantTimeCompare([]byte(computed), []byte(challenge)) == 1
	case "PLAIN", "":
		return subtle.ConstantTimeCompare([]byte(verifier), []byte(challenge)) == 1
	default:
		return false
	}
}

// RegisterClient creates a new OAuth client record per RFC 7591.
func RegisterClient(req DCRRegistrationRequest) *domain.OAuthClient {
	grantTypes := req.GrantTypes
	if len(grantTypes) == 0 {
		grantTypes = []string{"authorization_code", "refresh_token", "client_credentials"}
	}
	name := req.ClientName
	if name == "" {
		name = "Autonomous Agent " + GenerateRandomString(4)
	}

	return &domain.OAuthClient{
		ID:           "client_" + uuid.NewString(),
		ClientSecret: "sec_" + GenerateRandomString(24),
		ClientName:   name,
		RedirectURIs: req.RedirectURIs,
		GrantTypes:   grantTypes,
	}
}

// ValidateRedirectURI checks if the requested redirect URI is permitted for the client.
// Per RFC 8252 (OAuth 2.0 for Native Apps), dynamically assigned loopback ports on localhost/127.0.0.1 are allowed.
func ValidateRedirectURI(client *domain.OAuthClient, uri string) error {
	if uri == "" {
		return errors.New("missing redirect_uri")
	}
	reqU, reqErr := url.Parse(uri)
	if reqErr != nil || reqU.Scheme == "" {
		return errors.New("invalid redirect_uri")
	}
	scheme := strings.ToLower(reqU.Scheme)
	if scheme == "javascript" || scheme == "data" || scheme == "vbscript" {
		return errors.New("forbidden redirect_uri scheme")
	}

	if len(client.RedirectURIs) == 0 {
		host := strings.ToLower(reqU.Hostname())
		if scheme == "http" && (host == "localhost" || host == "127.0.0.1" || host == "::1") {
			return nil
		}
		return errors.New("unauthorized redirect_uri: client has no registered redirect_uris")
	}

	for _, allowed := range client.RedirectURIs {
		if allowed == uri {
			return nil
		}
		// RFC 8252 loopback port flexibility for native clients (e.g. Claude Desktop)
		if allowU, aErr := url.Parse(allowed); aErr == nil {
			if allowU.Scheme == "http" && reqU.Scheme == "http" &&
				allowU.Path == reqU.Path &&
				(allowU.Hostname() == "localhost" || allowU.Hostname() == "127.0.0.1") &&
				(reqU.Hostname() == "localhost" || reqU.Hostname() == "127.0.0.1") {
				return nil
			}
		}
	}
	return errors.New("unauthorized redirect_uri")
}
