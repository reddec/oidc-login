package oidclogin_test

import (
	"bytes"
	"context"
	"encoding/gob"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	oidclogin "github.com/reddec/oidc-login"
)

type testSessionState struct {
	RawIDToken string
	RedirectTo string
	State      string
	Nonce      string
}

type authenticatedSessionState struct {
	State      string
	Nonce      string
	OAuthToken *oauth2.Token
}

type refreshSessionState struct {
	RawIDToken string
	OAuthToken *oauth2.Token
	IDToken    *oidc.IDToken
}

type testStore struct {
	mu     sync.RWMutex
	values map[string][]byte
}

func newTestStore() *testStore {
	return &testStore{values: make(map[string][]byte)}
}

func (ts *testStore) Set(_ context.Context, key string, value []byte, _ time.Duration) error {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	ts.values[key] = bytes.Clone(value)
	return nil
}

func (ts *testStore) Get(_ context.Context, key string) ([]byte, error) {
	ts.mu.RLock()
	defer ts.mu.RUnlock()
	value, ok := ts.values[key]
	if !ok {
		return nil, nil
	}
	return bytes.Clone(value), nil
}

func (ts *testStore) Delete(_ context.Context, key string) error {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	delete(ts.values, key)
	return nil
}

func (ts *testStore) put(t *testing.T, key string, value any) {
	t.Helper()
	require.NoError(t, ts.Set(t.Context(), key, encodeGob(t, value), time.Hour))
}

func (ts *testStore) get(t *testing.T, key string) []byte {
	t.Helper()
	value, err := ts.Get(t.Context(), key)
	require.NoError(t, err)
	require.NotNil(t, value)
	return value
}

func encodeGob(t *testing.T, value any) []byte {
	t.Helper()
	var buf bytes.Buffer
	require.NoError(t, gob.NewEncoder(&buf).Encode(value))
	return buf.Bytes()
}

func decodeGob[T any](t *testing.T, value []byte) T {
	t.Helper()
	var result T
	require.NoError(t, gob.NewDecoder(bytes.NewReader(value)).Decode(&result))
	return result
}

func newSecurityTestService(t *testing.T, store *testStore) *oidclogin.OIDC {
	t.Helper()
	svc, err := oidclogin.New(t.Context(), oidclogin.Config{
		IssuerURL:    testIssuer,
		ClientID:     testClientID,
		ClientSecret: testSecret,
		ServerURL:    "https://app.example",
		SessionStore: store,
		Logger: oidclogin.LoggerFunc(func(oidclogin.Level, string) {
		}),
	})
	require.NoError(t, err)
	return svc
}

func responseCookie(resp *http.Response, name string) *http.Cookie {
	for _, cookie := range resp.Cookies() {
		if cookie.Name == name {
			return cookie
		}
	}
	return nil
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return fn(req)
}

func blockOutboundRequests(t *testing.T) *atomic.Bool {
	t.Helper()
	previous := http.DefaultClient
	var called atomic.Bool
	http.DefaultClient = &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			called.Store(true)
			return nil, fmt.Errorf("unexpected outbound request to %s", req.URL)
		}),
	}
	t.Cleanup(func() {
		http.DefaultClient = previous
	})
	return &called
}

func assertCallbackRejectedBeforeExchange(t *testing.T, stored any, target string) {
	t.Helper()
	store := newTestStore()
	store.put(t, "session-id", stored)
	svc := newSecurityTestService(t, store)
	srv := httptest.NewServer(svc)
	t.Cleanup(srv.Close)
	client := srv.Client()
	outbound := blockOutboundRequests(t)

	req, err := http.NewRequest(http.MethodGet, srv.URL+target, nil)
	require.NoError(t, err)
	req.AddCookie(&http.Cookie{Name: "_session", Value: "session-id"})

	resp, err := client.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)

	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	assert.False(t, outbound.Load(), "callback must be rejected before contacting the token endpoint")
}

func TestCallbackRejectsEmptyStoredState(t *testing.T) {
	assertCallbackRejectedBeforeExchange(t, testSessionState{}, "/oauth2/callback?code=attacker-code")
}

func TestCallbackRejectsEmptyStateWhenQueryHasState(t *testing.T) {
	assertCallbackRejectedBeforeExchange(t, testSessionState{}, "/oauth2/callback?code=attacker-code&state=anything")
}

func TestCallbackRejectsEmptyStoredNonce(t *testing.T) {
	assertCallbackRejectedBeforeExchange(t, testSessionState{State: "state"}, "/oauth2/callback?code=attacker-code&state=state")
}

func TestCallbackRejectsMismatchedState(t *testing.T) {
	assertCallbackRejectedBeforeExchange(t, testSessionState{State: "expected", Nonce: "nonce"}, "/oauth2/callback?code=attacker-code&state=wrong")
}

func TestCallbackRejectsAuthenticatedSession(t *testing.T) {
	assertCallbackRejectedBeforeExchange(t, authenticatedSessionState{
		State:      "state",
		Nonce:      "nonce",
		OAuthToken: &oauth2.Token{AccessToken: "existing"},
	}, "/oauth2/callback?code=attacker-code&state=state")
}

func assertRedirectToStored(t *testing.T, requestPath, expected string) {
	t.Helper()
	store := newTestStore()
	svc := newSecurityTestService(t, store)
	srv := httptest.NewServer(svc.Secure(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusNoContent)
	})))
	t.Cleanup(srv.Close)
	client := srv.Client()
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}

	resp, err := client.Get(srv.URL + requestPath)
	require.NoError(t, err)
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	require.Equal(t, http.StatusFound, resp.StatusCode)

	cookie := responseCookie(resp, "_session")
	require.NotNil(t, cookie)
	state := decodeGob[testSessionState](t, store.get(t, cookie.Value))
	assert.Equal(t, expected, state.RedirectTo)
}

func TestPostAuthRedirectRejectsBackslashPath(t *testing.T) {
	assertRedirectToStored(t, "/%5cevil.example/", "/")
}

func TestPostAuthRedirectRejectsNetworkPath(t *testing.T) {
	assertRedirectToStored(t, "//evil.example/", "/")
}

func TestPostAuthRedirectPreservesLocalPath(t *testing.T) {
	assertRedirectToStored(t, "/private/page?x=1", "/private/page?x=1")
}

func getOAuthTokens(t *testing.T) (string, string, string) {
	t.Helper()
	data := url.Values{
		"grant_type": {"password"},
		"username":   {"test@example.com"},
		"password":   {"testpass"},
		"scope":      {"openid offline_access"},
	}
	req, err := http.NewRequest(http.MethodPost, testIssuer+"/token", strings.NewReader(data.Encode()))
	require.NoError(t, err)
	req.SetBasicAuth(testClientID, testSecret)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	var tokenResp struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		IDToken      string `json:"id_token"`
		Error        string `json:"error"`
	}
	require.NoError(t, json.Unmarshal(body, &tokenResp))
	require.Empty(t, tokenResp.Error, "token endpoint error: %s", tokenResp.Error)
	require.NotEmpty(t, tokenResp.AccessToken)
	require.NotEmpty(t, tokenResp.RefreshToken)
	require.NotEmpty(t, tokenResp.IDToken)
	return tokenResp.AccessToken, tokenResp.RefreshToken, tokenResp.IDToken
}

func TestRefreshPersistsRotatedOAuthToken(t *testing.T) {
	_, refreshToken, rawIDToken := getOAuthTokens(t)
	store := newTestStore()
	svc := newSecurityTestService(t, store)

	verifyReq := httptest.NewRequest(http.MethodGet, "/protected", nil)
	verifyReq.Header.Set("Authorization", "Bearer "+rawIDToken)
	idToken, err := svc.Verify(verifyReq)
	require.NoError(t, err)

	store.put(t, "session-id", refreshSessionState{
		RawIDToken: rawIDToken,
		OAuthToken: &oauth2.Token{
			AccessToken:  "expired-access-token",
			RefreshToken: refreshToken,
			Expiry:       time.Now().Add(-time.Hour),
		},
		IDToken: idToken,
	})

	srv := httptest.NewServer(svc.Secure(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusNoContent)
	})))
	t.Cleanup(srv.Close)

	req, err := http.NewRequest(http.MethodGet, srv.URL+"/protected", nil)
	require.NoError(t, err)
	req.AddCookie(&http.Cookie{Name: "_session", Value: "session-id"})
	resp, err := srv.Client().Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	require.Equal(t, http.StatusNoContent, resp.StatusCode)

	state := decodeGob[refreshSessionState](t, store.get(t, "session-id"))
	require.NotNil(t, state.OAuthToken)
	assert.NotEqual(t, "expired-access-token", state.OAuthToken.AccessToken)
	assert.NotEmpty(t, state.OAuthToken.RefreshToken)
}

type logCollector struct {
	mu       sync.Mutex
	messages []string
}

func (lc *logCollector) Log(_ oidclogin.Level, message string) {
	lc.mu.Lock()
	defer lc.mu.Unlock()
	lc.messages = append(lc.messages, message)
}

func (lc *logCollector) String() string {
	lc.mu.Lock()
	defer lc.mu.Unlock()
	return strings.Join(lc.messages, "\n")
}

func newFakeProvider(t *testing.T, endSessionURL string) string {
	t.Helper()
	mux := http.NewServeMux()
	var srv *httptest.Server
	mux.HandleFunc("/.well-known/openid-configuration", func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(writer).Encode(map[string]any{
			"issuer":                                srv.URL,
			"authorization_endpoint":                srv.URL + "/auth",
			"token_endpoint":                        srv.URL + "/token",
			"jwks_uri":                              srv.URL + "/keys",
			"end_session_endpoint":                  endSessionURL,
			"response_types_supported":              []string{"code"},
			"subject_types_supported":               []string{"public"},
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv.URL
}

func newFakeProviderService(t *testing.T, issuer string, store *testStore, logger oidclogin.Logger) *oidclogin.OIDC {
	t.Helper()
	svc, err := oidclogin.New(t.Context(), oidclogin.Config{
		IssuerURL:    issuer,
		ClientID:     "client",
		ClientSecret: "secret",
		ServerURL:    "https://app.example",
		SessionStore: store,
		Logger:       logger,
	})
	require.NoError(t, err)
	return svc
}

func performLogout(t *testing.T, svc *oidclogin.OIDC) *http.Response {
	t.Helper()
	srv := httptest.NewServer(svc)
	t.Cleanup(srv.Close)
	client := srv.Client()
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	req, err := http.NewRequest(http.MethodGet, srv.URL+"/oauth2/logout", nil)
	require.NoError(t, err)
	req.AddCookie(&http.Cookie{Name: "_session", Value: "session-id"})
	resp, err := client.Do(req)
	require.NoError(t, err)
	return resp
}

func TestLogoutRedactsIDTokenFromLogs(t *testing.T) {
	store := newTestStore()
	store.put(t, "session-id", testSessionState{RawIDToken: "secret-token"})
	logs := &logCollector{}
	issuer := newFakeProvider(t, "http://127.0.0.1:1/logout")
	svc := newFakeProviderService(t, issuer, store, logs)

	resp := performLogout(t, svc)
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)

	require.Equal(t, http.StatusFound, resp.StatusCode)
	assert.NotContains(t, logs.String(), "secret-token")
	assert.Contains(t, logs.String(), "[REDACTED]")
}

func TestLogoutDoesNotFollowEndSessionRedirect(t *testing.T) {
	var targetHit atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		targetHit.Store(true)
		writer.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(target.Close)
	endSession := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		http.Redirect(writer, request, target.URL, http.StatusFound)
	}))
	t.Cleanup(endSession.Close)

	store := newTestStore()
	store.put(t, "session-id", testSessionState{RawIDToken: "secret-token"})
	logs := &logCollector{}
	issuer := newFakeProvider(t, endSession.URL)
	svc := newFakeProviderService(t, issuer, store, logs)

	resp := performLogout(t, svc)
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)

	require.Equal(t, http.StatusFound, resp.StatusCode)
	assert.False(t, targetHit.Load(), "logout must not follow the IdP redirect")
}
