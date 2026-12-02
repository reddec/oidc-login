package oidclogin

import (
	"cmp"
	"context"
	"crypto/subtle"
	"encoding/gob"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/reddec/oidc-login/internal/sessions"
	"github.com/reddec/oidc-login/internal/utils"
	"github.com/reddec/oidc-login/stores"
)

const (
	stateSize     = 16
	nonceSize     = 16
	logoutTimeout = 30 * time.Second
)

var (
	ErrSessionTokenNotFound = errors.New("session token not found")
	ErrIDTokenNotFound      = errors.New("ID token not found")
	ErrOAuthHasNoIDToken    = errors.New("no ID token in OAuth token")
	ErrOAuthStateMismatch   = errors.New("state mismatch")
	ErrOAuthNonceMismatch   = errors.New("nonce mismatch")
	ErrNotAuthenticated     = errors.New("not authenticated")
)

var errNotApplicable = errors.New("method not applicable")

// OAuthFlow represents set of allowed OAuth flows.
type OAuthFlow uint8

const (
	ClientCredentials OAuthFlow = 0b01 // client provides ID token in Authorization header (Bearer)
	AuthorizationCode OAuthFlow = 0b10 // UI flow with redirects. This flow will always be checked last since it can initiate redirects.
	AllFlows          OAuthFlow = AuthorizationCode | ClientCredentials
)

const (
	Prefix     string = "/oauth2/"         // default prefix for callback and logout. Can be changed by [Config.CallbackPrefix].
	CookieName        = "_session"         // default cookie name.
	SessionTTL        = 7 * 24 * time.Hour // default session TTL.
)

type Config struct {
	// OIDC URL (ex: https://example.com/realm/my-realm).
	IssuerURL string
	// OIDC client name. This value doesn't need to be super secret.
	// Not advisable to share, but not designed to be a secret.
	ClientID string
	// OIDC client secret (aka: confidential mode)
	ClientSecret string
	// (optional) list of OAuth scopes. Default is minimal required: openid - [DefaultScopes]
	Scopes []string
	// (optional) public server URL,
	// if not set system will try to detect it by request URL, X-Forwarded-Host, and X-Forwarded-Proto which is
	// potentially is not secure and can be forged (unless there is secure forward proxy in front)
	ServerURL string
	// (optional) prefix for path for callbacks URL. Default prefix is [Prefix]
	Prefix string
	// (optional) session manager. If not set, default in-memory session store will be used.
	SessionStore sessions.Store
	// (optional) cookie name for session. Default is [CookieName]
	CookieName string
	// (optional) session TTL. Default is [SessionTTL].
	SessionTTL time.Duration
	// (optional) enable X-Forwarded-* support.
	TrustProxy bool
	// (optional) enable session store encryption at-rest. Useless for in-memory store.
	Encrypted bool
	// (optional) handle user post-authorization.
	// If handler returned any error, user will be rejected with 403 code, otherwise it will return 303	StatusSeeOther.
	// Callback may set destination URL via Location header; if header is not set, root server URL will be used.
	// The callback always called for each header-based request (since it's stateless).
	// It's good place for claims-based filtering or sessions.
	PostAuth func(writer http.ResponseWriter, req *http.Request, idToken *oidc.IDToken) error
	// (optional) handle before user authorization (redirect to OIDC portal). The callback will not be called for M2M.
	// If handler returned any error, request will be rejected with 403 code.
	// It's a good place to save current URL in order to redirect user after authorization to the initial page.
	BeforeAuth func(writer http.ResponseWriter, req *http.Request) error
	// (optional) handle situation after ID token refresh.
	// Could be useful to reload profile or something related to user.
	// The callback will not be called for M2M.
	// If handler returned any error, user will be rejected with 403 code.
	PostRefresh func(writer http.ResponseWriter, req *http.Request, idToken *oidc.IDToken) error
	// (optional) tune allowed authorization types. Default - AllFlows
	Flows OAuthFlow
	// (optional) duration before token expiry to proactively refresh.
	// For example, 5*time.Minute refreshes tokens 5 minutes before they expire.
	// Default is 0 (only refresh when expired).
	RefreshBefore time.Duration
	// (optional) handler for 403 Forbidden responses when the user is authenticated
	// but not in any of the allowed groups. If nil, a plain "Forbidden" text response is used.
	ForbiddenHandler func(w http.ResponseWriter, r *http.Request)
	// (optional) logger for messages, default is to std logger
	Logger Logger
}

// New creates new service which handles OIDC (OAuth 2) authorization.
// It will fetch and cache OIDC information on init. Keys rotation will be done automatically.
//
// Service does provide automatic ID token refresh for UI flow.
func New(ctx context.Context, cfg Config) (*OIDC, error) {
	if cfg.Prefix == "" {
		cfg.Prefix = Prefix
	}
	if cfg.Flows == 0 {
		cfg.Flows = AllFlows
	}
	if cfg.CookieName == "" {
		cfg.CookieName = CookieName
	}
	if cfg.SessionTTL <= 0 {
		cfg.SessionTTL = SessionTTL
	}
	if cfg.SessionStore == nil {
		cfg.SessionStore = stores.NewInMemory()
	}
	if cfg.Encrypted {
		cfg.SessionStore = sessions.NewEncryptedStore(cfg.SessionStore)
	}
	if cfg.Logger == nil {
		cfg.Logger = LoggerFunc(func(level Level, message string) {
			log.Println("["+level+"]", "oidc-logger:", message)
		})
	}
	if len(cfg.Scopes) == 0 {
		cfg.Scopes = DefaultScopes()
	}
	cfg.Prefix = strings.TrimRight(cfg.Prefix, "/")

	provider, err := oidc.NewProvider(ctx, cfg.IssuerURL)
	if err != nil {
		return nil, fmt.Errorf("get OIDC provider: %w", err)
	}
	//nolint:tagliatelle
	var claims struct {
		EndSessionURL string `json:"end_session_endpoint"`
	}
	_ = provider.Claims(&claims)

	svc := &OIDC{
		oauthConfig: oauth2.Config{
			ClientID:     cfg.ClientID,
			ClientSecret: cfg.ClientSecret,
			Endpoint:     provider.Endpoint(),
			Scopes:       cfg.Scopes,
		},
		verifier: provider.Verifier(&oidc.Config{
			ClientID: cfg.ClientID,
		}),
		sessions: sessions.New[storeItem](sessions.Config{
			Store:      cfg.SessionStore,
			CookieName: cfg.CookieName,
			SessionTTL: cfg.SessionTTL,
			TrustProxy: cfg.TrustProxy,
		}),
		logoutURL: claims.EndSessionURL,
		config:    cfg,
	}
	mux := http.NewServeMux()
	mux.HandleFunc(svc.config.Prefix+"/callback", func(writer http.ResponseWriter, request *http.Request) {
		if err := svc.handlerCallback(writer, request); err != nil {
			svc.logError("handle callback:", err)
			writer.WriteHeader(http.StatusForbidden)
		}
	})
	mux.HandleFunc(svc.config.Prefix+"/logout", svc.logout)
	svc.mux = mux

	return svc, nil
}

type OIDC struct {
	oauthConfig oauth2.Config
	verifier    *oidc.IDTokenVerifier
	sessions    *sessions.CookieStore[storeItem]
	logoutURL   string
	config      Config
	mux         *http.ServeMux
}

// ServeHTTP handling routes for authorization flows:
//   - Callback: <prefix>/callback
//   - Logout: <prefix>/logout
func (svc *OIDC) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	svc.mux.ServeHTTP(writer, request)
}

// Config for OAUTH. Request is required for detecting public server URL (unless it is defined explicitly).
func (svc *OIDC) Config(req *http.Request) *oauth2.Config {
	return svc.getConfig(req)
}

// SecureFunc is just an alias to [OIDC.Secure] for functional handlers.
func (svc *OIDC) SecureFunc(next http.HandlerFunc, allowedGroups ...string) http.Handler {
	return svc.Secure(next, allowedGroups...)
}

// Secure handler by checking authorization state.
//
// If [ClientCredentials] enabled in [Config.Flows], and Authorization header present, service assumes [ClientCredentials] flow.
// In this case, invalid request will cause 401 if token invalid, or 403 if post-auth callback returned an error.
//
// If [AuthorizationCode] enabled in [Config.Flows], service will try [AuthorizationCode] flow. In this case, invalid request
// will cause login sequence and redirect to IDP.
//
// Optional allowedGroups restricts access to users belonging to at least one of the specified groups.
// If no groups are specified, all authenticated users are allowed.
// Groups are extracted from the "groups" claim in the ID token.
//
// Current ID token get be obtained by [Token] from request.
func (svc *OIDC) Secure(next http.Handler, allowedGroups ...string) http.Handler {
	if len(allowedGroups) > 0 {
		next = svc.restrictGroups(next, allowedGroups)
	}
	return svc.secureHandler(next)
}

// Verify the request using all enabled authentication flows
// without writing HTTP responses or initiating redirects.
//
// Unlike [OIDC.Secure], Verify does not call [Config.PostAuth],
// [Config.PostRefresh], or [Config.BeforeAuth] callbacks, and does not
// refresh expired tokens. It performs cryptographic token verification only.
//
// On success, the returned [oidc.IDToken] can be used to inspect claims.
// To make the token available to [Token], [User], [Email], [Groups], and
// [Belongs] helpers, attach it to the request context with the context
// package.
//
// Returns [ErrNotAuthenticated] when no valid authentication is present.
func (svc *OIDC) Verify(req *http.Request) (*oidc.IDToken, error) {
	idToken, err := svc.verifyClientCredentials(req)
	if !errors.Is(err, errNotApplicable) {
		return idToken, err
	}
	idToken, err = svc.verifyCodeGrant(req)
	if !errors.Is(err, errNotApplicable) {
		return idToken, err
	}
	return nil, ErrNotAuthenticated
}

// verifyClientCredentials verifies a client credentials (M2M) Bearer token
// without writing HTTP responses or invoking postAuth.
func (svc *OIDC) verifyClientCredentials(req *http.Request) (*oidc.IDToken, error) {
	if svc.config.Flows&ClientCredentials == 0 {
		return nil, errNotApplicable
	}
	token, ok := getHeaderToken(req)
	if !ok {
		return nil, errNotApplicable
	}
	idToken, err := svc.verifier.Verify(req.Context(), token)
	if err != nil {
		return nil, fmt.Errorf("verify token: %w", err)
	}
	return idToken, nil
}

// verifyCodeGrant verifies a UI (authorization code) session without
// writing HTTP responses, initiating redirects, or invoking callbacks.
// Token refresh is intentionally skipped: Verify is a read-only check.
func (svc *OIDC) verifyCodeGrant(req *http.Request) (*oidc.IDToken, error) {
	if svc.config.Flows&AuthorizationCode == 0 {
		return nil, errNotApplicable
	}
	session, err := svc.sessions.Get(req)
	if err != nil {
		return nil, errNotApplicable
	}
	if session.State.OAuthToken == nil || session.State.IDToken == nil {
		return nil, errNotApplicable
	}
	// Verify the stored ID token without refreshing.
	// Token refresh requires a ResponseWriter (for cookie updates and
	// callbacks), which Verify intentionally does not provide.
	idToken, err := svc.verifier.Verify(req.Context(), session.State.RawIDToken)
	if err != nil {
		return nil, fmt.Errorf("verify token: %w", err)
	}
	session.State.IDToken = idToken
	return idToken, nil
}

// restrictGroups wraps a handler with a group membership check.
// The ID token must already be present in the request context
// (i.e. this must be called after authentication has succeeded inside secureHandler).
func (svc *OIDC) restrictGroups(next http.Handler, allowedGroups []string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if Belongs(r, allowedGroups...) {
			next.ServeHTTP(w, r)
			return
		}
		svc.forbiddenHandler(w, r)
	})
}

func (svc *OIDC) forbiddenHandler(writer http.ResponseWriter, request *http.Request) {
	handler := svc.config.ForbiddenHandler
	if handler == nil {
		http.Error(writer, "Forbidden", http.StatusForbidden)
		return
	}
	handler(writer, request)
}

func (svc *OIDC) secureHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		// callback or whatever else "ours" - serve here
		if strings.HasPrefix(request.URL.Path, svc.config.Prefix+"/") {
			svc.mux.ServeHTTP(writer, request)
			return
		}
		// M2M flow
		idToken, err := svc.clientCredentials(writer, request)
		if !errors.Is(err, errNotApplicable) {
			if err != nil {
				svc.logError("failed validate access by client credentials flow:", err)
				return
			}
			if idToken != nil {
				next.ServeHTTP(writer, request.WithContext(withToken(request.Context(), idToken)))
				return
			}
		}
		// UI flow
		// note: UI flow should go always last, since it can initiate redirects.
		idToken, err = svc.codeGrant(writer, request)
		if !errors.Is(err, errNotApplicable) {
			if err != nil {
				svc.logError("failed validate access by code-grant flow:", err)
				return
			}
			if idToken != nil {
				next.ServeHTTP(writer, request.WithContext(withToken(request.Context(), idToken)))
				return
			}
		}

		// oops - all methods failed
		writer.WriteHeader(http.StatusUnauthorized)
	})
}

func (svc *OIDC) codeGrant(writer http.ResponseWriter, request *http.Request) (*oidc.IDToken, error) {
	if svc.config.Flows&AuthorizationCode == 0 {
		return nil, errNotApplicable
	}

	session, err := svc.sessions.Get(request)
	if err != nil {
		svc.unauthorizedRequest(writer, request)
		return nil, fmt.Errorf("get session: %w", err)
	}

	if session.State.OAuthToken == nil {
		svc.unauthorizedRequest(writer, request)
		return nil, ErrSessionTokenNotFound
	}

	if session.State.IDToken == nil {
		svc.unauthorizedRequest(writer, request)
		return nil, ErrIDTokenNotFound
	}

	// validate token (refresh if needed)
	if err := svc.validateSession(writer, request, session); err != nil {
		svc.unauthorizedRequest(writer, request)
		return nil, fmt.Errorf("refresh token: %w", err)
	}

	return session.State.IDToken, nil
}

func (svc *OIDC) validateSession(writer http.ResponseWriter, request *http.Request, session *sessions.Session[storeItem]) error {
	// try to refresh token (if needed)
	rawIDToken, err := svc.getIDToken(writer, request, session)
	if err != nil {
		svc.unauthorizedRequest(writer, request)
		return fmt.Errorf("get ID token: %w", err)
	}

	// validate token
	idToken, err := svc.verifier.Verify(request.Context(), rawIDToken)
	if err != nil {
		svc.unauthorizedRequest(writer, request)
		return fmt.Errorf("verify token: %w", err)
	}
	session.State.IDToken = idToken
	return nil
}

func (svc *OIDC) getIDToken(writer http.ResponseWriter, request *http.Request, session *sessions.Session[storeItem]) (string, error) {
	// try to refresh token (if needed)
	tokenSrc := svc.getConfig(request).TokenSource(request.Context(), session.State.OAuthToken)
	if svc.config.RefreshBefore > 0 {
		tokenSrc = oauth2.ReuseTokenSourceWithExpiry(session.State.OAuthToken, tokenSrc, svc.config.RefreshBefore)
	}
	newToken, err := tokenSrc.Token()
	if err != nil {
		return "", fmt.Errorf("refresh token: %w", err)
	}

	// if newToken is the same as saved one, we can return from session.
	// the main problem is that OIDC package retain only minimal required set of fields (ans looses all claims).
	// to prevent - we need to save ID token in parallel with everything else (and pray to gods to not loose it in store).
	if newToken == session.State.OAuthToken {
		return session.State.RawIDToken, nil
	}

	svc.logInfo("token refreshed")

	// token changed
	rawIDToken, ok := newToken.Extra("id_token").(string)
	if !ok {
		// not normal situation - we lost ID token in refresh response
		return "", ErrOAuthHasNoIDToken
	}

	// a bit hacky way to get ID Token (for refresh requires twice verification)
	idToken, err := svc.verifier.Verify(request.Context(), rawIDToken)
	if err != nil {
		return "", fmt.Errorf("verify token: %w", err)
	}
	session.State.IDToken = idToken
	session.State.RawIDToken = rawIDToken

	// call hook on post-refresh
	if err := svc.postRefresh(writer, request, session.State.IDToken); err != nil {
		return "", fmt.Errorf("post-refresh hook failed: %w", err)
	}

	// save new token
	session.State.OAuthToken = newToken
	if err := svc.sessions.Save(writer, request, session); err != nil {
		// ignore session error - request authorized, so we may want to process it instead of dropping.
		svc.logWarn("failed commit session after validation:", err)
	}

	return rawIDToken, nil
}

func (svc *OIDC) clientCredentials(writer http.ResponseWriter, request *http.Request) (*oidc.IDToken, error) {
	if svc.config.Flows&ClientCredentials == 0 {
		return nil, errNotApplicable
	}
	token, ok := getHeaderToken(request)
	if !ok {
		return nil, errNotApplicable
	}

	idToken, err := svc.verifier.Verify(request.Context(), token)
	if err != nil {
		writer.WriteHeader(http.StatusUnauthorized)
		return nil, fmt.Errorf("verify token: %w", err)
	}
	if err := svc.postAuth(writer, request, idToken); err != nil {
		writer.WriteHeader(http.StatusForbidden)
		return nil, fmt.Errorf("headless post-auth: %w", err)
	}
	return idToken, nil
}

// unauthorized request will automatically redirect to OIDC login.
func (svc *OIDC) unauthorizedRequest(writer http.ResponseWriter, request *http.Request) {
	if err := svc.beforeAuth(writer, request); err != nil {
		svc.logWarn("before auth failed:", err)
		writer.WriteHeader(http.StatusForbidden)
		return
	}

	state, err := randString(stateSize)
	if err != nil {
		svc.logError("generate state:", err)
		http.Error(writer, "Internal error", http.StatusInternalServerError)
		return
	}
	nonce, err := randString(nonceSize)
	if err != nil {
		svc.logError("generate nonce:", err)
		http.Error(writer, "Internal error", http.StatusInternalServerError)
		return
	}

	sitePath := request.URL.Path
	if !isLocalPath(sitePath) {
		sitePath = "/"
	}
	if request.URL.RawQuery != "" {
		sitePath += "?" + request.URL.RawQuery
	}

	session, err := svc.sessions.New()
	if err != nil {
		svc.logError("create session:", err)
		http.Error(writer, "Internal error", http.StatusInternalServerError)
		return
	}

	session.State.State = state
	session.State.Nonce = nonce
	session.State.RedirectTo = sitePath

	if err := svc.sessions.Save(writer, request, session); err != nil {
		svc.logError("save session:", err)
		http.Error(writer, "Save session", http.StatusInternalServerError)
		return
	}

	http.Redirect(writer, request, svc.getConfig(request).AuthCodeURL(state, oidc.Nonce(nonce), oauth2.SetAuthURLParam("max_auth_age", "0")), http.StatusFound)
}

func (svc *OIDC) handlerCallback(writer http.ResponseWriter, request *http.Request) error {
	session, err := svc.sessions.Get(request)
	if err != nil {
		return fmt.Errorf("get session: %w", err)
	}

	if err := validateCallbackTransaction(session, request); err != nil {
		return err
	}

	oauth2Token, err := svc.getConfig(request).Exchange(request.Context(), request.URL.Query().Get("code"))
	if err != nil {
		return fmt.Errorf("exchange token: %w", err)
	}

	rawIDToken, ok := oauth2Token.Extra("id_token").(string)
	if !ok {
		return ErrOAuthHasNoIDToken
	}

	idToken, err := svc.verifier.Verify(request.Context(), rawIDToken)
	if err != nil {
		return fmt.Errorf("verify ID token: %w", err)
	}

	if subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(session.State.Nonce)) != 1 {
		return ErrOAuthNonceMismatch
	}

	if err := svc.postAuth(writer, request, idToken); err != nil {
		return fmt.Errorf("post-auth: %w", err)
	}

	if v := writer.Header().Get("Location"); v == "" {
		// redirect to root url if postAuth didn't set location
		redirectTo := session.State.RedirectTo
		if !isLocalPath(redirectTo) {
			redirectTo = ""
		}
		writer.Header().Set("Location", cmp.Or(redirectTo, svc.getServerURL(request)))
	}

	// cleanup session to reduce size
	session.State.State = ""
	session.State.Nonce = ""
	session.State.RedirectTo = ""

	// store tokens to re-use them later
	session.State.OAuthToken = oauth2Token
	session.State.IDToken = idToken
	session.State.RawIDToken = rawIDToken

	if err := svc.sessions.Save(writer, request, session); err != nil {
		svc.logWarn("failed commit session on callback:", err)
		return fmt.Errorf("save session: %w", err) // we cannot continue
	}

	writer.WriteHeader(http.StatusSeeOther)
	return nil
}

func (svc *OIDC) logout(writer http.ResponseWriter, request *http.Request) {
	session, err := svc.sessions.Get(request)
	if err != nil {
		svc.logWarn("get session on logout:", err)
		http.Redirect(writer, request, svc.getServerURL(request), http.StatusFound)
		return
	}

	if err := svc.sessions.Delete(request.Context(), writer, session); err != nil {
		svc.logWarn("destroy session on logout:", err)
	}

	if session.State.RawIDToken != "" {
		svc.requestEndSession(request.Context(), session.State.RawIDToken) // ask OIDC server to terminate session
	}
	http.Redirect(writer, request, svc.getServerURL(request), http.StatusFound)
}

func (svc *OIDC) getServerURL(req *http.Request) string {
	return cmp.Or(svc.config.ServerURL, utils.HTTPInfo(req, svc.config.TrustProxy).ServerURL())
}

func (svc *OIDC) getConfig(req *http.Request) *oauth2.Config {
	cp := svc.oauthConfig
	cp.RedirectURL = svc.getServerURL(req) + svc.config.Prefix + "/callback"
	return &cp
}

func (svc *OIDC) requestEndSession(ctx context.Context, rawToken string) {
	if svc.logoutURL == "" {
		svc.logInfo("IDP is not supporting logout URL")
		return
	}
	endpoint, err := url.Parse(svc.logoutURL)
	if err != nil {
		svc.logWarn("parse logout URL:", err)
		return
	}
	query := endpoint.Query()
	query.Set("id_token_hint", rawToken)
	endpoint.RawQuery = query.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		svc.logWarn("create logout sub-request to IDP:", redactToken(err, rawToken))
		return
	}
	client := &http.Client{
		Timeout: logoutTimeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	res, err := client.Do(req)
	if err != nil {
		svc.logWarn("execute logout sub-request to IDP:", redactToken(err, rawToken))
		return
	}
	defer res.Body.Close() //nolint:errcheck
	_, _ = io.Copy(io.Discard, res.Body)
}

func validateCallbackTransaction(session *sessions.Session[storeItem], request *http.Request) error {
	if session.State.State == "" || session.State.OAuthToken != nil || session.State.IDToken != nil {
		return ErrOAuthStateMismatch
	}
	if session.State.Nonce == "" {
		return ErrOAuthNonceMismatch
	}
	if subtle.ConstantTimeCompare([]byte(request.URL.Query().Get("state")), []byte(session.State.State)) != 1 {
		return ErrOAuthStateMismatch
	}
	return nil
}

func isLocalPath(value string) bool {
	if value == "" || value[0] != '/' || strings.HasPrefix(value, "//") {
		return false
	}
	return !strings.ContainsFunc(value, func(r rune) bool {
		return r == '\\' || unicode.IsControl(r)
	})
}

func redactToken(err error, token string) string {
	if err == nil {
		return ""
	}
	if token == "" {
		return err.Error()
	}
	return strings.ReplaceAll(err.Error(), token, "[REDACTED]")
}

func (svc *OIDC) beforeAuth(writer http.ResponseWriter, request *http.Request) error {
	handler := svc.config.BeforeAuth
	if handler == nil {
		return nil
	}
	return handler(writer, request)
}

func (svc *OIDC) postAuth(writer http.ResponseWriter, request *http.Request, id *oidc.IDToken) error {
	handler := svc.config.PostAuth
	if handler == nil {
		return nil
	}
	return handler(writer, request, id)
}

func (svc *OIDC) postRefresh(writer http.ResponseWriter, request *http.Request, id *oidc.IDToken) error {
	handler := svc.config.PostRefresh
	if handler == nil {
		return nil
	}
	return handler(writer, request, id)
}

func (svc *OIDC) logInfo(messages ...any) {
	svc.config.Logger.Log(LogInfo, fmt.Sprint(messages...))
}

func (svc *OIDC) logWarn(messages ...any) {
	svc.config.Logger.Log(LogWarn, fmt.Sprint(messages...))
}

func (svc *OIDC) logError(messages ...any) {
	svc.config.Logger.Log(LogError, fmt.Sprint(messages...))
}

// DefaultScopes returns default scopes for OIDC (openid, profile, email).
func DefaultScopes() []string {
	return []string{"openid", "profile", "email"}
}

type storeItem struct {
	RawIDToken string
	RedirectTo string
	State      string
	Nonce      string

	OAuthToken *oauth2.Token
	IDToken    *oidc.IDToken
}

//nolint:gochecknoinits
func init() {
	// shim for store
	gob.Register(&oauth2.Token{})
}
