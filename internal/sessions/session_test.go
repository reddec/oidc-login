package sessions_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/reddec/oidc-login/internal/sessions"
	"github.com/reddec/oidc-login/stores"
)

type testState struct {
	Value string
}

func cookieByName(resp *http.Response, name string) *http.Cookie {
	for _, cookie := range resp.Cookies() {
		if cookie.Name == name {
			return cookie
		}
	}
	return nil
}

func TestCookieStoreDeleteClearsSessionCookie(t *testing.T) {
	store := stores.NewInMemory()
	cookies := sessions.New[testState](sessions.Config{
		Store:      store,
		CookieName: "_session",
		SessionTTL: time.Hour,
	})

	mux := http.NewServeMux()
	mux.HandleFunc("/save", func(writer http.ResponseWriter, request *http.Request) {
		session, err := cookies.New()
		if err != nil {
			http.Error(writer, err.Error(), http.StatusInternalServerError)
			return
		}
		session.State.Value = "value"
		if err := cookies.Save(writer, request, session); err != nil {
			http.Error(writer, err.Error(), http.StatusInternalServerError)
			return
		}
		writer.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/delete", func(writer http.ResponseWriter, request *http.Request) {
		session, err := cookies.Get(request)
		if err != nil {
			http.Error(writer, err.Error(), http.StatusInternalServerError)
			return
		}
		if err := cookies.Delete(writer, request, session); err != nil {
			http.Error(writer, err.Error(), http.StatusInternalServerError)
			return
		}
		writer.WriteHeader(http.StatusNoContent)
	})

	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	client := srv.Client()

	saveResp, err := client.Get(srv.URL + "/save")
	require.NoError(t, err)
	defer saveResp.Body.Close()
	require.Equal(t, http.StatusNoContent, saveResp.StatusCode)

	sessionCookie := cookieByName(saveResp, "_session")
	require.NotNil(t, sessionCookie)
	assert.Equal(t, "/", sessionCookie.Path)
	assert.True(t, sessionCookie.Secure)
	assert.True(t, sessionCookie.HttpOnly)
	assert.Equal(t, http.SameSiteLaxMode, sessionCookie.SameSite)

	req, err := http.NewRequest(http.MethodGet, srv.URL+"/delete", nil)
	require.NoError(t, err)
	req.AddCookie(sessionCookie)
	deleteResp, err := client.Do(req)
	require.NoError(t, err)
	defer deleteResp.Body.Close()
	require.Equal(t, http.StatusNoContent, deleteResp.StatusCode)

	deletionCookie := cookieByName(deleteResp, "_session")
	require.NotNil(t, deletionCookie)
	assert.Empty(t, deletionCookie.Value)
	assert.Equal(t, "/", deletionCookie.Path)
	assert.Negative(t, deletionCookie.MaxAge)
	assert.True(t, deletionCookie.Secure)
	assert.True(t, deletionCookie.HttpOnly)
	assert.Equal(t, http.SameSiteLaxMode, deletionCookie.SameSite)

	stored, err := store.Get(t.Context(), sessionCookie.Value)
	require.NoError(t, err)
	assert.Nil(t, stored)
}
