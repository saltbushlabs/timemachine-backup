package main

import (
	"crypto/rand"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type testResp struct {
	status  int
	header  http.Header
	cookies []*http.Cookie
	body    string
}

func doTestReq(t *testing.T, h http.Handler, method, target string, form url.Values, cookie *http.Cookie) testResp {
	t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req := httptest.NewRequest(method, target, body)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	resp := rec.Result()
	b, err := io.ReadAll(resp.Body)
	if closeErr := resp.Body.Close(); closeErr != nil {
		t.Fatalf("close body: %v", closeErr)
	}
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return testResp{
		status:  resp.StatusCode,
		header:  resp.Header,
		cookies: resp.Cookies(),
		body:    string(b),
	}
}

func getSessionCookie(cookies []*http.Cookie) *http.Cookie {
	for _, c := range cookies {
		if c.Name == sessionCookie {
			return c
		}
	}
	return nil
}

func TestSessionInvalidatedAfterResetAdmin(t *testing.T) {
	store := &Store{path: filepath.Join(t.TempDir(), "state.json")}
	w := newWeb(store, newSupervisor(), newStatsCache(), "tm-test")
	h := w.routes()

	setupForm := url.Values{
		"username": {"admin"},
		"password": {"correct-horse-battery"},
		"confirm":  {"correct-horse-battery"},
	}

	// Create initial admin via /setup and confirm session accesses /.
	resp := doTestReq(t, h, http.MethodPost, "/setup", setupForm, nil)
	if resp.status != http.StatusSeeOther || resp.header.Get("Location") != "/" {
		t.Fatalf("POST /setup (initial) = %d Location=%q, want 303 /", resp.status, resp.header.Get("Location"))
	}
	oldSess := getSessionCookie(resp.cookies)
	if oldSess == nil || oldSess.Value == "" {
		t.Fatalf("POST /setup (initial) missing session cookie")
	}

	resp = doTestReq(t, h, http.MethodGet, "/", nil, oldSess)
	if resp.status != http.StatusOK {
		t.Fatalf("GET / (initial session) = %d, want 200", resp.status)
	}

	// Simulate reset-admin clearing st.Admin.
	if _, err := store.Update(func(st *State) error {
		st.Admin = nil
		return nil
	}); err != nil {
		t.Fatalf("reset admin: %v", err)
	}

	// Old session must redirect to /setup while admin is unset.
	resp = doTestReq(t, h, http.MethodGet, "/", nil, oldSess)
	if resp.status != http.StatusSeeOther || resp.header.Get("Location") != "/setup" {
		t.Fatalf("GET / (after reset-admin) = %d Location=%q, want 303 /setup", resp.status, resp.header.Get("Location"))
	}

	// Re-create admin via /setup using the same username and password (fresh salt).
	resp = doTestReq(t, h, http.MethodPost, "/setup", setupForm, nil)
	if resp.status != http.StatusSeeOther || resp.header.Get("Location") != "/" {
		t.Fatalf("POST /setup (re-create) = %d Location=%q, want 303 /", resp.status, resp.header.Get("Location"))
	}
	newSess := getSessionCookie(resp.cookies)
	if newSess == nil || newSess.Value == "" || newSess.Value == oldSess.Value {
		t.Fatalf("POST /setup (re-create) unexpected session cookie: %+v", newSess)
	}

	// Old pre-reset session must be rejected with 303 to /login.
	resp = doTestReq(t, h, http.MethodGet, "/", nil, oldSess)
	if resp.status != http.StatusSeeOther || resp.header.Get("Location") != "/login" {
		t.Fatalf("GET / (old session after re-setup) = %d Location=%q, want 303 /login", resp.status, resp.header.Get("Location"))
	}

	// New session must work.
	resp = doTestReq(t, h, http.MethodGet, "/", nil, newSess)
	if resp.status != http.StatusOK {
		t.Fatalf("GET / (new session after re-setup) = %d, want 200", resp.status)
	}
}

func TestSessionRejectedWhenAdminChangedExternally(t *testing.T) {
	store := &Store{path: filepath.Join(t.TempDir(), "state.json")}
	w := newWeb(store, newSupervisor(), newStatsCache(), "tm-test")
	h := w.routes()

	resp := doTestReq(t, h, http.MethodPost, "/setup", url.Values{
		"username": {"admin"},
		"password": {"correct-horse-battery"},
		"confirm":  {"correct-horse-battery"},
	}, nil)
	if resp.status != http.StatusSeeOther || resp.header.Get("Location") != "/" {
		t.Fatalf("POST /setup = %d Location=%q, want 303 /", resp.status, resp.header.Get("Location"))
	}
	sess := getSessionCookie(resp.cookies)
	if sess == nil || sess.Value == "" {
		t.Fatalf("POST /setup missing session cookie")
	}

	// Replace st.Admin directly in state (without calling /setup on w).
	if _, err := store.Update(func(st *State) error {
		salt := make([]byte, 16)
		_, _ = rand.Read(salt)
		st.Admin = &Admin{
			Username: "admin",
			Salt:     salt,
			Hash:     hashPassword("correct-horse-battery", salt),
		}
		return nil
	}); err != nil {
		t.Fatalf("update admin externally: %v", err)
	}

	resp = doTestReq(t, h, http.MethodGet, "/", nil, sess)
	if resp.status != http.StatusSeeOther || resp.header.Get("Location") != "/login" {
		t.Fatalf("GET / (after external admin change) = %d Location=%q, want 303 /login", resp.status, resp.header.Get("Location"))
	}

	w.mu.Lock()
	_, exists := w.sessions[sess.Value]
	w.mu.Unlock()
	if exists {
		t.Fatalf("stale session %q was not removed from sessions map", sess.Value)
	}
}

func TestExpiredSessionRejectedAndRemoved(t *testing.T) {
	store := &Store{path: filepath.Join(t.TempDir(), "state.json")}
	w := newWeb(store, newSupervisor(), newStatsCache(), "tm-test")
	h := w.routes()

	resp := doTestReq(t, h, http.MethodPost, "/setup", url.Values{
		"username": {"admin"},
		"password": {"correct-horse-battery"},
		"confirm":  {"correct-horse-battery"},
	}, nil)
	if resp.status != http.StatusSeeOther || resp.header.Get("Location") != "/" {
		t.Fatalf("POST /setup = %d Location=%q, want 303 /", resp.status, resp.header.Get("Location"))
	}
	sess := getSessionCookie(resp.cookies)
	if sess == nil || sess.Value == "" {
		t.Fatalf("POST /setup missing session cookie")
	}

	// Force session expiry in the past.
	w.mu.Lock()
	s := w.sessions[sess.Value]
	s.exp = time.Now().Add(-time.Minute)
	w.sessions[sess.Value] = s
	w.mu.Unlock()

	resp = doTestReq(t, h, http.MethodGet, "/", nil, sess)
	if resp.status != http.StatusSeeOther || resp.header.Get("Location") != "/login" {
		t.Fatalf("GET / (expired session) = %d Location=%q, want 303 /login", resp.status, resp.header.Get("Location"))
	}

	w.mu.Lock()
	_, exists := w.sessions[sess.Value]
	w.mu.Unlock()
	if exists {
		t.Fatalf("expired session %q was not removed from sessions map", sess.Value)
	}
}
