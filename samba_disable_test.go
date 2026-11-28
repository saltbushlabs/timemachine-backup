package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

type sambaEnabledCall struct {
	username string
	enabled  bool
}

func TestSharesTmplBrowseable(t *testing.T) {
	dir := t.TempDir()
	origShares := sharesConfPath
	origAvahi := avahiServicePath
	t.Cleanup(func() {
		sharesConfPath = origShares
		avahiServicePath = origAvahi
	})
	sharesConfPath = filepath.Join(dir, "shares.conf")
	avahiServicePath = filepath.Join(dir, "timemachine.service")

	st := &State{
		Repos: []*Repo{
			{
				Name:    "active",
				Enabled: true,
				Credentials: []*Credential{
					{Username: "alice", Enabled: true},
				},
			},
			{
				Name:    "disabled-repo",
				Enabled: false,
				Credentials: []*Credential{
					{Username: "bob", Enabled: true},
				},
			},
			{
				Name:    "all-logins-disabled",
				Enabled: true,
				Credentials: []*Credential{
					{Username: "carol", Enabled: false},
				},
			},
			{
				Name:    "no-logins",
				Enabled: true,
			},
		},
	}

	if err := writeConfigs(st); err != nil {
		t.Fatalf("writeConfigs: %v", err)
	}
	smbBytes, err := os.ReadFile(sharesConfPath) //nolint:gosec // test temp file created by t.TempDir
	if err != nil {
		t.Fatalf("read shares.conf: %v", err)
	}

	sections := map[string]string{}
	for _, sec := range strings.Split(string(smbBytes), "\n[")[1:] {
		if name, _, ok := strings.Cut(sec, "]"); ok {
			sections[name] = "[" + sec
		}
	}

	tests := []struct {
		name           string
		wantAvailable  string
		wantBrowseable string
	}{
		{"active", "available = yes", "browseable = yes"},
		{"disabled-repo", "available = no", "browseable = no"},
		{"all-logins-disabled", "available = no", "browseable = no"},
		{"no-logins", "available = no", "browseable = no"},
	}
	for _, tc := range tests {
		sec := sections[tc.name]
		if !strings.Contains(sec, tc.wantAvailable) {
			t.Errorf("share %q missing %q:\n%s", tc.name, tc.wantAvailable, sec)
		}
		if !strings.Contains(sec, tc.wantBrowseable) {
			t.Errorf("share %q missing %q:\n%s", tc.name, tc.wantBrowseable, sec)
		}
	}
}

func TestReconcileUsersSyncsSambaEnabled(t *testing.T) {
	origLookup := userLookupFn
	origSetEnabled := setSambaEnabledFn
	t.Cleanup(func() {
		userLookupFn = origLookup
		setSambaEnabledFn = origSetEnabled
	})

	userLookupFn = func(username string) (*user.User, error) {
		return &user.User{Username: username}, nil
	}

	var calls []sambaEnabledCall
	setSambaEnabledFn = func(username string, enabled bool) error {
		calls = append(calls, sambaEnabledCall{username: username, enabled: enabled})
		return nil
	}

	st := &State{
		Repos: []*Repo{
			{
				Name:    "macbook",
				Enabled: true,
				Credentials: []*Credential{
					{Username: "alice", UID: 20000, Enabled: true},
					{Username: "bob", UID: 20001, Enabled: false},
				},
			},
			{
				Name:    "studio",
				Enabled: false,
				Credentials: []*Credential{
					{Username: "carol", UID: 20002, Enabled: false},
					{Username: "dan", UID: 20003, Enabled: true},
				},
			},
		},
	}

	if err := reconcileUsers(st); err != nil {
		t.Fatalf("reconcileUsers() error = %v", err)
	}

	want := []sambaEnabledCall{
		{username: "alice", enabled: true},
		{username: "bob", enabled: false},
		{username: "carol", enabled: false},
		{username: "dan", enabled: true},
	}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("setSambaEnabled calls = %+v, want %+v", calls, want)
	}

	// Missing passdb entries (volume drift) are logged and skipped instead of aborting boot.
	setSambaEnabledFn = func(username string, _ bool) error {
		if username == "bob" {
			return errors.New("smbpasswd: exit status 1: Failed to find user bob in passdb backend.")
		}
		return nil
	}
	if err := reconcileUsers(st); err != nil {
		t.Fatalf("reconcileUsers() unexpected error on missing passdb entry: %v", err)
	}

	wantErr := errors.New("smbpasswd failed")
	setSambaEnabledFn = func(username string, _ bool) error {
		if username == "bob" {
			return wantErr
		}
		return nil
	}
	if err := reconcileUsers(st); !errors.Is(err, wantErr) {
		t.Fatalf("reconcileUsers() error = %v, want %v", err, wantErr)
	}
}

func newTestWebWithRepo(t *testing.T, credEnabled bool) (*web, *Store, http.Handler, *http.Cookie, string) {
	t.Helper()
	dir := t.TempDir()
	store := &Store{path: filepath.Join(dir, "state.json")}

	origShares := sharesConfPath
	origAvahi := avahiServicePath
	t.Cleanup(func() {
		sharesConfPath = origShares
		avahiServicePath = origAvahi
	})
	sharesConfPath = filepath.Join(dir, "shares.conf")
	avahiServicePath = filepath.Join(dir, "timemachine.service")

	admin := &Admin{Username: "admin", Salt: []byte("salt"), Hash: []byte("hash")}
	if _, err := store.Update(func(st *State) error {
		st.Admin = admin
		st.Repos = []*Repo{
			{
				Name:    "macbook",
				Enabled: true,
				Created: time.Now(),
				Credentials: []*Credential{
					{Username: "alice", UID: firstUID, Enabled: credEnabled, Created: time.Now()},
				},
			},
		}
		st.NextUID = firstUID + 1
		return nil
	}); err != nil {
		t.Fatalf("seed store: %v", err)
	}

	w := newWeb(store, newSupervisor(), newStatsCache(), "tm-test")
	token := "test-session"
	w.mu.Lock()
	w.sessions[token] = session{exp: time.Now().Add(time.Hour), adminID: adminIdentity(admin)}
	w.mu.Unlock()
	cookie := &http.Cookie{
		Name:     sessionCookie,
		Value:    token,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
	}
	return w, store, w.routes(), cookie, sharesConfPath
}

func postToggle(t *testing.T, h http.Handler, cookie *http.Cookie, repo, username string) *http.Response {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/repos/"+repo+"/credentials/"+username+"/toggle", nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Result()
}

func TestToggleCredentialPassdbAndShareState(t *testing.T) {
	origSetEnabled := setSambaEnabledFn
	origCloseShare := closeShareFn
	t.Cleanup(func() {
		setSambaEnabledFn = origSetEnabled
		closeShareFn = origCloseShare
	})

	var calls []sambaEnabledCall
	setSambaEnabledFn = func(username string, enabled bool) error {
		calls = append(calls, sambaEnabledCall{username: username, enabled: enabled})
		return nil
	}
	var closed []string
	closeShareFn = func(name string) {
		closed = append(closed, name)
	}

	_, store, h, cookie, sharesPath := newTestWebWithRepo(t, true)

	// Disable credential.
	resp := postToggle(t, h, cookie, "macbook", "alice")
	if err := resp.Body.Close(); err != nil {
		t.Fatalf("close body: %v", err)
	}
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/repos/macbook" {
		t.Fatalf("disable toggle = %d Location=%q, want 303 /repos/macbook", resp.StatusCode, resp.Header.Get("Location"))
	}
	if want := []sambaEnabledCall{{username: "alice", enabled: false}}; !reflect.DeepEqual(calls, want) {
		t.Fatalf("calls after disable = %+v, want %+v", calls, want)
	}
	if want := []string{"macbook"}; !reflect.DeepEqual(closed, want) {
		t.Fatalf("closed shares after disable = %v, want %v", closed, want)
	}
	st, err := store.Get()
	if err != nil {
		t.Fatalf("store.Get: %v", err)
	}
	if _, c := st.Credential("alice"); c == nil || c.Enabled {
		t.Fatalf("credential after disable = %+v, want Enabled=false", c)
	}
	smbBytes, err := os.ReadFile(sharesPath) //nolint:gosec // test temp file created by t.TempDir
	if err != nil {
		t.Fatalf("read shares.conf: %v", err)
	}
	if !strings.Contains(string(smbBytes), "browseable = no") || !strings.Contains(string(smbBytes), "available = no") {
		t.Fatalf("shares.conf after disable unexpected:\n%s", smbBytes)
	}

	// Re-enable credential.
	resp = postToggle(t, h, cookie, "macbook", "alice")
	if err := resp.Body.Close(); err != nil {
		t.Fatalf("close body: %v", err)
	}
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/repos/macbook" {
		t.Fatalf("enable toggle = %d Location=%q, want 303 /repos/macbook", resp.StatusCode, resp.Header.Get("Location"))
	}
	wantCalls := []sambaEnabledCall{
		{username: "alice", enabled: false},
		{username: "alice", enabled: true},
	}
	if !reflect.DeepEqual(calls, wantCalls) {
		t.Fatalf("calls after re-enable = %+v, want %+v", calls, wantCalls)
	}
	if want := []string{"macbook"}; !reflect.DeepEqual(closed, want) {
		t.Fatalf("closeShare should not run on re-enable; got %v", closed)
	}
	st, err = store.Get()
	if err != nil {
		t.Fatalf("store.Get: %v", err)
	}
	if _, c := st.Credential("alice"); c == nil || !c.Enabled {
		t.Fatalf("credential after re-enable = %+v, want Enabled=true", c)
	}
	smbBytes, err = os.ReadFile(sharesPath) //nolint:gosec // test temp file created by t.TempDir
	if err != nil {
		t.Fatalf("read shares.conf: %v", err)
	}
	if !strings.Contains(string(smbBytes), "browseable = yes") || !strings.Contains(string(smbBytes), "available = yes") {
		t.Fatalf("shares.conf after re-enable unexpected:\n%s", smbBytes)
	}
}

func TestToggleCredentialNotFoundAndSambaError(t *testing.T) {
	origSetEnabled := setSambaEnabledFn
	origCloseShare := closeShareFn
	t.Cleanup(func() {
		setSambaEnabledFn = origSetEnabled
		closeShareFn = origCloseShare
	})

	called := false
	setSambaEnabledFn = func(string, bool) error {
		called = true
		return nil
	}
	closed := false
	closeShareFn = func(string) { closed = true }

	_, store, h, cookie, _ := newTestWebWithRepo(t, true)

	for _, tc := range []struct {
		repo, user string
	}{
		{"missing", "alice"},
		{"macbook", "missing"},
	} {
		resp := postToggle(t, h, cookie, tc.repo, tc.user)
		if err := resp.Body.Close(); err != nil {
			t.Fatalf("close body: %v", err)
		}
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("toggle %s/%s = %d, want 404", tc.repo, tc.user, resp.StatusCode)
		}
	}
	if called || closed {
		t.Fatalf("unexpected side effects on 404: setSambaEnabled=%v closeShare=%v", called, closed)
	}

	setSambaEnabledFn = func(string, bool) error {
		return errors.New("smbpasswd failure")
	}
	resp := postToggle(t, h, cookie, "macbook", "alice")
	if err := resp.Body.Close(); err != nil {
		t.Fatalf("close body: %v", err)
	}
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("toggle on smbpasswd error = %d, want 400", resp.StatusCode)
	}
	if closed {
		t.Fatal("closeShare should not run when setSambaEnabled fails")
	}
	st, err := store.Get()
	if err != nil {
		t.Fatalf("store.Get: %v", err)
	}
	if _, c := st.Credential("alice"); c == nil || !c.Enabled {
		t.Fatalf("credential mutated on smbpasswd error: %+v", c)
	}
}

func TestToggleCredentialRollbackOnStateWriteFailure(t *testing.T) {
	origSetEnabled := setSambaEnabledFn
	origCloseShare := closeShareFn
	t.Cleanup(func() {
		setSambaEnabledFn = origSetEnabled
		closeShareFn = origCloseShare
	})

	_, store, h, cookie, _ := newTestWebWithRepo(t, true)

	var calls []sambaEnabledCall
	setSambaEnabledFn = func(username string, enabled bool) error {
		calls = append(calls, sambaEnabledCall{username: username, enabled: enabled})
		if len(calls) == 1 {
			// Replace state.json with a directory so writeAtomic fails with EISDIR even as root.
			if err := os.Remove(store.path); err != nil {
				return err
			}
			if err := os.Mkdir(store.path, 0o700); err != nil {
				return err
			}
		}
		return nil
	}
	closed := false
	closeShareFn = func(string) { closed = true }

	resp := postToggle(t, h, cookie, "macbook", "alice")
	if err := resp.Body.Close(); err != nil {
		t.Fatalf("close body: %v", err)
	}
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("toggle on state write failure = %d, want 500", resp.StatusCode)
	}
	if closed {
		t.Fatal("closeShare should not run when state persistence fails")
	}

	want := []sambaEnabledCall{
		{username: "alice", enabled: false},
		{username: "alice", enabled: true},
	}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("setSambaEnabled calls = %+v, want rollback sequence %+v", calls, want)
	}
}

func TestResetCredentialPreservesDisabledPassdb(t *testing.T) {
	origSetPass := setSambaPasswordFn
	origSetEnabled := setSambaEnabledFn
	t.Cleanup(func() {
		setSambaPasswordFn = origSetPass
		setSambaEnabledFn = origSetEnabled
	})

	t.Run("disabled login re-applies disabled flag after smbpasswd -a", func(t *testing.T) {
		var passUsers []string
		var enabledCalls []sambaEnabledCall
		setSambaPasswordFn = func(username, _ string) error {
			passUsers = append(passUsers, username)
			return nil
		}
		setSambaEnabledFn = func(username string, enabled bool) error {
			enabledCalls = append(enabledCalls, sambaEnabledCall{username: username, enabled: enabled})
			return nil
		}

		_, _, h, cookie, _ := newTestWebWithRepo(t, false)
		form := url.Values{"password": {"new-strong-password"}}
		req := httptest.NewRequest(http.MethodPost, "/repos/macbook/credentials/alice/reset", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		resp := rec.Result()
		if err := resp.Body.Close(); err != nil {
			t.Fatalf("close body: %v", err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("reset disabled credential = %d, want 200", resp.StatusCode)
		}
		if !reflect.DeepEqual(passUsers, []string{"alice"}) {
			t.Fatalf("setSambaPassword calls = %v, want [alice]", passUsers)
		}
		want := []sambaEnabledCall{{username: "alice", enabled: false}}
		if !reflect.DeepEqual(enabledCalls, want) {
			t.Fatalf("setSambaEnabled calls = %+v, want %+v", enabledCalls, want)
		}
	})

	t.Run("enabled login does not call setSambaEnabled", func(t *testing.T) {
		var enabledCalls []sambaEnabledCall
		setSambaPasswordFn = func(_, _ string) error { return nil }
		setSambaEnabledFn = func(username string, enabled bool) error {
			enabledCalls = append(enabledCalls, sambaEnabledCall{username: username, enabled: enabled})
			return nil
		}

		_, _, h, cookie, _ := newTestWebWithRepo(t, true)
		form := url.Values{"password": {"new-strong-password"}}
		req := httptest.NewRequest(http.MethodPost, "/repos/macbook/credentials/alice/reset", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		resp := rec.Result()
		if err := resp.Body.Close(); err != nil {
			t.Fatalf("close body: %v", err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("reset enabled credential = %d, want 200", resp.StatusCode)
		}
		if len(enabledCalls) != 0 {
			t.Fatalf("unexpected setSambaEnabled calls for enabled credential: %+v", enabledCalls)
		}
	})
}
