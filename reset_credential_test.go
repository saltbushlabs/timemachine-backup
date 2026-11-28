package main

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
)

func postResetCredential(t *testing.T, h http.Handler, cookie *http.Cookie, repo, username, password string) (int, string) {
	t.Helper()
	var body io.Reader
	if password != "" {
		form := url.Values{"password": {password}}
		body = strings.NewReader(form.Encode())
	}
	req := httptest.NewRequest(http.MethodPost, "/repos/"+repo+"/credentials/"+username+"/reset", body)
	if password != "" {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	resp := rec.Result()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if err := resp.Body.Close(); err != nil {
		t.Fatalf("close body: %v", err)
	}
	return resp.StatusCode, string(raw)
}

func TestResetCredentialEnabledClosesShare(t *testing.T) {
	origSetPass := setSambaPasswordFn
	origSetEnabled := setSambaEnabledFn
	origWriteConfigs := writeConfigsFn
	origCloseShare := closeShareFn
	t.Cleanup(func() {
		setSambaPasswordFn = origSetPass
		setSambaEnabledFn = origSetEnabled
		writeConfigsFn = origWriteConfigs
		closeShareFn = origCloseShare
	})

	var events []string
	setSambaPasswordFn = func(username, _ string) error {
		events = append(events, "setPass:"+username)
		return nil
	}
	setSambaEnabledFn = func(username string, enabled bool) error {
		events = append(events, "setEnabled:"+username)
		return nil
	}
	writeConfigsFn = func(st *State) error {
		events = append(events, "writeConfigs")
		return origWriteConfigs(st)
	}
	closeShareFn = func(name string) {
		events = append(events, "closeShare:"+name)
	}

	_, _, h, cookie, _ := newTestWebWithRepo(t, true)
	status, body := postResetCredential(t, h, cookie, "macbook", "alice", "new-strong-password")

	if status != http.StatusOK {
		t.Fatalf("reset enabled credential = %d, want 200", status)
	}
	wantEvents := []string{"setPass:alice", "writeConfigs", "closeShare:macbook"}
	if !reflect.DeepEqual(events, wantEvents) {
		t.Fatalf("event order = %v, want %v", events, wantEvents)
	}
	if !strings.Contains(body, "Login for macbook") ||
		!strings.Contains(body, "alice") ||
		!strings.Contains(body, "new-strong-password") {
		t.Fatalf("response missing expected credential details:\n%s", body)
	}
}

func TestResetCredentialDisabledDoesNotCloseShare(t *testing.T) {
	origSetPass := setSambaPasswordFn
	origSetEnabled := setSambaEnabledFn
	origCloseShare := closeShareFn
	t.Cleanup(func() {
		setSambaPasswordFn = origSetPass
		setSambaEnabledFn = origSetEnabled
		closeShareFn = origCloseShare
	})

	var passUsers []string
	var enabledCalls []sambaEnabledCall
	var closed []string
	setSambaPasswordFn = func(username, _ string) error {
		passUsers = append(passUsers, username)
		return nil
	}
	setSambaEnabledFn = func(username string, enabled bool) error {
		enabledCalls = append(enabledCalls, sambaEnabledCall{username: username, enabled: enabled})
		return nil
	}
	closeShareFn = func(name string) {
		closed = append(closed, name)
	}

	_, _, h, cookie, _ := newTestWebWithRepo(t, false)
	status, body := postResetCredential(t, h, cookie, "macbook", "alice", "disabled-new-pass")

	if status != http.StatusOK {
		t.Fatalf("reset disabled credential = %d, want 200", status)
	}
	if !reflect.DeepEqual(passUsers, []string{"alice"}) {
		t.Fatalf("setSambaPassword calls = %v, want [alice]", passUsers)
	}
	wantEnabled := []sambaEnabledCall{{username: "alice", enabled: false}}
	if !reflect.DeepEqual(enabledCalls, wantEnabled) {
		t.Fatalf("setSambaEnabled calls = %+v, want %+v", enabledCalls, wantEnabled)
	}
	if len(closed) != 0 {
		t.Fatalf("closeShare should not run for disabled login, got %v", closed)
	}
	if !strings.Contains(body, "disabled-new-pass") {
		t.Fatalf("response missing new password:\n%s", body)
	}
}

func TestResetCredentialPasswordErrorDoesNotCloseShare(t *testing.T) {
	origSetPass := setSambaPasswordFn
	origCloseShare := closeShareFn
	t.Cleanup(func() {
		setSambaPasswordFn = origSetPass
		closeShareFn = origCloseShare
	})

	setSambaPasswordFn = func(_, _ string) error {
		return errors.New("smbpasswd failed")
	}
	var closed []string
	closeShareFn = func(name string) {
		closed = append(closed, name)
	}

	_, _, h, cookie, _ := newTestWebWithRepo(t, true)
	status, _ := postResetCredential(t, h, cookie, "macbook", "alice", "new-strong-password")

	if status != http.StatusBadRequest {
		t.Fatalf("reset on setSambaPassword error = %d, want 400", status)
	}
	if len(closed) != 0 {
		t.Fatalf("closeShare should not run when setSambaPassword fails, got %v", closed)
	}
}

func TestRepoPageResetFormHasConfirmation(t *testing.T) {
	_, _, h, cookie, _ := newTestWebWithRepo(t, true)

	req := httptest.NewRequest(http.MethodGet, "/repos/macbook", nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	resp := rec.Result()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if err := resp.Body.Close(); err != nil {
		t.Fatalf("close body: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /repos/macbook = %d, want 200", resp.StatusCode)
	}

	want := `action="/repos/macbook/credentials/alice/reset" onsubmit="return confirm('Generate a new password for alice?')"`
	if !strings.Contains(string(raw), want) {
		t.Fatalf("repo page missing expected reset confirmation %q:\n%s", want, raw)
	}
}
