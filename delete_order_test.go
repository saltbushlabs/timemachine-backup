package main

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func newAuthedTestWeb(t *testing.T, repos ...*Repo) (*Store, http.Handler, *http.Cookie) {
	t.Helper()
	store := &Store{path: filepath.Join(t.TempDir(), "state.json")}
	admin := &Admin{Username: "admin", Salt: []byte("salt"), Hash: []byte("hash")}
	if _, err := store.Update(func(st *State) error {
		st.Admin = admin
		st.Repos = repos
		return nil
	}); err != nil {
		t.Fatalf("seed store: %v", err)
	}
	w := newWeb(store, newSupervisor(), newStatsCache(), "tm-test")
	t.Cleanup(w.wipeWG.Wait)
	const tok = "test-session-token"
	w.mu.Lock()
	w.sessions[tok] = session{exp: time.Now().Add(time.Hour), adminID: adminIdentity(admin)}
	w.mu.Unlock()
	cookie := &http.Cookie{
		Name:     sessionCookie,
		Value:    tok,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
	}
	return store, w.routes(), cookie
}

func postForm(t *testing.T, h http.Handler, target string, form url.Values, cookie *http.Cookie) (int, http.Header, string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, target, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	resp := rec.Result()
	body, err := io.ReadAll(resp.Body)
	if closeErr := resp.Body.Close(); closeErr != nil {
		t.Fatalf("close body: %v", closeErr)
	}
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return resp.StatusCode, resp.Header, string(body)
}

func stubDeleteHooks(t *testing.T) {
	t.Helper()
	origWrite := writeConfigsFn
	origClose := closeShareFn
	origDelete := deleteUserFn
	origRename := renameFn
	origRemoveAll := removeAllFn
	origRepoPath := repoPathFn
	renameFn = func(oldpath, newpath string) error {
		t.Fatalf("unexpected renameFn(%q, %q)", oldpath, newpath)
		return nil
	}
	removeAllFn = func(path string) error {
		t.Fatalf("unexpected removeAllFn(%q)", path)
		return nil
	}
	t.Cleanup(func() {
		writeConfigsFn = origWrite
		closeShareFn = origClose
		deleteUserFn = origDelete
		renameFn = origRename
		removeAllFn = origRemoveAll
		repoPathFn = origRepoPath
	})
}

func TestDeleteRepoOrdering(t *testing.T) {
	stubDeleteHooks(t)

	store, h, cookie := newAuthedTestWeb(t, &Repo{
		Name:    "macbook",
		Enabled: true,
		Credentials: []*Credential{
			{Username: "alice", UID: 20000, Enabled: true},
			{Username: "bob", UID: 20001, Enabled: true},
		},
	})

	var events []string
	writeConfigsFn = func(st *State) error {
		if st.Repo("macbook") != nil {
			t.Errorf("writeConfigs received state that still contains deleted repo")
		}
		persisted, err := store.Get()
		if err != nil {
			t.Fatalf("store.Get inside writeConfigs: %v", err)
		}
		if persisted.Repo("macbook") != nil {
			t.Errorf("state.json was not saved before writeConfigs")
		}
		events = append(events, "writeConfigs")
		return nil
	}
	closeShareFn = func(name string) {
		events = append(events, "closeShare:"+name)
	}
	deleteUserFn = func(username string) error {
		events = append(events, "deleteUser:"+username)
		return nil
	}

	status, hdr, body := postForm(t, h, "/repos/macbook/delete", url.Values{"confirm": {"macbook"}}, cookie)
	if status != http.StatusSeeOther || hdr.Get("Location") != "/" {
		t.Fatalf("POST /repos/macbook/delete = %d Location=%q body=%q, want 303 /", status, hdr.Get("Location"), body)
	}

	want := []string{
		"writeConfigs",
		"closeShare:macbook",
		"deleteUser:alice",
		"deleteUser:bob",
	}
	if !reflect.DeepEqual(events, want) {
		t.Fatalf("call order = %v, want %v", events, want)
	}
}

func TestDeleteRepoDeleteUserFailure(t *testing.T) {
	stubDeleteHooks(t)

	_, h, cookie := newAuthedTestWeb(t, &Repo{
		Name:    "macbook",
		Enabled: true,
		Credentials: []*Credential{
			{Username: "alice", UID: 20000, Enabled: true},
			{Username: "bob", UID: 20001, Enabled: true},
		},
	})

	var events []string
	writeConfigsFn = func(_ *State) error {
		events = append(events, "writeConfigs")
		return nil
	}
	closeShareFn = func(name string) {
		events = append(events, "closeShare:"+name)
	}
	deleteUserFn = func(username string) error {
		events = append(events, "deleteUser:"+username)
		if username == "alice" {
			return errors.New("userdel: user alice is currently used by process 42")
		}
		return nil
	}
	var trashPath string
	renameFn = func(oldpath, newpath string) error {
		if filepath.Dir(newpath) != filepath.Dir(oldpath) {
			t.Errorf("renameFn newpath dir = %q, want %q", filepath.Dir(newpath), filepath.Dir(oldpath))
		}
		if !strings.HasPrefix(filepath.Base(newpath), deletingPrefix+"macbook-") {
			t.Errorf("renameFn newpath base = %q, want prefix %q", filepath.Base(newpath), deletingPrefix+"macbook-")
		}
		trashPath = newpath
		events = append(events, "rename:"+oldpath)
		return nil
	}
	removed := make(chan string, 1)
	removeAllFn = func(path string) error {
		removed <- path
		return nil
	}

	status, _, body := postForm(t, h, "/repos/macbook/delete", url.Values{
		"confirm": {"macbook"},
		"wipe":    {"on"},
	}, cookie)
	if status != http.StatusInternalServerError {
		t.Fatalf("POST /repos/macbook/delete (deleteUser error) = %d body=%q, want 500", status, body)
	}
	if !strings.Contains(body, "delete user alice") {
		t.Fatalf("response body = %q, want error mentioning alice", body)
	}

	want := []string{
		"writeConfigs",
		"closeShare:macbook",
		"deleteUser:alice",
		"deleteUser:bob",
		"rename:" + repoPath("macbook"),
	}
	if !reflect.DeepEqual(events, want) {
		t.Fatalf("call order = %v, want %v", events, want)
	}

	select {
	case gotRemoved := <-removed:
		if gotRemoved != trashPath {
			t.Fatalf("removeAllFn(%q), want %q", gotRemoved, trashPath)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for background removeAllFn")
	}
}

func TestDeleteRepoApplyFailureSkipsCloseAndDelete(t *testing.T) {
	stubDeleteHooks(t)

	_, h, cookie := newAuthedTestWeb(t, &Repo{
		Name:    "macbook",
		Enabled: true,
		Credentials: []*Credential{
			{Username: "alice", UID: 20000, Enabled: true},
		},
	})

	var events []string
	writeConfigsFn = func(_ *State) error {
		events = append(events, "writeConfigs")
		return errors.New("disk full")
	}
	closeShareFn = func(name string) {
		events = append(events, "closeShare:"+name)
	}
	deleteUserFn = func(username string) error {
		events = append(events, "deleteUser:"+username)
		return nil
	}

	status, _, body := postForm(t, h, "/repos/macbook/delete", url.Values{"confirm": {"macbook"}}, cookie)
	if status != http.StatusInternalServerError {
		t.Fatalf("POST /repos/macbook/delete (apply error) = %d body=%q, want 500", status, body)
	}
	if !reflect.DeepEqual(events, []string{"writeConfigs"}) {
		t.Fatalf("call order = %v, want [writeConfigs]", events)
	}
}

func TestDeleteCredentialOrdering(t *testing.T) {
	stubDeleteHooks(t)

	store, h, cookie := newAuthedTestWeb(t, &Repo{
		Name:    "macbook",
		Enabled: true,
		Credentials: []*Credential{
			{Username: "alice", UID: 20000, Enabled: true},
			{Username: "bob", UID: 20001, Enabled: true},
		},
	})

	var events []string
	writeConfigsFn = func(st *State) error {
		if _, c := st.Credential("alice"); c != nil {
			t.Errorf("writeConfigs received state that still contains deleted credential alice")
		}
		persisted, err := store.Get()
		if err != nil {
			t.Fatalf("store.Get inside writeConfigs: %v", err)
		}
		if _, c := persisted.Credential("alice"); c != nil {
			t.Errorf("state.json was not saved before writeConfigs")
		}
		if _, c := persisted.Credential("bob"); c == nil {
			t.Errorf("state.json unexpectedly removed credential bob")
		}
		events = append(events, "writeConfigs")
		return nil
	}
	closeShareFn = func(name string) {
		events = append(events, "closeShare:"+name)
	}
	deleteUserFn = func(username string) error {
		events = append(events, "deleteUser:"+username)
		return nil
	}

	status, hdr, body := postForm(t, h, "/repos/macbook/credentials/alice/delete", url.Values{}, cookie)
	if status != http.StatusSeeOther || hdr.Get("Location") != "/repos/macbook" {
		t.Fatalf("POST /repos/macbook/credentials/alice/delete = %d Location=%q body=%q, want 303 /repos/macbook",
			status, hdr.Get("Location"), body)
	}

	want := []string{
		"writeConfigs",
		"closeShare:macbook",
		"deleteUser:alice",
	}
	if !reflect.DeepEqual(events, want) {
		t.Fatalf("call order = %v, want %v", events, want)
	}
}

func TestDeleteCredentialDeleteUserFailure(t *testing.T) {
	stubDeleteHooks(t)

	_, h, cookie := newAuthedTestWeb(t, &Repo{
		Name:    "macbook",
		Enabled: true,
		Credentials: []*Credential{
			{Username: "alice", UID: 20000, Enabled: true},
		},
	})

	var events []string
	writeConfigsFn = func(_ *State) error {
		events = append(events, "writeConfigs")
		return nil
	}
	closeShareFn = func(name string) {
		events = append(events, "closeShare:"+name)
	}
	deleteUserFn = func(username string) error {
		events = append(events, "deleteUser:"+username)
		return errors.New("userdel: user alice is currently used by process 99")
	}

	status, _, body := postForm(t, h, "/repos/macbook/credentials/alice/delete", url.Values{}, cookie)
	if status != http.StatusInternalServerError {
		t.Fatalf("POST /repos/macbook/credentials/alice/delete (deleteUser error) = %d body=%q, want 500", status, body)
	}
	if !strings.Contains(body, "delete user alice") {
		t.Fatalf("response body = %q, want error mentioning alice", body)
	}

	want := []string{
		"writeConfigs",
		"closeShare:macbook",
		"deleteUser:alice",
	}
	if !reflect.DeepEqual(events, want) {
		t.Fatalf("call order = %v, want %v", events, want)
	}
}

func TestDeleteCredentialApplyFailureSkipsCloseAndDelete(t *testing.T) {
	stubDeleteHooks(t)

	_, h, cookie := newAuthedTestWeb(t, &Repo{
		Name:    "macbook",
		Enabled: true,
		Credentials: []*Credential{
			{Username: "alice", UID: 20000, Enabled: true},
		},
	})

	var events []string
	writeConfigsFn = func(_ *State) error {
		events = append(events, "writeConfigs")
		return errors.New("write shares.conf failed")
	}
	closeShareFn = func(name string) {
		events = append(events, "closeShare:"+name)
	}
	deleteUserFn = func(username string) error {
		events = append(events, "deleteUser:"+username)
		return nil
	}

	status, _, body := postForm(t, h, "/repos/macbook/credentials/alice/delete", url.Values{}, cookie)
	if status != http.StatusInternalServerError {
		t.Fatalf("POST /repos/macbook/credentials/alice/delete (apply error) = %d body=%q, want 500", status, body)
	}
	if !reflect.DeepEqual(events, []string{"writeConfigs"}) {
		t.Fatalf("call order = %v, want [writeConfigs]", events)
	}
}

func makeExitError(t *testing.T, code int) error {
	t.Helper()
	err := exec.Command("sh", "-c", fmt.Sprintf("exit %d", code)).Run() //nolint:gosec // test helper with integer exit code
	if err == nil {
		t.Fatalf("expected non-zero exit error for code %d", code)
	}
	return fmt.Errorf("userdel: %w: simulated exit %d", err, code)
}

func TestDeleteUserRetryAndExitCodes(t *testing.T) {
	origRun := runCmd
	origDelay := userdelRetryDelay
	t.Cleanup(func() {
		runCmd = origRun
		userdelRetryDelay = origDelay
	})
	userdelRetryDelay = time.Millisecond

	t.Run("retries userdel on busy exit 8 then succeeds", func(t *testing.T) {
		var smbCalls, userdelCalls int
		runCmd = func(_ string, name string, _ ...string) error {
			switch name {
			case "smbpasswd":
				smbCalls++
				return nil
			case "userdel":
				userdelCalls++
				if userdelCalls < 3 {
					return makeExitError(t, userdelBusyExit)
				}
				return nil
			default:
				t.Fatalf("unexpected command %q", name)
				return nil
			}
		}

		if err := deleteUser("alice"); err != nil {
			t.Fatalf("deleteUser() unexpected error: %v", err)
		}
		if smbCalls != 1 || userdelCalls != 3 {
			t.Fatalf("calls = (smbpasswd=%d, userdel=%d), want (1, 3)", smbCalls, userdelCalls)
		}
	})

	t.Run("fails after exhausting userdel busy retries", func(t *testing.T) {
		var userdelCalls int
		runCmd = func(_ string, name string, _ ...string) error {
			if name == "userdel" {
				userdelCalls++
				return makeExitError(t, userdelBusyExit)
			}
			return nil
		}

		err := deleteUser("alice")
		if err == nil {
			t.Fatal("deleteUser() = nil, want busy error after retries")
		}
		if userdelCalls != userdelMaxAttempts {
			t.Fatalf("userdel calls = %d, want %d", userdelCalls, userdelMaxAttempts)
		}
	})

	t.Run("treats userdel exit 6 (not found) as already deleted", func(t *testing.T) {
		var userdelCalls int
		runCmd = func(_ string, name string, _ ...string) error {
			if name == "userdel" {
				userdelCalls++
				return makeExitError(t, userdelNotFoundExit)
			}
			return nil
		}

		if err := deleteUser("alice"); err != nil {
			t.Fatalf("deleteUser() unexpected error for exit 6: %v", err)
		}
		if userdelCalls != 1 {
			t.Fatalf("userdel calls = %d, want 1", userdelCalls)
		}
	})

	t.Run("treats absent smbpasswd entry and userdel exit 6 as already deleted", func(t *testing.T) {
		var userdelCalls int
		runCmd = func(_ string, name string, _ ...string) error {
			if name == "smbpasswd" {
				return errors.New("smbpasswd: exit status 1: Failed to find entry for user alice.")
			}
			if name == "userdel" {
				userdelCalls++
				return makeExitError(t, userdelNotFoundExit)
			}
			return nil
		}

		if err := deleteUser("alice"); err != nil {
			t.Fatalf("deleteUser() unexpected error when already absent: %v", err)
		}
		if userdelCalls != 1 {
			t.Fatalf("userdel calls = %d, want 1", userdelCalls)
		}
	})

	t.Run("joins smbpasswd error and non-retryable userdel error", func(t *testing.T) {
		var userdelCalls int
		smbErr := errors.New("smbpasswd failed")
		runCmd = func(_ string, name string, _ ...string) error {
			switch name {
			case "smbpasswd":
				return smbErr
			case "userdel":
				userdelCalls++
				return makeExitError(t, 1)
			default:
				return nil
			}
		}

		err := deleteUser("alice")
		if !errors.Is(err, smbErr) {
			t.Fatalf("deleteUser() error = %v, want smbpasswd error included", err)
		}
		if !strings.Contains(err.Error(), "userdel") {
			t.Fatalf("deleteUser() error = %v, want userdel error included", err)
		}
		if userdelCalls != 1 {
			t.Fatalf("userdel calls = %d, want 1 (no retry on exit 1)", userdelCalls)
		}
	})
}
