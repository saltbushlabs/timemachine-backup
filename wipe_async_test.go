package main

import (
	"errors"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func newAuthedWipeTestWeb(t *testing.T, repos ...*Repo) (*Store, *web, http.Handler, *http.Cookie) {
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
	return store, w, w.routes(), cookie
}

func mustWriteFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatalf("mkdir %s: %v", path, err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func TestDeleteRepoWipeAsyncAndRecreate(t *testing.T) {
	stubDeleteHooks(t)

	backupsRoot := t.TempDir()
	oldRepoDir := filepath.Join(backupsRoot, "macbook")
	mustWriteFile(t, filepath.Join(oldRepoDir, "MacBook.sparsebundle", "Info.plist"), "old-plist")
	mustWriteFile(t, filepath.Join(oldRepoDir, "MacBook.sparsebundle", "bands", "0"), "old-band")

	store, w, h, cookie := newAuthedWipeTestWeb(t, &Repo{
		Name:    "macbook",
		Enabled: true,
		Credentials: []*Credential{
			{Username: "alice", UID: 20000, Enabled: true},
		},
	})

	writeConfigsFn = func(_ *State) error { return nil }
	closeShareFn = func(_ string) {}
	deleteUserFn = func(_ string) error { return nil }
	renameFn = os.Rename
	repoPathFn = func(name string) string { return filepath.Join(backupsRoot, name) }

	removeStarted := make(chan string, 1)
	releaseRemove := make(chan struct{})
	removeAllFn = func(path string) error {
		removeStarted <- path
		<-releaseRemove
		return os.RemoveAll(path)
	}

	// HTTP response must return immediately while background removal is still blocked.
	status, hdr, body := postForm(t, h, "/repos/macbook/delete", url.Values{
		"confirm": {"macbook"},
		"wipe":    {"on"},
	}, cookie)
	if status != http.StatusSeeOther || hdr.Get("Location") != "/" {
		close(releaseRemove)
		t.Fatalf("POST /repos/macbook/delete = %d Location=%q body=%q, want 303 /", status, hdr.Get("Location"), body)
	}

	// Original path is already gone before the redirect returned.
	if _, err := os.Stat(oldRepoDir); !errors.Is(err, fs.ErrNotExist) {
		close(releaseRemove)
		t.Fatalf("os.Stat(%q) = %v, want ErrNotExist", oldRepoDir, err)
	}

	var trashPath string
	select {
	case trashPath = <-removeStarted:
	case <-time.After(5 * time.Second):
		close(releaseRemove)
		t.Fatal("timed out waiting for background removeAllFn to start")
	}

	if filepath.Dir(trashPath) != backupsRoot {
		close(releaseRemove)
		t.Fatalf("trashPath dir = %q, want %q", filepath.Dir(trashPath), backupsRoot)
	}
	if !strings.HasPrefix(filepath.Base(trashPath), deletingPrefix+"macbook-") {
		close(releaseRemove)
		t.Fatalf("trashPath base = %q, want prefix %q", filepath.Base(trashPath), deletingPrefix+"macbook-")
	}
	if _, err := os.Stat(filepath.Join(trashPath, "MacBook.sparsebundle", "bands", "0")); err != nil {
		close(releaseRemove)
		t.Fatalf("expected old backup band inside trashPath before release: %v", err)
	}

	// Immediately recreate the same repository name while old data is still being deleted.
	recreatedFile := filepath.Join(oldRepoDir, "Fresh.sparsebundle", "Info.plist")
	mustWriteFile(t, recreatedFile, "new-backup")
	if _, err := store.Update(func(st *State) error {
		if st.Repo("macbook") != nil {
			return errors.New("deleted repo still present in state")
		}
		st.Repos = append(st.Repos, &Repo{Name: "macbook", Enabled: true, Created: time.Now()})
		return nil
	}); err != nil {
		close(releaseRemove)
		t.Fatalf("recreate repo in store: %v", err)
	}

	// Allow background deletion to complete and wait for it.
	close(releaseRemove)
	w.wipeWG.Wait()

	// Trash directory is deleted, while recreated repository directory is untouched.
	if _, err := os.Stat(trashPath); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("os.Stat(%q) after wipe = %v, want ErrNotExist", trashPath, err)
	}
	got, err := os.ReadFile(recreatedFile) //nolint:gosec // test temp file
	if err != nil {
		t.Fatalf("read recreated repo file after background wipe: %v", err)
	}
	if string(got) != "new-backup" {
		t.Fatalf("recreated file content = %q, want %q", string(got), "new-backup")
	}
}

func TestDeleteRepoWipeMissingDir(t *testing.T) {
	stubDeleteHooks(t)

	backupsRoot := t.TempDir()
	_, w, h, cookie := newAuthedWipeTestWeb(t, &Repo{
		Name:    "macbook",
		Enabled: true,
	})

	writeConfigsFn = func(_ *State) error { return nil }
	closeShareFn = func(_ string) {}
	deleteUserFn = func(_ string) error { return nil }
	renameFn = os.Rename
	repoPathFn = func(name string) string { return filepath.Join(backupsRoot, name) }
	// removeAllFn remains stubbed to t.Fatalf; missing dir must not start a wipe goroutine.

	status, hdr, body := postForm(t, h, "/repos/macbook/delete", url.Values{
		"confirm": {"macbook"},
		"wipe":    {"on"},
	}, cookie)
	if status != http.StatusSeeOther || hdr.Get("Location") != "/" {
		t.Fatalf("POST /repos/macbook/delete (missing dir) = %d Location=%q body=%q, want 303 /", status, hdr.Get("Location"), body)
	}
	w.wipeWG.Wait()
}

func TestDeleteRepoWipeRenameError(t *testing.T) {
	stubDeleteHooks(t)

	_, w, h, cookie := newAuthedWipeTestWeb(t, &Repo{
		Name:    "macbook",
		Enabled: true,
	})

	writeConfigsFn = func(_ *State) error { return nil }
	closeShareFn = func(_ string) {}
	deleteUserFn = func(_ string) error { return nil }
	renameFn = func(_, _ string) error { return fs.ErrPermission }

	status, _, body := postForm(t, h, "/repos/macbook/delete", url.Values{
		"confirm": {"macbook"},
		"wipe":    {"on"},
	}, cookie)
	if status != http.StatusInternalServerError {
		t.Fatalf("POST /repos/macbook/delete (rename error) = %d body=%q, want 500", status, body)
	}
	if !strings.Contains(body, "delete backup data") {
		t.Fatalf("response body = %q, want error mentioning delete backup data", body)
	}
	w.wipeWG.Wait()
}

func TestCleanupDeletingDirs(t *testing.T) {
	t.Run("removes leftover deleting entries without touching normal repos", func(t *testing.T) {
		dir := t.TempDir()

		// Normal repository directories and unrelated entries that must survive.
		keepFiles := []string{
			filepath.Join(dir, "macbook", "MacBook.sparsebundle", "Info.plist"),
			filepath.Join(dir, "imac", "iMac.sparsebundle", "Info.plist"),
			filepath.Join(dir, ".DS_Store"),
			filepath.Join(dir, ".deleting", "keep.txt"),
			filepath.Join(dir, "README.txt"),
		}
		for _, f := range keepFiles {
			mustWriteFile(t, f, "keep")
		}

		// Leftover .deleting-* directories and files that must be removed.
		trashEntries := []string{
			filepath.Join(dir, deletingPrefix+"macbook-ABC123"),
			filepath.Join(dir, deletingPrefix+"imac-XYZ789"),
			filepath.Join(dir, deletingPrefix+"stray-file"),
		}
		mustWriteFile(t, filepath.Join(trashEntries[0], "bands", "0"), "trash1")
		mustWriteFile(t, filepath.Join(trashEntries[1], "Info.plist"), "trash2")
		mustWriteFile(t, trashEntries[2], "trash3")

		cleanupDeletingDirs(dir).Wait()

		for _, p := range trashEntries {
			if _, err := os.Stat(p); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("leftover entry %q still exists (stat err = %v)", p, err)
			}
		}
		for _, f := range keepFiles {
			if _, err := os.Stat(f); err != nil {
				t.Errorf("preserved file %q missing after cleanup: %v", f, err)
			}
		}
	})

	t.Run("ignores missing backups directory", func(t *testing.T) {
		cleanupDeletingDirs(filepath.Join(t.TempDir(), "nonexistent")).Wait()
	})

	t.Run("runs asynchronously and continues on removal error", func(t *testing.T) {
		dir := t.TempDir()
		trash1 := filepath.Join(dir, deletingPrefix+"a-111")
		trash2 := filepath.Join(dir, deletingPrefix+"b-222")
		mustWriteFile(t, filepath.Join(trash1, "f"), "1")
		mustWriteFile(t, filepath.Join(trash2, "f"), "2")

		origRemoveAll := removeAllFn
		t.Cleanup(func() { removeAllFn = origRemoveAll })

		started := make(chan struct{}, 2)
		release := make(chan struct{})
		var mu sync.Mutex
		var seen []string
		removeAllFn = func(path string) error {
			started <- struct{}{}
			<-release
			mu.Lock()
			seen = append(seen, path)
			mu.Unlock()
			if path == trash1 {
				return errors.New("simulated remove failure")
			}
			return os.RemoveAll(path)
		}

		wg := cleanupDeletingDirs(dir)

		select {
		case <-started:
		case <-time.After(5 * time.Second):
			close(release)
			t.Fatal("timed out waiting for async cleanup to start")
		}

		close(release)
		wg.Wait()

		mu.Lock()
		gotCount := len(seen)
		mu.Unlock()
		if gotCount != 2 {
			t.Fatalf("removeAll called %d times, want 2", gotCount)
		}
		if _, err := os.Stat(trash2); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("os.Stat(%q) = %v, want ErrNotExist", trash2, err)
		}
	})
}
