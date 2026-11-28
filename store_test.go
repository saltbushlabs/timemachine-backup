package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestStoreGetNonexistent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s := &Store{path: path}

	st, err := s.Get()
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	if st.NextUID != firstUID {
		t.Fatalf("NextUID = %d, want %d", st.NextUID, firstUID)
	}
	if st.Admin != nil {
		t.Fatalf("Admin = %+v, want nil", st.Admin)
	}
	if len(st.Repos) != 0 {
		t.Fatalf("len(Repos) = %d, want 0", len(st.Repos))
	}

	info, err := os.Stat(path + ".lock")
	if err != nil {
		t.Fatalf("Stat(lock) error = %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("lock file mode = %o, want 600", perm)
	}
}

func TestStoreLoadNormalizesNextUID(t *testing.T) {
	t.Run("clamps below firstUID", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "state.json")
		if err := os.WriteFile(path, []byte(`{"next_uid": 100, "repos": []}`), 0o600); err != nil {
			t.Fatalf("WriteFile() error = %v", err)
		}
		s := &Store{path: path}

		st, err := s.Get()
		if err != nil {
			t.Fatalf("Get() error = %v", err)
		}
		if st.NextUID != firstUID {
			t.Fatalf("NextUID = %d, want %d", st.NextUID, firstUID)
		}
	})

	t.Run("advances past existing credential UIDs", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "state.json")
		data := `{"next_uid": 0, "repos": [{"name": "mac", "credentials": [{"username": "alice", "uid": 20005}]}]}`
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatalf("WriteFile() error = %v", err)
		}
		s := &Store{path: path}

		st, err := s.Get()
		if err != nil {
			t.Fatalf("Get() error = %v", err)
		}
		if st.NextUID != 20006 {
			t.Fatalf("NextUID = %d, want 20006", st.NextUID)
		}
	})
}

func TestStoreUpdateWithRollbackOnWriteError(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	s := &Store{path: path}

	rolledBack := false
	_, err := s.UpdateWithRollback(func(st *State) (func(), error) {
		st.NextUID++
		// Create a directory at s.path so os.Rename in writeAtomic fails with EISDIR even as root.
		if err := os.Mkdir(path, 0o700); err != nil {
			return nil, err
		}
		return func() { rolledBack = true }, nil
	})
	if err == nil {
		t.Fatal("UpdateWithRollback() error = nil, want write failure")
	}
	if !rolledBack {
		t.Fatal("rollback was not called when writeAtomic failed")
	}
}

func TestStoreUpdateAndGet(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s := &Store{path: path}

	created := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	updated, err := s.Update(func(st *State) error {
		st.Admin = &Admin{Username: "admin", Salt: []byte("salt"), Hash: []byte("hash")}
		st.Repos = append(st.Repos, &Repo{
			Name:    "macbook",
			QuotaGB: 500,
			Enabled: true,
			Created: created,
			Credentials: []*Credential{
				{Username: "alice", UID: st.NextUID, Enabled: true, Created: created},
			},
		})
		st.NextUID++
		return nil
	})
	if err != nil {
		t.Fatalf("Update() error = %v", err)
	}
	if updated.NextUID != firstUID+1 {
		t.Fatalf("updated NextUID = %d, want %d", updated.NextUID, firstUID+1)
	}

	got, err := s.Get()
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	if got.Admin == nil || got.Admin.Username != "admin" {
		t.Fatalf("Admin = %+v, want username admin", got.Admin)
	}
	if got.NextUID != firstUID+1 {
		t.Fatalf("NextUID = %d, want %d", got.NextUID, firstUID+1)
	}
	r := got.Repo("macbook")
	if r == nil || r.QuotaGB != 500 || !r.Available() {
		t.Fatalf("Repo(macbook) = %+v, want available quota 500", r)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat(state) error = %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("state file mode = %o, want 600", perm)
	}
}

func TestStoreUpdateFailureDoesNotPersist(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s := &Store{path: path}

	if _, err := s.Update(func(st *State) error {
		st.Admin = &Admin{Username: "admin"}
		st.NextUID++
		return nil
	}); err != nil {
		t.Fatalf("initial Update() error = %v", err)
	}

	wantErr := errors.New("boom")
	_, err := s.Update(func(st *State) error {
		st.Admin = nil
		st.NextUID += 10
		st.Repos = append(st.Repos, &Repo{Name: "uncommitted"})
		return wantErr
	})
	if !errors.Is(err, wantErr) {
		t.Fatalf("Update() error = %v, want %v", err, wantErr)
	}

	got, err := s.Get()
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	if got.Admin == nil || got.Admin.Username != "admin" {
		t.Fatalf("Admin = %+v, want preserved admin", got.Admin)
	}
	if got.NextUID != firstUID+1 {
		t.Fatalf("NextUID = %d, want %d", got.NextUID, firstUID+1)
	}
	if len(got.Repos) != 0 {
		t.Fatalf("Repos = %+v, want empty", got.Repos)
	}
}

func TestStoreConcurrentUpdatesSameStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s := &Store{path: path}

	const workers = 8
	const iters = 15

	var wg sync.WaitGroup
	errs := make(chan error, workers*iters)
	for w := range workers {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := range iters {
				name := fmt.Sprintf("w%d-r%d", worker, i)
				if _, err := s.Update(func(st *State) error {
					st.NextUID++
					st.Repos = append(st.Repos, &Repo{Name: name})
					return nil
				}); err != nil {
					errs <- err
					return
				}
			}
		}(w)
	}
	wg.Wait()
	close(errs)

	for err := range errs {
		t.Fatalf("concurrent Update() error = %v", err)
	}

	got, err := s.Get()
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	wantTotal := workers * iters
	if got.NextUID != firstUID+wantTotal {
		t.Fatalf("NextUID = %d, want %d", got.NextUID, firstUID+wantTotal)
	}
	if len(got.Repos) != wantTotal {
		t.Fatalf("len(Repos) = %d, want %d", len(got.Repos), wantTotal)
	}
}

func TestStoreConcurrentUpdatesSeparateStores(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	serveStore := &Store{path: path}
	resetStore := &Store{path: path}

	// Verify exclusive flock actually blocks a second Store instance (distinct s.mu).
	entered := make(chan struct{})
	release := make(chan struct{})
	secondEntered := make(chan struct{})

	firstDone := make(chan error, 1)
	go func() {
		_, err := serveStore.Update(func(st *State) error {
			close(entered)
			<-release
			st.Admin = &Admin{Username: "admin"}
			return nil
		})
		firstDone <- err
	}()

	<-entered
	secondDone := make(chan error, 1)
	go func() {
		_, err := resetStore.Update(func(st *State) error {
			close(secondEntered)
			st.Admin = nil
			return nil
		})
		secondDone <- err
	}()

	select {
	case <-secondEntered:
		t.Fatal("second Store entered Update while first Store held flock")
	case <-time.After(50 * time.Millisecond):
	}

	close(release)
	if err := <-firstDone; err != nil {
		t.Fatalf("first Store Update() error = %v", err)
	}
	if err := <-secondDone; err != nil {
		t.Fatalf("second Store Update() error = %v", err)
	}

	// Hammer both separate Store instances concurrently to ensure no lost updates.
	const perStore = 25
	var wg sync.WaitGroup
	errs := make(chan error, perStore*2)

	runUpdates := func(st *Store, prefix string) {
		defer wg.Done()
		for i := range perStore {
			name := fmt.Sprintf("%s-%d", prefix, i)
			if _, err := st.Update(func(state *State) error {
				state.NextUID++
				state.Repos = append(state.Repos, &Repo{Name: name})
				return nil
			}); err != nil {
				errs <- err
				return
			}
			if _, err := st.Get(); err != nil {
				errs <- err
				return
			}
		}
	}

	wg.Add(2)
	go runUpdates(serveStore, "serve")
	go runUpdates(resetStore, "reset")
	wg.Wait()
	close(errs)

	for err := range errs {
		t.Fatalf("separate-store Update/Get error = %v", err)
	}

	got, err := serveStore.Get()
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	if got.Admin != nil {
		t.Fatalf("Admin = %+v, want nil after reset-admin update", got.Admin)
	}
	wantTotal := perStore * 2
	if got.NextUID != firstUID+wantTotal {
		t.Fatalf("NextUID = %d, want %d", got.NextUID, firstUID+wantTotal)
	}
	if len(got.Repos) != wantTotal {
		t.Fatalf("len(Repos) = %d, want %d", len(got.Repos), wantTotal)
	}
}
