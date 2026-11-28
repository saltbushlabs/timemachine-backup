package main

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestShortHostname(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{in: "nas", want: "nas"},
		{in: "nas.home.arpa", want: "nas"},
		{in: "nas.local", want: "nas"},
		{in: "nas.local.", want: "nas"},
		{in: "nas.sub.example.com", want: "nas"},
		{in: "  nas.home.arpa \n", want: "nas"},
		{in: "  nas  ", want: "nas"},
		{in: "", want: ""},
	}
	for _, tc := range tests {
		if got := shortHostname(tc.in); got != tc.want {
			t.Errorf("shortHostname(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestNewSecretHostnameNormalization(t *testing.T) {
	user, pass := "alice", "test-pass-1234"
	wantURL := fmt.Sprintf("smb://%s:%s@nas.local/macbook", user, pass)
	for _, host := range []string{"nas", "nas.home.arpa", "nas.local", "nas.local.", "  nas.local  "} {
		sec := newSecret(host, "macbook", user, pass)
		if sec.Username != user || sec.Password != pass {
			t.Fatalf("newSecret(%q) credentials = (%q, %q), want (%q, %q)", host, sec.Username, sec.Password, user, pass)
		}
		if sec.TmutilURL != wantURL {
			t.Errorf("newSecret(%q).TmutilURL = %q, want %q", host, sec.TmutilURL, wantURL)
		}
		if strings.Contains(sec.TmutilURL, ".local.local") {
			t.Errorf("newSecret(%q).TmutilURL contains .local.local: %q", host, sec.TmutilURL)
		}
	}
}

func TestRepoPageHostnameNormalization(t *testing.T) {
	store := &Store{path: filepath.Join(t.TempDir(), "state.json")}
	admin := &Admin{Username: "admin"}
	if _, err := store.Update(func(st *State) error {
		st.Admin = admin
		st.Repos = []*Repo{{Name: "macbook", Enabled: true, Created: time.Now()}}
		return nil
	}); err != nil {
		t.Fatalf("seed store: %v", err)
	}

	hosts := []string{"nas", "nas.home.arpa", "nas.local", "nas.local."}
	for _, host := range hosts {
		t.Run(host, func(t *testing.T) {
			w := newWeb(store, newSupervisor(), newStatsCache(), host)
			w.mu.Lock()
			w.sessions["test-session"] = session{exp: time.Now().Add(time.Hour), adminID: adminIdentity(admin)}
			w.mu.Unlock()

			req := httptest.NewRequest(http.MethodGet, "/repos/macbook", nil)
			req.AddCookie(&http.Cookie{
				Name:     sessionCookie,
				Value:    "test-session",
				Secure:   true,
				HttpOnly: true,
				SameSite: http.SameSiteStrictMode,
			})
			rec := httptest.NewRecorder()
			w.routes().ServeHTTP(rec, req)

			resp := rec.Result()
			bodyBytes, err := io.ReadAll(resp.Body)
			if closeErr := resp.Body.Close(); closeErr != nil {
				t.Fatalf("close body: %v", closeErr)
			}
			if err != nil {
				t.Fatalf("read body: %v", err)
			}
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("GET /repos/macbook = %d, want 200", resp.StatusCode)
			}

			body := string(bodyBytes)
			for _, want := range []string{
				"on <b>nas</b>",
				"<pre>smb://nas.local/macbook</pre>",
				"<pre>sudo tmutil setdestination -a 'smb://USERNAME:PASSWORD@nas.local/macbook'</pre>",
			} {
				if !strings.Contains(body, want) {
					t.Errorf("repo page for host %q missing %q:\n%s", host, want, body)
				}
			}
			for _, forbidden := range []string{".local.local", "nas.home.arpa"} {
				if strings.Contains(body, forbidden) {
					t.Errorf("repo page for host %q unexpectedly contains %q:\n%s", host, forbidden, body)
				}
			}
		})
	}
}
