package main

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
)

func assertSecurityHeaders(t *testing.T, target string, h http.Header) {
	t.Helper()
	want := map[string]string{
		"X-Frame-Options":         "DENY",
		"Content-Security-Policy": "frame-ancestors 'none'",
		"X-Content-Type-Options":  "nosniff",
		"Referrer-Policy":         "same-origin",
	}
	for name, wantVal := range want {
		if got := h.Get(name); got != wantVal {
			t.Errorf("%s: header %s = %q, want %q", target, name, got, wantVal)
		}
	}
}

func setupAuthedWeb(t *testing.T) (http.Handler, *http.Cookie) {
	t.Helper()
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
		t.Fatal("POST /setup missing session cookie")
	}
	return h, sess
}

func TestSecurityHeaders(t *testing.T) {
	h, sess := setupAuthedWeb(t)

	tests := []struct {
		name       string
		target     string
		cookie     *http.Cookie
		wantStatus int
	}{
		{name: "healthz", target: "/healthz", wantStatus: http.StatusOK},
		{name: "login", target: "/login", wantStatus: http.StatusOK},
		{name: "authenticated root", target: "/", cookie: sess, wantStatus: http.StatusOK},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resp := doTestReq(t, h, http.MethodGet, tc.target, nil, tc.cookie)
			if resp.status != tc.wantStatus {
				t.Fatalf("GET %s = %d, want %d", tc.target, resp.status, tc.wantStatus)
			}
			assertSecurityHeaders(t, tc.target, resp.header)
		})
	}
}

func TestCrossOriginCSRFProtection(t *testing.T) {
	tests := []struct {
		name         string
		host         string
		origin       string
		secFetchSite string
		wantStatus   int
		wantLoggedIn bool
	}{
		{
			name:         "cross-port same-site with Origin only rejected",
			host:         "nas.local:8080",
			origin:       "http://nas.local:3000",
			wantStatus:   http.StatusForbidden,
			wantLoggedIn: true,
		},
		{
			name:         "cross-port same-site with Sec-Fetch-Site rejected",
			host:         "nas.local:8080",
			origin:       "http://nas.local:3000",
			secFetchSite: "same-site",
			wantStatus:   http.StatusForbidden,
			wantLoggedIn: true,
		},
		{
			name:         "same-site without Origin rejected",
			host:         "nas.local:8080",
			secFetchSite: "same-site",
			wantStatus:   http.StatusForbidden,
			wantLoggedIn: true,
		},
		{
			name:         "cross-site POST rejected",
			host:         "nas.local:8080",
			origin:       "https://evil.example",
			secFetchSite: "cross-site",
			wantStatus:   http.StatusForbidden,
			wantLoggedIn: true,
		},
		{
			name:         "same-origin POST allowed",
			host:         "nas.local:8080",
			origin:       "http://nas.local:8080",
			secFetchSite: "same-origin",
			wantStatus:   http.StatusSeeOther,
			wantLoggedIn: false,
		},
		{
			name:         "same-origin Origin without Sec-Fetch-Site allowed",
			host:         "nas.local:8080",
			origin:       "http://nas.local:8080",
			wantStatus:   http.StatusSeeOther,
			wantLoggedIn: false,
		},
		{
			name:         "non-browser POST without Origin or Sec-Fetch-Site allowed",
			host:         "nas.local:8080",
			wantStatus:   http.StatusSeeOther,
			wantLoggedIn: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h, sess := setupAuthedWeb(t)

			req := httptest.NewRequest(http.MethodPost, "http://"+tc.host+"/logout", nil)
			req.Host = tc.host
			req.AddCookie(sess)
			if tc.origin != "" {
				req.Header.Set("Origin", tc.origin)
			}
			if tc.secFetchSite != "" {
				req.Header.Set("Sec-Fetch-Site", tc.secFetchSite)
			}

			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			resp := rec.Result()
			_, err := io.ReadAll(resp.Body)
			if closeErr := resp.Body.Close(); closeErr != nil {
				t.Fatalf("close body: %v", closeErr)
			}
			if err != nil {
				t.Fatalf("read body: %v", err)
			}

			if resp.StatusCode != tc.wantStatus {
				t.Fatalf("POST /logout = %d, want %d", resp.StatusCode, tc.wantStatus)
			}
			assertSecurityHeaders(t, "POST /logout", resp.Header)

			// Verify whether the session was actually invalidated by the POST.
			check := doTestReq(t, h, http.MethodGet, "/", nil, sess)
			wantCheckStatus := http.StatusSeeOther
			if tc.wantLoggedIn {
				wantCheckStatus = http.StatusOK
			}
			if check.status != wantCheckStatus {
				t.Fatalf("GET / after POST /logout = %d, want %d", check.status, wantCheckStatus)
			}
		})
	}
}

func TestSetSessionCookieSecureFlag(t *testing.T) {
	tests := []struct {
		name       string
		tls        bool
		remoteAddr string
		xfp        string
		wantSecure bool
	}{
		{
			name:       "direct TLS",
			tls:        true,
			remoteAddr: "192.0.2.1:1234",
			wantSecure: true,
		},
		{
			name:       "plain HTTP without headers",
			remoteAddr: "127.0.0.1:1234",
			wantSecure: false,
		},
		{
			name:       "X-Forwarded-Proto https from loopback IPv4",
			remoteAddr: "127.0.0.1:1234",
			xfp:        "https",
			wantSecure: true,
		},
		{
			name:       "X-Forwarded-Proto https from loopback IPv6",
			remoteAddr: "[::1]:1234",
			xfp:        "https",
			wantSecure: true,
		},
		{
			name:       "X-Forwarded-Proto https from IPv4-mapped IPv6 loopback",
			remoteAddr: "[::ffff:127.0.0.1]:1234",
			xfp:        "https",
			wantSecure: true,
		},
		{
			name:       "X-Forwarded-Proto https from private Docker or LAN proxy",
			remoteAddr: "172.17.0.2:1234",
			xfp:        "https",
			wantSecure: true,
		},
		{
			name:       "X-Forwarded-Proto comma-separated case-insensitive HTTPS first",
			remoteAddr: "192.168.1.2:1234",
			xfp:        "HTTPS, http",
			wantSecure: true,
		},
		{
			name:       "X-Forwarded-Proto comma-separated http first",
			remoteAddr: "127.0.0.1:1234",
			xfp:        "http, https",
			wantSecure: false,
		},
		{
			name:       "X-Forwarded-Proto https from untrusted public IP ignored",
			remoteAddr: "192.0.2.1:1234",
			xfp:        "https",
			wantSecure: false,
		},
		{
			name:       "X-Forwarded-Proto http from loopback",
			remoteAddr: "127.0.0.1:1234",
			xfp:        "http",
			wantSecure: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(""))
			req.RemoteAddr = tc.remoteAddr
			if tc.tls {
				req.TLS = &tls.ConnectionState{}
			}
			if tc.xfp != "" {
				req.Header.Set("X-Forwarded-Proto", tc.xfp)
			}

			rec := httptest.NewRecorder()
			setSessionCookie(rec, req, "tok", 3600)
			resp := rec.Result()
			if err := resp.Body.Close(); err != nil {
				t.Fatalf("close body: %v", err)
			}

			c := getSessionCookie(resp.Cookies())
			if c == nil {
				t.Fatal("missing session cookie")
			}
			if c.Secure != tc.wantSecure {
				t.Errorf("cookie.Secure = %v, want %v", c.Secure, tc.wantSecure)
			}
			if !c.HttpOnly || c.SameSite != http.SameSiteStrictMode {
				t.Errorf("unexpected cookie attributes: %+v", c)
			}
		})
	}
}
