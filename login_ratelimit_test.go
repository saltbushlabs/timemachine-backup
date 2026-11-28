package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func setupTestWebWithAdmin(t *testing.T, username, password string) (*web, http.Handler) {
	t.Helper()
	store := &Store{path: filepath.Join(t.TempDir(), "state.json")}
	w := newWeb(store, newSupervisor(), newStatsCache(), "tm-test")
	h := w.routes()

	resp := doAuthReq(t, h, http.MethodPost, "/setup", "192.0.2.1:1234", url.Values{
		"username": {username},
		"password": {password},
		"confirm":  {password},
	})
	if resp.status != http.StatusSeeOther || resp.header.Get("Location") != "/" {
		t.Fatalf("POST /setup = %d Location=%q, want 303 /", resp.status, resp.header.Get("Location"))
	}
	return w, h
}

func doAuthReq(t *testing.T, h http.Handler, method, target, remoteAddr string, form url.Values) testResp {
	t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req := httptest.NewRequest(method, target, body)
	if remoteAddr != "" {
		req.RemoteAddr = remoteAddr
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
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

func fastTestHash(pw string, salt []byte) []byte {
	h := sha256.New()
	_, _ = h.Write(salt)
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(pw))
	return h.Sum(nil)
}

func TestValidatePasswordMaxLength(t *testing.T) {
	if err := validatePassword(strings.Repeat("a", maxPasswordBytes)); err != nil {
		t.Fatalf("validatePassword(maxPasswordBytes) unexpected error: %v", err)
	}
	if err := validatePassword(strings.Repeat("a", maxPasswordBytes+1)); err == nil {
		t.Fatalf("validatePassword(maxPasswordBytes+1) expected error, got nil")
	}

	store := &Store{path: filepath.Join(t.TempDir(), "state.json")}
	h := newWeb(store, newSupervisor(), newStatsCache(), "tm-test").routes()
	tooLong := strings.Repeat("x", maxPasswordBytes+1)
	resp := doAuthReq(t, h, http.MethodPost, "/setup", "192.0.2.1:1234", url.Values{
		"username": {"admin"},
		"password": {tooLong},
		"confirm":  {tooLong},
	})
	if resp.status != http.StatusBadRequest {
		t.Fatalf("POST /setup (oversized password) = %d, want 400", resp.status)
	}
}

func TestOversizedBodyReturns413WithoutPBKDF2(t *testing.T) {
	origHash := hashPasswordFn
	t.Cleanup(func() { hashPasswordFn = origHash })

	var hashCalls atomic.Int64
	hashPasswordFn = func(pw string, salt []byte) []byte {
		hashCalls.Add(1)
		return fastTestHash(pw, salt)
	}

	// Oversized POST /setup returns 413 without hashing.
	store := &Store{path: filepath.Join(t.TempDir(), "state.json")}
	hSetup := newWeb(store, newSupervisor(), newStatsCache(), "tm-test").routes()
	huge := strings.Repeat("a", maxFormBytes+1024)
	resp := doAuthReq(t, hSetup, http.MethodPost, "/setup", "192.0.2.1:1234", url.Values{
		"username": {"admin"},
		"password": {huge},
		"confirm":  {huge},
	})
	if resp.status != http.StatusRequestEntityTooLarge {
		t.Fatalf("POST /setup (oversized body) = %d, want 413", resp.status)
	}
	if got := hashCalls.Load(); got != 0 {
		t.Fatalf("POST /setup (oversized body) invoked hashPassword %d times, want 0", got)
	}

	// Set up an admin, then verify oversized POST /login returns 413 without hashing.
	_, h := setupTestWebWithAdmin(t, "admin", "correct-horse-battery")
	hashCalls.Store(0)

	resp = doAuthReq(t, h, http.MethodPost, "/login", "192.0.2.10:1234", url.Values{
		"username": {"admin"},
		"password": {huge},
	})
	if resp.status != http.StatusRequestEntityTooLarge {
		t.Fatalf("POST /login (oversized body) = %d, want 413", resp.status)
	}
	if got := hashCalls.Load(); got != 0 {
		t.Fatalf("POST /login (oversized body) invoked hashPassword %d times, want 0", got)
	}
}

func TestLoginOversizedPasswordFailsFastAndCountsTowardLimit(t *testing.T) {
	origHash := hashPasswordFn
	t.Cleanup(func() { hashPasswordFn = origHash })

	var hashCalls atomic.Int64
	hashPasswordFn = func(pw string, salt []byte) []byte {
		hashCalls.Add(1)
		return fastTestHash(pw, salt)
	}

	_, h := setupTestWebWithAdmin(t, "admin", "correct-horse-battery")
	hashCalls.Store(0)

	oversizedPw := strings.Repeat("p", maxPasswordBytes+1)
	for i := range loginMaxFailures {
		resp := doAuthReq(t, h, http.MethodPost, "/login", "192.0.2.20:4000", url.Values{
			"username": {"admin"},
			"password": {oversizedPw},
		})
		if resp.status != http.StatusUnauthorized {
			t.Fatalf("attempt %d: POST /login (oversized password) = %d, want 401", i+1, resp.status)
		}
	}
	if got := hashCalls.Load(); got != 0 {
		t.Fatalf("oversized passwords invoked hashPassword %d times, want 0", got)
	}

	// Next attempt from same IP (even with a short password) must be rate limited.
	resp := doAuthReq(t, h, http.MethodPost, "/login", "192.0.2.20:4001", url.Values{
		"username": {"admin"},
		"password": {"correct-horse-battery"},
	})
	if resp.status != http.StatusTooManyRequests {
		t.Fatalf("POST /login after %d oversized failures = %d, want 429", loginMaxFailures, resp.status)
	}
	if resp.header.Get("Retry-After") == "" {
		t.Fatalf("429 response missing Retry-After header")
	}
	if got := hashCalls.Load(); got != 0 {
		t.Fatalf("blocked request invoked hashPassword %d times, want 0", got)
	}
}

func TestLoginRateLimitBackoffIsolationAndReset(t *testing.T) {
	origHash := hashPasswordFn
	t.Cleanup(func() { hashPasswordFn = origHash })

	var hashCalls atomic.Int64
	hashPasswordFn = func(pw string, salt []byte) []byte {
		hashCalls.Add(1)
		return fastTestHash(pw, salt)
	}

	w, h := setupTestWebWithAdmin(t, "admin", "correct-horse-battery")
	hashCalls.Store(0)

	var clockMu sync.Mutex
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	w.limiter.now = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	// Trigger loginMaxFailures consecutive failures from IP A across different source ports.
	for i := range loginMaxFailures {
		resp := doAuthReq(t, h, http.MethodPost, "/login", fmt.Sprintf("192.0.2.50:%d", 1000+i), url.Values{
			"username": {"admin"},
			"password": {"wrong-password"},
		})
		if resp.status != http.StatusUnauthorized {
			t.Fatalf("failure %d = %d, want 401", i+1, resp.status)
		}
	}

	// Immediate retry from IP A is rejected with 429 and Retry-After == baseCooldown.
	beforeBlocked := hashCalls.Load()
	resp := doAuthReq(t, h, http.MethodPost, "/login", "192.0.2.50:9999", url.Values{
		"username": {"admin"},
		"password": {"correct-horse-battery"},
	})
	if resp.status != http.StatusTooManyRequests {
		t.Fatalf("blocked IP A = %d, want 429", resp.status)
	}
	retryAfter, err := strconv.Atoi(resp.header.Get("Retry-After"))
	if err != nil || retryAfter != int(loginBaseCooldown/time.Second) {
		t.Fatalf("Retry-After = %q, want %d", resp.header.Get("Retry-After"), int(loginBaseCooldown/time.Second))
	}
	if hashCalls.Load() != beforeBlocked {
		t.Fatalf("blocked request ran PBKDF2")
	}

	// IP B is completely unaffected while IP A is locked out.
	resp = doAuthReq(t, h, http.MethodPost, "/login", "198.51.100.9:5555", url.Values{
		"username": {"admin"},
		"password": {"correct-horse-battery"},
	})
	if resp.status != http.StatusSeeOther || resp.header.Get("Location") != "/" {
		t.Fatalf("IP B valid login = %d Location=%q, want 303 /", resp.status, resp.header.Get("Location"))
	}

	// Advance past first cooldown; another failure escalates cooldown to 2*baseCooldown.
	advance(loginBaseCooldown)
	resp = doAuthReq(t, h, http.MethodPost, "/login", "192.0.2.50:2000", url.Values{
		"username": {"admin"},
		"password": {"still-wrong"},
	})
	if resp.status != http.StatusUnauthorized {
		t.Fatalf("post-cooldown failure = %d, want 401", resp.status)
	}
	resp = doAuthReq(t, h, http.MethodPost, "/login", "192.0.2.50:2001", url.Values{
		"username": {"admin"},
		"password": {"still-wrong"},
	})
	if resp.status != http.StatusTooManyRequests {
		t.Fatalf("escalated block = %d, want 429", resp.status)
	}
	retryAfter, err = strconv.Atoi(resp.header.Get("Retry-After"))
	if err != nil || retryAfter != int((2*loginBaseCooldown)/time.Second) {
		t.Fatalf("escalated Retry-After = %q, want %d", resp.header.Get("Retry-After"), int((2*loginBaseCooldown)/time.Second))
	}

	// Advance past escalated cooldown; valid login succeeds and resets the failure counter.
	advance(2 * loginBaseCooldown)
	resp = doAuthReq(t, h, http.MethodPost, "/login", "192.0.2.50:3000", url.Values{
		"username": {"admin"},
		"password": {"correct-horse-battery"},
	})
	if resp.status != http.StatusSeeOther || resp.header.Get("Location") != "/" {
		t.Fatalf("IP A valid login after cooldown = %d Location=%q, want 303 /", resp.status, resp.header.Get("Location"))
	}

	// After reset, loginMaxFailures-1 failures do not trigger 429.
	for i := range loginMaxFailures - 1 {
		resp = doAuthReq(t, h, http.MethodPost, "/login", "192.0.2.50:3001", url.Values{
			"username": {"admin"},
			"password": {"wrong-again"},
		})
		if resp.status != http.StatusUnauthorized {
			t.Fatalf("post-reset failure %d = %d, want 401", i+1, resp.status)
		}
	}
}

func TestLoginLimiterBoundedMapAndPruning(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	l := newLoginLimiter()
	l.maxEntries = 8
	l.now = func() time.Time { return now }

	// Lock out one attacker IP first.
	for range loginMaxFailures {
		l.recordFailure("203.0.113.1")
	}
	if wait := l.allow("203.0.113.1"); wait <= 0 {
		t.Fatalf("expected 203.0.113.1 to be blocked")
	}

	// Flood many distinct IPs with single failures; map size stays bounded and blocked IP stays blocked.
	for i := range 50 {
		now = now.Add(time.Millisecond)
		l.recordFailure(fmt.Sprintf("198.51.100.%d", i))
		if len(l.entries) > l.maxEntries {
			t.Fatalf("entries length = %d, exceeded maxEntries %d", len(l.entries), l.maxEntries)
		}
	}
	if wait := l.allow("203.0.113.1"); wait <= 0 {
		t.Fatalf("actively blocked IP was evicted by unblocked probe traffic")
	}

	// Advance beyond entryTTL and verify stale entries are pruned.
	now = now.Add(l.entryTTL + time.Minute)
	if wait := l.allow("203.0.113.1"); wait != 0 {
		t.Fatalf("expired block still returned wait=%v", wait)
	}
	l.recordFailure("192.0.2.99")
	if len(l.entries) > l.maxEntries {
		t.Fatalf("entries length after prune = %d, exceeded maxEntries %d", len(l.entries), l.maxEntries)
	}
}

func TestLoginConcurrencyCapAndRace(t *testing.T) {
	origHash := hashPasswordFn
	t.Cleanup(func() { hashPasswordFn = origHash })

	w, h := setupTestWebWithAdmin(t, "admin", "correct-horse-battery")

	var (
		inFlight    atomic.Int32
		maxInFlight atomic.Int32
	)
	entered := make(chan struct{}, maxConcurrentAuth*4)
	release := make(chan struct{})

	hashPasswordFn = func(pw string, salt []byte) []byte {
		cur := inFlight.Add(1)
		for {
			prev := maxInFlight.Load()
			if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
				break
			}
		}
		entered <- struct{}{}
		<-release
		inFlight.Add(-1)
		return fastTestHash(pw, salt)
	}

	const total = maxConcurrentAuth * 3
	var wg sync.WaitGroup
	statuses := make([]int, total)

	for i := range total {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			form := url.Values{
				"username": {"admin"},
				"password": {"wrong-password"},
			}
			req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.RemoteAddr = fmt.Sprintf("198.51.100.%d:1234", idx+1)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			resp := rec.Result()
			_, _ = io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			statuses[idx] = resp.StatusCode
		}(i)
	}

	// Wait until all semaphore slots are occupied.
	for range maxConcurrentAuth {
		<-entered
	}

	// While all slots are occupied, a request with an already-canceled context fails promptly with 503.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	cancelForm := url.Values{"username": {"admin"}, "password": {"wrong-password"}}
	cancelReq := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(cancelForm.Encode())).WithContext(ctx)
	cancelReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	cancelReq.RemoteAddr = "203.0.113.200:1234"
	cancelRec := httptest.NewRecorder()
	h.ServeHTTP(cancelRec, cancelReq)
	cancelResp := cancelRec.Result()
	_, _ = io.ReadAll(cancelResp.Body)
	if err := cancelResp.Body.Close(); err != nil {
		t.Fatalf("close canceled body: %v", err)
	}
	if cancelResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("canceled queued login = %d, want 503", cancelResp.StatusCode)
	}

	close(release)
	wg.Wait()

	if got := maxInFlight.Load(); got > maxConcurrentAuth {
		t.Fatalf("max concurrent hashPassword calls = %d, want <= %d", got, maxConcurrentAuth)
	}
	for i, code := range statuses {
		if code != http.StatusUnauthorized {
			t.Fatalf("request %d status = %d, want 401", i, code)
		}
	}
	if got := len(w.authSem); got != 0 {
		t.Fatalf("authSem leaked %d slots", got)
	}
}
