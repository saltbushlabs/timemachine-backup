package main

import (
	"context"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

//go:embed templates/*.html
var templateFS embed.FS

const (
	sessionCookie = "tm_session"
	sessionTTL    = 12 * time.Hour
	pbkdf2Iter    = 600_000

	maxFormBytes      = 64 << 10
	maxConcurrentAuth = 4

	loginMaxFailures  = 5
	loginBaseCooldown = 2 * time.Second
	loginMaxCooldown  = 15 * time.Minute
	loginEntryTTL     = time.Hour
	loginMaxEntries   = 4096
)

type session struct {
	exp     time.Time
	adminID [32]byte
}

type web struct {
	store    *Store
	sup      *supervisor
	stats    *statsCache
	hostname string
	pages    map[string]*template.Template

	limiter *loginLimiter
	authSem chan struct{}

	mu       sync.Mutex
	sessions map[string]session
	wipeWG   sync.WaitGroup
}

type repoView struct {
	*Repo
	Stats RepoStats
	Stale bool
}

type secret struct {
	Username, Password, TmutilURL string
}

type pageData struct {
	Title      string
	Error      string
	Authed     bool
	Hostname   string
	Repos      []repoView
	Repo       *repoView
	Secret     *secret
	FreeBytes  int64
	TotalBytes int64
}

func shortHostname(host string) string {
	short, _, _ := strings.Cut(strings.TrimSpace(host), ".")
	return short
}

func newWeb(store *Store, sup *supervisor, stats *statsCache, hostname string) *web {
	funcs := template.FuncMap{
		"bytes": formatBytes,
		"ago":   formatAgo,
		"shq":   func(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" },
	}
	pages := map[string]*template.Template{}
	for _, p := range []string{"login", "setup", "repos", "repo", "credential"} {
		pages[p] = template.Must(template.New("layout.html").Funcs(funcs).
			ParseFS(templateFS, "templates/layout.html", "templates/"+p+".html"))
	}
	return &web{
		store:    store,
		sup:      sup,
		stats:    stats,
		hostname: shortHostname(hostname),
		pages:    pages,
		limiter:  newLoginLimiter(),
		authSem:  make(chan struct{}, maxConcurrentAuth),
		sessions: map[string]session{},
	}
}

func (w *web) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", w.healthz)
	mux.HandleFunc("GET /setup", w.setupPage)
	mux.HandleFunc("POST /setup", w.setup)
	mux.HandleFunc("GET /login", w.loginPage)
	mux.HandleFunc("POST /login", w.login)

	auth := http.NewServeMux()
	auth.HandleFunc("POST /logout", w.logout)
	auth.HandleFunc("GET /{$}", w.reposPage)
	auth.HandleFunc("POST /repos", w.createRepo)
	auth.HandleFunc("GET /repos/{name}", w.repoPage)
	auth.HandleFunc("POST /repos/{name}/settings", w.updateRepo)
	auth.HandleFunc("POST /repos/{name}/delete", w.deleteRepo)
	auth.HandleFunc("POST /repos/{name}/credentials", w.createCredential)
	auth.HandleFunc("POST /repos/{name}/credentials/{user}/reset", w.resetCredential)
	auth.HandleFunc("POST /repos/{name}/credentials/{user}/toggle", w.toggleCredential)
	auth.HandleFunc("POST /repos/{name}/credentials/{user}/delete", w.deleteCredential)
	mux.Handle("/", w.requireAuth(auth))
	return securityHeaders(http.NewCrossOriginProtection().Handler(mux))
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		h := rw.Header()
		h.Set("X-Frame-Options", "DENY")
		h.Set("Content-Security-Policy", "frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin")
		next.ServeHTTP(rw, r)
	})
}

func (w *web) render(rw http.ResponseWriter, page string, status int, d pageData) {
	d.Hostname = w.hostname
	rw.Header().Set("Content-Type", "text/html; charset=utf-8")
	rw.Header().Set("Cache-Control", "no-store")
	rw.WriteHeader(status)
	if err := w.pages[page].Execute(rw, d); err != nil {
		log.Printf("render %s: %v", page, err)
	}
}

func (w *web) fail(rw http.ResponseWriter, err error) {
	log.Printf("error: %v", err)
	http.Error(rw, err.Error(), http.StatusInternalServerError)
}

var (
	writeConfigsFn = writeConfigs
	closeShareFn   = closeShare
	deleteUserFn   = deleteUser
	renameFn       = os.Rename
	removeAllFn    = os.RemoveAll
	repoPathFn     = repoPath
	hashPasswordFn = hashPassword
)

// apply pushes the saved state to Samba and Avahi.
func (w *web) apply(st *State) error {
	if err := writeConfigsFn(st); err != nil {
		return err
	}
	w.sup.reload()
	return nil
}

// ---- health ----

func (w *web) healthz(rw http.ResponseWriter, r *http.Request) {
	if !w.sup.healthy() {
		http.Error(rw, "service down", http.StatusServiceUnavailable)
		return
	}
	fmt.Fprintln(rw, "ok")
}

// ---- admin auth ----

func hashPassword(pw string, salt []byte) []byte {
	h, err := pbkdf2.Key(sha256.New, pw, salt, pbkdf2Iter, 32)
	if err != nil {
		panic(err) // only fails for invalid parameters
	}
	return h
}

func adminIdentity(a *Admin) [32]byte {
	b := make([]byte, 0, len(a.Username)+1+len(a.Salt)+1+len(a.Hash))
	b = append(b, a.Username...)
	b = append(b, 0)
	b = append(b, a.Salt...)
	b = append(b, 0)
	b = append(b, a.Hash...)
	return sha256.Sum256(b)
}

func (w *web) requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		st, err := w.store.Get()
		if err != nil {
			w.fail(rw, err)
			return
		}
		if st.Admin == nil {
			http.Redirect(rw, r, "/setup", http.StatusSeeOther)
			return
		}
		if !w.validSession(r, st.Admin) {
			http.Redirect(rw, r, "/login", http.StatusSeeOther)
			return
		}
		next.ServeHTTP(rw, r)
	})
}

func (w *web) validSession(r *http.Request, admin *Admin) bool {
	if admin == nil {
		return false
	}
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return false
	}
	want := adminIdentity(admin)
	w.mu.Lock()
	defer w.mu.Unlock()
	s, ok := w.sessions[c.Value]
	if !ok || time.Now().After(s.exp) || subtle.ConstantTimeCompare(s.adminID[:], want[:]) != 1 {
		delete(w.sessions, c.Value)
		return false
	}
	return true
}

func (w *web) startSession(rw http.ResponseWriter, r *http.Request, admin *Admin) {
	token := rand.Text()
	id := adminIdentity(admin)
	w.mu.Lock()
	now := time.Now()
	for t, s := range w.sessions {
		if now.After(s.exp) {
			delete(w.sessions, t)
		}
	}
	w.sessions[token] = session{exp: now.Add(sessionTTL), adminID: id}
	w.mu.Unlock()
	setSessionCookie(rw, r, token, int(sessionTTL.Seconds()))
}

// isTrustedProxy reports whether remoteAddr is a loopback or private address
// (e.g. a reverse proxy on the same host, Docker bridge, or LAN).
func isTrustedProxy(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	return addr.IsLoopback() || addr.IsPrivate()
}

// requestIsHTTPS reports whether the client connection used HTTPS, either
// directly via TLS or via X-Forwarded-Proto from a loopback or private proxy.
func requestIsHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	if !isTrustedProxy(r.RemoteAddr) {
		return false
	}
	proto, _, _ := strings.Cut(r.Header.Get("X-Forwarded-Proto"), ",")
	return strings.EqualFold(strings.TrimSpace(proto), "https")
}

// setSessionCookie sets or (with maxAge < 0) clears the session cookie.
// SameSite=Strict keeps other sites from submitting our forms with it. Secure
// is set only when the request arrived over HTTPS, because the UI is usually
// served over plain HTTP on the LAN and a Secure cookie would never be sent.
func setSessionCookie(rw http.ResponseWriter, r *http.Request, value string, maxAge int) {
	http.SetCookie(rw, &http.Cookie{ //nolint:gosec // Secure depends on the request scheme, see above
		Name: sessionCookie, Value: value, Path: "/", MaxAge: maxAge,
		HttpOnly: true, SameSite: http.SameSiteStrictMode,
		Secure: requestIsHTTPS(r),
	})
}

func (w *web) setupPage(rw http.ResponseWriter, r *http.Request) {
	st, err := w.store.Get()
	if err != nil {
		w.fail(rw, err)
		return
	}
	if st.Admin != nil {
		http.Redirect(rw, r, "/login", http.StatusSeeOther)
		return
	}
	w.render(rw, "setup", http.StatusOK, pageData{Title: "Set up admin"})
}

type loginAttempt struct {
	failures     int
	blockedUntil time.Time
	lastSeen     time.Time
}

type loginLimiter struct {
	mu           sync.Mutex
	entries      map[string]loginAttempt
	maxFailures  int
	baseCooldown time.Duration
	maxCooldown  time.Duration
	entryTTL     time.Duration
	maxEntries   int
	now          func() time.Time
}

func newLoginLimiter() *loginLimiter {
	return &loginLimiter{
		entries:      map[string]loginAttempt{},
		maxFailures:  loginMaxFailures,
		baseCooldown: loginBaseCooldown,
		maxCooldown:  loginMaxCooldown,
		entryTTL:     loginEntryTTL,
		maxEntries:   loginMaxEntries,
		now:          time.Now,
	}
}

func (l *loginLimiter) allow(ip string) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	e, ok := l.entries[ip]
	if !ok {
		return 0
	}
	if now.Before(e.blockedUntil) {
		return e.blockedUntil.Sub(now)
	}
	if now.Sub(e.lastSeen) >= l.entryTTL {
		delete(l.entries, ip)
	}
	return 0
}

func (l *loginLimiter) recordFailure(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	e, ok := l.entries[ip]
	if ok && now.Sub(e.lastSeen) >= l.entryTTL && !now.Before(e.blockedUntil) {
		e = loginAttempt{}
		ok = false
	}
	if !ok && len(l.entries) >= l.maxEntries {
		l.pruneLocked(now)
		if len(l.entries) >= l.maxEntries {
			l.evictOneLocked(now)
		}
	}

	e.failures++
	e.lastSeen = now
	if e.failures >= l.maxFailures {
		cooldown := l.baseCooldown
		for range e.failures - l.maxFailures {
			if cooldown >= l.maxCooldown/2 {
				cooldown = l.maxCooldown
				break
			}
			cooldown *= 2
		}
		if cooldown > l.maxCooldown {
			cooldown = l.maxCooldown
		}
		e.blockedUntil = now.Add(cooldown)
	}
	l.entries[ip] = e
}

func (l *loginLimiter) recordSuccess(ip string) {
	l.mu.Lock()
	delete(l.entries, ip)
	l.mu.Unlock()
}

func (l *loginLimiter) resetAll() {
	l.mu.Lock()
	clear(l.entries)
	l.mu.Unlock()
}

func (l *loginLimiter) pruneLocked(now time.Time) {
	for k, e := range l.entries {
		if now.Sub(e.lastSeen) >= l.entryTTL && !now.Before(e.blockedUntil) {
			delete(l.entries, k)
		}
	}
}

func (l *loginLimiter) evictOneLocked(now time.Time) {
	var (
		victim         string
		victimFound    bool
		victimBlocked  bool
		victimLastSeen time.Time
	)
	for k, e := range l.entries {
		blocked := now.Before(e.blockedUntil)
		if !victimFound ||
			(victimBlocked && !blocked) ||
			(victimBlocked == blocked && e.lastSeen.Before(victimLastSeen)) {
			victim = k
			victimFound = true
			victimBlocked = blocked
			victimLastSeen = e.lastSeen
		}
	}
	if victimFound {
		delete(l.entries, victim)
	}
}

func clientIP(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}

func parseAuthForm(rw http.ResponseWriter, r *http.Request) bool {
	if r.Body != nil {
		r.Body = http.MaxBytesReader(rw, r.Body, maxFormBytes)
	}
	if err := r.ParseForm(); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			http.Error(rw, "request body too large", http.StatusRequestEntityTooLarge)
			return false
		}
		http.Error(rw, "invalid form data", http.StatusBadRequest)
		return false
	}
	return true
}

func (w *web) writeRateLimited(rw http.ResponseWriter, retryAfter time.Duration) {
	secs := (retryAfter + time.Second - 1) / time.Second
	if secs < 1 {
		secs = 1
	}
	rw.Header().Set("Retry-After", strconv.FormatInt(int64(secs), 10))
	w.render(rw, "login", http.StatusTooManyRequests, pageData{
		Title: "Log in",
		Error: fmt.Sprintf("Too many failed login attempts. Try again in %d seconds.", secs),
	})
}

func (w *web) checkPassword(ctx context.Context, ip, pw string, salt, wantHash []byte) (bool, time.Duration, error) {
	if len(pw) > maxPasswordBytes {
		return false, 0, nil
	}
	select {
	case w.authSem <- struct{}{}:
	case <-ctx.Done():
		return false, 0, ctx.Err()
	}
	defer func() { <-w.authSem }()

	if wait := w.limiter.allow(ip); wait > 0 {
		return false, wait, nil
	}
	got := hashPasswordFn(pw, salt)
	return subtle.ConstantTimeCompare(got, wantHash) == 1, 0, nil
}

func (w *web) setup(rw http.ResponseWriter, r *http.Request) {
	if !parseAuthForm(rw, r) {
		return
	}
	username, pw, confirm := r.FormValue("username"), r.FormValue("password"), r.FormValue("confirm")
	st, err := w.store.Update(func(st *State) error {
		if st.Admin != nil {
			return errors.New("admin already configured")
		}
		if username == "" {
			return errors.New("username is required")
		}
		if err := validatePassword(pw); err != nil {
			return err
		}
		if pw != confirm {
			return errors.New("passwords do not match")
		}
		salt := make([]byte, 16)
		_, _ = rand.Read(salt) // crypto/rand.Read never fails
		st.Admin = &Admin{Username: username, Salt: salt, Hash: hashPasswordFn(pw, salt)}
		return nil
	})
	if err != nil {
		w.render(rw, "setup", http.StatusBadRequest, pageData{Title: "Set up admin", Error: err.Error()})
		return
	}
	w.mu.Lock()
	clear(w.sessions)
	w.mu.Unlock()
	w.limiter.resetAll()
	w.startSession(rw, r, st.Admin)
	http.Redirect(rw, r, "/", http.StatusSeeOther)
}

func (w *web) loginPage(rw http.ResponseWriter, r *http.Request) {
	w.render(rw, "login", http.StatusOK, pageData{Title: "Log in"})
}

func (w *web) login(rw http.ResponseWriter, r *http.Request) {
	st, err := w.store.Get()
	if err != nil {
		w.fail(rw, err)
		return
	}
	if st.Admin == nil {
		http.Redirect(rw, r, "/setup", http.StatusSeeOther)
		return
	}
	ip := clientIP(r)
	if retryAfter := w.limiter.allow(ip); retryAfter > 0 {
		w.writeRateLimited(rw, retryAfter)
		return
	}
	if !parseAuthForm(rw, r) {
		return
	}
	username, pw := r.FormValue("username"), r.FormValue("password")
	userOK := subtle.ConstantTimeCompare([]byte(username), []byte(st.Admin.Username)) == 1
	pwOK, retryAfter, err := w.checkPassword(r.Context(), ip, pw, st.Admin.Salt, st.Admin.Hash)
	if err != nil {
		http.Error(rw, "service unavailable", http.StatusServiceUnavailable)
		return
	}
	if retryAfter > 0 {
		w.writeRateLimited(rw, retryAfter)
		return
	}
	if !userOK || !pwOK {
		w.limiter.recordFailure(ip)
		w.render(rw, "login", http.StatusUnauthorized, pageData{Title: "Log in", Error: "Invalid username or password"})
		return
	}
	w.limiter.recordSuccess(ip)
	w.startSession(rw, r, st.Admin)
	http.Redirect(rw, r, "/", http.StatusSeeOther)
}

func (w *web) logout(rw http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		w.mu.Lock()
		delete(w.sessions, c.Value)
		w.mu.Unlock()
	}
	setSessionCookie(rw, r, "", -1)
	http.Redirect(rw, r, "/login", http.StatusSeeOther)
}

// ---- repositories ----

func (w *web) view(r *Repo) repoView {
	s := w.stats.get(r.Name)
	stale := r.Available() && (s.LastBackup.IsZero() && time.Since(r.Created) > staleAfter ||
		!s.LastBackup.IsZero() && time.Since(s.LastBackup) > staleAfter)
	return repoView{Repo: r, Stats: s, Stale: stale}
}

func (w *web) reposPage(rw http.ResponseWriter, r *http.Request) {
	w.renderRepos(rw, http.StatusOK, "")
}

func (w *web) renderRepos(rw http.ResponseWriter, status int, errMsg string) {
	st, err := w.store.Get()
	if err != nil {
		w.fail(rw, err)
		return
	}
	d := pageData{Title: "Repositories", Authed: true, Error: errMsg}
	for _, repo := range st.Repos {
		d.Repos = append(d.Repos, w.view(repo))
	}
	var fs syscall.Statfs_t
	if syscall.Statfs(backupsDir, &fs) == nil {
		d.FreeBytes = int64(fs.Bavail) * fs.Bsize  //nolint:gosec // block counts fit in int64
		d.TotalBytes = int64(fs.Blocks) * fs.Bsize //nolint:gosec // block counts fit in int64
	}
	w.render(rw, "repos", status, d)
}

func parseQuota(s string) (int, error) {
	if s == "" {
		return 0, nil
	}
	q, err := strconv.Atoi(s)
	if err != nil || q < 0 {
		return 0, errors.New("quota must be a whole number of GB (0 = unlimited)")
	}
	return q, nil
}

func (w *web) createRepo(rw http.ResponseWriter, r *http.Request) {
	name := r.FormValue("name")
	st, err := w.store.Update(func(st *State) error {
		if err := validateRepoName(name); err != nil {
			return err
		}
		if st.Repo(name) != nil {
			return fmt.Errorf("repository %q already exists", name)
		}
		quota, err := parseQuota(r.FormValue("quota_gb"))
		if err != nil {
			return err
		}
		// An existing directory (from a repo deleted with "keep data") is reused.
		if err := ensureRepoDir(name); err != nil {
			return err
		}
		st.Repos = append(st.Repos, &Repo{Name: name, QuotaGB: quota, Enabled: true, Created: time.Now()})
		return nil
	})
	if err != nil {
		w.renderRepos(rw, http.StatusBadRequest, err.Error())
		return
	}
	if err := w.apply(st); err != nil {
		w.fail(rw, err)
		return
	}
	w.stats.refresh()
	http.Redirect(rw, r, "/repos/"+name, http.StatusSeeOther) //nolint:gosec // same-origin path to an existing repo
}

func (w *web) repoPage(rw http.ResponseWriter, r *http.Request) {
	w.renderRepo(rw, r, http.StatusOK, "", nil)
}

func (w *web) renderRepo(rw http.ResponseWriter, r *http.Request, status int, errMsg string, sec *secret) {
	st, err := w.store.Get()
	if err != nil {
		w.fail(rw, err)
		return
	}
	repo := st.Repo(r.PathValue("name"))
	if repo == nil {
		http.NotFound(rw, r)
		return
	}
	v := w.view(repo)
	page := "repo"
	if sec != nil {
		page = "credential"
	}
	w.render(rw, page, status, pageData{Title: repo.Name, Authed: true, Repo: &v, Error: errMsg, Secret: sec})
}

// updateRepoWith mutates the repo named in the URL, saves, and applies the
// config. It writes the error response itself and reports whether to continue.
func (w *web) updateRepoWith(rw http.ResponseWriter, r *http.Request, fn func(st *State, repo *Repo) error) bool {
	st, err := w.store.Update(func(st *State) error {
		repo := st.Repo(r.PathValue("name"))
		if repo == nil {
			return errNotFound
		}
		return fn(st, repo)
	})
	if errors.Is(err, errNotFound) {
		http.NotFound(rw, r)
		return false
	}
	if err != nil {
		w.renderRepo(rw, r, http.StatusBadRequest, err.Error(), nil)
		return false
	}
	if err := w.apply(st); err != nil {
		w.fail(rw, err)
		return false
	}
	return true
}

var errNotFound = errors.New("not found")

func (w *web) updateRepo(rw http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	disabled := false
	ok := w.updateRepoWith(rw, r, func(_ *State, repo *Repo) error {
		quota, err := parseQuota(r.FormValue("quota_gb"))
		if err != nil {
			return err
		}
		repo.QuotaGB = quota
		enabled := r.FormValue("enabled") == "on"
		disabled = repo.Enabled && !enabled
		repo.Enabled = enabled
		return nil
	})
	if !ok {
		return
	}
	if disabled {
		closeShare(name)
	}
	http.Redirect(rw, r, "/repos/"+name, http.StatusSeeOther) //nolint:gosec // same-origin path to an existing repo
}

func (w *web) deleteRepo(rw http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	wipe := r.FormValue("wipe") == "on"
	var users []string
	st, err := w.store.Update(func(st *State) error {
		repo := st.Repo(name)
		if repo == nil {
			return errNotFound
		}
		if r.FormValue("confirm") != name {
			return errors.New("type the repository name to confirm deletion")
		}
		users = make([]string, len(repo.Credentials))
		for i, c := range repo.Credentials {
			users[i] = c.Username
		}
		for i, rr := range st.Repos {
			if rr == repo {
				st.Repos = append(st.Repos[:i], st.Repos[i+1:]...)
				break
			}
		}
		return nil
	})
	if errors.Is(err, errNotFound) {
		http.NotFound(rw, r)
		return
	}
	if err != nil {
		w.renderRepo(rw, r, http.StatusBadRequest, err.Error(), nil)
		return
	}
	defer w.stats.refresh()
	if err := w.apply(st); err != nil {
		w.fail(rw, err)
		return
	}
	closeShareFn(name)
	var errs []error
	for _, u := range users {
		if err := deleteUserFn(u); err != nil {
			errs = append(errs, fmt.Errorf("delete user %s: %w", u, err))
		}
	}
	if wipe {
		// Always honor wipe once the repo is removed from state.json and closed in smbd;
		// leaving the directory behind would leave no UI to delete it and would expose
		// old backup data if a same-name repository is created later.
		dir := repoPathFn(name)
		if err := w.wipeRepoAsync(dir); err != nil {
			errs = append(errs, fmt.Errorf("delete backup data %s: %w", dir, err))
		}
	}
	if err := errors.Join(errs...); err != nil {
		w.fail(rw, err)
		return
	}
	http.Redirect(rw, r, "/", http.StatusSeeOther)
}

// wipeRepoAsync atomically renames repoDir to a unique sibling path prefixed
// with deletingPrefix and removes it in the background so large sparsebundles
// do not block HTTP requests or race with immediate same-name recreation.
func (w *web) wipeRepoAsync(repoDir string) error {
	repoDir = filepath.Clean(repoDir)
	trashPath := filepath.Join(filepath.Dir(repoDir), deletingPrefix+filepath.Base(repoDir)+"-"+rand.Text())
	if err := renameFn(repoDir, trashPath); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	removeAll := removeAllFn
	w.wipeWG.Add(1)
	go func() {
		defer w.wipeWG.Done()
		if err := removeAll(trashPath); err != nil {
			log.Printf("wipe %s: %v", trashPath, err)
		}
	}()
	return nil
}

// ---- credentials ----

func newSecret(host, repo, username, password string) *secret {
	u := url.URL{Scheme: "smb", User: url.UserPassword(username, password), Host: shortHostname(host) + ".local", Path: "/" + repo}
	return &secret{Username: username, Password: password, TmutilURL: u.String()}
}

func passwordOrGenerate(pw string) (string, error) {
	if pw == "" {
		return rand.Text(), nil
	}
	return pw, validatePassword(pw)
}

func (w *web) createCredential(rw http.ResponseWriter, r *http.Request) {
	username := r.FormValue("username")
	var password string
	var fnErr error
	st, err := w.store.UpdateWithRollback(func(st *State) (func(), error) {
		repo := st.Repo(r.PathValue("name"))
		if repo == nil {
			fnErr = errNotFound
			return nil, errNotFound
		}
		if err := validateUsername(st, username); err != nil {
			fnErr = err
			return nil, err
		}
		var err error
		if password, err = passwordOrGenerate(r.FormValue("password")); err != nil {
			fnErr = err
			return nil, err
		}
		c, err := createCredential(st, username, password)
		if err != nil {
			fnErr = err
			return nil, err
		}
		c.Created = time.Now()
		repo.Credentials = append(repo.Credentials, c)
		rollback := func() {
			if errDel := deleteUser(username); errDel != nil {
				log.Printf("rollback user %s: %v", username, errDel) //nolint:gosec // username is validated
			}
		}
		return rollback, nil
	})
	if errors.Is(err, errNotFound) {
		http.NotFound(rw, r)
		return
	}
	if err != nil {
		if fnErr != nil {
			w.renderRepo(rw, r, http.StatusBadRequest, err.Error(), nil)
			return
		}
		w.fail(rw, err)
		return
	}
	if err := w.apply(st); err != nil {
		w.fail(rw, err)
		return
	}
	w.renderRepo(rw, r, http.StatusOK, "", newSecret(w.hostname, r.PathValue("name"), username, password))
}

func findCredential(repo *Repo, username string) (*Credential, error) {
	for _, c := range repo.Credentials {
		if c.Username == username {
			return c, nil
		}
	}
	return nil, errNotFound
}

func (w *web) resetCredential(rw http.ResponseWriter, r *http.Request) {
	name, username := r.PathValue("name"), r.PathValue("user")
	var password string
	var wasEnabled bool
	ok := w.updateRepoWith(rw, r, func(_ *State, repo *Repo) error {
		c, err := findCredential(repo, username)
		if err != nil {
			return err
		}
		if password, err = passwordOrGenerate(r.FormValue("password")); err != nil {
			return err
		}
		if err := setSambaPasswordFn(username, password); err != nil {
			return err
		}
		// smbpasswd -s -a clears the [D] disabled flag on existing passdb entries.
		if !c.Enabled {
			return setSambaEnabledFn(username, false)
		}
		wasEnabled = true
		return nil
	})
	if ok {
		if wasEnabled {
			closeShareFn(name)
		}
		w.renderRepo(rw, r, http.StatusOK, "", newSecret(w.hostname, name, username, password))
	}
}

func (w *web) toggleCredential(rw http.ResponseWriter, r *http.Request) {
	name, username := r.PathValue("name"), r.PathValue("user")
	disabled := false
	var fnErr error
	st, err := w.store.UpdateWithRollback(func(st *State) (func(), error) {
		repo := st.Repo(name)
		if repo == nil {
			fnErr = errNotFound
			return nil, errNotFound
		}
		c, err := findCredential(repo, username)
		if err != nil {
			fnErr = err
			return nil, err
		}
		prevEnabled := c.Enabled
		nextEnabled := !prevEnabled
		if err := setSambaEnabledFn(c.Username, nextEnabled); err != nil {
			fnErr = err
			return nil, err
		}
		c.Enabled = nextEnabled
		disabled = !c.Enabled
		rollback := func() {
			if errRollback := setSambaEnabledFn(c.Username, prevEnabled); errRollback != nil {
				log.Printf("rollback samba enabled %s: %v", c.Username, errRollback) //nolint:gosec // username is validated
			}
		}
		return rollback, nil
	})
	if errors.Is(err, errNotFound) {
		http.NotFound(rw, r)
		return
	}
	if err != nil {
		if fnErr != nil {
			w.renderRepo(rw, r, http.StatusBadRequest, err.Error(), nil)
			return
		}
		w.fail(rw, err)
		return
	}
	if err := w.apply(st); err != nil {
		w.fail(rw, err)
		return
	}
	if disabled {
		closeShareFn(name)
	}
	http.Redirect(rw, r, "/repos/"+name, http.StatusSeeOther) //nolint:gosec // same-origin path to an existing repo
}

func (w *web) deleteCredential(rw http.ResponseWriter, r *http.Request) {
	name, username := r.PathValue("name"), r.PathValue("user")
	var deletedUser string
	ok := w.updateRepoWith(rw, r, func(_ *State, repo *Repo) error {
		c, err := findCredential(repo, username)
		if err != nil {
			return err
		}
		deletedUser = c.Username
		for i, cc := range repo.Credentials {
			if cc == c {
				repo.Credentials = append(repo.Credentials[:i], repo.Credentials[i+1:]...)
				break
			}
		}
		return nil
	})
	if !ok {
		return
	}
	closeShareFn(name)
	if err := deleteUserFn(deletedUser); err != nil {
		w.fail(rw, fmt.Errorf("delete user %s: %w", deletedUser, err))
		return
	}
	http.Redirect(rw, r, "/repos/"+name, http.StatusSeeOther) //nolint:gosec // same-origin path to an existing repo
}

// ---- formatting ----

func formatBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

func formatAgo(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	d := time.Since(t)
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%d min ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d h ago", int(d.Hours()))
	default:
		return fmt.Sprintf("%d days ago", int(d.Hours()/24))
	}
}
