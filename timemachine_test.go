package main

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestValidateRepoName(t *testing.T) {
	valid := []string{
		"a",
		"0",
		"macbook",
		"0backup",
		"my-mac_01",
		strings.Repeat("a", 32),
	}
	for _, name := range valid {
		if err := validateRepoName(name); err != nil {
			t.Errorf("validateRepoName(%q) unexpected error: %v", name, err)
		}
	}

	invalid := []string{
		"",
		"MacBook",
		"-mac",
		"_mac",
		"mac.book",
		"mac/book",
		"mac book",
		strings.Repeat("a", 33),
		"global",
		"homes",
		"printers",
	}
	for _, name := range invalid {
		if err := validateRepoName(name); err == nil {
			t.Errorf("validateRepoName(%q) expected error, got nil", name)
		}
	}
}

func TestValidatePassword(t *testing.T) {
	valid := []string{
		"12345678",
		"correct horse battery!",
		"p@ssw0rd!£",
	}
	for _, pw := range valid {
		if err := validatePassword(pw); err != nil {
			t.Errorf("validatePassword(%q) unexpected error: %v", pw, err)
		}
	}

	invalid := []string{
		"",
		"1234567",
		"abcd\x00efgh",
		"abcd\nefgh",
		"abcd\refgh",
		"abcd\tefgh",
		"abcd\x7fefgh",
	}
	for _, pw := range invalid {
		if err := validatePassword(pw); err == nil {
			t.Errorf("validatePassword(%q) expected error, got nil", pw)
		}
	}
}

func TestParseQuota(t *testing.T) {
	tests := []struct {
		in      string
		want    int
		wantErr bool
	}{
		{in: "", want: 0},
		{in: "0", want: 0},
		{in: "500", want: 500},
		{in: "-1", wantErr: true},
		{in: "abc", wantErr: true},
		{in: "12.5", wantErr: true},
		{in: " 10", wantErr: true},
	}
	for _, tc := range tests {
		got, err := parseQuota(tc.in)
		if (err != nil) != tc.wantErr {
			t.Errorf("parseQuota(%q) error = %v, wantErr %v", tc.in, err, tc.wantErr)
			continue
		}
		if !tc.wantErr && got != tc.want {
			t.Errorf("parseQuota(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

func TestStateAndRepoHelpers(t *testing.T) {
	alice := &Credential{Username: "alice", UID: 20000, Enabled: true}
	bob := &Credential{Username: "bob", UID: 20001, Enabled: false}
	carol := &Credential{Username: "carol", UID: 20002, Enabled: true}

	macbook := &Repo{Name: "macbook", Enabled: true, Credentials: []*Credential{alice, bob, carol}}
	noUsers := &Repo{Name: "empty", Enabled: true}
	allDisabled := &Repo{Name: "locked", Enabled: true, Credentials: []*Credential{{Username: "dan", UID: 20003, Enabled: false}}}
	repoOff := &Repo{Name: "off", Enabled: false, Credentials: []*Credential{{Username: "eve", UID: 20004, Enabled: true}}}

	st := &State{Repos: []*Repo{macbook, noUsers, allDisabled, repoOff}}

	if got := st.Repo("macbook"); got != macbook {
		t.Fatalf("State.Repo(macbook) = %v, want %v", got, macbook)
	}
	if got := st.Repo("missing"); got != nil {
		t.Fatalf("State.Repo(missing) = %v, want nil", got)
	}

	gotRepo, gotCred := st.Credential("carol")
	if gotRepo != macbook || gotCred != carol {
		t.Fatalf("State.Credential(carol) = (%v, %v), want (%v, %v)", gotRepo, gotCred, macbook, carol)
	}
	if r, c := st.Credential("nobody"); r != nil || c != nil {
		t.Fatalf("State.Credential(nobody) = (%v, %v), want (nil, nil)", r, c)
	}

	if got, want := macbook.EnabledUsers(), []string{"alice", "carol"}; !reflect.DeepEqual(got, want) {
		t.Errorf("macbook.EnabledUsers() = %v, want %v", got, want)
	}
	if got := noUsers.EnabledUsers(); len(got) != 0 {
		t.Errorf("noUsers.EnabledUsers() = %v, want empty", got)
	}
	if got := allDisabled.EnabledUsers(); len(got) != 0 {
		t.Errorf("allDisabled.EnabledUsers() = %v, want empty", got)
	}

	if !macbook.Available() {
		t.Error("macbook.Available() = false, want true")
	}
	if noUsers.Available() {
		t.Error("noUsers.Available() = true, want false")
	}
	if allDisabled.Available() {
		t.Error("allDisabled.Available() = true, want false")
	}
	if repoOff.Available() {
		t.Error("repoOff.Available() = true, want false")
	}
}

func TestConfigTemplates(t *testing.T) {
	st := &State{
		Repos: []*Repo{
			{
				Name:    "macbook",
				QuotaGB: 500,
				Enabled: true,
				Credentials: []*Credential{
					{Username: "alice", Enabled: true},
					{Username: "disabled_user", Enabled: false},
					{Username: "bob", Enabled: true},
				},
			},
			{
				Name:    "studio",
				QuotaGB: 0,
				Enabled: true,
				Credentials: []*Credential{
					{Username: "carol", Enabled: true},
				},
			},
			{
				Name:    "locked",
				QuotaGB: 250,
				Enabled: true,
				Credentials: []*Credential{
					{Username: "dan", Enabled: false},
				},
			},
			{
				Name:    "paused",
				Enabled: false,
				Credentials: []*Credential{
					{Username: "eve", Enabled: true},
				},
			},
		},
	}

	type share struct {
		Name, Path, Users string
		Available         bool
		QuotaGB           int
	}
	var shares []share
	var advertised []string
	for _, r := range st.Repos {
		users := r.EnabledUsers()
		if len(users) == 0 {
			users = []string{"nobody"}
		}
		shares = append(shares, share{
			Name:      r.Name,
			Path:      repoPath(r.Name),
			Users:     strings.Join(users, " "),
			Available: r.Available(),
			QuotaGB:   r.QuotaGB,
		})
		if r.Available() {
			advertised = append(advertised, r.Name)
		}
	}

	var smbBuf bytes.Buffer
	if err := sharesTmpl.Execute(&smbBuf, shares); err != nil {
		t.Fatalf("sharesTmpl.Execute: %v", err)
	}
	smb := smbBuf.String()

	sections := strings.Split(smb, "\n[")
	sectionByName := map[string]string{}
	for _, sec := range sections[1:] {
		name, _, ok := strings.Cut(sec, "]")
		if ok {
			sectionByName[name] = "[" + sec
		}
	}

	macSec := sectionByName["macbook"]
	for _, want := range []string{
		"path = /backups/macbook",
		"available = yes",
		"valid users = alice bob",
		"fruit:time machine = yes",
		"fruit:time machine max size = 500G",
	} {
		if !strings.Contains(macSec, want) {
			t.Errorf("macbook share missing %q:\n%s", want, macSec)
		}
	}
	if strings.Contains(macSec, "disabled_user") {
		t.Errorf("macbook share should not include disabled user:\n%s", macSec)
	}

	studioSec := sectionByName["studio"]
	if !strings.Contains(studioSec, "available = yes") || !strings.Contains(studioSec, "valid users = carol") {
		t.Errorf("studio share unexpected:\n%s", studioSec)
	}
	if strings.Contains(studioSec, "fruit:time machine max size") {
		t.Errorf("unlimited studio share should omit max size:\n%s", studioSec)
	}

	lockedSec := sectionByName["locked"]
	if !strings.Contains(lockedSec, "available = no") {
		t.Errorf("locked share should be unavailable:\n%s", lockedSec)
	}
	if !strings.Contains(lockedSec, "valid users = nobody") {
		t.Errorf("locked share should have non-empty valid users = nobody:\n%s", lockedSec)
	}

	pausedSec := sectionByName["paused"]
	if !strings.Contains(pausedSec, "available = no") {
		t.Errorf("paused share should be unavailable:\n%s", pausedSec)
	}

	var avahiBuf bytes.Buffer
	if err := avahiTmpl.Execute(&avahiBuf, advertised); err != nil {
		t.Fatalf("avahiTmpl.Execute: %v", err)
	}
	avahi := avahiBuf.String()
	for _, want := range []string{
		"<type>_smb._tcp</type>",
		"<type>_adisk._tcp</type>",
		"<txt-record>dk0=adVN=macbook,adVF=0x82</txt-record>",
		"<txt-record>dk1=adVN=studio,adVF=0x82</txt-record>",
	} {
		if !strings.Contains(avahi, want) {
			t.Errorf("avahi config missing %q:\n%s", want, avahi)
		}
	}
	for _, forbidden := range []string{"locked", "paused"} {
		if strings.Contains(avahi, forbidden) {
			t.Errorf("avahi config should omit unavailable repo %q:\n%s", forbidden, avahi)
		}
	}

	var emptyAvahi bytes.Buffer
	if err := avahiTmpl.Execute(&emptyAvahi, nil); err != nil {
		t.Fatalf("avahiTmpl.Execute(nil): %v", err)
	}
	if strings.Contains(emptyAvahi.String(), "_adisk._tcp") {
		t.Errorf("avahi config with no available repos should omit _adisk._tcp:\n%s", emptyAvahi.String())
	}
	if !strings.Contains(emptyAvahi.String(), "_smb._tcp") {
		t.Errorf("avahi config should still advertise _smb._tcp:\n%s", emptyAvahi.String())
	}
}

func TestWebAuthFlow(t *testing.T) {
	store := &Store{path: filepath.Join(t.TempDir(), "state.json")}
	sup := newSupervisor()
	stats := newStatsCache()
	h := newWeb(store, sup, stats, "tm-test").routes()

	type response struct {
		status  int
		header  http.Header
		cookies []*http.Cookie
		body    string
	}

	doReq := func(method, target string, form url.Values, cookie *http.Cookie) response {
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
		return response{
			status:  resp.StatusCode,
			header:  resp.Header,
			cookies: resp.Cookies(),
			body:    string(b),
		}
	}

	findSessionCookie := func(resp response) *http.Cookie {
		for _, c := range resp.cookies {
			if c.Name == sessionCookie {
				return c
			}
		}
		return nil
	}

	// /healthz returns 200 when healthy and 503 when a supervised process is down.
	resp := doReq(http.MethodGet, "/healthz", nil, nil)
	if resp.status != http.StatusOK || strings.TrimSpace(resp.body) != "ok" {
		t.Fatalf("GET /healthz = %d %q, want 200 ok", resp.status, resp.body)
	}

	sup.mu.Lock()
	sup.procs["smbd"] = nil
	sup.mu.Unlock()
	resp = doReq(http.MethodGet, "/healthz", nil, nil)
	if resp.status != http.StatusServiceUnavailable {
		t.Fatalf("GET /healthz (unhealthy) = %d, want 503", resp.status)
	}
	sup.mu.Lock()
	delete(sup.procs, "smbd")
	sup.mu.Unlock()

	// Unconfigured instance redirects / to /setup.
	resp = doReq(http.MethodGet, "/", nil, nil)
	if resp.status != http.StatusSeeOther || resp.header.Get("Location") != "/setup" {
		t.Fatalf("GET / (unconfigured) = %d Location=%q, want 303 /setup", resp.status, resp.header.Get("Location"))
	}

	resp = doReq(http.MethodGet, "/setup", nil, nil)
	if resp.status != http.StatusOK {
		t.Fatalf("GET /setup = %d, want 200", resp.status)
	}

	// Invalid POST /setup (mismatched password confirmation) is rejected.
	resp = doReq(http.MethodPost, "/setup", url.Values{
		"username": {"admin"},
		"password": {"correct-horse-battery"},
		"confirm":  {"different-password"},
	}, nil)
	if resp.status != http.StatusBadRequest {
		t.Fatalf("POST /setup (mismatch) = %d, want 400", resp.status)
	}

	// Valid POST /setup creates admin, starts session, redirects to /.
	resp = doReq(http.MethodPost, "/setup", url.Values{
		"username": {"admin"},
		"password": {"correct-horse-battery"},
		"confirm":  {"correct-horse-battery"},
	}, nil)
	if resp.status != http.StatusSeeOther || resp.header.Get("Location") != "/" {
		t.Fatalf("POST /setup = %d Location=%q, want 303 /", resp.status, resp.header.Get("Location"))
	}
	sess := findSessionCookie(resp)
	if sess == nil || sess.Value == "" || !sess.HttpOnly || sess.SameSite != http.SameSiteStrictMode {
		t.Fatalf("POST /setup session cookie invalid: %+v", sess)
	}

	// /setup now redirects to /login once configured.
	resp = doReq(http.MethodGet, "/setup", nil, nil)
	if resp.status != http.StatusSeeOther || resp.header.Get("Location") != "/login" {
		t.Fatalf("GET /setup (configured) = %d Location=%q, want 303 /login", resp.status, resp.header.Get("Location"))
	}

	// Authenticated GET / succeeds.
	resp = doReq(http.MethodGet, "/", nil, sess)
	if resp.status != http.StatusOK || !strings.Contains(resp.body, "Repositories") {
		t.Fatalf("GET / (authenticated) = %d, body missing Repositories", resp.status)
	}

	// POST /logout invalidates session and clears cookie.
	resp = doReq(http.MethodPost, "/logout", nil, sess)
	if resp.status != http.StatusSeeOther || resp.header.Get("Location") != "/login" {
		t.Fatalf("POST /logout = %d Location=%q, want 303 /login", resp.status, resp.header.Get("Location"))
	}
	cleared := findSessionCookie(resp)
	if cleared == nil || cleared.MaxAge >= 0 {
		t.Fatalf("POST /logout did not clear cookie: %+v", cleared)
	}

	// Old session cookie is no longer accepted.
	resp = doReq(http.MethodGet, "/", nil, sess)
	if resp.status != http.StatusSeeOther || resp.header.Get("Location") != "/login" {
		t.Fatalf("GET / (after logout) = %d Location=%q, want 303 /login", resp.status, resp.header.Get("Location"))
	}

	// POST /login with invalid credentials returns 401 and no session cookie.
	resp = doReq(http.MethodPost, "/login", url.Values{
		"username": {"admin"},
		"password": {"wrong-password"},
	}, nil)
	if resp.status != http.StatusUnauthorized {
		t.Fatalf("POST /login (invalid) = %d, want 401", resp.status)
	}
	if c := findSessionCookie(resp); c != nil {
		t.Fatalf("POST /login (invalid) set cookie: %+v", c)
	}

	// POST /login with valid credentials issues a fresh session and grants access to /.
	resp = doReq(http.MethodPost, "/login", url.Values{
		"username": {"admin"},
		"password": {"correct-horse-battery"},
	}, nil)
	if resp.status != http.StatusSeeOther || resp.header.Get("Location") != "/" {
		t.Fatalf("POST /login (valid) = %d Location=%q, want 303 /", resp.status, resp.header.Get("Location"))
	}
	sess2 := findSessionCookie(resp)
	if sess2 == nil || sess2.Value == "" || sess2.Value == sess.Value {
		t.Fatalf("POST /login (valid) unexpected session cookie: %+v", sess2)
	}

	resp = doReq(http.MethodGet, "/", nil, sess2)
	if resp.status != http.StatusOK {
		t.Fatalf("GET / (re-authenticated) = %d, want 200", resp.status)
	}
}

func TestScanRepo(t *testing.T) {
	dir := t.TempDir()

	t1 := time.Date(2026, 1, 10, 12, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 2, 15, 18, 30, 0, 0, time.UTC)
	t3 := time.Date(2026, 3, 20, 8, 45, 0, 0, time.UTC)
	tNested := time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC)

	mustWrite := func(path string, data []byte, mtime time.Time) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatalf("mkdir %s: %v", path, err)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
		if err := os.Chtimes(path, mtime, mtime); err != nil {
			t.Fatalf("chtimes %s: %v", path, err)
		}
	}

	// Sparsebundle with plists and a nested band file whose mtime is newer than plists.
	sparseDir := filepath.Join(dir, "MacBook.sparsebundle")
	bandsDir := filepath.Join(sparseDir, "bands")
	mustWrite(filepath.Join(bandsDir, "0"), bytes.Repeat([]byte("x"), 8192), tNested)
	if err := os.Chtimes(bandsDir, t1, t1); err != nil {
		t.Fatalf("chtimes bands dir: %v", err)
	}
	mustWrite(filepath.Join(sparseDir, "Info.plist"), []byte("<plist/>"), t1)
	mustWrite(filepath.Join(sparseDir, "com.apple.TimeMachine.MachineID.plist"), []byte("<plist/>"), t2)

	// Backupbundle with the newest root plist.
	backupDir := filepath.Join(dir, "iMac.backupbundle")
	mustWrite(filepath.Join(backupDir, "Info.plist"), []byte("<plist/>"), t3)

	// Non-bundle dir and regular file ending in .sparsebundle must be ignored.
	mustWrite(filepath.Join(dir, "misc", "note.txt"), []byte("ignore"), tNested)
	mustWrite(filepath.Join(dir, "Fake.sparsebundle"), []byte("not a dir"), tNested)

	got := scanRepo(dir)
	wantBundles := []string{"MacBook.sparsebundle", "iMac.backupbundle"}
	if !reflect.DeepEqual(got.Bundles, wantBundles) {
		t.Errorf("scanRepo.Bundles = %v, want %v", got.Bundles, wantBundles)
	}
	if !got.LastBackup.Equal(t3) {
		t.Errorf("scanRepo.LastBackup = %v, want %v", got.LastBackup, t3)
	}
	if got.UsedBytes <= 0 {
		t.Errorf("scanRepo.UsedBytes = %d, want > 0", got.UsedBytes)
	}
	if got.Scanned.IsZero() {
		t.Error("scanRepo.Scanned is zero")
	}

	// Empty repo directory.
	empty := scanRepo(t.TempDir())
	if len(empty.Bundles) != 0 || !empty.LastBackup.IsZero() {
		t.Errorf("scanRepo(empty) = %+v, want no bundles and zero LastBackup", empty)
	}
}

func TestFormatBytes(t *testing.T) {
	tests := []struct {
		in   int64
		want string
	}{
		{0, "0 B"},
		{512, "512 B"},
		{1023, "1023 B"},
		{1024, "1.0 KiB"},
		{1536, "1.5 KiB"},
		{1024 * 1024, "1.0 MiB"},
		{5 * 1024 * 1024 * 1024, "5.0 GiB"},
		{2 * 1024 * 1024 * 1024 * 1024, "2.0 TiB"},
	}
	for _, tc := range tests {
		if got := formatBytes(tc.in); got != tc.want {
			t.Errorf("formatBytes(%d) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestFormatAgo(t *testing.T) {
	now := time.Now()
	tests := []struct {
		name string
		in   time.Time
		want string
	}{
		{"zero", time.Time{}, "never"},
		{"seconds", now.Add(-20 * time.Second), "just now"},
		{"minutes", now.Add(-5 * time.Minute), "5 min ago"},
		{"hours", now.Add(-3 * time.Hour), "3 h ago"},
		{"under 48h", now.Add(-36 * time.Hour), "36 h ago"},
		{"days", now.Add(-72 * time.Hour), "3 days ago"},
	}
	for _, tc := range tests {
		if got := formatAgo(tc.in); got != tc.want {
			t.Errorf("formatAgo(%s) = %q, want %q", tc.name, got, tc.want)
		}
	}
}
