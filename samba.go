package main

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"text/template"
	"time"
)

var (
	// Lowercase only: SMB share names are case-insensitive but the backing
	// directories are not.
	repoNameRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	usernameRe    = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
	reservedNames = map[string]bool{"global": true, "homes": true, "printers": true}
)

func validateRepoName(name string) error {
	if !repoNameRe.MatchString(name) || reservedNames[name] {
		return errors.New("repository name must be 1-32 chars: lowercase letters, digits, '-' or '_', starting with a letter or digit")
	}
	return nil
}

func validateUsername(st *State, name string) error {
	if !usernameRe.MatchString(name) {
		return errors.New("username must be 1-32 chars: lowercase letters, digits, '-' or '_', starting with a letter")
	}
	if _, c := st.Credential(name); c != nil {
		return fmt.Errorf("username %q is already in use", name)
	}
	if _, err := user.Lookup(name); err == nil {
		return fmt.Errorf("username %q is reserved by the system", name)
	}
	return nil
}

const maxPasswordBytes = 128

func validatePassword(pw string) error {
	if len(pw) < 8 {
		return errors.New("password must be at least 8 characters")
	}
	if len(pw) > maxPasswordBytes {
		return fmt.Errorf("password must be at most %d bytes", maxPasswordBytes)
	}
	if strings.ContainsFunc(pw, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return errors.New("password must not contain control characters")
	}
	return nil
}

func repoPath(name string) string {
	return filepath.Join(backupsDir, name)
}

func ensureRepoDir(name string) error {
	u, err := user.Lookup(forceUser)
	if err != nil {
		return err
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	p := repoPath(name)
	if err := os.MkdirAll(p, 0o700); err != nil {
		return err
	}
	if err := os.Chown(p, uid, gid); err != nil {
		return err
	}
	return os.Chmod(p, 0o700) //nolint:gosec // directory needs the execute bit
}

func run(stdin string, name string, args ...string) error {
	cmd := exec.Command(name, args...) //nolint:gosec // callers pass fixed program names; args are validated
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %w: %s", name, err, bytes.TrimSpace(out))
	}
	return nil
}

// Samba needs a Unix account behind every SMB user. These accounts cannot log
// in and own nothing; files are written as forceUser.
func addSystemUser(c *Credential) error {
	return run("", "useradd", "--no-create-home", "--home-dir", "/nonexistent",
		"--shell", "/usr/sbin/nologin", "--gid", "users", "--uid", strconv.Itoa(c.UID), c.Username)
}

var (
	setSambaPasswordFn = setSambaPassword
	setSambaEnabledFn  = setSambaEnabled
	userLookupFn       = user.Lookup
	sharesConfPath     = sharesConf
	avahiServicePath   = avahiServiceFile
)

func setSambaPassword(username, password string) error {
	return run(password+"\n"+password+"\n", "smbpasswd", "-s", "-a", username)
}

func setSambaEnabled(username string, enabled bool) error {
	flag := "-d"
	if enabled {
		flag = "-e"
	}
	return run("", "smbpasswd", flag, username)
}

const (
	userdelNotFoundExit = 6 // shadow userdel(8): specified user doesn't exist
	userdelBusyExit     = 8 // shadow userdel(8): user currently used by a process
	userdelMaxAttempts  = 5
)

var (
	runCmd            = run
	userdelRetryDelay = 50 * time.Millisecond
)

// deleteUser removes a credential from Samba's passdb and /etc/passwd.
//
// Because smbcontrol close-share tears down smbd worker processes
// asynchronously, userdel may briefly fail with exit code 8 (user currently
// used by a process) while a worker finishes exiting; we retry with
// exponential backoff before returning the error. Exit code 6 (user does not
// exist) is treated as already deleted so partial cleanups remain idempotent.
func deleteUser(username string) error {
	errSmb := runCmd("", "smbpasswd", "-x", username)
	if errSmb != nil && strings.Contains(errSmb.Error(), "Failed to find entry for user") {
		errSmb = nil
	}

	var errSys error
	delay := userdelRetryDelay
	for attempt := range userdelMaxAttempts {
		errSys = runCmd("", "userdel", username)
		if errSys == nil {
			break
		}
		var exitErr *exec.ExitError
		if errors.As(errSys, &exitErr) {
			switch exitErr.ExitCode() {
			case userdelNotFoundExit:
				return errSmb
			case userdelBusyExit:
				if attempt+1 < userdelMaxAttempts {
					time.Sleep(delay)
					delay *= 2
					continue
				}
			}
		}
		break
	}
	return errors.Join(errSmb, errSys)
}

func createCredential(st *State, username, password string) (*Credential, error) {
	c := &Credential{Username: username, UID: st.NextUID, Enabled: true}
	if err := addSystemUser(c); err != nil {
		return nil, err
	}
	if err := setSambaPassword(username, password); err != nil {
		if errDel := run("", "userdel", username); errDel != nil {
			log.Printf("rollback user %s: %v", username, errDel) //nolint:gosec // username is validated
		}
		return nil, err
	}
	st.NextUID++
	return c, nil
}

func reconcileUsers(st *State) error {
	for _, r := range st.Repos {
		for _, c := range r.Credentials {
			if _, err := userLookupFn(c.Username); err != nil {
				if err := addSystemUser(c); err != nil {
					return err
				}
			}
			if err := setSambaEnabledFn(c.Username, c.Enabled); err != nil {
				if strings.Contains(err.Error(), "Failed to find") {
					log.Printf("reconcile passdb %s: %v", c.Username, err) //nolint:gosec // username is validated
					continue
				}
				return err
			}
		}
	}
	return nil
}

// closeShare drops existing connections so removed or disabled credentials
// lose access immediately; a config reload only affects new connections.
// Time Machine reconnects on its own.
func closeShare(name string) {
	if err := run("", "smbcontrol", "smbd", "close-share", name); err != nil {
		log.Printf("close share %s: %v", name, err) //nolint:gosec // name is a validated repo name
	}
}

var sharesTmpl = template.Must(template.New("shares").Parse(`# Generated by timemachine web UI. Do not edit.
{{range .}}
[{{.Name}}]
   path = {{.Path}}
   available = {{if .Available}}yes{{else}}no{{end}}
   valid users = {{.Users}}
   read only = no
   browseable = {{if .Available}}yes{{else}}no{{end}}
   force user = ` + forceUser + `
   force group = ` + forceUser + `
   create mask = 0600
   directory mask = 0700
   fruit:time machine = yes
{{- if .QuotaGB}}
   fruit:time machine max size = {{.QuotaGB}}G
{{- end}}
{{end}}`))

var avahiTmpl = template.Must(template.New("avahi").Parse(`<?xml version="1.0" standalone='no'?>
<!DOCTYPE service-group SYSTEM "avahi-service.dtd">
<!-- Generated by timemachine web UI. Do not edit. -->
<service-group>
  <name replace-wildcards="yes">%h</name>
  <service>
    <type>_smb._tcp</type>
    <port>445</port>
  </service>
  <service>
    <type>_device-info._tcp</type>
    <port>0</port>
    <txt-record>model=TimeCapsule8,119</txt-record>
  </service>
{{- if .}}
  <service>
    <type>_adisk._tcp</type>
    <port>9</port>
    <txt-record>sys=waMa=0,adVF=0x100</txt-record>
{{- range $i, $name := .}}
    <txt-record>dk{{$i}}=adVN={{$name}},adVF=0x82</txt-record>
{{- end}}
  </service>
{{- end}}
</service-group>
`))

func writeConfigs(st *State) error {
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
			users = []string{"nobody"} // never leave "valid users" empty
		}
		shares = append(shares, share{
			Name: r.Name, Path: repoPath(r.Name), Users: strings.Join(users, " "),
			Available: r.Available(), QuotaGB: r.QuotaGB,
		})
		if r.Available() {
			advertised = append(advertised, r.Name)
		}
	}
	var smb, avahi bytes.Buffer
	if err := sharesTmpl.Execute(&smb, shares); err != nil {
		return err
	}
	if err := avahiTmpl.Execute(&avahi, advertised); err != nil {
		return err
	}
	if err := writeAtomic(sharesConfPath, smb.Bytes(), 0o644); err != nil {
		return err
	}
	return writeAtomic(avahiServicePath, avahi.Bytes(), 0o644)
}
