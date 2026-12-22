package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"strings"
	"time"

	deaddrop "deaddrop"
	"deaddrop/internal/turn"
)

// `deaddrop doctor` answers a different question from `check-config`.
//
// check-config reads the environment and says whether the settings are legal.
// That is a build-time question, and it stays true while the service is down,
// the backup silently stops running, or the binary is serving a bundle nobody
// recognises. Doctor asks what is actually true of the machine right now, which
// is the only question worth asking before letting anyone in.
//
// It exits non-zero if anything failed, so it can be a cron job or a
// pre-invite gate rather than something a human has to remember to read: 1 when
// the app itself is wrong, 2 when only the relay is. A deploy rolls back on the
// first and not the second, since swapping this binary cannot mend coturn.

const backupDir = "/srv/backups/deaddrop"

const (
	turnConfigPath    = "/etc/turnserver.conf"
	journaldDropInDir = "/etc/systemd/journald.conf.d"
)

type finding struct {
	name   string
	detail string
	err    error
	// warn marks something worth seeing that should not fail the run — a check
	// that could not be performed rather than one that came back bad.
	warn bool
	// relay marks a check of coturn rather than of this service.
	relay bool
}

func runDoctor() {
	checks := []func() finding{
		checkConfiguration,
		checkEmbeddedBundle,
		checkServiceLiveness,
		checkDeployedBundle,
		checkDeliveredBundle,
		checkIndexable,
		checkBackupFreshness,
		checkRelayPrivacy,
		checkRelay,
	}

	var failed, relayFailed, warned int
	for _, check := range checks {
		f := check()
		switch {
		case f.err != nil && f.warn:
			warned++
			fmt.Printf("  ?  %-22s %v\n", f.name, f.err)
		case f.err != nil:
			if f.relay {
				relayFailed++
			} else {
				failed++
			}
			fmt.Printf("  ✗  %-22s %v\n", f.name, f.err)
		default:
			fmt.Printf("  ✓  %-22s %s\n", f.name, f.detail)
		}
	}

	switch {
	case failed > 0:
		fmt.Printf("\n%d check(s) failed\n", failed+relayFailed)
		os.Exit(1)
	case relayFailed > 0:
		fmt.Printf("\nthe service is healthy; %d relay check(s) failed\n", relayFailed)
		os.Exit(2)
	case warned > 0:
		fmt.Printf("\nall checks passed, %d could not be performed\n", warned)
	default:
		fmt.Println("\nall checks passed")
	}
}

func checkConfiguration() finding {
	if err := checkRuntimeConfiguration(); err != nil {
		return finding{name: "configuration", err: err}
	}
	return finding{name: "configuration", detail: "valid"}
}

func checkEmbeddedBundle() finding {
	if err := deaddrop.VerifyEmbeddedBundle(); err != nil {
		return finding{name: "served bundle", err: err}
	}
	return finding{name: "served bundle", detail: "matches its own manifest"}
}

// checkServiceLiveness talks to the running service, not to this process. The
// health route answers only after a round trip through the goroutine that
// routes signaling, so a wedged hub fails here while the page still loads.
func checkServiceLiveness() finding {
	addr, err := liveAddress()
	if err != nil {
		return finding{name: "service", warn: true, err: err}
	}
	url := fmt.Sprintf("http://%s/api/health", addr)
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return finding{name: "service", err: fmt.Errorf("not answering on %s: %w", url, err)}
	}
	defer func() { _ = resp.Body.Close() }()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
	var payload struct {
		Status string `json:"status"`
	}
	_ = json.Unmarshal(body, &payload)
	if resp.StatusCode != http.StatusOK || payload.Status != "ok" {
		return finding{name: "service", err: fmt.Errorf("unhealthy: HTTP %d %s",
			resp.StatusCode, strings.TrimSpace(string(body)))}
	}
	return finding{name: "service", detail: "hub answering on " + url}
}

// liveAddress is the address of the service to interrogate.
//
// It refuses to guess. Without PORT set, configuredListenAddress returns a
// development default, and a live check aimed at a default probes whatever
// happens to be listening there — on the machine this was written for, that was
// an unrelated service, which doctor cheerfully reported as a healthy hub. A
// preflight that silently checks the wrong thing is worse than none.
func liveAddress() (string, error) {
	port, pinned, host, err := configuredListenAddress()
	if err != nil {
		return "", err
	}
	if !pinned {
		return "", errors.New("PORT is not set, so there is no way to know which service to check")
	}
	return joinHostPort(host, port), nil
}

// checkDeployedBundle asks whether the service that is running is serving the
// client this checkout builds.
//
// checkEmbeddedBundle proves a binary is internally consistent, and it is happy
// to say so about a binary from months ago. Nothing noticed that production had
// been running a build from three days earlier while every fix since sat in the
// tree unshipped — and the fixes it was missing were the reason the tree had
// moved.
//
// The bundle is embedded, so the manifest the service hands out identifies the
// client inside the binary exactly. Comparing it with the one on disk costs a
// single request and answers the only version question that matters.
func checkDeployedBundle() finding {
	onDisk, err := os.ReadFile("web/SHA256SUMS")
	if err != nil {
		// Running from somewhere other than a checkout is legitimate.
		return finding{name: "deployed bundle", warn: true,
			err: fmt.Errorf("no checkout here to compare against: %v", err)}
	}
	addr, err := liveAddress()
	if err != nil {
		return finding{name: "deployed bundle", warn: true, err: err}
	}
	url := fmt.Sprintf("http://%s/SHA256SUMS", addr)
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return finding{name: "deployed bundle", err: fmt.Errorf("cannot read %s: %w", url, err)}
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return finding{name: "deployed bundle", err: fmt.Errorf("%s returned HTTP %d", url, resp.StatusCode)}
	}
	served, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return finding{name: "deployed bundle", err: err}
	}

	if string(served) == string(onDisk) {
		return finding{name: "deployed bundle", detail: "the running service serves this checkout's client"}
	}
	return finding{name: "deployed bundle", err: fmt.Errorf(
		"the running service serves a different client from this checkout "+
			"(served %s, on disk %s) — the source has moved on and the deploy has not",
		fmt.Sprintf("%x", sha256.Sum256(served))[:16],
		fmt.Sprintf("%x", sha256.Sum256(onDisk))[:16])}
}

// checkDeliveredBundle compares what the origin serves against what the public
// URL actually delivers.
//
// Every other check here is about this machine. This one is about everything
// between it and a browser — a CDN, a reverse proxy, anything that terminates
// TLS. The client is the entire security product: an edge that rewrites one
// script tag has replaced the cryptography, and the server would never know.
//
// The page is the important half. Its script tags carry subresource integrity
// hashes, so a module rewritten anywhere downstream fails in the browser — as
// long as the page itself is the one the origin sent. Checking the entry module
// too costs one request and catches an edge that rewrites assets while leaving
// the HTML alone.
//
// DEPLOY.md has asked for this comparison by hand after every deploy since the
// Cloudflare front went up. Nobody runs it by hand after every deploy.
func checkDeliveredBundle() finding {
	public := publicOrigin()
	if public == "" {
		return finding{name: "delivered bundle", warn: true,
			err: errors.New("no public origin in ALLOWED_ORIGINS — nothing to compare against")}
	}
	addr, err := liveAddress()
	if err != nil {
		return finding{name: "delivered bundle", warn: true, err: err}
	}
	origin := "http://" + addr

	paths, err := deliveryPaths()
	if err != nil {
		return finding{name: "delivered bundle", err: err}
	}
	client := &http.Client{Timeout: 20 * time.Second}
	return compareDelivery(client, origin, public, paths)
}

// deliveryPaths is every file the manifest names, as browsers request it.
//
// It used to be the page and the entry module, on the reasoning that the page's
// hashes protect the rest. They protect scripts — not robots.txt, not the
// manifest the public verifier reads. nginx had been replacing robots.txt with
// a host-wide copy for weeks, so /verify.html told every visitor two files did
// not match and not to trust the page, while this check stayed green.
func deliveryPaths() ([]string, error) {
	manifest, err := fs.ReadFile(deaddrop.WebFS(), "SHA256SUMS")
	if err != nil {
		return nil, err
	}
	paths := []string{"/", "/SHA256SUMS"}
	for _, line := range strings.Split(strings.TrimSpace(string(manifest)), "\n") {
		_, name, found := strings.Cut(line, "  ")
		if !found || name == "index.html" {
			continue // served at "/"; /index.html redirects there
		}
		paths = append(paths, "/"+name)
	}
	return paths, nil
}

// compareDelivery is separated from the check so a test can watch it fail: a
// security check that has only ever been seen passing is not a check.
func compareDelivery(client *http.Client, origin, public string, paths []string) finding {
	note := ""
	for _, path := range paths {
		local, err := fetchBody(client, origin+path)
		if err != nil {
			return finding{name: "delivered bundle", err: fmt.Errorf("origin %s: %w", path, err)}
		}
		remote, err := fetchBody(client, public+path)
		if err != nil {
			// Being unable to reach the public URL from the box itself is
			// common and is not evidence of tampering.
			return finding{name: "delivered bundle", warn: true,
				err: fmt.Errorf("cannot reach %s%s from here: %v", public, path, err)}
		}
		if bytes.Equal(local, remote) {
			continue
		}
		if path == "/robots.txt" {
			if own, ok := withoutCloudflareRobots(remote); ok && bytes.Equal(own, local) {
				note = "; robots.txt behind Cloudflare's managed block"
				continue
			}
		}
		return finding{name: "delivered bundle", err: fmt.Errorf(
			"%s differs between the origin and %s (%s vs %s) — something in front of "+
				"this server is rewriting what browsers receive",
			path, public, digest(local)[:16], digest(remote)[:16])}
	}
	return finding{name: "delivered bundle", detail: fmt.Sprintf(
		"%s serves exactly what this origin does (%d files%s)", public, len(paths), note)}
}

// checkIndexable asks whether search engines may list the public pages. The
// nginx vhost marked every response noindex for months, while robots.txt,
// the sitemap and the about pages all invited them in, and nothing noticed.
// Being found is not a security matter, so this warns rather than fails a
// deploy.
func checkIndexable() finding {
	public := publicOrigin()
	if public == "" {
		return finding{name: "search engines", warn: true,
			err: errors.New("no public origin in ALLOWED_ORIGINS — nothing to ask")}
	}
	return indexability(&http.Client{Timeout: 20 * time.Second}, public)
}

func indexability(client *http.Client, public string) finding {
	for _, path := range publicPages {
		resp, err := client.Get(public + path)
		if err != nil {
			return finding{name: "search engines", warn: true,
				err: fmt.Errorf("cannot reach %s%s from here: %v", public, path, err)}
		}
		_ = resp.Body.Close()
		for _, value := range resp.Header.Values("X-Robots-Tag") {
			if keepsOut(value) {
				return finding{name: "search engines", warn: true, err: fmt.Errorf(
					"%s%s arrives marked %q — something in front of the app keeps it out of search results",
					public, path, value)}
			}
		}
	}
	return finding{name: "search engines", detail: "the public pages may be indexed"}
}

// keepsOut reports whether an X-Robots-Tag value forbids indexing, for every
// crawler or a named one ("googlebot: noindex"). "max-image-preview:none"
// limits a preview and is not one.
func keepsOut(value string) bool {
	for _, part := range strings.Split(strings.ToLower(value), ",") {
		part = strings.TrimSpace(part)
		if strings.HasPrefix(part, "max-") {
			continue
		}
		if i := strings.LastIndex(part, ":"); i >= 0 {
			part = strings.TrimSpace(part[i+1:])
		}
		if part == "noindex" || part == "none" {
			return true
		}
	}
	return false
}

// withoutCloudflareRobots returns robots.txt as the origin wrote it, when the
// only change on the way is the block Cloudflare's managed robots.txt puts in
// front: its content-signal terms and AI-crawler rules, ending at its own END
// marker, then this file untouched. robots.txt protects nothing in the
// client; the check is there to catch a file being replaced, which this is
// not. Anything else — a block elsewhere, or our part altered — still fails.
func withoutCloudflareRobots(body []byte) ([]byte, bool) {
	const begin = "# BEGIN Cloudflare Managed content\n"
	const end = "# END Cloudflare Managed Content\n"
	b := bytes.Index(body, []byte(begin))
	e := bytes.Index(body, []byte(end))
	if b < 0 || e < b {
		return nil, false
	}
	return bytes.TrimLeft(body[e+len(end):], "\n"), true
}

func digest(body []byte) string {
	return fmt.Sprintf("%x", sha256.Sum256(body))
}

// publicOrigin picks the first non-loopback, non-onion origin to compare against.
// An onion is reachable only through Tor, which this process has no client for.
func publicOrigin() string {
	for _, raw := range strings.Split(os.Getenv("ALLOWED_ORIGINS"), ",") {
		candidate := strings.TrimSpace(raw)
		if candidate == "" || strings.Contains(candidate, ".onion") {
			continue
		}
		if strings.HasPrefix(candidate, "https://") {
			return strings.TrimRight(candidate, "/")
		}
	}
	return ""
}

func fetchBody(client *http.Client, url string) ([]byte, error) {
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	// Bounded: the bundle is small, and an edge that returns something enormous
	// is a finding in itself rather than a reason to fill memory.
	return io.ReadAll(io.LimitReader(resp.Body, 8<<20))
}

// checkBackupFreshness looks at the archives themselves rather than at whether
// the timer is enabled. A timer that runs daily and fails every time looks
// perfectly healthy from systemd's side.
func checkBackupFreshness() finding {
	entries, err := os.ReadDir(backupDir)
	if err != nil {
		if os.IsNotExist(err) {
			return finding{name: "backups", err: fmt.Errorf("%s does not exist — see DEPLOY.md", backupDir)}
		}
		// Doctor is useful to run as the service user, who cannot read a
		// root-only backup directory. Not knowing is not the same as bad news.
		return finding{name: "backups", warn: true,
			err: fmt.Errorf("cannot read %s (run as root to check): %v", backupDir, err)}
	}

	var newest time.Time
	var count int
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".tar.gz") {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		count++
		if info.ModTime().After(newest) {
			newest = info.ModTime()
		}
	}
	if count == 0 {
		return finding{name: "backups", err: fmt.Errorf("no archives in %s", backupDir)}
	}
	age := time.Since(newest)
	if age > 48*time.Hour {
		return finding{name: "backups",
			err: fmt.Errorf("newest is %s old — the daily timer is not running", age.Round(time.Hour))}
	}
	return finding{name: "backups",
		detail: fmt.Sprintf("%d archive(s), newest %s old", count, age.Round(time.Minute))}
}

func joinHostPort(host string, port int) string {
	if host == "" {
		host = "127.0.0.1"
	}
	return fmt.Sprintf("%s:%d", host, port)
}

// checkRelayPrivacy guards the relay settings that keep the box from becoming a
// list of who used it, and the one that would silently break every relay-only
// session. None of this is visible from the app: coturn logging every client
// address looks exactly like coturn working.
func checkRelayPrivacy() finding {
	const name = "relay privacy"
	raw, err := os.ReadFile(turnConfigPath)
	if errors.Is(err, os.ErrNotExist) {
		return finding{name: name, detail: "no coturn on this host"}
	}
	if err != nil {
		return finding{name: name, err: fmt.Errorf("cannot read %s (run as root): %w", turnConfigPath, err), warn: true}
	}
	if problem := turnConfigProblem(string(raw)); problem != "" {
		return finding{name: name, relay: true, err: errors.New(problem)}
	}
	retention, err := journaldRetention(journaldDropInDir)
	if err != nil || retention == "" {
		return finding{name: name, relay: true, err: errors.New("journald keeps logs indefinitely; set MaxRetentionSec in " + journaldDropInDir)}
	}
	return finding{name: name, detail: "coturn silent, journald keeps " + retention}
}

// checkRelay asks every advertised relay for an allocation with a credential
// this server mints, as a browser would. A relay that is down, or that no
// longer shares this server's secret, leaves the site looking healthy while
// every call that needs it — all of them, on the default setting — fails.
func checkRelay() finding {
	const name = "relay"
	cfg := turn.FromEnv()
	if !cfg.Enabled() {
		return finding{name: name, detail: "no relay advertised"}
	}
	for _, url := range cfg.TurnURLs {
		if err := cfg.Probe(url, 5*time.Second); err != nil {
			return finding{name: name, relay: true, err: fmt.Errorf("%s: %w", url, err)}
		}
	}
	return finding{name: name, detail: fmt.Sprintf("%d relay URL(s) allocate with this server's credentials", len(cfg.TurnURLs))}
}

// turnConfigProblem names the first privacy or availability defect in a
// coturn configuration, or returns "".
func turnConfigProblem(conf string) string {
	set := map[string]bool{}
	for _, line := range strings.Split(conf, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		set[line] = true
	}
	switch {
	case set["syslog"]:
		return "coturn logs to syslog — every client address ends up on disk"
	case !set["no-stdout-log"] || !set["log-file=/dev/null"] || !set["simple-log"]:
		return "coturn logging is not disabled (need no-stdout-log, log-file=/dev/null, simple-log)"
	case set["denied-peer-ip=::"]:
		return "denied-peer-ip=:: blocks every IPv4 peer on coturn 4.6 — relays fail with 403"
	case !set["denied-peer-ip=10.0.0.0-10.255.255.255"] || !set["denied-peer-ip=127.0.0.0-127.255.255.255"]:
		return "coturn may relay into private or loopback ranges"
	}
	for line := range set {
		if strings.HasPrefix(line, "denied-peer-ip=::ffff:") {
			return "an IPv4-mapped denied-peer-ip range blocks every IPv4 peer — relays fail with 403"
		}
	}
	return ""
}

// journaldRetention returns the MaxRetentionSec value from a drop-in, or "".
//
// Reads go through an os.Root, like every other file this binary opens by a
// name it did not write itself: an entry cannot lead the read outside dir.
func journaldRetention(dir string) (string, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return "", err
	}
	defer root.Close()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	for _, entry := range entries {
		if !entry.Type().IsRegular() || !strings.HasSuffix(entry.Name(), ".conf") {
			continue
		}
		raw, err := root.ReadFile(entry.Name())
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(raw), "\n") {
			if value, ok := strings.CutPrefix(strings.TrimSpace(line), "MaxRetentionSec="); ok && value != "" && value != "0" {
				return value, nil
			}
		}
	}
	return "", nil
}
