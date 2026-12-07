package auth

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"deaddrop/internal/srp"
)

func testSRPCredential(username, password string) (saltHex, verifierHex string) {
	salt := []byte("0123456789abcdef")
	verifier := srp.Verifier(username, password, salt)
	return hex.EncodeToString(salt), verifier.Text(16)
}

func TestSessionFeaturesDoNotRevealDuress(t *testing.T) {
	primary, _ := json.Marshal(sessionFeatures(false))
	duress, _ := json.Marshal(sessionFeatures(true))
	if !bytes.Equal(primary, duress) {
		t.Fatalf("session features reveal duress: primary=%s duress=%s", primary, duress)
	}
}

func TestStorageScopePersistsAndSeparatesAccountLifetimes(t *testing.T) {
	dir := t.TempDir()
	salt, verifier := testSRPCredential("alice", "initial-passphrase")
	path := filepath.Join(dir, "users.json")
	if err := atomicWriteJSON(path, map[string]user{"alice": {Salt: salt, Verifier: verifier, Kdf: defaultKdf}}); err != nil {
		t.Fatal(err)
	}
	st, err := newStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	h := &Handler{store: st}
	primary, alternate := h.storageScope("alice", false), h.storageScope("alice", true)
	if len(primary) != 65 || len(alternate) != 65 || primary[:33] != alternate[:33] || primary == alternate {
		t.Fatal("account slots must be distinct and share an opaque group")
	}
	st, err = newStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	h.store = st
	salt, verifier = testSRPCredential("alice", "updated-passphrase")
	if err := st.setVerifier("alice", salt, verifier, defaultKdf); err != nil {
		t.Fatal(err)
	}
	if h.storageScope("alice", false) != primary {
		t.Fatal("restart or password change lost the original scope")
	}
	if err := st.deleteUser("alice"); err != nil {
		t.Fatal(err)
	}
	if err := st.registerSRP("alice", salt, verifier, defaultKdf); err != nil {
		t.Fatal(err)
	}
	if h.storageScope("alice", false)[:33] == primary[:33] {
		t.Fatal("a new account inherited its predecessor's storage")
	}
}

// The bcrypt login path is gone. A users.json carrying one must stop the server
// rather than decode into an account that can never authenticate — and rather
// than reintroduce a credential the client could be told to send in the clear.
func TestStoredBcryptCredentialIsRejected(t *testing.T) {
	const fixture = "$2a$12$tdjBzotGSk67bb6OGKGpkOtaOdt3yHNkO86tXY.xnZHnRQxhy7R1m"
	if err := validateStoredUser("Micu", user{Hash: fixture}); err == nil {
		t.Fatal("a stored bcrypt credential was accepted")
	}

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "users.json"),
		[]byte(`{"Micu":{"hash":"`+fixture+`"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewHandler(dir); err == nil {
		t.Fatal("NewHandler accepted a users.json with a bcrypt credential")
	}
}

func TestDeleteAccountDuressPreservesPrimary(t *testing.T) {
	h := newTestHandler(t)
	salt, verifier := testSRPCredential("alice", "correct horse battery staple")
	if err := h.store.registerSRP("alice", salt, verifier, defaultKdf); err != nil {
		t.Fatal(err)
	}
	// A duress session is only reachable by proving a duress verifier, so the
	// credential has to exist for the re-authentication on delete to mean
	// anything.
	duressSalt, duressVerifier := testSRPCredential("alice", "decoy password")
	if err := h.store.setDuress("alice", duressSalt, duressVerifier, defaultKdf); err != nil {
		t.Fatal(err)
	}
	primaryToken, err := h.sess.create("alice", false)
	if err != nil {
		t.Fatal(err)
	}
	duressToken, err := h.sess.create("alice", true)
	if err != nil {
		t.Fatal(err)
	}
	secondDuressToken, err := h.sess.create("alice", true)
	if err != nil {
		t.Fatal(err)
	}

	w := deleteAccountRequest(t, h, duressToken, "alice", "decoy password")
	if w.Code != http.StatusOK {
		t.Fatalf("duress delete: got %d: %s", w.Code, w.Body.String())
	}
	if _, ok := h.store.getUser("alice"); !ok {
		t.Fatal("duress delete removed the primary account")
	}
	if _, ok := h.sess.get(duressToken); ok {
		t.Fatal("duress delete did not close the decoy session")
	}
	if _, ok := h.sess.get(secondDuressToken); ok {
		t.Fatal("duress delete did not close every decoy session")
	}
	if _, ok := h.sess.get(primaryToken); !ok {
		t.Fatal("duress delete invalidated a primary session")
	}

	secondToken, err := h.sess.create("alice", false)
	if err != nil {
		t.Fatal(err)
	}
	w = deleteAccountRequest(t, h, primaryToken, "alice", "correct horse battery staple")
	if w.Code != http.StatusOK {
		t.Fatalf("primary delete: got %d: %s", w.Code, w.Body.String())
	}
	if _, ok := h.store.getUser("alice"); ok {
		t.Fatal("primary delete preserved the account")
	}
	if _, ok := h.sess.get(primaryToken); ok {
		t.Fatal("primary delete preserved its session")
	}
	if _, ok := h.sess.get(secondToken); ok {
		t.Fatal("primary delete did not invalidate all account sessions")
	}
}

func TestCredentialChangesRevokeTheRightSessions(t *testing.T) {
	h := newTestHandler(t)
	salt, verifier := testSRPCredential("alice", "primary password")
	if err := h.store.registerSRP("alice", salt, verifier, defaultKdf); err != nil {
		t.Fatal(err)
	}
	duressSalt, duressVerifier := testSRPCredential("alice", "decoy password")
	if err := h.store.setDuress("alice", duressSalt, duressVerifier, defaultKdf); err != nil {
		t.Fatal(err)
	}
	primaryKeep := createTestSession(t, h, "alice", false)
	primaryOther := createTestSession(t, h, "alice", false)
	duressOther := createTestSession(t, h, "alice", true)

	newSalt, newVerifier := testSRPCredential("alice", "new primary password")
	callVerifierUpdate(t, h, primaryKeep, "alice", "primary password", newSalt, newVerifier)
	assertSession(t, h, primaryKeep, false, "pre-change token after rotation")
	assertSession(t, h, primaryOther, false, "other primary session")
	assertSession(t, h, duressOther, false, "existing duress session")

	// The rotation invalidated every token including this browser's, so the rest
	// of the walk-through needs freshly issued ones.
	primaryKeep = createTestSession(t, h, "alice", false)
	primaryOther = createTestSession(t, h, "alice", false)
	duressKeep := createTestSession(t, h, "alice", true)
	duressOther = createTestSession(t, h, "alice", true)
	newDuressSalt, newDuressVerifier := testSRPCredential("alice", "new decoy password")
	callVerifierUpdate(t, h, duressKeep, "alice", "decoy password", newDuressSalt, newDuressVerifier)
	assertSession(t, h, duressKeep, true, "current duress session")
	assertSession(t, h, duressOther, false, "other duress session")
	assertSession(t, h, primaryKeep, true, "unrelated primary session")
	assertSession(t, h, primaryOther, true, "second unrelated primary session")

	duressOther = createTestSession(t, h, "alice", true)
	thirdSalt, thirdVerifier := testSRPCredential("alice", "third decoy password")
	w := setDuressRequest(t, h, primaryKeep, "alice", "new primary password", thirdSalt, thirdVerifier)
	if w.Code != http.StatusOK {
		t.Fatalf("SetDuress status=%d: %s", w.Code, w.Body.String())
	}
	assertSession(t, h, duressKeep, false, "old current duress session")
	assertSession(t, h, duressOther, false, "old other duress session")
	assertSession(t, h, primaryKeep, true, "primary session after duress change")
}

// freshProof mints a real challenge and answers it, the way the browser does
// before a credential change.
func freshProof(t *testing.T, h *Handler, username, password string) map[string]string {
	t.Helper()
	a, A := testClientA(t)
	body, _ := json.Marshal(map[string]string{"username": username, "A": A.Text(16)})
	req := httptest.NewRequest(http.MethodPost, "/api/srp/challenge", bytes.NewReader(body))
	w := httptest.NewRecorder()
	h.SRPChallenge(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("challenge: %d %s", w.Code, w.Body.String())
	}
	var ch struct{ Token, Salt, B, Salt2, B2 string }
	if err := json.Unmarshal(w.Body.Bytes(), &ch); err != nil {
		t.Fatal(err)
	}
	m1, _ := testClientProof(t, a, A, username, password, ch.Salt, ch.B)
	m1d, _ := testClientProof(t, a, A, username, password, ch.Salt2, ch.B2)
	return map[string]string{"token": ch.Token, "M1": m1, "M1d": m1d}
}

func verifierUpdateRequest(t *testing.T, h *Handler, token, username, password, salt, verifier string) *httptest.ResponseRecorder {
	t.Helper()
	payload := freshProof(t, h, username, password)
	payload["salt"], payload["verifier"], payload["kdf"] = salt, verifier, defaultKdf
	body, _ := json.Marshal(payload)
	req := httptest.NewRequest(http.MethodPost, "/api/account/verifier", bytes.NewReader(body))
	req.AddCookie(&http.Cookie{Name: "dd_session", Value: token})
	w := httptest.NewRecorder()
	h.SetVerifier(w, req)
	return w
}

func callVerifierUpdate(t *testing.T, h *Handler, token, username, password, salt, verifier string) {
	t.Helper()
	if w := verifierUpdateRequest(t, h, token, username, password, salt, verifier); w.Code != http.StatusOK {
		t.Fatalf("SetVerifier status=%d: %s", w.Code, w.Body.String())
	}
}

// A session cookie must not be enough on its own: a borrowed session would
// otherwise be a permanent account takeover, and would defeat the duress design
// along with it.
func TestSetVerifierRequiresAFreshProof(t *testing.T) {
	h := newTestHandler(t)
	salt, verifier := testSRPCredential("alice", "primary password")
	if err := h.store.registerSRP("alice", salt, verifier, defaultKdf); err != nil {
		t.Fatal(err)
	}
	duressSalt, duressVerifier := testSRPCredential("alice", "decoy password")
	if err := h.store.setDuress("alice", duressSalt, duressVerifier, defaultKdf); err != nil {
		t.Fatal(err)
	}
	newSalt, newVerifier := testSRPCredential("alice", "attacker password")

	// No proof at all.
	body, _ := json.Marshal(map[string]string{"salt": newSalt, "verifier": newVerifier, "kdf": defaultKdf})
	req := httptest.NewRequest(http.MethodPost, "/api/account/verifier", bytes.NewReader(body))
	req.AddCookie(&http.Cookie{Name: "dd_session", Value: createTestSession(t, h, "alice", false)})
	w := httptest.NewRecorder()
	h.SetVerifier(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("cookie-only verifier change: got %d, want 401", w.Code)
	}

	// A proof of the wrong password.
	w = verifierUpdateRequest(t, h, createTestSession(t, h, "alice", false),
		"alice", "not the password", newSalt, newVerifier)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("wrong-password verifier change: got %d, want 401", w.Code)
	}

	// A decoy session cannot re-prove the PRIMARY password to reach the real
	// credential; only the duress one it was opened with.
	w = verifierUpdateRequest(t, h, createTestSession(t, h, "alice", true),
		"alice", "primary password", newSalt, newVerifier)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("decoy session proving the primary password: got %d, want 401", w.Code)
	}

	if u, _ := h.store.getUser("alice"); u.Verifier != verifier || u.DuressVerifier != duressVerifier {
		t.Fatal("a rejected change still modified stored credentials")
	}

	// The genuine article still works.
	callVerifierUpdate(t, h, createTestSession(t, h, "alice", false),
		"alice", "primary password", newSalt, newVerifier)
	if u, _ := h.store.getUser("alice"); u.Verifier != newVerifier {
		t.Fatal("a correctly proved change was not applied")
	}
}

func deleteAccountRequest(t *testing.T, h *Handler, token, username, password string) *httptest.ResponseRecorder {
	t.Helper()
	body, _ := json.Marshal(freshProof(t, h, username, password))
	req := httptest.NewRequest(http.MethodPost, "/api/account/delete", bytes.NewReader(body))
	req.AddCookie(&http.Cookie{Name: "dd_session", Value: token})
	w := httptest.NewRecorder()
	h.DeleteAccount(w, req)
	return w
}

func setDuressRequest(t *testing.T, h *Handler, token, username, password, salt, verifier string) *httptest.ResponseRecorder {
	t.Helper()
	payload := freshProof(t, h, username, password)
	payload["salt"], payload["verifier"], payload["kdf"] = salt, verifier, defaultKdf
	body, _ := json.Marshal(payload)
	req := httptest.NewRequest(http.MethodPost, "/api/account/duress", bytes.NewReader(body))
	req.AddCookie(&http.Cookie{Name: "dd_session", Value: token})
	w := httptest.NewRecorder()
	h.SetDuress(w, req)
	return w
}

func createTestSession(t *testing.T, h *Handler, username string, duress bool) string {
	t.Helper()
	token, err := h.sess.create(username, duress)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func assertSession(t *testing.T, h *Handler, token string, want bool, label string) {
	t.Helper()
	_, got := h.sess.get(token)
	if got != want {
		t.Fatalf("%s validity=%t, want %t", label, got, want)
	}
}

func TestDummySecretStableAndPrivate(t *testing.T) {
	dir := t.TempDir()
	first, err := newChallengeStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	second, err := newChallengeStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first.secret, second.secret) {
		t.Fatal("dummy verifier secret changed across handler restarts")
	}
	info, err := os.Stat(filepath.Join(dir, "srp_dummy.key"))
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0600 {
		t.Fatalf("dummy secret permissions = %o, want 600", got)
	}
}

func TestConcurrentSecretCreationPublishesOneCompleteValue(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secret.key")
	const workers = 12
	results := make(chan []byte, workers)
	errs := make(chan error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			secret, err := loadOrCreateSecret(path, 32)
			if err != nil {
				errs <- err
				return
			}
			results <- secret
		}()
	}
	wg.Wait()
	close(results)
	close(errs)
	for err := range errs {
		t.Errorf("loadOrCreateSecret: %v", err)
	}
	var want []byte
	for got := range results {
		if want == nil {
			want = got
			continue
		}
		if !bytes.Equal(got, want) {
			t.Fatal("concurrent callers observed different secrets")
		}
	}
	if len(want) != 32 {
		t.Fatalf("published secret length = %d, want 32", len(want))
	}
}

func TestChallengeAndSessionCapsReapExpiredEntries(t *testing.T) {
	cs := &challengeStore{m: make(map[string]*pendingChallenge), secret: make([]byte, 32)}
	toks := make([]string, maxChallenges)
	for i := range toks {
		tok, err := cs.put(&pendingChallenge{source: fmt.Sprint(i)})
		if err != nil {
			t.Fatal(err)
		}
		toks[i] = tok
	}
	cs.m[toks[1]].expiry = time.Now().Add(-time.Second)
	if _, err := cs.put(&pendingChallenge{source: "new"}); err != nil {
		t.Fatalf("challenge store did not reap an expired entry: %v", err)
	}
	if _, still := cs.m[toks[0]]; !still {
		t.Fatal("a live challenge was dropped although an expired one made room")
	}
	if len(cs.m) > maxChallenges {
		t.Fatalf("challenge store holds %d, beyond its cap of %d", len(cs.m), maxChallenges)
	}

	sm := &sessions{m: make(map[string]*session)}
	for i := 0; i < maxSessions; i++ {
		entry := &session{username: "alice", expiresAt: time.Now().Add(time.Hour)}
		entry.lastSeen.Store(time.Now().UnixNano()) // otherwise the idle bound reaps it
		sm.m[fmt.Sprintf("session-%d", i)] = entry
	}
	if _, err := sm.create("alice", false); err == nil {
		t.Fatal("session store accepted an entry beyond its cap")
	}
	sm.m["session-0"].expiresAt = time.Now().Add(-time.Second)
	if _, err := sm.create("alice", false); err != nil {
		t.Fatalf("session store did not reap an expired entry: %v", err)
	}
}

func TestDecodeSRPProofRequiresExactSHA256Encoding(t *testing.T) {
	good := hex.EncodeToString(bytes.Repeat([]byte{0x42}, 32))
	if proof, ok := decodeSRPProof(good); !ok || len(proof) != 32 {
		t.Fatal("valid proof rejected")
	}
	for _, encoded := range []string{"", good[:62], good + "00", string(bytes.Repeat([]byte{'z'}, 64))} {
		proof, ok := decodeSRPProof(encoded)
		if ok || len(proof) != 32 || !bytes.Equal(proof, make([]byte, 32)) {
			t.Fatalf("malformed proof %q was not normalized", encoded)
		}
	}
}

func TestAtomicWriteJSONUsesPrivateFileAndNoPredictableTemp(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	if err := atomicWriteJSON(path, map[string]string{"state": "ok"}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0600 {
		t.Fatalf("state permissions = %o, want 600", got)
	}
	matches, err := filepath.Glob(filepath.Join(dir, ".state.json-*.tmp"))
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 0 {
		t.Fatalf("temporary files left behind: %v", matches)
	}
}

func TestPrivatePersistenceRejectsEscapingSymlinks(t *testing.T) {
	dir := t.TempDir()
	outsideDir := t.TempDir()
	outsideSecret := filepath.Join(outsideDir, "outside.key")
	outsideValue := bytes.Repeat([]byte{0x42}, 32)
	if err := os.WriteFile(outsideSecret, outsideValue, 0600); err != nil {
		t.Fatal(err)
	}
	secretLink := filepath.Join(dir, "secret.key")
	if err := os.Symlink(outsideSecret, secretLink); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, err := loadOrCreateSecret(secretLink, 32); err == nil {
		t.Fatal("secret loader followed a link outside its data root")
	}

	outsideJSON := filepath.Join(outsideDir, "outside.json")
	if err := os.WriteFile(outsideJSON, []byte(`{"untouched":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	stateLink := filepath.Join(dir, "state.json")
	if err := os.Symlink(outsideJSON, stateLink); err != nil {
		t.Fatal(err)
	}
	if err := atomicWriteJSON(stateLink, map[string]bool{"inside": true}); err != nil {
		t.Fatal(err)
	}
	outsideAfter, err := os.ReadFile(outsideJSON)
	if err != nil || string(outsideAfter) != `{"untouched":true}` {
		t.Fatalf("outside target changed: %q, %v", outsideAfter, err)
	}
	info, err := os.Lstat(stateLink)
	if err != nil || !info.Mode().IsRegular() {
		t.Fatalf("state link was not atomically replaced by a regular file: %v", err)
	}
}

func TestPrivatePersistenceRejectsSymlinkDataRoot(t *testing.T) {
	realDir := t.TempDir()
	linkParent := t.TempDir()
	linkDir := filepath.Join(linkParent, "data")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, err := NewHandler(linkDir); err == nil {
		t.Fatal("symlink data root was accepted")
	}
	if _, err := GenerateInvitesForDir(linkDir, 1); err == nil {
		t.Fatal("invite store accepted a symlink data root")
	}
}

func TestPrivateStoresRejectSymlinkFiles(t *testing.T) {
	dir := t.TempDir()
	outsideDir := t.TempDir()
	outsideUsers := filepath.Join(outsideDir, "users.json")
	if err := os.WriteFile(outsideUsers, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideUsers, filepath.Join(dir, "users.json")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, err := NewHandler(dir); err == nil {
		t.Fatal("user store accepted a symlink file")
	}

	inviteDir := t.TempDir()
	outsideInvites := filepath.Join(outsideDir, "invites.json")
	if err := os.WriteFile(outsideInvites, []byte(`[]`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideInvites, filepath.Join(inviteDir, "invites.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := ListInvitesForDir(inviteDir); err == nil {
		t.Fatal("invite store accepted a symlink file")
	}
}

func TestInviteIsNotConsumedBeforeCredentialValidation(t *testing.T) {
	t.Setenv("OPEN_REGISTRATION", "0")
	h := newTestHandler(t)
	code, err := h.invites.Generate()
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(srpRegisterReq{
		Username: "alice", Salt: "00", Verifier: "not-hex", Kdf: defaultKdf, Invite: code,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/srp/register", bytes.NewReader(body))
	w := httptest.NewRecorder()
	h.SRPRegister(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("invalid credential: got %d, want 400", w.Code)
	}
	remaining, err := h.invites.list()
	if err != nil {
		t.Fatal(err)
	}
	if len(remaining) != 1 || remaining[0] != code {
		t.Fatalf("invalid registration consumed invite: %v", remaining)
	}
}

func TestFailedRegistrationRestoresConsumedInvite(t *testing.T) {
	t.Setenv("OPEN_REGISTRATION", "0")
	h := newTestHandler(t)
	salt, verifier := testSRPCredential("alice", "primary password")
	if err := h.store.registerSRP("alice", salt, verifier, defaultKdf); err != nil {
		t.Fatal(err)
	}
	code, err := h.invites.Generate()
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(srpRegisterReq{
		Username: "alice", Salt: salt, Verifier: verifier, Kdf: defaultKdf, Invite: code,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/srp/register", bytes.NewReader(body))
	w := httptest.NewRecorder()
	h.SRPRegister(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("duplicate registration: got %d, want 400", w.Code)
	}
	remaining, err := h.invites.list()
	if err != nil {
		t.Fatal(err)
	}
	if len(remaining) != 1 || remaining[0] != code {
		t.Fatalf("failed registration did not restore invite: %v", remaining)
	}
}

// A coercer who watches the account get "deleted" from the decoy session will
// retry the password they were handed. It has to stop working, or the deletion
// is visibly theatre and the decoy is blown.
func TestDeleteAccountFromDecoyConsumesTheDuressCredential(t *testing.T) {
	h := newTestHandler(t)
	salt, verifier := testSRPCredential("alice", "the real password")
	if err := h.store.registerSRP("alice", salt, verifier, defaultKdf); err != nil {
		t.Fatal(err)
	}
	duressSalt, duressVerifier := testSRPCredential("alice", "the decoy password")
	if err := h.store.setDuress("alice", duressSalt, duressVerifier, defaultKdf); err != nil {
		t.Fatal(err)
	}

	duressToken, err := h.sess.create("alice", true)
	if err != nil {
		t.Fatal(err)
	}
	w := deleteAccountRequest(t, h, duressToken, "alice", "the decoy password")
	if w.Code != http.StatusOK {
		t.Fatalf("decoy delete: got %d: %s", w.Code, w.Body.String())
	}

	u, ok := h.store.getUser("alice")
	if !ok {
		t.Fatal("decoy delete removed the real account")
	}
	if u.hasDuress() {
		t.Fatal("the surrendered duress password still works after a decoy delete")
	}
	if u.Verifier != verifier || u.Salt != salt {
		t.Fatal("decoy delete altered the primary credential")
	}
}

// Clear-Site-Data must never request "cookies": the directive clears them for
// the whole registrable domain, which on a host serving sibling subdomains would
// sign the user out of unrelated applications.
func TestClearSiteDataNeverTargetsCookies(t *testing.T) {
	h := newTestHandler(t)
	token, err := h.sess.create("alice", false)
	if err != nil {
		t.Fatal(err)
	}

	call := func(target string) string {
		req := httptest.NewRequest(http.MethodPost, target, nil)
		req.RemoteAddr = "127.0.0.1:1234"
		req.Header.Set("X-Forwarded-Proto", "https")
		req.AddCookie(&http.Cookie{Name: "__Host-dd_session", Value: token})
		w := httptest.NewRecorder()
		h.Logout(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("logout %s: %d", target, w.Code)
		}
		return w.Header().Get("Clear-Site-Data")
	}

	plain := call("https://dead.micutu.com/api/logout")
	if strings.Contains(plain, "cookies") {
		t.Fatalf("logout asked to clear cookies domain-wide: %q", plain)
	}
	if !strings.Contains(plain, "cache") || strings.Contains(plain, "storage") {
		t.Fatalf("plain logout = %q, want cache only", plain)
	}

	token, _ = h.sess.create("alice", false)
	wipe := call("https://dead.micutu.com/api/logout?wipe=1")
	if strings.Contains(wipe, "cookies") {
		t.Fatalf("panic wipe asked to clear cookies domain-wide: %q", wipe)
	}
	if !strings.Contains(wipe, "storage") {
		t.Fatalf("panic wipe = %q, want storage included", wipe)
	}
}

// Destroying or re-keying an account must cost more than possession of a live
// session cookie, and a decoy must stay indistinguishable while proving only its
// own credential.
func TestAccountActionsRequireAFreshProof(t *testing.T) {
	setup := func(t *testing.T) *Handler {
		t.Helper()
		h := newTestHandler(t)
		salt, verifier := testSRPCredential("alice", "primary password")
		if err := h.store.registerSRP("alice", salt, verifier, defaultKdf); err != nil {
			t.Fatal(err)
		}
		dSalt, dVerifier := testSRPCredential("alice", "decoy password")
		if err := h.store.setDuress("alice", dSalt, dVerifier, defaultKdf); err != nil {
			t.Fatal(err)
		}
		return h
	}

	t.Run("delete refuses a cookie with no proof", func(t *testing.T) {
		h := setup(t)
		req := httptest.NewRequest(http.MethodPost, "/api/account/delete",
			bytes.NewReader([]byte(`{"token":"","M1":"","M1d":""}`)))
		req.AddCookie(&http.Cookie{Name: "dd_session", Value: createTestSession(t, h, "alice", false)})
		w := httptest.NewRecorder()
		h.DeleteAccount(w, req)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("got %d, want 401", w.Code)
		}
		if _, ok := h.store.getUser("alice"); !ok {
			t.Fatal("the account was destroyed without a proof")
		}
	})

	t.Run("delete refuses the wrong password", func(t *testing.T) {
		h := setup(t)
		w := deleteAccountRequest(t, h, createTestSession(t, h, "alice", false), "alice", "guess")
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("got %d, want 401", w.Code)
		}
		if _, ok := h.store.getUser("alice"); !ok {
			t.Fatal("a wrong password still destroyed the account")
		}
	})

	t.Run("a decoy cannot reach the account by proving the primary password", func(t *testing.T) {
		h := setup(t)
		w := deleteAccountRequest(t, h, createTestSession(t, h, "alice", true), "alice", "primary password")
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("got %d, want 401", w.Code)
		}
	})

	t.Run("duress-set refuses a cookie with no proof", func(t *testing.T) {
		h := setup(t)
		newSalt, newVerifier := testSRPCredential("alice", "attacker decoy")
		body, _ := json.Marshal(map[string]string{
			"salt": newSalt, "verifier": newVerifier, "kdf": defaultKdf,
		})
		req := httptest.NewRequest(http.MethodPost, "/api/account/duress", bytes.NewReader(body))
		req.AddCookie(&http.Cookie{Name: "dd_session", Value: createTestSession(t, h, "alice", false)})
		w := httptest.NewRecorder()
		h.SetDuress(w, req)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("got %d, want 401", w.Code)
		}
		if u, _ := h.store.getUser("alice"); u.DuressVerifier == newVerifier {
			t.Fatal("the duress credential was replaced without a proof")
		}
	})

	// The decoy branch answers 200 without writing. With the proof in front of it
	// that has to stay true, or the status code becomes the tell.
	t.Run("a proving decoy still gets an indistinguishable 200", func(t *testing.T) {
		h := setup(t)
		before, _ := h.store.getUser("alice")
		probeSalt, probeVerifier := testSRPCredential("alice", "probe from the decoy")
		w := setDuressRequest(t, h, createTestSession(t, h, "alice", true),
			"alice", "decoy password", probeSalt, probeVerifier)
		if w.Code != http.StatusOK {
			t.Fatalf("decoy duress-set got %d, want an indistinguishable 200", w.Code)
		}
		after, _ := h.store.getUser("alice")
		if after.DuressVerifier != before.DuressVerifier || after.Verifier != before.Verifier {
			t.Fatal("the decoy duress-set was not a no-op")
		}
	})
}

// A session dies at whichever bound arrives first, and activity refreshes only
// the idle one — an active chat must never be able to outlive the absolute cap.
func TestSessionsExpireOnIdleAndAbsoluteBounds(t *testing.T) {
	sm := &sessions{m: make(map[string]*session)}

	token, err := sm.create("alice", false)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := sm.get(token); !ok {
		t.Fatal("a fresh session is not valid")
	}

	// Idle past the bound.
	sm.m[tokenKey(token)].lastSeen.Store(time.Now().Add(-sessionIdleTimeout - time.Second).UnixNano())
	if _, ok := sm.get(token); ok {
		t.Fatal("an idle session stayed valid")
	}

	// Activity refreshes the idle bound.
	fresh, err := sm.create("bob", false)
	if err != nil {
		t.Fatal(err)
	}
	sm.m[tokenKey(fresh)].lastSeen.Store(time.Now().Add(-sessionIdleTimeout + time.Minute).UnixNano())
	if _, ok := sm.get(fresh); !ok {
		t.Fatal("a session inside the idle window was rejected")
	}
	if _, ok := sm.get(fresh); !ok {
		t.Fatal("the previous check did not refresh the idle bound")
	}

	// The absolute cap ignores activity.
	sm.m[tokenKey(fresh)].expiresAt = time.Now().Add(-time.Second)
	sm.m[tokenKey(fresh)].lastSeen.Store(time.Now().UnixNano())
	if _, ok := sm.get(fresh); ok {
		t.Fatal("activity extended a session past its absolute cap")
	}

	// Both kinds are reaped.
	sm.mu.Lock()
	sm.removeExpiredLocked(time.Now())
	remaining := len(sm.m)
	sm.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("%d dead sessions survived the reaper", remaining)
	}
}

func TestSessionTokensAreNotKeptInMemory(t *testing.T) {
	sm := &sessions{m: make(map[string]*session)}
	token, err := sm.create("alice", false)
	if err != nil {
		t.Fatal(err)
	}
	for key := range sm.m {
		if key == token || strings.Contains(key, token) {
			t.Fatal("the session map holds the cookie value itself")
		}
	}
	if name, ok := sm.get(token); !ok || name != "alice" {
		t.Fatal("a hashed session no longer resolves from its token")
	}
	other, _ := sm.create("alice", false)
	sm.deleteUserExcept("alice", token)
	if _, ok := sm.get(token); !ok {
		t.Fatal("the kept session was deleted")
	}
	if _, ok := sm.get(other); ok {
		t.Fatal("the other session survived")
	}
	// Remembering that it was signed out keeps no cookie either.
	for key := range sm.revoked {
		if key == other || strings.Contains(key, other) {
			t.Fatal("the revocation list holds the cookie value itself")
		}
	}
	if !sm.wasRevoked(other) || sm.wasRevoked(token) {
		t.Fatal("a signed-out session is not told apart from a live one")
	}
	sm.delete(token)
	if _, ok := sm.get(token); ok {
		t.Fatal("logout did not remove a hashed session")
	}
}

func TestOneAccountCannotFillTheSessionTable(t *testing.T) {
	sm := &sessions{m: make(map[string]*session)}
	first, err := sm.create("alice", false)
	if err != nil {
		t.Fatal(err)
	}
	decoy, err := sm.create("alice", true)
	if err != nil {
		t.Fatal(err)
	}
	bob, err := sm.create("bob", false)
	if err != nil {
		t.Fatal(err)
	}
	var last string
	for i := 0; i < maxSessionsPerUser*3; i++ {
		if last, err = sm.create("alice", false); err != nil {
			t.Fatalf("sign-in %d refused: %v", i, err)
		}
	}
	real := 0
	for _, s := range sm.m {
		if s.username == "alice" && !s.duress {
			real++
		}
	}
	if real != maxSessionsPerUser {
		t.Fatalf("alice holds %d real sessions, want the cap of %d", real, maxSessionsPerUser)
	}
	if _, ok := sm.get(first); ok {
		t.Fatal("the least recently used session survived past the cap")
	}
	if _, ok := sm.get(last); !ok {
		t.Fatal("the newest session was evicted")
	}
	if _, ok := sm.get(decoy); !ok {
		t.Fatal("real sign-ins pushed out a decoy session; the two are counted apart")
	}
	if _, ok := sm.get(bob); !ok {
		t.Fatal("one account's sign-ins evicted another account's session")
	}
}

func TestChallengeFloodCannotLockOutASignIn(t *testing.T) {
	cs := &challengeStore{m: make(map[string]*pendingChallenge), secret: make([]byte, 32)}
	// A flood from many addresses, each at its own per-source bound.
	for i := 0; len(cs.m) < maxChallenges; i++ {
		if _, err := cs.put(&pendingChallenge{source: fmt.Sprintf("flood-%d", i/maxChallengesPerSource)}); err != nil {
			t.Fatalf("flood challenge %d: %v", i, err)
		}
	}
	tok, err := cs.put(&pendingChallenge{source: "real-user"})
	if err != nil {
		t.Fatalf("a sign-in was turned away by a full table: %v", err)
	}
	if len(cs.m) != maxChallenges {
		t.Fatalf("table holds %d after making room, want %d", len(cs.m), maxChallenges)
	}
	// More flooding, short of draining the flood itself, must push out the
	// flood and not the sign-in in progress.
	for i := 0; i < maxChallenges/2; i++ {
		if _, err := cs.put(&pendingChallenge{source: fmt.Sprintf("late-%d", i)}); err != nil {
			t.Fatal(err)
		}
	}
	if _, ok := cs.take(tok); !ok {
		t.Fatal("the flood pushed out a real sign-in's only challenge")
	}
}

func TestChallengesPerSourceAreBounded(t *testing.T) {
	cs := &challengeStore{m: make(map[string]*pendingChallenge), secret: make([]byte, 32)}
	first, err := cs.put(&pendingChallenge{source: "one"})
	if err != nil {
		t.Fatal(err)
	}
	var last string
	for i := 0; i < maxChallengesPerSource*3; i++ {
		if last, err = cs.put(&pendingChallenge{source: "one"}); err != nil {
			t.Fatal(err)
		}
	}
	if len(cs.m) != maxChallengesPerSource {
		t.Fatalf("one source holds %d challenges, want %d", len(cs.m), maxChallengesPerSource)
	}
	if _, ok := cs.m[first]; ok {
		t.Fatal("the oldest challenge survived past the per-source bound")
	}
	if _, ok := cs.m[last]; !ok {
		t.Fatal("the newest challenge was dropped")
	}
}

func TestManySourcesCannotGuessOneAccountInParallel(t *testing.T) {
	l := newLockout()
	// Guesses from many addresses, each staying under its own lockout.
	for i := 0; i < accountFailBudget; i++ {
		src := fmt.Sprintf("guesser-%d", i)
		if ok, _ := l.admitChallenge("alice", src); !ok {
			t.Fatalf("guess %d refused before the account budget was spent", i)
		}
		l.fail("alice", src)
	}
	if ok, _ := l.admitChallenge("alice", "guesser-new-1"); !ok {
		t.Fatal("past the budget, the first sign-in in a gap must still be let through")
	}
	if ok, wait := l.admitChallenge("alice", "guesser-new-2"); ok || wait <= 0 {
		t.Fatal("past the budget, a second unfamiliar source was not spaced out")
	}
	if ok, _ := l.admitChallenge("bob", "guesser-new-2"); !ok {
		t.Fatal("one account's budget held up another account")
	}
}

func TestAnAccountsOwnSourceIsNotSpacedOut(t *testing.T) {
	l := newLockout()
	l.reset("alice", "home") // a successful sign-in from home
	for i := 0; i < accountFailBudget+5; i++ {
		l.fail("alice", fmt.Sprintf("guesser-%d", i))
	}
	l.admitChallenge("alice", "guesser-x") // takes the slot
	for i := 0; i < 3; i++ {
		if ok, _ := l.admitChallenge("alice", "home"); !ok {
			t.Fatal("the owner's recent source was held up by someone else's guessing")
		}
	}
}

func signOutOthersRequest(t *testing.T, h *Handler, token string, proof any) *httptest.ResponseRecorder {
	t.Helper()
	body, _ := json.Marshal(proof)
	req := httptest.NewRequest(http.MethodPost, "/api/account/signout-others", bytes.NewReader(body))
	req.AddCookie(&http.Cookie{Name: "dd_session", Value: token})
	w := httptest.NewRecorder()
	h.SignOutOthers(w, req)
	return w
}

// Signing out everywhere else keeps this session, ends the rest, and wants
// the password: a stolen cookie must not be able to throw the owner out. A
// decoy session reaches only decoy sessions, and answers the same way.
func TestSignOutOthers(t *testing.T) {
	h := newTestHandler(t)
	salt, verifier := testSRPCredential("alice", "primary password")
	if err := h.store.registerSRP("alice", salt, verifier, defaultKdf); err != nil {
		t.Fatal(err)
	}
	duressSalt, duressVerifier := testSRPCredential("alice", "decoy password")
	if err := h.store.setDuress("alice", duressSalt, duressVerifier, defaultKdf); err != nil {
		t.Fatal(err)
	}
	bob := createTestSession(t, h, "bob", false)
	here := createTestSession(t, h, "alice", false)
	laptop := createTestSession(t, h, "alice", false)
	decoyHere := createTestSession(t, h, "alice", true)
	decoyElsewhere := createTestSession(t, h, "alice", true)

	// The cookie alone, or the wrong password, does nothing.
	if w := signOutOthersRequest(t, h, here, map[string]string{}); w.Code != http.StatusUnauthorized {
		t.Fatalf("cookie only: got %d, want 401", w.Code)
	}
	if w := signOutOthersRequest(t, h, here, freshProof(t, h, "alice", "not the password")); w.Code != http.StatusUnauthorized {
		t.Fatalf("wrong password: got %d, want 401", w.Code)
	}
	if _, ok := h.sess.get(laptop); !ok {
		t.Fatal("a refused request ended a session")
	}

	// From a decoy: only the other decoy session goes.
	w := signOutOthersRequest(t, h, decoyHere, freshProof(t, h, "alice", "decoy password"))
	if w.Code != http.StatusOK {
		t.Fatalf("decoy: got %d: %s", w.Code, w.Body.String())
	}
	var got struct {
		Status string `json:"status"`
		Ended  int    `json:"ended"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || got.Ended != 1 {
		t.Fatalf("decoy answer: %s", w.Body.String())
	}
	if _, ok := h.sess.get(decoyElsewhere); ok {
		t.Fatal("the decoy's other session survived")
	}
	for _, token := range []string{decoyHere, here, laptop} {
		if _, ok := h.sess.get(token); !ok {
			t.Fatal("a decoy session reached past its own kind, or ended itself")
		}
	}

	// From the real account: everything else of alice's goes, decoy included;
	// this session and anyone else's stay.
	decoyAgain := createTestSession(t, h, "alice", true)
	w = signOutOthersRequest(t, h, here, freshProof(t, h, "alice", "primary password"))
	if w.Code != http.StatusOK {
		t.Fatalf("primary: got %d: %s", w.Code, w.Body.String())
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || got.Ended != 3 {
		t.Fatalf("primary answer: %s", w.Body.String())
	}
	for _, token := range []string{laptop, decoyHere, decoyAgain} {
		if _, ok := h.sess.get(token); ok {
			t.Fatal("another session of the account survived")
		}
	}
	if _, ok := h.sess.get(here); !ok {
		t.Fatal("the session that asked was ended")
	}
	if _, ok := h.sess.get(bob); !ok {
		t.Fatal("another account's session was ended")
	}

	// The browser that was signed out is told so; one that never had a
	// session, or whose session expired, is told it expired.
	me := func(token string) string {
		req := httptest.NewRequest(http.MethodGet, "/api/me", nil)
		req.AddCookie(&http.Cookie{Name: "dd_session", Value: token})
		w := httptest.NewRecorder()
		h.Me(w, req)
		var body struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &body)
		return fmt.Sprint(w.Code, " ", body.Error)
	}
	if got := me(laptop); got != "401 signed out" {
		t.Fatalf("signed-out browser: %s", got)
	}
	if got := me("never-a-session"); got != "401 session expired" {
		t.Fatalf("unknown token: %s", got)
	}
}
