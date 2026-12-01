package revocation

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestScopedSnapshotPolicy(t *testing.T) {
	dir := t.TempDir()
	policy := filepath.Join(dir, "policy.yaml")
	users := filepath.Join(dir, "users.yaml")
	write := func(path, data string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(policy, "version: 1\nscope: example\ndomain_suffix: .edge.example.test\ndefault_allowed_users: [admin, disabled]\ndefault_allowed_groups: []\ndomain_overrides:\n  locked.relay.edge.example.test:\n    allowed_users: []\n    allowed_groups: []\n")
	write(users, "users:\n  admin: {groups: [staff]}\n  disabled: {disabled: true}\n")
	now := time.Now().UTC()
	s, err := readPolicy(policy, users, now)
	if err != nil {
		t.Fatal(err)
	}
	s.Version, s.RoleVersion = 1, 1
	s.RevokedSubs = map[string]time.Time{}
	s.RevokedUsers = map[string]time.Time{}
	s.BannedKids = map[string]time.Time{}
	key := []byte("12345678901234567890123456789012")
	raw, err := sign(key, "sso snapshot response v2\x00", s)
	if err != nil {
		t.Fatal(err)
	}
	s, err = Verify(raw, key, "example", ".edge.example.test")
	if err != nil {
		t.Fatal(err)
	}
	allowed := func(domain, user, kid string, at time.Time) bool {
		return s.Allows(at, domain, user, "subject", kid, now, []string{"admin", "disabled", "unknown"}, nil)
	}
	for _, host := range []string{"app.edge.example.test", "device1.relay.edge.example.test"} {
		if !allowed(host, "admin", "fresh", now) {
			t.Fatalf("expected admin access to %s", host)
		}
	}
	for _, c := range [][2]string{{"locked.relay.edge.example.test", "admin"}, {"device2.edge.example.test", "disabled"}, {"device2.edge.example.test", "unknown"}, {"evil.com", "admin"}, {"edge.example.test", "admin"}, {"bad..edge.example.test", "admin"}} {
		if allowed(c[0], c[1], "fresh", now) {
			t.Fatalf("unexpected authorization: %v", c)
		}
	}
	if allowed("device2.edge.example.test", "admin", "fresh", now.Add(31*time.Minute)) {
		t.Fatal("expired snapshot accepted")
	}
	s.BannedKids["old"] = now
	if allowed("device2.edge.example.test", "admin", "old", now) {
		t.Fatal("banned key accepted")
	}
	s.Epoch, s.EpochAt = 1, now
	if allowed("device2.edge.example.test", "admin", "fresh", now) {
		t.Fatal("old epoch accepted")
	}
	if _, err = Verify(raw, key, "other", ".edge.example.test"); err == nil {
		t.Fatal("wrong scope accepted")
	}
	raw[len(raw)-5] ^= 1
	if _, err = Verify(raw, key, "example", ".edge.example.test"); err == nil {
		t.Fatal("tampered envelope accepted")
	}
}
