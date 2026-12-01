package revocation

import (
	"bytes"
	"errors"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/prataE/edge-sso-gateway/internal/config"
	"github.com/prataE/edge-sso-gateway/internal/statefile"
	"gopkg.in/yaml.v3"
)

var label = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

type allowList struct {
	Users  []string `yaml:"allowed_users"`
	Groups []string `yaml:"allowed_groups"`
}

type policy struct {
	Version      int                  `yaml:"version"`
	Scope        string               `yaml:"scope"`
	DomainSuffix string               `yaml:"domain_suffix"`
	Users        []string             `yaml:"default_allowed_users"`
	Groups       []string             `yaml:"default_allowed_groups"`
	Overrides    map[string]allowList `yaml:"domain_overrides"`
}

type userEntry struct {
	Disabled bool     `yaml:"disabled"`
	Groups   []string `yaml:"groups"`
}

func validSubdomain(host, suffix string) bool {
	if len(host) > 253 || !strings.HasPrefix(suffix, ".") || !strings.HasSuffix(host, suffix) {
		return false
	}
	for _, part := range strings.Split(strings.TrimSuffix(host, suffix), ".") {
		if !label.MatchString(part) {
			return false
		}
	}
	return true
}

func readPolicy(path, usersPath string, now time.Time) (*Snapshot, error) {
	raw, err := statefile.ReadPrivate(path, 1<<20)
	if err != nil {
		return nil, errors.New("cannot read deployment policy")
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	var p policy
	if err = dec.Decode(&p); err != nil || dec.Decode(new(any)) != io.EOF || p.Version != 1 || !config.ValidRef(p.Scope) || !strings.HasPrefix(p.DomainSuffix, ".") || len(p.DomainSuffix) > 190 {
		return nil, errors.New("invalid deployment policy")
	}
	for _, part := range strings.Split(p.DomainSuffix[1:], ".") {
		if !label.MatchString(part) {
			return nil, errors.New("invalid deployment suffix")
		}
	}
	for domain := range p.Overrides {
		if !validSubdomain(domain, p.DomainSuffix) {
			return nil, errors.New("invalid deployment domain override")
		}
	}
	f, err := os.Open(usersPath)
	if err != nil {
		return nil, errors.New("cannot open account source")
	}
	defer f.Close()
	userRaw, err := io.ReadAll(io.LimitReader(f, maxSnapshot+1))
	if err != nil || len(userRaw) > maxSnapshot {
		return nil, errors.New("cannot read account source")
	}
	defer clear(userRaw)
	var db struct {
		Users map[string]userEntry `yaml:"users"`
	}
	dec = yaml.NewDecoder(bytes.NewReader(userRaw))
	if err = dec.Decode(&db); err != nil || dec.Decode(new(any)) != io.EOF || db.Users == nil {
		return nil, errors.New("invalid account source")
	}
	disabled := map[string]time.Time{}
	for name, u := range db.Users {
		if u.Disabled {
			disabled[name] = now
		}
	}
	selectAccounts := func(allow allowList) map[string]Account {
		accounts := map[string]Account{}
		for name, u := range db.Users {
			if u.Disabled {
				continue
			}
			if slices.Contains(allow.Users, name) || slices.ContainsFunc(u.Groups, func(g string) bool { return slices.Contains(allow.Groups, g) }) {
				accounts[name] = Account{Groups: append([]string{}, u.Groups...), Allowed: true}
			}
		}
		return accounts
	}
	domains := make(map[string]map[string]Account, len(p.Overrides))
	for domain, allow := range p.Overrides {
		domains[domain] = selectAccounts(allow)
	}
	return &Snapshot{SchemaVersion: 2, Scope: p.Scope, DomainSuffix: p.DomainSuffix, DefaultAccounts: selectAccounts(allowList{p.Users, p.Groups}), DomainAccounts: domains, DisabledUsers: disabled, IssuedAt: now, ExpiresAt: now.Add(30 * time.Minute)}, nil
}
