package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"slices"

	"github.com/prataE/edge-sso-gateway/internal/statefile"
	"gopkg.in/yaml.v3"
)

const MaxAppsDocument = 4 << 20

// AppsDocument is the persisted application registry, separate from node settings.
type AppsDocument struct {
	Version        int      `yaml:"version" json:"version"`
	Applications   []App    `yaml:"applications" json:"applications"`
	PendingDomains []string `yaml:"pending_domains,omitempty" json:"pending_domains,omitempty"`
}

func loadApps(path string) (AppsDocument, error) {
	raw, err := statefile.ReadPrivate(path, MaxAppsDocument)
	if err != nil {
		return AppsDocument{}, errors.New("cannot read private application registry")
	}
	return decodeApps(raw)
}

func decodeApps(raw []byte) (AppsDocument, error) {
	var doc AppsDocument
	d := yaml.NewDecoder(bytes.NewReader(raw))
	d.KnownFields(true)
	if d.Decode(&doc) != nil || d.Decode(new(any)) != io.EOF || doc.Version != 1 {
		return AppsDocument{}, errors.New("invalid application registry")
	}
	return doc, nil
}

func MarshalApps(apps []App, pending []string) ([]byte, error) {
	if apps == nil {
		apps = []App{}
	}
	return json.MarshalIndent(AppsDocument{Version: 1, Applications: apps, PendingDomains: pending}, "", "  ")
}

// CompileDynamic copies the candidate and revalidates it against static node settings.
func CompileDynamic(base *Config, apps []App, pending []string) (*Config, error) {
	if base == nil || base.AppsFile == "" {
		return nil, errors.New("dynamic application registry is disabled")
	}
	raw, err := MarshalApps(apps, pending)
	if err != nil {
		return nil, errors.New("cannot serialize application registry")
	}
	if len(raw) > MaxAppsDocument {
		return nil, errors.New("application registry too large")
	}
	doc, err := decodeApps(raw)
	if err != nil {
		return nil, err
	}
	next := *base
	next.Applications, next.PendingDomains = doc.Applications, doc.PendingDomains
	next.Identity.Networks = slices.Clone(base.Identity.Networks)
	if base.Identity.OIDC != nil {
		oidc := *base.Identity.OIDC
		if oidc.RedirectURL != nil {
			redirect := *oidc.RedirectURL
			oidc.RedirectURL = &redirect
		}
		next.Identity.OIDC = &oidc
	}
	return compileRoutes(&next)
}
