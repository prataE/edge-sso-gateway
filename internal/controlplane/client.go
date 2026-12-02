package controlplane

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const maxNodePayload = 2 << 20

type NodeClient struct {
	origin *url.URL
	token  []byte
	http   *http.Client
}

func NewNodeClient(node NodeConfig) *NodeClient {
	origin, _ := privateOrigin(node.URL)
	dialer := &net.Dialer{Timeout: 3 * time.Second, KeepAlive: 30 * time.Second}
	return &NodeClient{
		origin: origin,
		token:  bytes.Clone(node.token),
		http:   newManagementHTTPClient(dialer.DialContext, 45*time.Second),
	}
}

func newManagementHTTPClient(dial func(context.Context, string, string) (net.Conn, error), timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext:            dial,
			DisableCompression:     true,
			TLSHandshakeTimeout:    5 * time.Second,
			IdleConnTimeout:        30 * time.Second,
			MaxIdleConns:           4,
			MaxIdleConnsPerHost:    4,
			MaxResponseHeaderBytes: 16 << 10,
		},
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func (c *NodeClient) Do(ctx context.Context, method, requestPath string, body any) (status int, data []byte, err error) {
	if c == nil || c.origin == nil || c.http == nil || len(c.token) < 32 {
		return 0, nil, errors.New("node client is not configured")
	}
	if !strings.HasPrefix(requestPath, "/api/v1/") || strings.ContainsAny(requestPath, "\\%?#") ||
		strings.ContainsFunc(requestPath, unicode.IsControl) || path.Clean(requestPath) != requestPath {
		return 0, nil, errors.New("invalid node API path")
	}
	if method == http.MethodGet || method == http.MethodHead {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
	}
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil || len(encoded) > maxNodePayload {
			return 0, nil, errors.New("invalid node request body")
		}
		defer clear(encoded)
		reader = bytes.NewReader(encoded)
	}
	target := *c.origin
	target.Path = requestPath
	req, err := http.NewRequestWithContext(ctx, method, target.String(), reader)
	if err != nil {
		return 0, nil, errors.New("invalid node request")
	}
	req.Header.Set("Authorization", "Bearer "+string(c.token))
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := c.http.Do(req)
	if err != nil {
		return 0, nil, errors.New("node API unavailable")
	}
	defer res.Body.Close()
	if res.StatusCode >= 300 && res.StatusCode < 400 {
		return res.StatusCode, nil, errors.New("node API returned an unexpected redirect")
	}
	data, err = io.ReadAll(io.LimitReader(res.Body, maxNodePayload+1))
	if err != nil || len(data) > maxNodePayload {
		return res.StatusCode, nil, errors.New("invalid node API response")
	}
	return res.StatusCode, data, nil
}

type PublisherClient struct {
	http *http.Client
}

func NewPublisherClient(cfg PublisherConfig) *PublisherClient {
	if !validPublisher(cfg) {
		return &PublisherClient{}
	}
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	return &PublisherClient{http: newManagementHTTPClient(func(ctx context.Context, _, _ string) (net.Conn, error) {
		return dialer.DialContext(ctx, "unix", cfg.Socket)
	}, 8*time.Second)}
}

func (c *PublisherClient) Change(ctx context.Context, action, value string) error {
	if c == nil || c.http == nil {
		return errors.New("publisher client is not configured")
	}
	switch action {
	case "revoke-all":
		if value != "" {
			return errors.New("invalid publisher action value")
		}
	case "ban-kid", "revoke-user":
		if strings.TrimSpace(value) == "" || len(value) > 256 || !utf8.ValidString(value) || strings.ContainsFunc(value, unicode.IsControl) {
			return errors.New("invalid publisher action value")
		}
	default:
		return errors.New("invalid publisher action")
	}
	target := url.URL{Scheme: "http", Host: "publisher", Path: "/" + action}
	if value != "" {
		target.RawQuery = url.Values{"value": {value}}.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), nil)
	if err != nil {
		return errors.New("invalid publisher request")
	}
	res, err := c.http.Do(req)
	if err != nil {
		return errors.New("publisher control socket unavailable")
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusNoContent {
		return errors.New("publisher command failed")
	}
	return nil
}
