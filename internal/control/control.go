package control

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/prataE/edge-sso-gateway/internal/config"
)

const DefaultSocket = "/run/sso-gateway/control.sock"

type Sessions interface {
	Session(id string, clear bool) (string, bool)
	RevokeAll() error
	BanKid(string) error
}

func Start(name string, sessions Sessions) (func(), error) {
	dir := filepath.Dir(name)
	if os.MkdirAll(dir, 0700) != nil {
		return nil, errors.New("cannot create control directory")
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || !privateDirectory(info) {
		return nil, errors.New("control directory must have mode 0700")
	}
	lock, err := os.OpenFile(name+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, errors.New("cannot open control lock")
	}
	fail := func() (func(), error) {
		lock.Close()
		return nil, errors.New("cannot start control socket")
	}
	if lockControl(lock) != nil {
		return fail()
	}
	if stat, err := os.Lstat(name); err == nil {
		if stat.Mode()&os.ModeSocket == 0 || os.Remove(name) != nil {
			return fail()
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fail()
	}
	listener, err := net.Listen("unix", name)
	if err != nil {
		return fail()
	}
	if os.Chmod(name, 0600) != nil {
		listener.Close()
		return fail()
	}

	server := &http.Server{
		ReadHeaderTimeout: 3 * time.Second, IdleTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second,
		ErrorLog: log.New(io.Discard, "", 0),
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && (r.URL.Path == "/revoke-all" || r.URL.Path == "/ban-kid") {
				var err error
				if r.URL.Path == "/revoke-all" {
					err = sessions.RevokeAll()
				} else {
					err = sessions.BanKid(r.URL.Query().Get("kid"))
				}
				if err != nil {
					http.Error(w, "command rejected", 400)
					return
				}
				w.WriteHeader(204)
				return
			}
			id, ok := strings.CutPrefix(r.URL.Path, "/sessions/")
			if !ok || !config.ValidRef(id) || (r.Method != http.MethodGet && r.Method != http.MethodDelete) {
				http.NotFound(w, r)
				return
			}
			state, ok := sessions.Session(id, r.Method == http.MethodDelete)
			if !ok {
				http.NotFound(w, r)
				return
			}
			io.WriteString(w, state+"\n")
		}),
	}
	go server.Serve(listener)
	return func() { server.Close(); lock.Close() }, nil
}

func Command(socket, id string, clear bool) (string, error) {
	if !config.ValidRef(id) {
		return "", errors.New("invalid application id")
	}
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}}
	defer transport.CloseIdleConnections()
	client := http.Client{Transport: transport, Timeout: 3 * time.Second}
	method := http.MethodGet
	if clear {
		method = http.MethodDelete
	}
	req, _ := http.NewRequest(method, "http://gateway/sessions/"+id, nil)
	res, err := client.Do(req)
	if err != nil {
		return "", errors.New("control socket unavailable")
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return "", errors.New("unknown application or no managed session")
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, 32))
	state := strings.TrimSpace(string(data))
	if err != nil || (state != "valid" && state != "invalid" && state != "logging-in") {
		return "", errors.New("invalid control response")
	}
	return state, nil
}

func Revocation(socket, action, kid string) error {
	if action != "revoke-all" && action != "ban-kid" {
		return errors.New("invalid revocation command")
	}
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}}
	defer tr.CloseIdleConnections()
	client := http.Client{Transport: tr, Timeout: 5 * time.Second}
	res, err := client.Post("http://gateway/"+action+"?kid="+url.QueryEscape(kid), "text/plain", nil)
	if err != nil {
		return errors.New("control socket unavailable")
	}
	defer res.Body.Close()
	if res.StatusCode != 204 {
		return errors.New("revocation command failed")
	}
	return nil
}
