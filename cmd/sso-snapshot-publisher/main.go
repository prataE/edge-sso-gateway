package main

import (
	"context"
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/prataE/edge-sso-gateway/internal/revocation"
	"github.com/prataE/edge-sso-gateway/internal/statefile"
)

func main() {
	p := new(revocation.Publisher)
	flag.StringVar(&p.LegacyApp, "app", "", "legacy application ID")
	flag.StringVar(&p.LegacyDomain, "domain", "", "legacy application domain")
	flag.StringVar(&p.UsersFile, "users", "", "Authelia users database")
	flag.StringVar(&p.LegacyFile, "state", "", "legacy snapshot path")
	flag.StringVar(&p.StateFile, "state-v2", "", "v2 snapshot path")
	flag.StringVar(&p.PolicyFile, "policy-v2", "", "explicit gateway policy path")
	key := flag.String("key-file", "", "snapshot key path")
	socket := flag.String("socket", "", "publisher control socket")
	listen := flag.String("listen", "127.0.0.1:18083", "loopback address")
	bans := flag.String("initial-banned-kids", "", "comma-separated signing key IDs")
	flag.String("acl", "", "unused legacy flag; authorization comes from policy-v2")
	flag.Parse()
	host, _, err := net.SplitHostPort(*listen)
	if err != nil || !net.ParseIP(host).IsLoopback() || p.LegacyApp == "" || p.LegacyDomain == "" || *socket == "" {
		log.Fatal("invalid publisher arguments")
	}
	data, err := statefile.ReadPrivate(*key, 4096)
	if err != nil {
		log.Fatal("cannot read snapshot key")
	}
	p.Key = []byte(strings.TrimSpace(string(data)))
	clear(data)
	for _, kid := range strings.Split(*bans, ",") {
		if kid = strings.TrimSpace(kid); kid != "" {
			p.InitialBans = append(p.InitialBans, kid)
		}
	}
	if err = p.Load(); err != nil {
		log.Fatalf("cannot initialize publisher: %v", err)
	}
	ctl, err := listenControl(*socket)
	if err != nil {
		log.Fatal("cannot start publisher control socket")
	}
	defer ctl.Close()
	control := &http.Server{ReadHeaderTimeout: 3 * time.Second, WriteTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		action := strings.TrimPrefix(r.URL.Path, "/")
		if err := p.Change(action, r.URL.Query().Get("value")); err != nil {
			http.Error(w, "command rejected", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})}
	go func() {
		if err := control.Serve(ctl); err != nil && err != http.ErrServerClosed {
			log.Print("publisher control socket stopped")
		}
	}()
	defer control.Close()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	server := &http.Server{Addr: *listen, Handler: p, ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second}
	go func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				_ = server.Close()
				return
			case <-ticker.C:
				if p.Refresh() != nil {
					log.Print("snapshot publication failed")
				}
			}
		}
	}()
	if err = server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal("snapshot listener failed")
	}
}
