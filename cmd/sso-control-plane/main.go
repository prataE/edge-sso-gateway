package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/prataE/edge-sso-gateway/internal/controlplane"
)

func main() {
	path := flag.String("config", "", "control plane configuration path")
	flag.Parse()
	if *path == "" || flag.NArg() != 1 {
		log.Fatal("usage: sso-control-plane --config PATH {validate|serve|mcp-stdio}")
	}
	cfg, err := controlplane.Load(*path)
	if err != nil {
		log.Fatal(err)
	}
	if flag.Arg(0) == "validate" {
		log.Print("configuration valid")
		return
	}
	s, err := controlplane.New(cfg)
	if err != nil {
		log.Fatal(err)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	switch flag.Arg(0) {
	case "mcp-stdio":
		if err = s.ServeStdio(ctx, os.Stdin, os.Stdout); err != nil && ctx.Err() == nil {
			log.Fatal("MCP stream failed")
		}
	case "serve":
		if err = serve(ctx, cfg, s); err != nil {
			log.Fatal(err)
		}
	default:
		log.Fatal("unknown command")
	}
}

type listener struct {
	net.Listener
	srv *http.Server
}

func serve(ctx context.Context, cfg *controlplane.Config, s *controlplane.Server) error {
	var sockets []listener
	defer func() {
		for _, x := range sockets {
			_ = x.Close()
		}
	}()
	for _, spec := range []struct {
		addr    string
		handler http.Handler
	}{{cfg.UIListen, s.UIHandler()}, {cfg.APIListen, s.APIHandler()}} {
		if spec.addr == "" {
			continue
		}
		ln, err := net.Listen("tcp", spec.addr)
		if err != nil {
			return err
		}
		sockets = append(sockets, listener{ln, &http.Server{Handler: spec.handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 12 * time.Second, WriteTimeout: 120 * time.Second, IdleTimeout: 45 * time.Second, MaxHeaderBytes: 32 << 10}})
	}
	failures := make(chan error, len(sockets))
	for _, x := range sockets {
		go func() { failures <- x.srv.Serve(x.Listener) }()
	}
	var stopped error
	select {
	case stopped = <-failures:
	case <-ctx.Done():
	}
	closing, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	for _, x := range sockets {
		if x.srv.Shutdown(closing) != nil {
			_ = x.srv.Close()
		}
	}
	if errors.Is(stopped, http.ErrServerClosed) {
		return nil
	}
	return stopped
}
