package cli

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/prataE/edge-sso-gateway/internal/admin"
	"github.com/prataE/edge-sso-gateway/internal/auth"
	"github.com/prataE/edge-sso-gateway/internal/config"
	"github.com/prataE/edge-sso-gateway/internal/control"
	"github.com/prataE/edge-sso-gateway/internal/proxy"
	"github.com/prataE/edge-sso-gateway/internal/vault"
)

const usage = "usage: sso-gateway [--config file] [--vault dir] [--socket path] " +
	"serve | config validate | app test <id> | credential {set|rotate|delete} <ref> | credential list | session {inspect|clear} <id> | revoke-all | ban-kid <kid>"

func Run(args []string) error {
	flags := flag.NewFlagSet("sso-gateway", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	configPath := flags.String("config", "config.yaml", "")
	vaultDir := flags.String("vault", vault.DefaultDir, "")
	socket := flags.String("socket", control.DefaultSocket, "")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Println(usage)
			return nil
		}
		return errors.New(usage)
	}
	switch args := flags.Args(); len(args) {
	case 0:
		return serve(*configPath, *vaultDir, *socket)
	case 1:
		if args[0] == "revoke-all" {
			return control.Revocation(*socket, args[0], "")
		}
		if args[0] == "serve" {
			return serve(*configPath, *vaultDir, *socket)
		}
	case 2:
		switch {
		case args[0] == "ban-kid":
			return control.Revocation(*socket, args[0], args[1])
		case args[0] == "config" && args[1] == "validate":
			if _, err := config.Load(*configPath); err != nil {
				return err
			}
			fmt.Println("configuration valid")
			return nil
		case args[0] == "credential" && args[1] == "list":
			store, err := vault.Open(*vaultDir)
			if err != nil {
				return err
			}
			refs, err := store.List()
			if err != nil {
				return err
			}
			for _, ref := range refs {
				fmt.Println(ref)
			}
			return nil
		}
	case 3:
		switch {
		case args[0] == "app" && args[1] == "test":
			return appTest(*configPath, *vaultDir, args[2])
		case args[0] == "session" && (args[1] == "inspect" || args[1] == "clear"):
			state, err := control.Command(*socket, args[2], args[1] == "clear")
			if err != nil {
				return err
			}
			fmt.Println(state)
			return nil
		case args[0] == "credential" && (args[1] == "set" || args[1] == "rotate" || args[1] == "delete"):
			return credential(*vaultDir, args[1], args[2])
		}
	}
	return errors.New(usage)
}

func credential(dir, command, ref string) error {
	if !config.ValidRef(ref) {
		return errors.New("invalid credential reference")
	}
	store, err := vault.Open(dir)
	if err != nil {
		return err
	}
	if command == "delete" {
		return store.Delete(ref)
	}
	if command == "rotate" {
		old, _, err := store.Get(ref)
		clear(old)
		if err != nil {
			return err
		}
	}
	var data []byte
	if term.IsTerminal(int(os.Stdin.Fd())) {
		fmt.Fprint(os.Stderr, "Credential: ")
		data, err = term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
	} else {
		data, err = io.ReadAll(io.LimitReader(os.Stdin, 64*1024+2))
	}
	defer clear(data)
	if err != nil {
		return errors.New("cannot read credential")
	}
	return store.Set(ref, bytes.TrimRight(data, "\r\n"))
}

func appTest(file, dir, id string) error {
	cfg, err := config.Load(file)
	if err != nil {
		return err
	}
	store, err := vault.Open(dir)
	if err != nil {
		return err
	}
	for i := range cfg.Applications {
		app := &cfg.Applications[i]
		if app.ID != id {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		rt := proxy.Transport()
		defer rt.CloseIdleConnections()
		result := auth.NewClient(app, slog.New(slog.DiscardHandler), rt).Test(ctx, store)
		if result.Err != "" {
			fmt.Printf("status=%d content_type=%s authenticated=%t err=%s\n", result.Status, result.ContentType, result.OK, result.Err)
		} else {
			fmt.Printf("status=%d content_type=%s authenticated=%t\n", result.Status, result.ContentType, result.OK)
		}
		if !result.OK {
			return errors.New("application test failed")
		}
		return nil
	}
	return errors.New("unknown application")
}

func serve(file, dir, socket string) error {
	cfg, err := config.Load(file)
	if err != nil {
		return err
	}
	store, err := vault.Open(dir)
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return errors.New("cannot bind configured listener")
	}
	defer listener.Close()
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	rt := proxy.Transport()
	defer rt.CloseIdleConnections()
	gateway := proxy.New(cfg, store, logger, rt)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := gateway.StartOIDC(ctx, cfg.Identity.OIDC, logger); err != nil {
		return err
	}
	closeControl, err := control.Start(socket, gateway)
	if err != nil {
		return err
	}
	defer closeControl()
	if cfg.Admin != nil {
		adminSrv, err := admin.New(cfg, gateway, store, rt, logger)
		if err != nil {
			return err
		}
		closeAdmin, err := adminSrv.Start(ctx)
		if err != nil {
			return err
		}
		defer closeAdmin()
	}
	server := &http.Server{
		Handler: gateway, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 90 * time.Second,
		ErrorLog: log.New(io.Discard, "", 0),
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		server.Shutdown(shutdown)
	}()
	logger.Info("listening", "address", cfg.Listen)
	err = server.Serve(listener)
	stop()
	<-done
	if !errors.Is(err, http.ErrServerClosed) {
		return errors.New("gateway listener stopped")
	}
	return nil
}
