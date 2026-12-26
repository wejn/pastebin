package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/wejn/pastebin/internal/config"
	"github.com/wejn/pastebin/internal/db"
	"github.com/wejn/pastebin/internal/server"
	"github.com/wejn/pastebin/internal/store"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "hash-password" {
		var pw string
		if len(os.Args) >= 3 {
			pw = os.Args[2]
		} else {
			line, err := bufio.NewReader(os.Stdin).ReadString('\n')
			if err != nil && !errors.Is(err, io.EOF) {
				fmt.Fprintf(os.Stderr, "read password: %v\n", err)
				os.Exit(1)
			}
			pw = strings.TrimRight(line, "\r\n")
			if pw == "" {
				fmt.Fprintln(os.Stderr, "usage: pbin hash-password <password> (or pipe password on stdin)")
				os.Exit(1)
			}
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println(string(hash))
		return
	}

	cfgPath := "config.yaml"
	if len(os.Args) > 1 {
		cfgPath = os.Args[1]
	}

	cfg, err := config.Load(cfgPath)
	if err != nil {
		log.Fatalf("config: %v", err)
	}
	if warn := config.CheckFilePermissions(cfgPath); warn != "" {
		log.Printf("warning: %s", warn)
	}

	if err := os.MkdirAll(cfg.UploadsDir, 0700); err != nil {
		log.Fatalf("uploads dir: %v", err)
	}

	database, err := db.Open(cfg.DatabasePath)
	if err != nil {
		log.Fatalf("db: %v", err)
	}
	defer database.Close()

	st := store.New(database)
	ts := store.NewTokenStore(database)
	us := store.NewUserStore(database)

	// Seed users from config (INSERT OR IGNORE — won't overwrite DB state)
	for _, u := range cfg.Users {
		if err := us.Upsert(u.Username, u.PasswordHash, u.IsAdmin); err != nil {
			log.Fatalf("seed user %s: %v", u.Username, err)
		}
	}

	// Seed config-file tokens into the DB (INSERT OR IGNORE — won't overwrite).
	for _, u := range cfg.Users {
		if u.Token != "" {
			if err := ts.Upsert(u.Username, store.TokenKindAPI, "config", u.Token); err != nil {
				log.Fatalf("seed api token for %s: %v", u.Username, err)
			}
		}
		if u.InboxToken != "" {
			if err := ts.Upsert(u.Username, store.TokenKindInbox, "config", u.InboxToken); err != nil {
				log.Fatalf("seed inbox token for %s: %v", u.Username, err)
			}
		}
	}

	srv, err := server.New(cfg, st, ts, us)
	if err != nil {
		log.Fatalf("server: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Background reaper: purge expired pastes and expired session revocations on startup and hourly.
	reap := func() {
		if n, err := st.PurgeExpired(); err != nil {
			log.Printf("reaper error: %v", err)
		} else if n > 0 {
			log.Printf("reaper: purged %d expired paste(s)", n)
		}
		if err := us.PurgeRevokedSessions(); err != nil {
			log.Printf("reaper revoked sessions error: %v", err)
		}
	}
	go func() {
		reap()
		ticker := time.NewTicker(time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				reap()
			}
		}
	}()

	httpSrv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srv,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	var sandboxSrv *http.Server
	if cfg.SandboxListenAddr != "" {
		sandboxSrv = &http.Server{
			Addr:              cfg.SandboxListenAddr,
			Handler:           srv.SandboxHandler(),
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       60 * time.Second,
			WriteTimeout:      120 * time.Second,
			IdleTimeout:       120 * time.Second,
		}
	}

	srvErr := make(chan error, 2)
	go func() {
		log.Printf("listening on %s", cfg.ListenAddr)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			srvErr <- err
		}
	}()
	if sandboxSrv != nil {
		go func() {
			log.Printf("sandbox listening on %s", cfg.SandboxListenAddr)
			if err := sandboxSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				srvErr <- err
			}
		}()
	}

	select {
	case err := <-srvErr:
		if err != nil {
			log.Fatal(err)
		}
	case <-ctx.Done():
		log.Printf("shutting down...")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := httpSrv.Shutdown(shutdownCtx); err != nil {
			log.Printf("shutdown error: %v", err)
		}
		if sandboxSrv != nil {
			if err := sandboxSrv.Shutdown(shutdownCtx); err != nil {
				log.Printf("sandbox shutdown error: %v", err)
			}
		}
	}
}
