// veilcp is the VEIL Shield control plane: it keeps versioned policies,
// hands the active one to every data plane that asks, and collects their
// audit lines.
//
//	VEILCP_ADMIN_TOKEN=... VEILCP_PLANE_TOKEN=... veilcp -db veilcp.db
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

	"github.com/Vasant18/veil/controlplane/server"
	"github.com/Vasant18/veil/controlplane/store"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:8790", "address to listen on")
	db := flag.String("db", "veilcp.db", "the SQLite file to keep state in")
	cert := flag.String("tls-cert", "", "TLS certificate file; with -tls-key, serve HTTPS")
	key := flag.String("tls-key", "", "TLS key file")
	keep := flag.Duration("keep-audit", 30*24*time.Hour, "how long audit lines are kept")
	flag.Parse()
	log.SetFlags(log.LstdFlags | log.Lmsgprefix)
	log.SetPrefix("veilcp: ")

	// From the environment, not flags: a flag shows in every process list.
	st, err := store.Open(*db)
	if err != nil {
		log.Fatal(err)
	}
	defer st.Close()
	srv, err := server.New(st, os.Getenv("VEILCP_ADMIN_TOKEN"), os.Getenv("VEILCP_PLANE_TOKEN"))
	if err != nil {
		log.Fatalf("%v (set VEILCP_ADMIN_TOKEN and VEILCP_PLANE_TOKEN)", err)
	}
	tls := *cert != "" && *key != ""
	if host, _, err := net.SplitHostPort(*listen); err == nil && !tls {
		if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
			log.Printf("warning: listening on %s without TLS: tokens and policies cross the network in the clear", *listen)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		for {
			if n, err := st.Prune(ctx, *keep); err != nil && ctx.Err() == nil {
				log.Printf("pruning audit: %v", err)
			} else if n > 0 {
				log.Printf("pruned %d audit lines older than %s", n, *keep)
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Hour):
			}
		}
	}()

	hs := &http.Server{
		Addr:              *listen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		// Longer than a data plane's wait for the next policy.
		WriteTimeout: 60 * time.Second,
		IdleTimeout:  120 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shut, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		hs.Shutdown(shut)
	}()
	log.Printf("listening on %s (db %s)", *listen, *db)
	if tls {
		err = hs.ListenAndServeTLS(*cert, *key)
	} else {
		err = hs.ListenAndServe()
	}
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
	log.Print("stopped")
}
