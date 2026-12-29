// veilcp is the VEIL Shield control plane: it keeps versioned policies,
// hands the active one to every data plane that asks, and collects their
// audit lines.
//
//	VEILCP_ADMIN_TOKEN=... veilcp -db veilcp.db -planes planes.txt
//
// With -issuer-key, agents can log in and get tokens (see docs/agentshield.md).
//
// planes.txt has one data plane a line, its name and its token:
//
//	laptop  3f9c...
//	ci      77ab...
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Vasant18/veil/controlplane/seal"
	"github.com/Vasant18/veil/controlplane/server"
	"github.com/Vasant18/veil/controlplane/store"
	"github.com/Vasant18/veil/controlplane/token"
	"github.com/Vasant18/veil/controlplane/visible"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:8790", "address to listen on")
	db := flag.String("db", "veilcp.db", "the SQLite file to keep state in")
	cert := flag.String("tls-cert", "", "TLS certificate file; with -tls-key, serve HTTPS")
	key := flag.String("tls-key", "", "TLS key file")
	keep := flag.Duration("keep-audit", 30*24*time.Hour, "how long audit lines are kept")
	planesFile := flag.String("planes", "planes.txt", "the data planes, one a line: name and token")
	approversFile := flag.String("approvers", "", "the people who may approve calls, one a line: name and token; with -issuer-key. Their tokens must differ from the admin's and every data plane's")
	recordArgs := flag.Bool("record-args", false, "keep each call's arguments in the decision log, redacted, so a policy can be replayed against them; the log keeps only their hash otherwise")
	issuerKey := flag.String("issuer-key", "", "the file that holds the keys that sign agent tokens, made if missing; without it agent tokens are off")
	sealKey := flag.String("seal-key", "", "the file that holds the key long calls waiting for approval are sealed with, made if missing; with -issuer-key, and by default its path with .seal added")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println(versionLine())
		return
	}
	logTo(os.Stderr)

	// From the environment, not flags: a flag shows in every process list.
	st, err := store.Open(*db)
	if err != nil {
		log.Fatal(err)
	}
	defer st.Close()
	planes, err := readTokens(*planesFile, "plane")
	if err != nil {
		log.Fatal(err)
	}
	srv, err := server.New(st, os.Getenv("VEILCP_ADMIN_TOKEN"), planes)
	if err != nil {
		log.Fatalf("%v (the admin token is VEILCP_ADMIN_TOKEN)", err)
	}
	log.Printf("%d data planes in %s", len(planes), *planesFile)
	if *issuerKey != "" {
		iss, err := token.OpenIssuer(*issuerKey, time.Now())
		if err != nil {
			log.Fatal(err)
		}
		srv.SetIssuer(iss)
		if *sealKey == "" {
			*sealKey = *issuerKey + ".seal"
		}
		sealer, err := seal.Load(*sealKey)
		if err != nil {
			log.Fatal(err)
		}
		srv.SetSealer(sealer)
		srv.SetRecordArgs(*recordArgs)
		if *approversFile != "" {
			approvers, err := readTokens(*approversFile, "approver")
			if err != nil {
				log.Fatal(err)
			}
			if err := srv.SetApprovers(approvers); err != nil {
				log.Fatal(err)
			}
			log.Printf("%d approvers in %s", len(approvers), *approversFile)
		}
		log.Printf("agent tokens on, signed with the keys in %s", *issuerKey)
	} else if *recordArgs || *approversFile != "" || *sealKey != "" {
		log.Fatal("-record-args, -approvers and -seal-key need -issuer-key: agent tokens, and so approvals and the decision log, are off without it")
	}
	tls := *cert != "" && *key != ""
	if host, _, err := net.SplitHostPort(*listen); err == nil && !tls {
		if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
			log.Printf("warning: listening on %s without TLS: tokens and policies cross the network in the clear", *listen)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go srv.Run(ctx)
	go func() {
		for {
			if err := srv.Tidy(); err != nil {
				log.Printf("tidying issuer keys: %v", err)
			}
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

// readTokens reads name-and-token lines; # starts a comment.
func readTokens(path, what string) (map[string]string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode().Perm()&0o077 != 0 {
		log.Printf("warning: %s holds tokens and others can read it: chmod 600 %s", path, path)
	}
	text, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	planes := map[string]string{}
	for i, line := range strings.Split(string(text), "\n") {
		line, _, _ = strings.Cut(line, "#")
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if len(fields) != 2 {
			return nil, fmt.Errorf("%s:%d: want a name and a token", path, i+1)
		}
		if _, dup := planes[fields[0]]; dup {
			return nil, fmt.Errorf("%s:%d: %s %s is listed twice", path, i+1, what, fields[0])
		}
		planes[fields[0]] = fields[1]
	}
	return planes, nil
}

// logTo sends the log to w, a line at a time, with what a person cannot see
// written out: a log line can hold text an agent or a client chose.
func logTo(w io.Writer) {
	log.SetFlags(log.LstdFlags | log.Lmsgprefix)
	log.SetPrefix("veilcp: ")
	log.SetOutput(visible.LogWriter(w))
}
