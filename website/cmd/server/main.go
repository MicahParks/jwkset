package main

import (
	"context"
	"errors"
	"flag"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path"
	"strings"
	"syscall"
	"time"
)

const (
	cacheHashed = "public, max-age=31536000, immutable"
	cacheOther  = "public, max-age=0, must-revalidate"
)

type handler struct {
	fsys fs.FS
}

func (h handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "Method not allowed.", http.StatusMethodNotAllowed)
		return
	}
	name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
	switch {
	case name == "":
		name = "index.html"
	case path.Ext(name) == "":
		name += ".html"
	}
	info, err := fs.Stat(h.fsys, name)
	if err != nil || info.IsDir() {
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "Not found.", http.StatusNotFound)
		return
	}
	if strings.HasPrefix(name, "wasm/") {
		w.Header().Set("Cache-Control", cacheHashed)
	} else {
		w.Header().Set("Cache-Control", cacheOther)
	}
	http.ServeFileFS(w, r, h.fsys, name)
}

func main() {
	l := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	addr := flag.String("addr", ":8080", "the address to listen on")
	dir := flag.String("dir", "dist", "the directory cmd/build wrote")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	_, err := os.Stat(path.Join(*dir, "index.html"))
	if err != nil {
		l.ErrorContext(ctx, "Failed to find the site. Run cmd/build first.",
			"error", err,
		)
		os.Exit(1)
	}

	srv := &http.Server{
		Addr:              *addr,
		Handler:           handler{fsys: os.DirFS(*dir)},
		ReadHeaderTimeout: 10 * time.Second,
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		err := srv.Shutdown(shutdownCtx)
		if err != nil {
			l.ErrorContext(shutdownCtx, "Failed to shut down the server.",
				"error", err,
			)
		}
	}()
	l.InfoContext(ctx, "Serving the site.",
		"addr", *addr,
		"dir", *dir,
	)
	err = srv.ListenAndServe()
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		l.ErrorContext(ctx, "Failed to serve.",
			"error", err,
		)
		os.Exit(1)
	}
	<-done
}
