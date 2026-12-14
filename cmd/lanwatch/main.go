package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"lanwatch/internal/config"
	"lanwatch/internal/scan"
	"lanwatch/internal/store"
	"lanwatch/internal/web"
)

func main() {
	cfg, err := config.Parse(os.Args[1:], os.Stderr)
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err != nil {
		log.Printf("error: %v", err)
		os.Exit(2)
	}

	st, err := store.Open(cfg.DB)
	if err != nil {
		log.Fatalf("error: %v", err)
	}
	defer st.Close()
	for name, d := range cfg.IfaceDescriptions {
		st.SetInterfaceDescription(name, d)
	}
	for mac, d := range cfg.DeviceDescriptions {
		st.SetDeviceDescription(mac, d)
	}

	sc, err := scan.New(cfg, st)
	if err != nil {
		log.Fatalf("error: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go sc.Run(ctx)

	srv := &http.Server{Addr: cfg.Listen, Handler: web.Handler(sc, st), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		srv.Shutdown(shutdownCtx)
	}()

	s := sc.State()
	log.Printf("lanwatch: scanning %s every %ds, web interface on %s", s.Settings.Interface, s.Settings.Interval, cfg.Listen)
	log.Printf("warning: the web interface has no authentication; anyone who can reach %s can change settings", cfg.Listen)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("error: %v", err)
	}
}
