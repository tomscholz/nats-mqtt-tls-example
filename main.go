package main

import (
	"flag"
	"fmt"
	"github.com/nats-io/nats.go"
	"os"
)

func parseFlags() *Config {
	cfg := &Config{}
	flag.StringVar(&cfg.NATSUrl, "nats.url", nats.DefaultURL, "NATS server URL")
	flag.StringVar(&cfg.NATSUser, "nats.user", "", "NATS user")
	flag.StringVar(&cfg.NATSPass, "nats.pass", "", "NATS password")
	flag.StringVar(&cfg.IssuerSeed, "issuer.seed", "", "Issuer seed")
	flag.StringVar(&cfg.XKeySeed, "xkey.seed", "", "Xkey seed")
	flag.Parse()
	return cfg
}

func main() {
	cfg := parseFlags()

	service := NewAuthService(cfg)
	if err := service.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "Failed to start auth service: %v\n", err)
		os.Exit(1)
	}
}
