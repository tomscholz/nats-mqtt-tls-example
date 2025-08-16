package main

import (
	"fmt"
)

// Config holds all configuration parameters for the auth service
type Config struct {
	NATSUrl    string
	NATSUser   string
	NATSPass   string
	IssuerSeed string
	XKeySeed   string
}

// Validate checks if the configuration is valid
func (c *Config) Validate() error {
	if c.IssuerSeed == "" {
		return fmt.Errorf("issuer seed is required")
	}
	if c.NATSUser == "" {
		return fmt.Errorf("NATS user is required")
	}
	if c.NATSPass == "" {
		return fmt.Errorf("NATS password is required")
	}
	return nil
}
