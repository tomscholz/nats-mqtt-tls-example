package main

import (
	"fmt"
	"log"
	"os"
	"os/signal"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/micro"
	"github.com/nats-io/nkeys"
)

// AuthService represents the main authentication service
type AuthService struct {
	config      *Config
	conn        *nats.Conn
	service     micro.Service
	authHandler *AuthHandler
}

// NewAuthService creates a new AuthService instance
func NewAuthService(config *Config) *AuthService {
	return &AuthService{
		config: config,
	}
}

// Start initializes and starts the authentication service
func (s *AuthService) Start() error {
	if err := s.config.Validate(); err != nil {
		return fmt.Errorf("invalid configuration: %w", err)
	}

	if err := s.initializeKeys(); err != nil {
		return fmt.Errorf("failed to initialize keys: %w", err)
	}

	if err := s.connectToNATS(); err != nil {
		return fmt.Errorf("failed to connect to NATS: %w", err)
	}

	if err := s.setupService(); err != nil {
		return fmt.Errorf("failed to setup service: %w", err)
	}

	log.Printf("Auth callout service started successfully")
	return s.waitForShutdown()
}

// initializeKeys parses and validates the cryptographic keys
func (s *AuthService) initializeKeys() error {
	// Parse issuer key pair
	issuerKeyPair, err := nkeys.FromSeed([]byte(s.config.IssuerSeed))
	if err != nil {
		return fmt.Errorf("invalid issuer seed: %w", err)
	}

	// Parse curve key pair if present
	var curveKeyPair nkeys.KeyPair
	if s.config.XKeySeed != "" {
		curveKeyPair, err = nkeys.FromSeed([]byte(s.config.XKeySeed))
		if err != nil {
			return fmt.Errorf("invalid xkey seed: %w", err)
		}
	}

	s.authHandler = NewAuthHandler(issuerKeyPair, curveKeyPair)
	return nil
}

// connectToNATS establishes connection to the NATS server
func (s *AuthService) connectToNATS() error {
	opts := []nats.Option{
		nats.UserInfo(s.config.NATSUser, s.config.NATSPass),
		nats.Name("auth-callout-service"),
		nats.MaxReconnects(-1),              // infinite reconnects
		nats.ReconnectWait(2 * time.Second), // wait 2s between attempts
		nats.DisconnectErrHandler(s.handleDisconnect),
		nats.ReconnectHandler(s.handleReconnect),
		nats.ClosedHandler(s.handleClosed),
	}

	conn, err := nats.Connect(s.config.NATSUrl, opts...)
	if err != nil {
		return fmt.Errorf("failed to connect to NATS at %s: %w", s.config.NATSUrl, err)
	}

	s.conn = conn
	log.Printf("Connected to NATS at %s", s.config.NATSUrl)
	return nil
}

// setupService creates and configures the micro service
func (s *AuthService) setupService() error {
	service, err := micro.AddService(s.conn, micro.Config{
		Name:        "auth-callout",
		Version:     "1.0.0",
		Description: "NATS Auth Callout Service with mTLS per-device subject policy",
	})
	if err != nil {
		return fmt.Errorf("failed to create micro service: %w", err)
	}

	// Create the service endpoint
	group := service.
		AddGroup("$SYS").
		AddGroup("REQ").
		AddGroup("USER")

	err = group.AddEndpoint("AUTH", micro.HandlerFunc(s.authHandler.Handle))
	if err != nil {
		return fmt.Errorf("failed to add auth endpoint: %w", err)
	}

	s.service = service
	log.Printf("Service endpoints configured successfully")
	return nil
}

// waitForShutdown blocks until the service receives a shutdown signal
func (s *AuthService) waitForShutdown() error {
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt)

	log.Printf("Service is running. Press Ctrl+C to shutdown...")
	<-sigCh

	log.Printf("Shutdown signal received, cleaning up...")
	return s.shutdown()
}

// shutdown gracefully shuts down the service
func (s *AuthService) shutdown() error {
	if s.service != nil {
		if err := s.service.Stop(); err != nil {
			log.Printf("Error stopping micro service: %v", err)
		}
	}

	if s.conn != nil {
		err := s.conn.Drain()
		if err != nil {
			log.Printf("Error closing connection: %v", err)
			return err
		}
	}

	log.Printf("Service shutdown completed")
	return nil
}

// NATS connection event handlers

func (s *AuthService) handleDisconnect(nc *nats.Conn, err error) {
	log.Printf("Disconnected from NATS: %v", err)
}

func (s *AuthService) handleReconnect(nc *nats.Conn) {
	log.Printf("Reconnected to NATS: %s", nc.ConnectedUrl())
}

func (s *AuthService) handleClosed(nc *nats.Conn) {
	log.Printf("Connection to NATS closed")
}
