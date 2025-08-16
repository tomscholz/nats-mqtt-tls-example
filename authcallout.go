package main

import (
	"crypto/x509"
	"encoding/pem"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/micro"
	"github.com/nats-io/nkeys"
)

func main() {
	cfg := parseFlags()

	if err := run(cfg); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func certPEMToCN(pemStr string) (string, error) {
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return "", nil
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", err
	}
	return cert.Subject.CommonName, nil
}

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

func run(cfg *Config) error {

	// Parse the issuer account signing key.
	issuerKeyPair, err := nkeys.FromSeed([]byte(cfg.IssuerSeed))
	if err != nil {
		return fmt.Errorf("error parsing issuer seed: %s", err)
	}

	// Parse the xkey seed if present.
	var curveKeyPair nkeys.KeyPair
	if len(cfg.XKeySeed) > 0 {
		curveKeyPair, err = nkeys.FromSeed([]byte(cfg.XKeySeed))
		if err != nil {
			return fmt.Errorf("error parsing xkey seed: %s", err)
		}
	}

	// Open the NATS connection passing the auth account creds file.
	opts := []nats.Option{
		nats.UserInfo(cfg.NATSUser, cfg.NATSPass),
		nats.MaxReconnects(-1),              // infinite reconnects
		nats.ReconnectWait(2 * time.Second), // wait 2s between attempts
		nats.DisconnectErrHandler(func(nc *nats.Conn, err error) {
			log.Printf("disconnected from NATS: %v", err)
		}),
		nats.ReconnectHandler(func(nc *nats.Conn) {
			log.Printf("reconnected to NATS: %v", nc.ConnectedUrl())
		}),
		nats.ClosedHandler(func(nc *nats.Conn) {
			log.Printf("connection to NATS closed")
		}),
	}

	nc, err := nats.Connect(cfg.NATSUrl, opts...)

	if err != nil {
		return err
	}
	defer nc.Drain()

	// Helper function to construct an authorization response.
	respondMsg := func(req micro.Request, userNkey, serverId, userJwt, errMsg string) {
		rc := jwt.NewAuthorizationResponseClaims(userNkey)
		rc.Audience = serverId
		rc.Error = errMsg
		rc.Jwt = userJwt

		token, err := rc.Encode(issuerKeyPair)
		if err != nil {
			log.Printf("error encoding response JWT: %s", err)
			req.Respond(nil)
			return
		}

		data := []byte(token)

		// Check if encryption is required.
		xkey := req.Headers().Get("Nats-Server-Xkey")
		if len(xkey) > 0 {
			data, err = curveKeyPair.Seal(data, xkey)
			if err != nil {
				log.Printf("error encrypting response JWT: %s", err)
				req.Respond(nil)
				return
			}
		}

		req.Respond(data)
	}

	// Define the message handler for the authorization request.
	msgHandler := func(req micro.Request) {
		var token []byte

		// Check for Xkey header and decrypt
		xkey := req.Headers().Get("Nats-Server-Xkey")
		if len(xkey) > 0 {
			if curveKeyPair == nil {
				respondMsg(req, "", "", "", "xkey not supported")
				return
			}

			// Decrypt the message.
			token, err = curveKeyPair.Open(req.Data(), xkey)
			if err != nil {
				respondMsg(req, "", "", "", "error decrypting message")
				return
			}
		} else {
			token = req.Data()
		}

		// Decode the authorization request claims.
		rc, err := jwt.DecodeAuthorizationRequestClaims(string(token))
		if err != nil {
			respondMsg(req, "", "", "", err.Error())
			return
		}

		// Used for creating the auth response.
		userNkey := rc.UserNkey
		serverId := rc.Server.ID

		// Try to extract CommonName from the first client cert if present
		var cn string
		if certs := rc.TLS.Certs; len(certs) > 0 {
			cn, _ = certPEMToCN(certs[0])
		} else if certs := rc.TLS.VerifiedChains; len(certs) > 0 {
			cn, _ = certPEMToCN(certs[0][0])
		}

		// Fallback: if no CN, you could examine client_info or deny
		if cn == "" {
			// For safety, deny by returning an error claim
			respondMsg(req, userNkey, serverId, "", "no client CN")
			return
		}

		// Check that mqtt_client id equals CN
		if cn != rc.ClientInformation.MQTT {
			respondMsg(req, userNkey, serverId, "", "client CN mismatch")
		}

		// Prepare a user JWT.
		uc := jwt.NewUserClaims(rc.UserNkey)
		uc.Name = rc.ClientInformation.MQTT

		// Audience contains the account in non-operator mode.
		uc.Audience = "APP"

		// Set permissions: pub.allow and sub.allow based on CN
		uc.Permissions.Pub.Allow = []string{"devices." + cn + ".*"}
		uc.Permissions.Sub.Allow = []string{"cmd." + cn + ".*"}

		// Validate the claims.
		vr := jwt.CreateValidationResults()
		uc.Validate(vr)
		if len(vr.Errors()) > 0 {
			respondMsg(req, userNkey, serverId, "", "error validating claims")
			return
		}

		// Sign it with the issuer key since this is non-operator mode.
		ejwt, err := uc.Encode(issuerKeyPair)
		if err != nil {
			respondMsg(req, userNkey, serverId, "", "error signing user JWT")
			return
		}

		respondMsg(req, userNkey, serverId, ejwt, "")
	}

	// Create a service for auth callout with an endpoint binding to
	// the required subject. This allows for running multiple instances
	// to distribute the load, observe stats, and provide high availability.
	srv, err := micro.AddService(nc, micro.Config{
		Name:        "auth-callout",
		Version:     "0.0.1",
		Description: "Auth callout service.",
	})
	if err != nil {
		return err
	}

	g := srv.
		AddGroup("$SYS").
		AddGroup("REQ").
		AddGroup("USER")

	err = g.AddEndpoint("AUTH", micro.HandlerFunc(msgHandler))
	if err != nil {
		return err
	}

	// Block and wait for interrupt.
	sigch := make(chan os.Signal, 1)
	signal.Notify(sigch, os.Interrupt)
	<-sigch

	return nil
}
