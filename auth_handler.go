package main

import (
	"fmt"
	"log"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nats.go/micro"
	"github.com/nats-io/nkeys"
)

// AuthHandler handles authentication requests
type AuthHandler struct {
	issuerKeyPair nkeys.KeyPair
	curveKeyPair  nkeys.KeyPair
	certParser    *CertificateParser
}

// NewAuthHandler creates a new AuthHandler
func NewAuthHandler(issuerKeyPair, curveKeyPair nkeys.KeyPair) *AuthHandler {
	return &AuthHandler{
		issuerKeyPair: issuerKeyPair,
		curveKeyPair:  curveKeyPair,
		certParser:    NewCertificateParser(),
	}
}

// Handle processes an authentication request
func (h *AuthHandler) Handle(req micro.Request) {
	token, err := h.decryptRequest(req)
	if err != nil {
		log.Printf("Failed to decrypt request: %v", err)
		h.respondWithError(req, "", "", err.Error())
		return
	}

	claims, err := jwt.DecodeAuthorizationRequestClaims(string(token))
	if err != nil {
		log.Printf("Failed to decode authorization request: %v", err)
		h.respondWithError(req, "", "", err.Error())
		return
	}

	userNkey := claims.UserNkey
	serverID := claims.Server.ID

	// Extract Common Name from client certificate
	cn, err := h.extractClientCN(claims)
	if err != nil {
		log.Printf("Failed to extract client CN: %v", err)
		h.respondWithError(req, userNkey, serverID, "no client CN")
		return
	}

	// Validate MQTT client ID matches CN
	if err := h.validateMQTTClientID(claims, cn); err != nil {
		log.Printf("MQTT client validation failed: %v", err)
		h.respondWithError(req, userNkey, serverID, "client CN mismatch")
		return
	}

	// Generate user JWT with device-specific permissions
	userJWT, err := h.generateUserJWT(userNkey, cn)
	if err != nil {
		log.Printf("Failed to generate user JWT: %v", err)
		h.respondWithError(req, userNkey, serverID, "error signing user JWT")
		return
	}

	h.respondWithSuccess(req, userNkey, serverID, userJWT)
}

// decryptRequest decrypts the request data if encryption is enabled
func (h *AuthHandler) decryptRequest(req micro.Request) ([]byte, error) {
	xkey := req.Headers().Get("Nats-Server-Xkey")
	if xkey == "" {
		return req.Data(), nil
	}

	if h.curveKeyPair == nil {
		return nil, fmt.Errorf("xkey encryption not supported")
	}

	return h.curveKeyPair.Open(req.Data(), xkey)
}

// extractClientCN extracts the Common Name from the client certificate
func (h *AuthHandler) extractClientCN(claims *jwt.AuthorizationRequestClaims) (string, error) {
	// Try to extract CN from the first client cert
	if certs := claims.TLS.Certs; len(certs) > 0 {
		return h.certParser.ExtractCommonName(certs[0])
	}

	// Fallback: try verified chains
	if chains := claims.TLS.VerifiedChains; len(chains) > 0 && len(chains[0]) > 0 {
		return h.certParser.ExtractCommonName(chains[0][0])
	}

	return "", fmt.Errorf("no client certificate found")
}

// validateMQTTClientID validates that the MQTT client ID matches the certificate CN
func (h *AuthHandler) validateMQTTClientID(claims *jwt.AuthorizationRequestClaims, cn string) error {
	if cn != claims.ClientInformation.MQTT {
		return fmt.Errorf("MQTT client ID '%s' does not match certificate CN '%s'",
			claims.ClientInformation.MQTT, cn)
	}
	return nil
}

// generateUserJWT creates a user JWT with device-specific permissions
func (h *AuthHandler) generateUserJWT(userNkey, deviceCN string) (string, error) {
	userClaims := jwt.NewUserClaims(userNkey)
	userClaims.Name = deviceCN
	userClaims.Audience = "APP" // Non-operator mode

	// Set device-specific permissions
	userClaims.Permissions.Pub.Allow = []string{fmt.Sprintf("devices.%s.*", deviceCN)}
	userClaims.Permissions.Sub.Allow = []string{fmt.Sprintf("cmd.%s.*", deviceCN)}

	// Validate the claims
	if err := h.validateUserClaims(userClaims); err != nil {
		return "", fmt.Errorf("invalid user claims: %w", err)
	}

	return userClaims.Encode(h.issuerKeyPair)
}

// validateUserClaims validates user claims
func (h *AuthHandler) validateUserClaims(claims *jwt.UserClaims) error {
	vr := jwt.CreateValidationResults()
	claims.Validate(vr)

	if len(vr.Errors()) > 0 {
		return fmt.Errorf("validation failed: %v", vr.Errors())
	}

	return nil
}

// respondWithError sends an error response
func (h *AuthHandler) respondWithError(req micro.Request, userNkey, serverID, errMsg string) {
	h.sendResponse(req, userNkey, serverID, "", errMsg)
}

// respondWithSuccess sends a successful response
func (h *AuthHandler) respondWithSuccess(req micro.Request, userNkey, serverID, userJWT string) {
	h.sendResponse(req, userNkey, serverID, userJWT, "")
}

// sendResponse sends an authorization response
func (h *AuthHandler) sendResponse(req micro.Request, userNkey, serverID, userJWT, errMsg string) {
	// Create response claims
	responseClaims := jwt.NewAuthorizationResponseClaims(userNkey)
	responseClaims.Audience = serverID
	responseClaims.Error = errMsg
	responseClaims.Jwt = userJWT

	// Encode the response
	token, err := responseClaims.Encode(h.issuerKeyPair)
	if err != nil {
		log.Printf("Failed to encode response JWT: %v", err)
		req.Respond(nil)
		return
	}

	data := []byte(token)

	// Encrypt if required
	if xkey := req.Headers().Get("Nats-Server-Xkey"); xkey != "" && h.curveKeyPair != nil {
		encryptedData, err := h.curveKeyPair.Seal(data, xkey)
		if err != nil {
			log.Printf("Failed to encrypt response: %v", err)
			req.Respond(nil)
			return
		}
		data = encryptedData
	}

	req.Respond(data)
}
