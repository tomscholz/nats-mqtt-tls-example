# NATS Auth Callout Service (mTLS per-device subject policy)

This service acts as an external authorization endpoint for NATS.

It can be used to authenticate clients via mTLS but dynamically restrict what they can publish and subscribe to,
based on the Common Name (CN) inside the client certificate.

NATS itself does not support variable placeholders in static permissions.
With auth_callout, NATS performs a JWT-based authorization request and calls this service.
This service extracts the CN from the incoming request, builds a per-device policy, wraps it into a user JWT, and
returns it to NATS.