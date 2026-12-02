// Package celerisserver mints Celeris credentials on a trusted server, and
// publishes messages over HTTP from it.
//
// A [Signer] holds your application's signing secret and signs [Claims] your
// server decides for a user it has authenticated. Hand the resulting
// credentials to clients from your own credential endpoint, or let a server
// that consumes realtime itself sign per attempt with
// [NewCredentialProvider].
//
// A [Publisher] sends a message to a segment over HTTP, without a WebSocket,
// with a request that it signs for each call.
//
// Never ship the signing secret, or this package, to a client.
package celerisserver
