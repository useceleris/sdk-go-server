package celerisserver_test

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"time"

	celeris "github.com/useceleris/sdk-go-client"
	celerisserver "github.com/useceleris/sdk-go-server"
)

func Example() {
	// From trusted configuration, never from code.
	signer, err := celerisserver.NewSigner(celerisserver.SignerOptions{
		ClientID:      os.Getenv("CELERIS_CLIENT_ID"),
		SigningSecret: os.Getenv("CELERIS_SIGNING_SECRET"),
	})

	if err != nil {
		log.Fatal(err)
	}

	// Claims your server decided for a user it authenticated.
	credentials, err := signer.Sign(celerisserver.Claims{
		Channels: celerisserver.RestrictedChannels("room-42"),
		Permissions: celerisserver.RestrictedSegments(
			celerisserver.SegmentClaim{SegmentID: "chat", Read: true, Write: true},
		),
		Reference: "user-8317",
		Replay:    celerisserver.ReplayLookback(30 * time.Second),
	})

	if err != nil {
		log.Fatal(err)
	}

	// Return them from your credential endpoint as JSON:
	// {"payload": "...", "signature": "..."}.
	_ = credentials
} // end function Example

// A backend that consumes realtime itself signs fresh claims for every
// connection attempt.
func ExampleNewCredentialProvider() {
	var signer *celerisserver.Signer // from celerisserver.NewSigner

	provider, err := celerisserver.NewCredentialProvider(signer, func(_ context.Context, request celeris.CredentialRequest) (celerisserver.Claims, error) {
		claims := celerisserver.Claims{
			Channels:    celerisserver.RestrictedChannels(request.ChannelReference),
			Permissions: celerisserver.AllSegments(true, true),
		}

		// On reconnect, catch up on what the outage missed.
		if request.Reconnect {
			claims.Replay = celerisserver.ReplayLookback(request.ReplayLookback)
		}

		return claims, nil
	})

	if err != nil {
		log.Fatal(err)
	}

	client, err := celeris.NewClient(celeris.ClientOptions{AppID: os.Getenv("CELERIS_APP_ID"), CredentialProvider: provider})

	if err != nil {
		log.Fatal(err)
	}

	_ = client
} // end function ExampleNewCredentialProvider

// Invalid claims name each field and rule, never the value.
func ExampleSigner_Sign() {
	signer, err := celerisserver.NewSigner(celerisserver.SignerOptions{ClientID: "client", SigningSecret: "secret"})

	if err != nil {
		log.Fatal(err)
	}

	_, err = signer.Sign(celerisserver.Claims{
		Channels:    celerisserver.RestrictedChannels("room-42", "room-42"),
		Permissions: celerisserver.AllSegments(true, false),
		Reference:   "user:8317",
	})

	fmt.Println(err)
	// Output: Invalid claims. Channels.References: Must not repeat a channel reference. Reference: Must not contain a colon, CR or LF.
} // end function ExampleSigner_Sign

// A backend sends a message to a segment over HTTP, without a WebSocket.
func ExamplePublisher_HTTPPublish() {
	// From trusted configuration, never from code.
	publisher, err := celerisserver.NewPublisher(celerisserver.PublisherOptions{
		AppID:         os.Getenv("CELERIS_APP_ID"),
		ClientID:      os.Getenv("CELERIS_CLIENT_ID"),
		SigningSecret: os.Getenv("CELERIS_SIGNING_SECRET"),
	})

	if err != nil {
		log.Fatal(err)
	}

	result, err := publisher.HTTPPublish(context.Background(), celerisserver.HTTPPublishRequest{
		Channel:   "room-42",
		Segment:   "chat",
		Payload:   []byte("Order 17 shipped"),
		MessageID: "order-17-shipped",
		Reference: "billing-service",
	})

	if refusal, ok := errors.AsType[*celerisserver.HTTPPublishError](err); ok {
		log.Fatalf("refused with %d: %s (retry after %d s)", refusal.Status, refusal.ServerMessage, refusal.RetryAfterSeconds)
	}

	if err != nil {
		log.Fatal(err)
	}

	log.Println("sent", result.MessageID)
} // end function ExamplePublisher_HTTPPublish

// Invalid options name each field and rule, never the value.
func ExampleNewPublisher() {
	_, err := celerisserver.NewPublisher(celerisserver.PublisherOptions{
		AppID:         "app-42",
		ClientID:      "client",
		SigningSecret: "secret",
		BaseURL:       "https://realtime.example.com/?region=eu",
	})

	fmt.Println(err)
	// Output: Invalid publisher options. AppID: Must contain only ASCII letters, digits or underscores (_). BaseURL: Must not contain a username, a password, a query string or a fragment.
} // end function ExampleNewPublisher
