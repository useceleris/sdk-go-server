package live

import (
	"errors"
	"os"
	"testing"
	"time"

	celeris "github.com/useceleris/sdk-go-client/v2"
	celerisserver "github.com/useceleris/sdk-go-server/v2"
)

func httpPublisher(t *testing.T, appID string) *celerisserver.Publisher {
	t.Helper()

	publisher, err := celerisserver.NewPublisher(celerisserver.PublisherOptions{
		AppID:         appID,
		ClientID:      os.Getenv("CELERIS_CLIENT_ID"),
		SigningSecret: os.Getenv("CELERIS_SIGNING_SECRET"),
		BaseURL:       httpBaseURL(),
	})

	if err != nil {
		t.Fatal(err)
	}

	return publisher
} // end function httpPublisher

func TestDeliversAnHTTPPublishToASubscribedClient(t *testing.T) {
	reference := uniqueChannelReference("http")
	chat := segment(t, connectedChannel(t, reference, fixedClaims(allPermissionClaims(reference))), "chat")
	subscribe(t, chat)
	// A subscription has no readiness signal, so give the join time.
	time.Sleep(1500 * time.Millisecond)

	// The listener is in place before the publish, which can be delivered
	// before its answer arrives.
	deliveries := make(chan delivery, 4)
	remove := chat.OnMessage(func(payload []byte, metadata celeris.MessageMetadata) { deliveries <- delivery{payload, metadata} })

	defer remove()

	messageID := reference + "_http"
	result, err := httpPublisher(t, os.Getenv("CELERIS_APP_ID")).HTTPPublish(t.Context(), celerisserver.HTTPPublishRequest{
		Channel:   reference,
		Segment:   "chat",
		Payload:   []byte("hello over HTTP-서버"),
		MessageID: messageID,
		Reference: "http-publisher",
	})

	if err != nil {
		t.Fatal(err)
	}

	if result.MessageID != messageID {
		t.Fatalf("result %+v", result)
	}

	select {
	case message := <-deliveries:
		if message.metadata.MessageID != messageID || message.metadata.TokenReference != "http-publisher" || string(message.payload) != "hello over HTTP-서버" {
			t.Fatalf("delivery %+v", message)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("timed out waiting for the HTTP publish")
	}
} // end function TestDeliversAnHTTPPublishToASubscribedClient

func TestRefusesAnHTTPPublishForAnotherAppsID(t *testing.T) {
	_, err := httpPublisher(t, "app_00000000000000000000000000000000").HTTPPublish(t.Context(), celerisserver.HTTPPublishRequest{
		Channel: uniqueChannelReference("http-app"),
		Segment: "chat",
		Payload: []byte("refused"),
	})

	var refusal *celerisserver.HTTPPublishError
	ok := errors.As(err, &refusal)

	if !ok || refusal.Status != 403 || refusal.ServerMessage != "API key is not for this app id" {
		t.Fatalf("got %v", err)
	}
} // end function TestRefusesAnHTTPPublishForAnotherAppsID
