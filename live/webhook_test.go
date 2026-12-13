package live

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"testing"
	"time"

	celerisserver "github.com/useceleris/sdk-go-server/v2"
)

type receivedWebhook struct {
	body      []byte
	signature string
} // end struct receivedWebhook

// webhookReceiver listens on all interfaces, because the stack runs in Docker
// and reaches the host by its bridge address.
type webhookReceiver struct {
	mutex      sync.Mutex
	deliveries []receivedWebhook
} // end struct webhookReceiver

func (receiver *webhookReceiver) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	body, err := io.ReadAll(request.Body)

	if err == nil && request.Method == http.MethodPost {
		receiver.mutex.Lock()
		receiver.deliveries = append(receiver.deliveries, receivedWebhook{body, request.Header.Get("Celeris-Signature")})
		receiver.mutex.Unlock()
	}

	writer.WriteHeader(http.StatusOK)
} // end method ServeHTTP

func (receiver *webhookReceiver) snapshot() []receivedWebhook {
	receiver.mutex.Lock()
	defer receiver.mutex.Unlock()

	return append([]receivedWebhook(nil), receiver.deliveries...)
} // end method snapshot

type webhookEvent struct {
	Type string `json:"type"`
	Data struct {
		EventID       string `json:"event_id"`
		Channel       string `json:"channel"`
		Segment       string `json:"segment"`
		TokenRef      string `json:"token_reference"`
		PayloadBase64 string `json:"payload_base64"`
	} `json:"data"`
} // end struct webhookEvent

// findMessageEvent returns the delivery that holds the message event of the
// message id, and that event.
func findMessageEvent(deliveries []receivedWebhook, messageID string) (receivedWebhook, webhookEvent, bool) {
	for _, received := range deliveries {
		var parsed struct {
			Events []webhookEvent `json:"events"`
		}

		if json.Unmarshal(received.body, &parsed) != nil {
			continue
		}

		for _, event := range parsed.Events {
			if event.Type == "message" && event.Data.EventID == messageID {
				return received, event, true
			}
		}
	}

	return receivedWebhook{}, webhookEvent{}, false
} // end function findMessageEvent

func TestDeliversAWebhookForAnHTTPPublishThatVerifies(t *testing.T) {
	listener, err := net.Listen("tcp", "0.0.0.0:"+os.Getenv("CELERIS_WEBHOOK_PORT"))

	if err != nil {
		t.Fatal(err)
	}

	receiver := &webhookReceiver{}
	server := &http.Server{Handler: receiver, ReadHeaderTimeout: 5 * time.Second}

	go func() { _ = server.Serve(listener) }()

	defer func() {
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		if err := server.Shutdown(shutdown); err != nil {
			_ = server.Close()
		}
	}()

	reference := uniqueChannelReference("webhook")
	messageID := reference + "_webhook"
	payload := []byte("héllo wörld ✓")
	result, err := httpPublisher(t, os.Getenv("CELERIS_APP_ID")).HTTPPublish(t.Context(), celerisserver.HTTPPublishRequest{
		Channel:   reference,
		Segment:   "chat",
		Payload:   payload,
		MessageID: messageID,
		Reference: "sdk-live-webhook",
	})

	if err != nil {
		t.Fatal(err)
	}

	if result.MessageID != messageID {
		t.Fatalf("result %+v", result)
	}

	var received receivedWebhook
	var event webhookEvent
	var found bool

	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		if received, event, found = findMessageEvent(receiver.snapshot(), messageID); found {
			break
		}
	}

	if !found {
		t.Fatalf("no webhook delivery for the message after 15 s; %d deliveries received", len(receiver.snapshot()))
	}

	verification := celerisserver.WebhookVerification{SignatureHeader: received.signature, Body: received.body, Secret: os.Getenv("CELERIS_WEBHOOK_SECRET")}

	if err := celerisserver.VerifyWebhook(verification); err != nil {
		t.Fatal(err)
	}

	verification.Body = bytes.Clone(received.body)
	verification.Body[0] ^= 1
	err = celerisserver.VerifyWebhook(verification)
	var refusal *celerisserver.WebhookVerificationError
	ok := errors.As(err, &refusal)

	if !ok || refusal.Reason != celerisserver.WebhookSignatureMismatch {
		t.Fatalf("a changed body gave %v", err)
	}

	decoded, err := base64.StdEncoding.DecodeString(event.Data.PayloadBase64)

	if err != nil {
		t.Fatal(err)
	}

	if event.Data.Channel != reference || event.Data.Segment != "chat" || event.Data.TokenRef != "sdk-live-webhook" || !bytes.Equal(decoded, payload) {
		t.Fatalf("event %+v", event)
	}
} // end function TestDeliversAWebhookForAnHTTPPublishThatVerifies
