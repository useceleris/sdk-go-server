package celerisserver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// PublisherOptions configures a [Publisher]. They hold the signing secret, so
// fmt verbs and [slog] show them as redacted, as [SignerOptions] do.
type PublisherOptions struct {
	// AppID is the public id of the app, as shown in the dashboard. It has
	// only ASCII letters, digits or underscores.
	AppID string

	// ClientID is your application's client id: nonempty, with no colon, CR
	// or LF.
	ClientID string

	// SigningSecret is your application's signing secret. Keep it on trusted
	// servers only.
	SigningSecret string

	// Clock returns the time each request is signed at. Nil means time.Now.
	Clock func() time.Time

	// BaseURL defaults to https://realtime.useceleris.com. Set it only for a
	// local or self-hosted stack: an absolute http or https URL with no user
	// name, password, query or fragment. A path prefix is kept.
	BaseURL string
} // end struct PublisherOptions

const redactedPublisherOptions = "celerisserver.PublisherOptions{redacted}"

func (PublisherOptions) String() string {
	return redactedPublisherOptions
} // end method String

// Format redacts the options for every fmt verb.
func (PublisherOptions) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, redactedPublisherOptions)
} // end method Format

// LogValue redacts the options in [slog] output.
func (PublisherOptions) LogValue() slog.Value {
	return slog.StringValue("redacted")
} // end method LogValue

// HTTPPublishRequest is one message for one segment. MessageID and Reference
// are optional: an empty value sends no header, and the server makes one.
type HTTPPublishRequest struct {
	// Channel is the channel reference: 1 to 128 ASCII letters, digits,
	// hyphens or underscores.
	Channel string

	// Segment is the segment id: nonempty, with no CR or LF.
	Segment string

	// Payload is the body, sent unchanged. It has at least one byte.
	Payload []byte

	// MessageID has 1 to 128 visible ASCII characters. The server delivers
	// a message id only once in 120 seconds, so a retry with the same id is
	// safe in that window.
	MessageID string

	// Reference has 1 to 128 visible ASCII characters. Subscribers receive
	// it as the sender's token reference.
	Reference string
} // end struct HTTPPublishRequest

// HTTPPublishResult is the server's answer to an accepted publish.
type HTTPPublishResult struct {
	MessageID string

	// Timestamp is the time the server took the message, in RFC 3339.
	Timestamp string
} // end struct HTTPPublishResult

// HTTPPublishError is a publish that the server refused. Its text is fixed
// and holds nothing that the server sent.
type HTTPPublishError struct {
	Status int

	// ServerMessage is the server's message, or empty when it sent none.
	ServerMessage string

	// RetryAfterSeconds is the wait that the server asked for, or 0 when it
	// gave none.
	RetryAfterSeconds int
} // end struct HTTPPublishError

func (*HTTPPublishError) Error() string {
	return "The server refused the HTTP publish."
} // end method Error

// Publisher sends messages over HTTP from a trusted server, without a
// WebSocket. It keeps the signing secret only inside a [Signer], so printing
// it never shows the secret. It is safe for concurrent use.
type Publisher struct {
	signer  *Signer
	appID   string
	baseURL string
} // end struct Publisher

// publishHTTPClient has the package's own transport, so changes an
// application makes to http.DefaultTransport, such as skipping certificate
// verification, cannot weaken a publish (SEC-02).
var publishHTTPClient = &http.Client{
	Transport: &http.Transport{Proxy: http.ProxyFromEnvironment},

	// The signed headers go only to the base URL's host.
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// NewPublisher validates options and returns a publisher. It fails with
// [celeris.ErrConfiguration], naming each field and rule but never the value.
func NewPublisher(options PublisherOptions) (*Publisher, error) {
	if err := validatePublisherOptions(options); err != nil {
		return nil, err
	}

	signer, err := NewSigner(SignerOptions{ClientID: options.ClientID, SigningSecret: options.SigningSecret, Clock: options.Clock})

	if err != nil {
		return nil, err
	}

	baseURL := options.BaseURL

	if baseURL == "" {
		baseURL = defaultBaseURL
	}

	return &Publisher{signer: signer, appID: options.AppID, baseURL: strings.TrimRight(baseURL, "/")}, nil
} // end function NewPublisher

// HTTPPublish sends one message to one segment, signed with a fresh timestamp
// (D-001). It fails with [celeris.ErrConfiguration] for an invalid request,
// before any network work; with an [*HTTPPublishError] for any answer but
// success; and with the error of [net/http] for a request that does not
// complete. It never retries. It does not follow a redirect: a 3xx answer is
// a refusal. The context cancels the request.
func (publisher *Publisher) HTTPPublish(ctx context.Context, request HTTPPublishRequest) (HTTPPublishResult, error) {
	httpRequest, err := publisher.newHTTPRequest(ctx, request)

	if err != nil {
		return HTTPPublishResult{}, err
	}

	response, err := publishHTTPClient.Do(httpRequest)

	if err != nil {
		return HTTPPublishResult{}, err
	}

	defer func() { _ = response.Body.Close() }()

	body, err := io.ReadAll(response.Body)

	if response.StatusCode < 200 || response.StatusCode > 299 {
		return HTTPPublishResult{}, readRefusal(response, body)
	}

	if err != nil {
		return HTTPPublishResult{}, err
	}

	var answer struct {
		MessageID string `json:"message_id"`
		Timestamp string `json:"timestamp"`
	}

	if err := json.Unmarshal(body, &answer); err != nil {
		return HTTPPublishResult{}, err
	}

	return HTTPPublishResult{MessageID: answer.MessageID, Timestamp: answer.Timestamp}, nil
} // end method HTTPPublish

func (publisher *Publisher) newHTTPRequest(ctx context.Context, request HTTPPublishRequest) (*http.Request, error) {
	if err := validateHTTPPublishRequest(request); err != nil {
		return nil, err
	}

	timestamp, err := clockTimestamp(publisher.signer.clock)

	if err != nil {
		return nil, err
	}

	bodyHash := sha256.Sum256(request.Payload)
	bodySha256 := hex.EncodeToString(bodyHash[:])
	timestampText := strconv.FormatInt(timestamp, 10)

	// No value can hold a line feed, so the signed text has one reading.
	signedText := strings.Join([]string{timestampText, request.Channel, request.Segment, request.MessageID, request.Reference, bodySha256}, "\n")

	requestURL := publisher.baseURL + "/channel/" + publisher.appID + "." + request.Channel + "/segments/" + url.PathEscape(request.Segment) + "/server-messages"

	// The body is copied, so a caller may reuse its slice once the call
	// returns.
	httpRequest, err := http.NewRequestWithContext(ctx, http.MethodPost, requestURL, bytes.NewReader(bytes.Clone(request.Payload)))

	if err != nil {
		return nil, err
	}

	httpRequest.Header.Set("X-Celeris-Client-Id", publisher.signer.clientID)
	httpRequest.Header.Set("X-Celeris-Timestamp", timestampText)
	httpRequest.Header.Set("X-Celeris-Body-Sha256", bodySha256)
	httpRequest.Header.Set("X-Celeris-Signature", hex.EncodeToString(publisher.signer.digest([]byte(signedText))))

	if request.MessageID != "" {
		httpRequest.Header.Set("X-Celeris-Message-Id", request.MessageID)
	}

	if request.Reference != "" {
		httpRequest.Header.Set("X-Celeris-Reference", request.Reference)
	}

	return httpRequest, nil
} // end method newHTTPRequest

// readRefusal reads the server's refusal: JSON that has a message, and for a
// refused message rate also retry_after_seconds and a Retry-After header.
func readRefusal(response *http.Response, body []byte) *HTTPPublishError {
	refusal := &HTTPPublishError{Status: response.StatusCode}

	var fields map[string]any

	_ = json.Unmarshal(body, &fields)

	if message, ok := fields["message"].(string); ok {
		refusal.ServerMessage = message
	}

	retryAfterSeconds, isNumber := fields["retry_after_seconds"].(float64)

	// ParseUint takes only digits, so a date in Retry-After gives no wait.
	retryAfterHeader := response.Header.Get("Retry-After")

	if isNumber && retryAfterSeconds == math.Trunc(retryAfterSeconds) && math.Abs(retryAfterSeconds) <= maximumSafeInteger {
		refusal.RetryAfterSeconds = int(retryAfterSeconds)
	} else if seconds, err := strconv.ParseUint(retryAfterHeader, 10, strconv.IntSize-1); err == nil {
		refusal.RetryAfterSeconds = int(seconds)
	}

	return refusal
} // end function readRefusal
