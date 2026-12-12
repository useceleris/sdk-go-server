package celerisserver

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const testAppID = "app_0123456789abcdef0123456789abcdef"

const acceptedAnswer = `{"message_id":"message-1","timestamp":"2026-11-14T12:00:00.123456789+00:00"}`

var testMessage = HTTPPublishRequest{Channel: "room-42", Segment: "chat", Payload: []byte("hello")}

func testPublisherOptions(baseURL string) PublisherOptions {
	return PublisherOptions{
		AppID:         testAppID,
		ClientID:      "synthetic-client",
		SigningSecret: "synthetic-secret",
		Clock:         func() time.Time { return time.UnixMilli(1_700_000_000_000) },
		BaseURL:       baseURL,
	}
} // end function testPublisherOptions

func testPublisher(t *testing.T, options PublisherOptions) *Publisher {
	t.Helper()

	publisher, err := NewPublisher(options)

	if err != nil {
		t.Fatal(err)
	}

	return publisher
} // end function testPublisher

type recordedRequest struct {
	method     string
	requestURI string
	header     http.Header
	body       []byte
} // end struct recordedRequest

// loopbackServer records each request on 127.0.0.1 and gives the set answer.
func loopbackServer(t *testing.T, answer http.HandlerFunc) (string, func() []recordedRequest) {
	t.Helper()

	var mutex sync.Mutex
	var requests []recordedRequest

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, _ := io.ReadAll(request.Body)

		mutex.Lock()
		requests = append(requests, recordedRequest{request.Method, request.RequestURI, request.Header.Clone(), body})
		mutex.Unlock()

		answer(writer, request)
	}))

	t.Cleanup(server.Close)

	return server.URL, func() []recordedRequest {
		mutex.Lock()
		defer mutex.Unlock()

		return slices.Clone(requests)
	}
} // end function loopbackServer

func answerWith(status int, header map[string]string, body string) http.HandlerFunc {
	return func(writer http.ResponseWriter, _ *http.Request) {
		for name, value := range header {
			writer.Header().Set(name, value)
		}

		writer.WriteHeader(status)
		_, _ = io.WriteString(writer, body)
	}
} // end function answerWith

func builtRequest(t *testing.T, publisher *Publisher, request HTTPPublishRequest) (*http.Request, []byte) {
	t.Helper()

	httpRequest, err := publisher.newHTTPRequest(t.Context(), request)

	if err != nil {
		t.Fatal(err)
	}

	body, err := io.ReadAll(httpRequest.Body)

	if err != nil {
		t.Fatal(err)
	}

	return httpRequest, body
} // end function builtRequest

// expectedSignature computes the HMAC in the test, apart from the signer.
func expectedSignature(signedText string) string {
	keyedHash := hmac.New(sha256.New, []byte("synthetic-secret"))
	keyedHash.Write([]byte(signedText))

	return hex.EncodeToString(keyedHash.Sum(nil))
} // end function expectedSignature

func sha256Hex(body []byte) string {
	hash := sha256.Sum256(body)

	return hex.EncodeToString(hash[:])
} // end function sha256Hex

func TestPublishPostsToTheProductionEndpointByDefault(t *testing.T) {
	httpRequest, _ := builtRequest(t, testPublisher(t, testPublisherOptions("")), testMessage)

	if httpRequest.Method != http.MethodPost {
		t.Fatalf("method %s", httpRequest.Method)
	}

	if got := httpRequest.URL.String(); got != "https://realtime.useceleris.com/channel/app_0123456789abcdef0123456789abcdef.room-42/segments/chat/server-messages" {
		t.Fatalf("URL %s", got)
	}
} // end function TestPublishPostsToTheProductionEndpointByDefault

func TestPublishPostsUnderTheGivenBaseURL(t *testing.T) {
	cases := map[string]string{
		"http://localhost:9001":                "http://localhost:9001/channel/app_0123456789abcdef0123456789abcdef.room-42/segments/chat/server-messages",
		"http://localhost:9001/":               "http://localhost:9001/channel/app_0123456789abcdef0123456789abcdef.room-42/segments/chat/server-messages",
		"https://realtime.example.com/celeris": "https://realtime.example.com/celeris/channel/app_0123456789abcdef0123456789abcdef.room-42/segments/chat/server-messages",
	}

	for baseURL, expected := range cases {
		httpRequest, _ := builtRequest(t, testPublisher(t, testPublisherOptions(baseURL)), testMessage)

		if got := httpRequest.URL.String(); got != expected {
			t.Errorf("base URL %s: URL %s", baseURL, got)
		}
	}
} // end function TestPublishPostsUnderTheGivenBaseURL

func TestPublishEncodesTheSegmentAsOnePathSegmentAndSignsItPlain(t *testing.T) {
	baseURL, requests := loopbackServer(t, answerWith(http.StatusAccepted, nil, acceptedAnswer))
	request := testMessage
	request.Segment = "team/a b?#%"

	if _, err := testPublisher(t, testPublisherOptions(baseURL)).HTTPPublish(t.Context(), request); err != nil {
		t.Fatal(err)
	}

	sent := requests()[0]

	if sent.requestURI != "/channel/app_0123456789abcdef0123456789abcdef.room-42/segments/team%2Fa%20b%3F%23%25/server-messages" {
		t.Fatalf("path %s", sent.requestURI)
	}

	signedText := "1700000000000\nroom-42\nteam/a b?#%\n\n\n" + sent.header.Get("X-Celeris-Body-Sha256")

	if got := sent.header.Get("X-Celeris-Signature"); got != expectedSignature(signedText) {
		t.Fatalf("signature %s", got)
	}
} // end function TestPublishEncodesTheSegmentAsOnePathSegmentAndSignsItPlain

func TestPublishSendsTheCredentialHeadersTheMessageIDAndTheReference(t *testing.T) {
	request := testMessage
	request.MessageID = "order-17"
	request.Reference = "billing:service"
	httpRequest, _ := builtRequest(t, testPublisher(t, testPublisherOptions("")), request)
	bodySha256 := sha256Hex([]byte("hello"))

	expected := http.Header{
		"X-Celeris-Client-Id":   {"synthetic-client"},
		"X-Celeris-Timestamp":   {"1700000000000"},
		"X-Celeris-Body-Sha256": {bodySha256},
		"X-Celeris-Signature":   {expectedSignature("1700000000000\nroom-42\nchat\norder-17\nbilling:service\n" + bodySha256)},
		"X-Celeris-Message-Id":  {"order-17"},
		"X-Celeris-Reference":   {"billing:service"},
	}

	if !maps.EqualFunc(httpRequest.Header, expected, slices.Equal) {
		t.Fatalf("headers %v", httpRequest.Header)
	}
} // end function TestPublishSendsTheCredentialHeadersTheMessageIDAndTheReference

func TestPublishSignsEmptyLinesAndSendsNoHeaderForAnAbsentMessageIDAndReference(t *testing.T) {
	httpRequest, _ := builtRequest(t, testPublisher(t, testPublisherOptions("")), testMessage)
	bodySha256 := sha256Hex([]byte("hello"))

	expected := http.Header{
		"X-Celeris-Client-Id":   {"synthetic-client"},
		"X-Celeris-Timestamp":   {"1700000000000"},
		"X-Celeris-Body-Sha256": {bodySha256},
		"X-Celeris-Signature":   {expectedSignature("1700000000000\nroom-42\nchat\n\n\n" + bodySha256)},
	}

	if !maps.EqualFunc(httpRequest.Header, expected, slices.Equal) {
		t.Fatalf("headers %v", httpRequest.Header)
	}
} // end function TestPublishSignsEmptyLinesAndSendsNoHeaderForAnAbsentMessageIDAndReference

func TestPublishSignatureChangesWithTheMessageIDAndTheReference(t *testing.T) {
	publisher := testPublisher(t, testPublisherOptions(""))

	for _, field := range []func(*HTTPPublishRequest, string){
		func(request *HTTPPublishRequest, value string) { request.MessageID = value },
		func(request *HTTPPublishRequest, value string) { request.Reference = value },
	} {
		signatures := map[string]bool{}

		for _, value := range []string{"", "value-a", "value-b"} {
			request := testMessage
			field(&request, value)
			httpRequest, _ := builtRequest(t, publisher, request)
			signatures[httpRequest.Header.Get("X-Celeris-Signature")] = true
		}

		if len(signatures) != 3 {
			t.Fatalf("%d different signatures for three values", len(signatures))
		}
	}
} // end function TestPublishSignatureChangesWithTheMessageIDAndTheReference

func TestPublishSendsTheRawBodyThatTheBodyHashHashes(t *testing.T) {
	baseURL, requests := loopbackServer(t, answerWith(http.StatusAccepted, nil, acceptedAnswer))
	publisher := testPublisher(t, testPublisherOptions(baseURL))
	payloads := [][]byte{[]byte("hello-서버"), {0, 255, 195, 40}}

	for _, payload := range payloads {
		request := testMessage
		request.Payload = payload

		if _, err := publisher.HTTPPublish(t.Context(), request); err != nil {
			t.Fatal(err)
		}
	}

	for index, sent := range requests() {
		if !bytes.Equal(sent.body, payloads[index]) {
			t.Errorf("body %v, want %v", sent.body, payloads[index])
		}

		if got := sent.header.Get("X-Celeris-Body-Sha256"); got != sha256Hex(sent.body) {
			t.Errorf("body hash %s", got)
		}
	}

	if !bytes.Equal(payloads[0], []byte{'h', 'e', 'l', 'l', 'o', '-', 0xec, 0x84, 0x9c, 0xeb, 0xb2, 0x84}) {
		t.Fatal("the text payload is not UTF-8")
	}
} // end function TestPublishSendsTheRawBodyThatTheBodyHashHashes

func TestPublishSignsWithAFreshTimestampFromTheClockForEachCall(t *testing.T) {
	timestamp := int64(1_699_999_999_999)
	options := testPublisherOptions("")
	options.Clock = func() time.Time {
		timestamp++

		return time.UnixMilli(timestamp)
	}

	publisher := testPublisher(t, options)
	first, _ := builtRequest(t, publisher, testMessage)
	second, _ := builtRequest(t, publisher, testMessage)

	if first.Header.Get("X-Celeris-Timestamp") != "1700000000000" || second.Header.Get("X-Celeris-Timestamp") != "1700000000001" {
		t.Fatalf("timestamps %s and %s", first.Header.Get("X-Celeris-Timestamp"), second.Header.Get("X-Celeris-Timestamp"))
	}

	if first.Header.Get("X-Celeris-Signature") == second.Header.Get("X-Celeris-Signature") {
		t.Fatal("two calls got one signature")
	}
} // end function TestPublishSignsWithAFreshTimestampFromTheClockForEachCall

func TestPublishReturnsTheMessageIDAndTheTimestampOfTheAnswer(t *testing.T) {
	baseURL, _ := loopbackServer(t, answerWith(http.StatusAccepted, nil, acceptedAnswer))
	result, err := testPublisher(t, testPublisherOptions(baseURL)).HTTPPublish(t.Context(), testMessage)

	if err != nil {
		t.Fatal(err)
	}

	if result != (HTTPPublishResult{MessageID: "message-1", Timestamp: "2026-11-14T12:00:00.123456789+00:00"}) {
		t.Fatalf("result %+v", result)
	}
} // end function TestPublishReturnsTheMessageIDAndTheTimestampOfTheAnswer

// refusal publishes once against the answer and returns the typed error.
func refusal(t *testing.T, answer http.HandlerFunc) *HTTPPublishError {
	t.Helper()

	baseURL, requests := loopbackServer(t, answer)
	_, err := testPublisher(t, testPublisherOptions(baseURL)).HTTPPublish(t.Context(), testMessage)
	var publishError *HTTPPublishError
	ok := errors.As(err, &publishError)

	if !ok {
		t.Fatalf("got %v, want an HTTPPublishError", err)
	}

	if err.Error() != "The server refused the HTTP publish." {
		t.Fatalf("message %q", err.Error())
	}

	if sent := len(requests()); sent != 1 {
		t.Fatalf("%d requests, want 1 with no retry", sent)
	}

	return publishError
} // end function refusal

func TestPublishGivesTheTypedErrorForARefusal(t *testing.T) {
	cases := map[int]string{
		http.StatusBadRequest:            "Body is required",
		http.StatusForbidden:             "Invalid signature",
		http.StatusRequestEntityTooLarge: "Message too large",
		http.StatusServiceUnavailable:    "Rate limiter unavailable",
	}

	for status, serverMessage := range cases {
		answer, _ := json.Marshal(map[string]string{"message": serverMessage})
		got := refusal(t, answerWith(status, map[string]string{"Content-Type": "application/json"}, string(answer)))

		if *got != (HTTPPublishError{Status: status, ServerMessage: serverMessage}) {
			t.Errorf("error %+v", *got)
		}
	}
} // end function TestPublishGivesTheTypedErrorForARefusal

func TestPublishReadsTheWaitTimeOfARefusedRate(t *testing.T) {
	cases := []struct {
		answer   http.HandlerFunc
		expected HTTPPublishError
	}{
		{
			answerWith(http.StatusTooManyRequests, map[string]string{"Retry-After": "3"}, `{"message":"Account message rate limit exceeded","retry_after_seconds":3}`),
			HTTPPublishError{Status: 429, ServerMessage: "Account message rate limit exceeded", RetryAfterSeconds: 3},
		},
		{
			answerWith(http.StatusTooManyRequests, map[string]string{"Retry-After": "7"}, "Too Many Requests"),
			HTTPPublishError{Status: 429, RetryAfterSeconds: 7},
		},
		{
			answerWith(http.StatusTooManyRequests, map[string]string{"Retry-After": "Wed, 21 Oct 2026 07:28:00 GMT"}, `{"message":"Rate limit exceeded"}`),
			HTTPPublishError{Status: 429, ServerMessage: "Rate limit exceeded"},
		},
		{
			answerWith(http.StatusTooManyRequests, map[string]string{"Retry-After": "+7"}, "Too Many Requests"),
			HTTPPublishError{Status: 429},
		},
	}

	for _, test := range cases {
		if got := refusal(t, test.answer); *got != test.expected {
			t.Errorf("error %+v, want %+v", *got, test.expected)
		}
	}
} // end function TestPublishReadsTheWaitTimeOfARefusedRate

func TestPublishDoesNotFollowARedirect(t *testing.T) {
	locationURL, locationRequests := loopbackServer(t, answerWith(http.StatusAccepted, nil, acceptedAnswer))
	got := refusal(t, answerWith(http.StatusTemporaryRedirect, map[string]string{"Location": locationURL + "/elsewhere"}, ""))

	if *got != (HTTPPublishError{Status: http.StatusTemporaryRedirect}) {
		t.Fatalf("error %+v", *got)
	}

	if sent := len(locationRequests()); sent != 0 {
		t.Fatalf("%d requests sent to the location", sent)
	}
} // end function TestPublishDoesNotFollowARedirect

func TestPublishGivesNoServerMessageForAnAnswerWithoutJSON(t *testing.T) {
	got := refusal(t, answerWith(http.StatusBadGateway, nil, "<html>Bad Gateway</html>"))

	if *got != (HTTPPublishError{Status: http.StatusBadGateway}) {
		t.Fatalf("error %+v", *got)
	}
} // end function TestPublishGivesNoServerMessageForAnAnswerWithoutJSON

func TestPublishErrorHoldsNoSecretSignatureBodyHashOrBody(t *testing.T) {
	baseURL, requests := loopbackServer(t, answerWith(http.StatusForbidden, nil, `{"message":"Invalid signature"}`))
	request := testMessage
	request.Payload = []byte("body-text")
	_, err := testPublisher(t, testPublisherOptions(baseURL)).HTTPPublish(t.Context(), request)
	sent := requests()[0]
	serialized, _ := json.Marshal(err)
	printed := []string{err.Error(), fmt.Sprintf("%v %+v %#v", err, err, err), string(serialized)}

	for _, sensitive := range []string{"synthetic-secret", sent.header.Get("X-Celeris-Signature"), sent.header.Get("X-Celeris-Body-Sha256"), "body-text"} {
		for _, text := range printed {
			if strings.Contains(text, sensitive) {
				t.Fatalf("the error shows %q: %s", sensitive, text)
			}
		}
	}
} // end function TestPublishErrorHoldsNoSecretSignatureBodyHashOrBody

func TestPublishPassesTheHTTPClientsErrorThroughUnchanged(t *testing.T) {
	baseURL, _ := loopbackServer(t, func(writer http.ResponseWriter, _ *http.Request) {
		connection, _, err := http.NewResponseController(writer).Hijack()

		if err == nil {
			_ = connection.Close()
		}
	})

	_, err := testPublisher(t, testPublisherOptions(baseURL)).HTTPPublish(t.Context(), testMessage)

	var urlError *url.Error

	if !errors.As(err, &urlError) || urlError.Op != "Post" {
		t.Fatalf("got %#v, want the *url.Error of net/http", err)
	}

	cancelled, cancel := context.WithCancel(t.Context())
	cancel()

	if _, err := testPublisher(t, testPublisherOptions(baseURL)).HTTPPublish(cancelled, testMessage); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want context.Canceled", err)
	}
} // end function TestPublishPassesTheHTTPClientsErrorThroughUnchanged

func TestPublisherOptionsAreValidated(t *testing.T) {
	cases := []struct {
		change  func(*PublisherOptions)
		message string
	}{
		{func(options *PublisherOptions) { options.ClientID = "" }, "Invalid publisher options. ClientID: Must not be empty."},
		{func(options *PublisherOptions) { options.ClientID = "client:one" }, "Invalid publisher options. ClientID: Must not contain a colon, CR or LF."},
		{func(options *PublisherOptions) { options.ClientID = strings.Repeat("c", 129) }, "Invalid publisher options. ClientID: Must be at most 128 UTF-8 bytes."},
		{func(options *PublisherOptions) { options.SigningSecret = "" }, "Invalid publisher options. SigningSecret: Must not be empty."},
		{func(options *PublisherOptions) { options.BaseURL = "wss://realtime.example.com" }, "Invalid publisher options. BaseURL: Must be an absolute http or https URL."},
		{func(options *PublisherOptions) { options.BaseURL = "/celeris" }, "Invalid publisher options. BaseURL: Must be an absolute http or https URL."},
		{func(options *PublisherOptions) { options.BaseURL = "https://user:password-value@realtime.example.com" }, "Invalid publisher options. BaseURL: Must not contain a username, a password, a query string or a fragment."},
		{func(options *PublisherOptions) { options.BaseURL = "https://realtime.example.com/?region=eu" }, "Invalid publisher options. BaseURL: Must not contain a username, a password, a query string or a fragment."},
		{func(options *PublisherOptions) { options.BaseURL = "https://realtime.example.com/#top" }, "Invalid publisher options. BaseURL: Must not contain a username, a password, a query string or a fragment."},
		{func(options *PublisherOptions) { options.AppID = "" }, "Invalid publisher options. AppID: Must not be empty."},
	}

	for _, appID := range []string{"app.1", "app-1", "app/1", "app 1", "appé1"} {
		cases = append(cases, struct {
			change  func(*PublisherOptions)
			message string
		}{func(options *PublisherOptions) { options.AppID = appID }, "Invalid publisher options. AppID: Must contain only ASCII letters, digits or underscores (_)."})
	}

	for _, test := range cases {
		options := testPublisherOptions("")
		test.change(&options)
		publisher, err := NewPublisher(options)
		assertConfiguration(t, err, test.message)

		if publisher != nil || strings.Contains(err.Error(), "password-value") {
			t.Fatalf("got %v, %v", publisher, err)
		}
	}

	_, err := NewPublisher(PublisherOptions{})
	assertConfiguration(t, err, "Invalid publisher options. ClientID: Must not be empty. SigningSecret: Must not be empty. AppID: Must not be empty.")
} // end function TestPublisherOptionsAreValidated

func TestInvalidPublishRequestsAreRefusedBeforeAnyRequest(t *testing.T) {
	cases := []struct {
		change  func(*HTTPPublishRequest)
		message string
	}{
		{func(request *HTTPPublishRequest) { request.Channel = "room 42" }, "Invalid HTTP publish request. Channel: Must contain only ASCII letters, digits, hyphens (-) or underscores (_)."},
		{func(request *HTTPPublishRequest) { request.Channel = strings.Repeat("c", 129) }, "Invalid HTTP publish request. Channel: Must be at most 128 characters."},
		{func(request *HTTPPublishRequest) { request.Segment = "" }, "Invalid HTTP publish request. Segment: Must not be empty."},
		{func(request *HTTPPublishRequest) { request.Segment = "chat\nroom" }, "Invalid HTTP publish request. Segment: Must not contain CR or LF."},
		{func(request *HTTPPublishRequest) { request.Segment = "chat\troom" }, "Invalid HTTP publish request. Segment: Must not contain control characters."},
		{func(request *HTTPPublishRequest) { request.Segment = "chat\xff" }, "Invalid HTTP publish request. Segment: Must not contain invalid UTF-8."},
		{func(request *HTTPPublishRequest) { request.Payload = nil }, "Invalid HTTP publish request. Payload: Must not be empty."},
		{func(request *HTTPPublishRequest) { request.Payload = []byte("") }, "Invalid HTTP publish request. Payload: Must not be empty."},
		{func(request *HTTPPublishRequest) { request.MessageID = "order 17" }, "Invalid HTTP publish request. MessageID: Must contain only visible ASCII characters."},
		{func(request *HTTPPublishRequest) { request.MessageID = "заказ" }, "Invalid HTTP publish request. MessageID: Must contain only visible ASCII characters."},
		{func(request *HTTPPublishRequest) { request.MessageID = strings.Repeat("m", 129) }, "Invalid HTTP publish request. MessageID: Must be at most 128 characters."},
		{func(request *HTTPPublishRequest) { request.Reference = "billing service" }, "Invalid HTTP publish request. Reference: Must contain only visible ASCII characters."},
		{func(request *HTTPPublishRequest) { request.Reference = "сервис" }, "Invalid HTTP publish request. Reference: Must contain only visible ASCII characters."},
		{func(request *HTTPPublishRequest) { request.Reference = strings.Repeat("r", 129) }, "Invalid HTTP publish request. Reference: Must be at most 128 characters."},
		{func(request *HTTPPublishRequest) { *request = HTTPPublishRequest{} }, "Invalid HTTP publish request. Channel: Must not be empty. Segment: Must not be empty. Payload: Must not be empty."},
	}

	baseURL, requests := loopbackServer(t, answerWith(http.StatusAccepted, nil, acceptedAnswer))
	publisher := testPublisher(t, testPublisherOptions(baseURL))

	for _, test := range cases {
		request := testMessage
		test.change(&request)
		_, err := publisher.HTTPPublish(t.Context(), request)
		assertConfiguration(t, err, test.message)
	}

	if sent := len(requests()); sent != 0 {
		t.Fatalf("%d requests sent", sent)
	}
} // end function TestInvalidPublishRequestsAreRefusedBeforeAnyRequest

func TestPublishAcceptsValuesAtTheirLongestLength(t *testing.T) {
	baseURL, requests := loopbackServer(t, answerWith(http.StatusAccepted, nil, acceptedAnswer))
	publisher := testPublisher(t, testPublisherOptions(baseURL))
	longest := "!" + strings.Repeat("m", 126) + "~"

	for _, change := range []func(*HTTPPublishRequest){
		func(request *HTTPPublishRequest) { request.Channel = strings.Repeat("c", 128) },
		func(request *HTTPPublishRequest) { request.MessageID = longest },
		func(request *HTTPPublishRequest) { request.Reference = longest },
	} {
		request := testMessage
		change(&request)

		if _, err := publisher.HTTPPublish(t.Context(), request); err != nil {
			t.Fatal(err)
		}
	}

	if sent := len(requests()); sent != 3 {
		t.Fatalf("%d requests sent, want 3", sent)
	}
} // end function TestPublishAcceptsValuesAtTheirLongestLength

func TestPublishRefusesAClockOutsideTheServersRange(t *testing.T) {
	options := testPublisherOptions("")
	options.Clock = func() time.Time { return time.UnixMilli(0) }
	_, err := testPublisher(t, options).newHTTPRequest(t.Context(), testMessage)
	assertConfiguration(t, err, "Invalid timestamp from Clock. Must be between 1 and 253402300799999 milliseconds.")
} // end function TestPublishRefusesAClockOutsideTheServersRange
