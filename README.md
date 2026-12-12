# Celeris Go server

[![Go Reference](https://pkg.go.dev/badge/github.com/useceleris/sdk-go-server.svg)](https://pkg.go.dev/github.com/useceleris/sdk-go-server)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Mints Celeris credentials on a trusted server, sends messages over HTTP from it, and verifies the webhook deliveries that it receives. Your server authenticates its user, decides what they may do, and signs those claims; clients connect with the result through [sdk-go-client](https://github.com/useceleris/sdk-go-client) or any other Celeris SDK.

## How it fits

1. Your application asks your credential endpoint for credentials.
2. The endpoint authenticates the user, decides the claims, and signs them with this module.
3. The application connects with what came back. It never sees the signing secret.

A trusted backend that consumes realtime itself skips the endpoint and signs its own credentials; see [A backend that consumes realtime](#a-backend-that-consumes-realtime). A backend that only sends messages uses HTTP; see [Publish over HTTP](#publish-over-http).

## Install

```sh
go get github.com/useceleris/sdk-go-server
```

Go 1.25 or newer. The package name is `celerisserver`. It requires the client module for the credential types and errors, never the other way round. It signs and publishes with the standard library only.

## Sign credentials

```go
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
```

`Sign` is synchronous and stamps the current time. Sign afresh for every request: credentials are never cached, reused or backdated. `celeris.Credentials` encodes as JSON, `{"payload": "...", "signature": "..."}`, ready to return from your endpoint. A `Signer` is safe for concurrent use and holds no resources.

## Claims

Authenticate and authorize the user before choosing their claims, and never sign permissions a client asked for. The zero `Claims` is invalid, so unrestricted access is always explicit:

| Field         | Values                                                                                        | Default   |
| ------------- | --------------------------------------------------------------------------------------------- | --------- |
| `Channels`    | `AllChannels()` or `RestrictedChannels(references...)`: 1–128 ASCII letters, digits, `-`, `_` | required  |
| `Permissions` | `AllSegments(read, write)` or `RestrictedSegments(claims...)`; none listed denies all         | required  |
| `Reference`   | the identity peers see in deliveries and presence: nonempty, no colon, CR or LF              | omitted   |
| `Replay`      | `ReplayBacklog()` for all the server retains, or `ReplayLookback(d)` in whole milliseconds, 0–4294967295 ms | no replay |
| `AllowEcho`   | whether a connection receives its own publishes                                               | `false`   |

Replay applies each time the connection joins a segment. `ReplayLookback(0)` and no replay differ: the first replays nothing older than the join.

## A credential endpoint

Every browser or mobile application needs one. This handler, from [examples/credential-endpoint](examples/credential-endpoint/main.go), authenticates the user, reads a bounded request, authorizes the channel and signs fresh:

```go
http.HandleFunc("POST /realtime-credentials", func(writer http.ResponseWriter, request *http.Request) {
	account, ok := authenticate(request)

	if !ok {
		http.Error(writer, "unauthenticated", http.StatusUnauthorized)

		return
	}

	var body struct {
		ChannelReference string `json:"channelReference"`
		ReplayLookbackMS int64  `json:"replayLookbackMs"`
	}

	if err := json.NewDecoder(http.MaxBytesReader(writer, request.Body, 4096)).Decode(&body); err != nil {
		http.Error(writer, "invalid request", http.StatusBadRequest)

		return
	}

	// Authorize the requested channel against what the user may access.
	if !slices.Contains(account.rooms, body.ChannelReference) {
		http.Error(writer, "forbidden", http.StatusForbidden)

		return
	}

	// Sign fresh per request; never cache or backdate credentials.
	credentials, err := signer.Sign(claimsFor(account, body.ChannelReference, body.ReplayLookbackMS))

	if err != nil {
		http.Error(writer, "signing failed", http.StatusInternalServerError)

		return
	}

	writer.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(writer).Encode(credentials)
})
```

`authenticate` and `claimsFor` are yours: your session check, and your policy for what the user may do, including how much replay a reconnecting client may have. Serve the endpoint from an `http.Server` with `ReadHeaderTimeout` set.

## A backend that consumes realtime

`NewCredentialProvider` turns a signer into the client's `CredentialProvider`, for a trusted server that connects itself. Every attempt calls your claims function afresh and signs with a fresh timestamp; nothing in the request widens what it returns.

```go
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
```

Pass `provider` as `celeris.ClientOptions.CredentialProvider`, with your app id as `AppID`. [examples/quickstart](examples/quickstart/main.go) is the whole flow as a program. If the claims function fails or returns invalid claims, the client's `Connect` reports a generic `ErrTransport`; sign the claims directly with `Sign` to see which rule failed.

## Publish over HTTP

A backend sends one message to one segment without a WebSocket. Make a `Publisher` with the app id and the signer's options, then call `HTTPPublish`:

```go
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

var refusal *celerisserver.HTTPPublishError

if errors.As(err, &refusal) {
	log.Fatalf("refused with %d: %s (retry after %d s)", refusal.Status, refusal.ServerMessage, refusal.RetryAfterSeconds)
}
```

Each call signs its request with a fresh timestamp. Subscribers receive the payload bytes unchanged. The payload has at least 1 byte. `MessageID` and `Reference` are optional, with 1 to 128 visible ASCII characters each. The server delivers a message id only one time in 120 seconds, so you can send a request again with the same id in that window. Subscribers receive the reference as the token reference of the sender.

An accepted publish gives the message id and the server's RFC 3339 timestamp. A refusal gives an `*HTTPPublishError` with the status, the server's message and the wait time in seconds, or 0 when the server gives none. Its text is fixed and holds nothing that the server sent. A request that does not complete gives the error of `net/http`. The context cancels the request. The publisher never sends a request again by its own choice. It does not follow a redirect: a `3xx` answer is a refusal. Set `BaseURL` only for a local or self-hosted stack. A `Publisher` is safe for concurrent use.

## Verify webhooks

Celeris signs each webhook delivery with the secret of the endpoint. Read the raw body, then give it and the `Celeris-Signature` header to `VerifyWebhook` before you decode the JSON:

```go
http.HandleFunc("POST /celeris-webhooks", func(writer http.ResponseWriter, request *http.Request) {
	// Verify the raw body before you decode it.
	body, err := io.ReadAll(request.Body)

	if err != nil {
		http.Error(writer, "invalid request", http.StatusBadRequest)

		return
	}

	err = celerisserver.VerifyWebhook(celerisserver.WebhookVerification{
		SignatureHeader: request.Header.Get("Celeris-Signature"),
		Body:            body,
		Secret:          os.Getenv("CELERIS_WEBHOOK_SECRET"),
	})

	if err != nil {
		http.Error(writer, "invalid signature", http.StatusBadRequest)

		return
	}

	var delivery struct {
		Events []struct {
			ID        string          `json:"id"`
			Type      string          `json:"type"`
			CreatedAt int64           `json:"created_at"`
			Data      json.RawMessage `json:"data"`
		} `json:"events"`
	}

	if err := json.Unmarshal(body, &delivery); err != nil {
		http.Error(writer, "invalid body", http.StatusBadRequest)

		return
	}

	for _, event := range delivery.Events {
		log.Println("received", event.Type, event.ID)
	}

	writer.WriteHeader(http.StatusNoContent)
})
```

`VerifyWebhook` returns nil for a valid delivery. It refuses a delivery with a `*WebhookVerificationError`, whose `Reason` is `WebhookMalformedHeader`, `WebhookSignatureMismatch` or `WebhookTimestampOutsideTolerance`. Its text is fixed and holds no header, signature, body or secret. An empty secret or a negative `ToleranceSeconds` gives `celeris.ErrConfiguration`.

The signed time must be at most 300 seconds from the clock. Set `ToleranceSeconds` to change this limit. The value 0 means 300 seconds, so a tolerance of 0 is not available. The function makes no network call.

## Errors

Invalid options, claims or publish requests fail with `celeris.ErrConfiguration`, naming every field and rule that failed but never the value:

```go
_, err = signer.Sign(celerisserver.Claims{
	Channels:    celerisserver.RestrictedChannels("room-42", "room-42"),
	Permissions: celerisserver.AllSegments(true, false),
	Reference:   "user:8317",
})

fmt.Println(err)
// Output: Invalid claims. Channels.References: Must not repeat a channel reference. Reference: Must not contain a colon, CR or LF.
```

Every string that is signed must be valid UTF-8. The signed bytes equal the JavaScript reference signer's for the same claims, proven by shared signing vectors.

## Keeping the secret

The signing secret is the trust boundary: keep it on trusted servers, and never ship it, or this module, in an application. A `Signer` keeps the secret only inside the digest it computes, so printing it never shows the secret. A `Publisher` keeps it the same way. `SignerOptions` and `PublisherOptions` print as redacted through `fmt` and `slog`, but `fmt` prints a struct's unexported fields one by one, so pass the options to `NewSigner` or `NewPublisher` rather than keeping them in a struct of your own. The package prints and logs nothing.

## Versioning

Releases follow semantic versioning. Before v1.0.0, a minor release may change the API.

## More documentation

- [Package reference](https://pkg.go.dev/github.com/useceleris/sdk-go-server), with runnable examples
- [Go server guide](https://useceleris.com/docs/sdks/go/server) and [Go server API reference](https://useceleris.com/docs/api-reference/go-server)
- [Authentication](https://useceleris.com/docs/getting-started/authentication), for how credentials work across SDKs

## Development

The released client has no `AppID` option. Until the client release that has it, this module builds only against a local client checkout that has `AppID`, through a `go.work` file in the folder that holds the two checkouts:

```sh
git clone https://github.com/useceleris/sdk-go-client
git clone https://github.com/useceleris/sdk-go-server
go work init ./sdk-go-client ./sdk-go-server
go work edit -replace github.com/useceleris/sdk-go-client@v1.1.0=./sdk-go-client
```

The `replace` line is necessary on Go 1.25 and 1.26, because the client version that `go.mod` requires needs Go 1.27. Made with Go 1.25.14, the `go.work` file is then:

```text
go 1.25.14

use (
	./sdk-go-client
	./sdk-go-server
)

replace github.com/useceleris/sdk-go-client v1.1.0 => ./sdk-go-client
```

Do not commit it. The live module has its own `replace` lines, so `make live` runs it with `GOWORK=off`.

`make check` runs formatting, `go vet`, golangci-lint, govulncheck, module tidiness and the unit suites under the race detector, including the signing vectors and the package checks, which also compile every snippet in this README. `make live` runs the acceptance suites against a real Celeris stack; they read `CELERIS_WS_URL`, `CELERIS_APP_ID`, `CELERIS_CLIENT_ID`, `CELERIS_SIGNING_SECRET`, `CELERIS_WEBHOOK_SECRET` and `CELERIS_WEBHOOK_PORT` from a gitignored `.env` or the environment. The HTTP publish test sends to the `http` or `https` form of `CELERIS_WS_URL`. The webhook test needs a webhook endpoint of the app with the `message` event and the URL `http://host.docker.internal:{port}/celeris-webhooks`; `CELERIS_WEBHOOK_SECRET` is its secret and `CELERIS_WEBHOOK_PORT` is its port. `celeris-sdk-specs/docs/dev-stack.md` shows how to make the endpoint on the local dev stack.

Read [CONVENTIONS.md](CONVENTIONS.md) before contributing, and [SECURITY.md](SECURITY.md) before reporting a vulnerability.

## License

[Apache 2.0](LICENSE).
