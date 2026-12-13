package celerisserver

import "time"

// Every fixed value the package uses, in one place. None of these is part of
// the public surface.

const (
	// The latest timestamp the server accepts: the last millisecond of the
	// year 9999.
	maximumTimestamp = 253402300799999

	// The server's largest replay lookback: an unsigned 32-bit millisecond
	// count.
	maximumReplayLookback = 4_294_967_295 * time.Millisecond

	// The longest channel reference the server accepts.
	maximumChannelReferenceLength = 128

	// Matches MAX_CLIENT_ID_LENGTH in celeris-realtime.
	maximumClientIDBytes = 128

	// The publisher's base URL when the options give none.
	defaultBaseURL = "https://realtime.useceleris.com"

	// The server accepts an X-Celeris-Message-Id and an X-Celeris-Reference
	// of 1 to 128 visible ASCII characters.
	maximumPublishHeaderLength = 128

	// The largest integer that a JSON number holds exactly.
	maximumSafeInteger = 1<<53 - 1

	// The largest difference in seconds between the clock and the signed
	// time of a webhook delivery, when the caller gives none.
	defaultWebhookToleranceSeconds = 300
)
