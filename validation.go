package celerisserver

import (
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	celeris "github.com/useceleris/sdk-go-client/v2"
)

// Every string that is signed must be valid UTF-8, so the signed bytes are
// exactly the text the caller passed (D-003).

func validateSignerOptions(options SignerOptions) error {
	var failures []string

	if rule := clientIDRule(options.ClientID); rule != "" {
		failures = append(failures, failure("ClientID", rule))
	}

	if rule := textRule(options.SigningSecret); rule != "" {
		failures = append(failures, failure("SigningSecret", rule))
	}

	return configurationError("signer options", failures)
} // end function validateSignerOptions

func validatePublisherOptions(options PublisherOptions) error {
	var failures []string

	if rule := clientIDRule(options.ClientID); rule != "" {
		failures = append(failures, failure("ClientID", rule))
	}

	if rule := textRule(options.SigningSecret); rule != "" {
		failures = append(failures, failure("SigningSecret", rule))
	}

	if rule := appIDRule(options.AppID); rule != "" {
		failures = append(failures, failure("AppID", rule))
	}

	if options.BaseURL != "" {
		if rule := baseURLRule(options.BaseURL); rule != "" {
			failures = append(failures, failure("BaseURL", rule))
		}
	}

	return configurationError("publisher options", failures)
} // end function validatePublisherOptions

func validateHTTPPublishRequest(request HTTPPublishRequest) error {
	var failures []string

	if rule := channelReferenceRule(request.Channel); rule != "" {
		failures = append(failures, failure("Channel", rule))
	}

	if rule := publishSegmentRule(request.Segment); rule != "" {
		failures = append(failures, failure("Segment", rule))
	}

	if len(request.Payload) == 0 {
		failures = append(failures, failure("Payload", "Must not be empty"))
	}

	if request.MessageID != "" {
		if rule := publishHeaderRule(request.MessageID); rule != "" {
			failures = append(failures, failure("MessageID", rule))
		}
	}

	if request.Reference != "" {
		if rule := publishHeaderRule(request.Reference); rule != "" {
			failures = append(failures, failure("Reference", rule))
		}
	}

	return configurationError("HTTP publish request", failures)
} // end function validateHTTPPublishRequest

func validateClaims(claims Claims) error {
	var failures []string

	switch claims.Channels.kind {
	case unset:
		failures = append(failures, failure("Channels", "Required"))
	case restricted:
		failures = append(failures, channelReferenceFailures(claims.Channels.references)...)
	}

	switch claims.Permissions.kind {
	case unset:
		failures = append(failures, failure("Permissions", "Required"))
	case restricted:
		failures = append(failures, segmentFailures(claims.Permissions.segments)...)
	}

	if claims.Reference != "" {
		if rule := colonFreeIdentifierRule(claims.Reference); rule != "" {
			failures = append(failures, failure("Reference", rule))
		}
	}

	if claims.Replay.kind == lookbackReplay {
		lookback := claims.Replay.lookback

		switch {
		case lookback < 0 || lookback > maximumReplayLookback:
			failures = append(failures, failure("Replay", "Lookback must be between 0 and 4294967295 milliseconds"))
		case lookback%time.Millisecond != 0:
			failures = append(failures, failure("Replay", "Lookback must be whole milliseconds"))
		}
	}

	return configurationError("claims", failures)
} // end function validateClaims

func channelReferenceFailures(references []string) []string {
	if len(references) == 0 {
		return []string{failure("Channels.References", "Must list at least one channel reference")}
	}

	var failures []string
	seen := map[string]bool{}

	for index, reference := range references {
		path := "Channels.References[" + strconv.Itoa(index) + "]"

		if rule := channelReferenceRule(reference); rule != "" {
			failures = append(failures, failure(path, rule))
		} else if seen[reference] {
			failures = append(failures, failure("Channels.References", "Must not repeat a channel reference"))
		}

		seen[reference] = true
	}

	return failures
} // end function channelReferenceFailures

func segmentFailures(segments []SegmentClaim) []string {
	var failures []string
	seen := map[string]bool{}

	for index, segment := range segments {
		path := "Permissions.Segments[" + strconv.Itoa(index) + "].SegmentID"

		if rule := identifierRule(segment.SegmentID); rule != "" {
			failures = append(failures, failure(path, rule))
		} else if seen[segment.SegmentID] {
			failures = append(failures, failure("Permissions.Segments", "Must not repeat a segment ID"))
		}

		seen[segment.SegmentID] = true
	}

	return failures
} // end function segmentFailures

func textRule(text string) string {
	if text == "" {
		return "Must not be empty"
	}

	if !utf8.ValidString(text) {
		return "Must not contain invalid UTF-8"
	}

	return ""
} // end function textRule

func identifierRule(identifier string) string {
	if rule := textRule(identifier); rule != "" {
		return rule
	}

	if strings.ContainsAny(identifier, "\r\n") {
		return "Must not contain CR or LF"
	}

	return ""
} // end function identifierRule

func publishSegmentRule(segment string) string {
	if rule := identifierRule(segment); rule != "" {
		return rule
	}

	if strings.IndexFunc(segment, unicode.IsControl) >= 0 {
		return "Must not contain control characters"
	}

	return ""
} // end function publishSegmentRule

func colonFreeIdentifierRule(identifier string) string {
	if rule := textRule(identifier); rule != "" {
		return rule
	}

	if strings.ContainsAny(identifier, ":\r\n") {
		return "Must not contain a colon, CR or LF"
	}

	return ""
} // end function colonFreeIdentifierRule

func clientIDRule(clientID string) string {
	if rule := colonFreeIdentifierRule(clientID); rule != "" {
		return rule
	}

	if len(clientID) > maximumClientIDBytes {
		return "Must be at most 128 UTF-8 bytes"
	}

	return ""
} // end function clientIDRule

func channelReferenceRule(reference string) string {
	if reference == "" {
		return "Must not be empty"
	}

	if len(reference) > maximumChannelReferenceLength {
		return "Must be at most 128 characters"
	}

	for index := range len(reference) {
		character := reference[index]
		letter := character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z'
		digit := character >= '0' && character <= '9'

		if !letter && !digit && character != '-' && character != '_' {
			return "Must contain only ASCII letters, digits, hyphens (-) or underscores (_)"
		}
	}

	return ""
} // end function channelReferenceRule

// appIDRule is the client's app id rule, with its messages (APPID-01).
func appIDRule(appID string) string {
	if appID == "" {
		return "Must not be empty"
	}

	for index := range len(appID) {
		character := appID[index]
		letter := character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z'
		digit := character >= '0' && character <= '9'

		if !letter && !digit && character != '_' {
			return "Must contain only ASCII letters, digits or underscores (_)"
		}
	}

	return ""
} // end function appIDRule

// baseURLRule refuses a query string or a fragment, which would end up in the
// middle of the request URL, and credentials in the URL.
func baseURLRule(baseURL string) string {
	parsed, err := url.Parse(baseURL)

	if err != nil || parsed.Scheme != "http" && parsed.Scheme != "https" || parsed.Host == "" {
		return "Must be an absolute http or https URL"
	}

	if parsed.User != nil || strings.ContainsAny(baseURL, "?#") {
		return "Must not contain a username, a password, a query string or a fragment"
	}

	return ""
} // end function baseURLRule

// publishHeaderRule checks an X-Celeris-Message-Id or X-Celeris-Reference
// value. The characters come first, so a non-ASCII value always gets that
// rule, whatever its length in bytes.
func publishHeaderRule(value string) string {
	for index := range len(value) {
		if value[index] < '!' || value[index] > '~' {
			return "Must contain only visible ASCII characters"
		}
	}

	if len(value) > maximumPublishHeaderLength {
		return "Must be at most 128 characters"
	}

	return ""
} // end function publishHeaderRule

// clockTimestamp reads the clock as the epoch milliseconds the server accepts.
func clockTimestamp(clock func() time.Time) (int64, error) {
	moment := clock()

	// Seconds first: UnixMilli is undefined for times outside its range, which
	// could otherwise wrap into the valid window.
	seconds := moment.Unix()
	timestamp := moment.UnixMilli()

	if seconds < 0 || seconds > maximumTimestamp/1000 || timestamp < 1 || timestamp > maximumTimestamp {
		return 0, &celeris.Error{Code: celeris.ErrConfiguration, Message: "Invalid timestamp from Clock. Must be between 1 and 253402300799999 milliseconds."}
	}

	return timestamp, nil
} // end function clockTimestamp

// failure describes one failed field and the rule it broke, never its value.
func failure(path, rule string) string {
	return path + ": " + rule + "."
} // end function failure

// configurationError names every failure, or returns nil when there is none.
func configurationError(subject string, failures []string) error {
	if failures == nil {
		return nil
	}

	return &celeris.Error{Code: celeris.ErrConfiguration, Message: "Invalid " + subject + ". " + strings.Join(failures, " ")}
} // end function configurationError
