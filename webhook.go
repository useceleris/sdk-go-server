package celerisserver

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// WebhookVerification is one webhook delivery to check with [VerifyWebhook].
// It holds the endpoint secret, so fmt verbs and [slog] show it as redacted.
type WebhookVerification struct {
	// SignatureHeader is the value of the Celeris-Signature header.
	SignatureHeader string

	// Body is the request body, exactly as received. Read it before you
	// decode it.
	Body []byte

	// Secret is the secret of the webhook endpoint, the whsec_ text.
	Secret string

	// ToleranceSeconds is the largest difference between the clock and the
	// signed time. 0 means 300 seconds, so a tolerance of 0 is not
	// available. A negative value is a configuration error.
	ToleranceSeconds int

	// Clock returns the time to compare with the signed time. Nil means
	// time.Now.
	Clock func() time.Time
} // end struct WebhookVerification

const redactedWebhookVerification = "celerisserver.WebhookVerification{redacted}"

func (WebhookVerification) String() string {
	return redactedWebhookVerification
} // end method String

// Format redacts the verification for every fmt verb.
func (WebhookVerification) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, redactedWebhookVerification)
} // end method Format

// LogValue redacts the verification in [slog] output.
func (WebhookVerification) LogValue() slog.Value {
	return slog.StringValue("redacted")
} // end method LogValue

// WebhookVerificationReason tells why [VerifyWebhook] refused a delivery.
type WebhookVerificationReason string

const (
	// WebhookMalformedHeader is a signature header that does not have
	// exactly one t of 1 to 15 digits and one or more v1 of 64 lowercase
	// hexadecimal characters.
	WebhookMalformedHeader WebhookVerificationReason = "MalformedHeader"

	// WebhookSignatureMismatch is a delivery where no v1 is the signature
	// of the body with the secret.
	WebhookSignatureMismatch WebhookVerificationReason = "SignatureMismatch"

	// WebhookTimestampOutsideTolerance is a correct signature with a signed
	// time too far from the clock.
	WebhookTimestampOutsideTolerance WebhookVerificationReason = "TimestampOutsideTolerance"
)

// WebhookVerificationError is a delivery that [VerifyWebhook] refused. Its
// text is fixed for each reason and holds no header, signature, body or
// secret.
type WebhookVerificationError struct {
	Reason WebhookVerificationReason
} // end struct WebhookVerificationError

func (verificationError *WebhookVerificationError) Error() string {
	switch verificationError.Reason {
	case WebhookMalformedHeader:
		return "The webhook signature header is malformed."
	case WebhookSignatureMismatch:
		return "The webhook signature does not match."
	case WebhookTimestampOutsideTolerance:
		return "The webhook timestamp is outside the tolerance."
	}

	return "The webhook verification failed."
} // end method Error

var (
	webhookTimestampPattern = regexp.MustCompile(`^[0-9]{1,15}$`)
	webhookSignaturePattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// VerifyWebhook checks that a webhook delivery comes from Celeris and is
// recent. It returns nil for a valid delivery. It fails with
// [celeris.ErrConfiguration] for an empty secret or a negative tolerance,
// and with a [*WebhookVerificationError] for a refused delivery. An empty
// header is a malformed header. It makes no network call.
func VerifyWebhook(verification WebhookVerification) error {
	var failures []string

	if verification.Secret == "" {
		failures = append(failures, failure("Secret", "Must not be empty"))
	}

	if verification.ToleranceSeconds < 0 {
		failures = append(failures, failure("ToleranceSeconds", "Must be 0 or more"))
	}

	if err := configurationError("webhook verification", failures); err != nil {
		return err
	}

	// No white space is removed: the server sends none.
	var timestamps, signatures []string

	for item := range strings.SplitSeq(verification.SignatureHeader, ",") {
		key, value, found := strings.Cut(item, "=")

		if !found {
			return &WebhookVerificationError{Reason: WebhookMalformedHeader}
		}

		switch key {
		case "t":
			timestamps = append(timestamps, value)
		case "v1":
			signatures = append(signatures, value)
		}
	}

	if len(timestamps) != 1 || !webhookTimestampPattern.MatchString(timestamps[0]) || len(signatures) == 0 {
		return &WebhookVerificationError{Reason: WebhookMalformedHeader}
	}

	for _, signature := range signatures {
		if !webhookSignaturePattern.MatchString(signature) {
			return &WebhookVerificationError{Reason: WebhookMalformedHeader}
		}
	}

	// The timestamp is signed as sent, leading zeros included.
	keyedHash := hmac.New(sha256.New, []byte(verification.Secret))
	keyedHash.Write([]byte(timestamps[0] + "."))
	keyedHash.Write(verification.Body)
	expected := []byte(hex.EncodeToString(keyedHash.Sum(nil)))
	matched := false

	// Every v1 is compared, so the time taken does not show which one matched.
	for _, signature := range signatures {
		matched = hmac.Equal([]byte(signature), expected) || matched
	}

	if !matched {
		return &WebhookVerificationError{Reason: WebhookSignatureMismatch}
	}

	clock := verification.Clock

	if clock == nil {
		clock = time.Now
	}

	tolerance := int64(verification.ToleranceSeconds)

	if tolerance == 0 {
		tolerance = defaultWebhookToleranceSeconds
	}

	// The pattern allows at most 15 digits, so the value fits.
	signedAt, _ := strconv.ParseInt(timestamps[0], 10, 64)
	difference := clock().Unix() - signedAt

	if difference > tolerance || difference < -tolerance {
		return &WebhookVerificationError{Reason: WebhookTimestampOutsideTolerance}
	}

	return nil
} // end function VerifyWebhook
