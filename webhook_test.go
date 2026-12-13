package celerisserver

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	testWebhookSecret    = "whsec_synthetic0123456789abcdefghijkl"
	testWebhookTimestamp = 1_700_000_000
	testWebhookBody      = `{"events":[{"id":"evt_1","type":"test","created_at":1700000000000,"data":{}}]}`
)

// webhookSignature computes the HMAC in the test, apart from VerifyWebhook.
func webhookSignature(secret, signedText string) string {
	keyedHash := hmac.New(sha256.New, []byte(secret))
	keyedHash.Write([]byte(signedText))

	return hex.EncodeToString(keyedHash.Sum(nil))
} // end function webhookSignature

// testWebhookHeader is a correct header for testWebhookBody at
// testWebhookTimestamp.
func testWebhookHeader() string {
	timestamp := strconv.Itoa(testWebhookTimestamp)

	return "t=" + timestamp + ",v1=" + webhookSignature(testWebhookSecret, timestamp+"."+testWebhookBody)
} // end function testWebhookHeader

func verifyAt(now int64, verification WebhookVerification) error {
	verification.Clock = func() time.Time { return time.Unix(now, 0) }

	return VerifyWebhook(verification)
} // end function verifyAt

func testVerification(header string) WebhookVerification {
	return WebhookVerification{SignatureHeader: header, Body: []byte(testWebhookBody), Secret: testWebhookSecret}
} // end function testVerification

func assertWebhookReason(t *testing.T, err error, reason WebhookVerificationReason) {
	t.Helper()

	var verificationError *WebhookVerificationError
	ok := errors.As(err, &verificationError)

	if !ok || verificationError.Reason != reason {
		t.Fatalf("got %v, want the reason %s", err, reason)
	}
} // end function assertWebhookReason

func TestWebhookSigningVectorsVerify(t *testing.T) {
	source, err := os.ReadFile("testdata/webhook-signing-vectors.json")

	if err != nil {
		t.Fatal(err)
	}

	var vectors []struct {
		Name            string `json:"name"`
		Secret          string `json:"secret"`
		Timestamp       int64  `json:"timestamp"`
		Body            string `json:"body"`
		SignatureHeader string `json:"signature_header"`
	}

	if err := json.Unmarshal(source, &vectors); err != nil {
		t.Fatal(err)
	}

	if len(vectors) != 4 {
		t.Fatalf("%d vectors, want 4", len(vectors))
	}

	for _, vector := range vectors {
		verification := WebhookVerification{SignatureHeader: vector.SignatureHeader, Body: []byte(vector.Body), Secret: vector.Secret}

		if err := verifyAt(vector.Timestamp, verification); err != nil {
			t.Errorf("%s: %v", vector.Name, err)
		}
	}
} // end function TestWebhookSigningVectorsVerify

func TestWebhookWithAChangedSecretBodyOrTimestampIsASignatureMismatch(t *testing.T) {
	header := testWebhookHeader()
	changedBody := []byte(testWebhookBody)
	changedBody[10] ^= 1

	cases := map[string]WebhookVerification{
		"secret":    {SignatureHeader: header, Body: []byte(testWebhookBody), Secret: testWebhookSecret + "x"},
		"body":      {SignatureHeader: header, Body: changedBody, Secret: testWebhookSecret},
		"timestamp": testVerification(strings.Replace(header, "t=1700000000", "t=1700000001", 1)),
	}

	for name, verification := range cases {
		t.Run(name, func(t *testing.T) {
			assertWebhookReason(t, verifyAt(testWebhookTimestamp, verification), WebhookSignatureMismatch)
		})
	}
} // end function TestWebhookWithAChangedSecretBodyOrTimestampIsASignatureMismatch

func TestWebhookToleranceEdges(t *testing.T) {
	cases := []struct {
		name             string
		toleranceSeconds int
		offset           int64
		passes           bool
	}{
		{"default, 300 s later", 0, 300, true},
		{"default, 301 s later", 0, 301, false},
		{"default, 300 s earlier", 0, -300, true},
		{"default, 301 s earlier", 0, -301, false},
		{"default, same second", 0, 0, true},
		{"10 s, 10 s later", 10, 10, true},
		{"10 s, 11 s later", 10, 11, false},
		{"10 s, 10 s earlier", 10, -10, true},
		{"10 s, 11 s earlier", 10, -11, false},
		{"600 s, 301 s later", 600, 301, true},
		{"600 s, 601 s earlier", 600, -601, false},
		{"1 s, 1 s later", 1, 1, true},
	}

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			verification := testVerification(testWebhookHeader())
			verification.ToleranceSeconds = test.toleranceSeconds
			err := verifyAt(testWebhookTimestamp+test.offset, verification)

			if test.passes && err != nil {
				t.Fatal(err)
			}

			if !test.passes {
				assertWebhookReason(t, err, WebhookTimestampOutsideTolerance)
			}
		})
	}
} // end function TestWebhookToleranceEdges

func TestWebhookClockIsReadAsWholeSecondsRoundedDown(t *testing.T) {
	verification := testVerification(testWebhookHeader())
	verification.ToleranceSeconds = 1
	verification.Clock = func() time.Time { return time.Unix(testWebhookTimestamp+1, 999_999_999) }

	if err := VerifyWebhook(verification); err != nil {
		t.Fatal(err)
	}

	verification.Clock = func() time.Time { return time.Unix(testWebhookTimestamp-2, 999_999_999) }
	assertWebhookReason(t, VerifyWebhook(verification), WebhookTimestampOutsideTolerance)
} // end function TestWebhookClockIsReadAsWholeSecondsRoundedDown

func TestWebhookWithoutAClockUsesTheCurrentTime(t *testing.T) {
	timestamp := strconv.FormatInt(time.Now().Unix(), 10)
	header := "t=" + timestamp + ",v1=" + webhookSignature(testWebhookSecret, timestamp+"."+testWebhookBody)

	if err := VerifyWebhook(testVerification(header)); err != nil {
		t.Fatal(err)
	}

	assertWebhookReason(t, VerifyWebhook(testVerification(testWebhookHeader())), WebhookTimestampOutsideTolerance)
} // end function TestWebhookWithoutAClockUsesTheCurrentTime

func TestWebhookSignatureIsCheckedBeforeTheTime(t *testing.T) {
	verification := testVerification(testWebhookHeader())
	verification.Secret = "whsec_wrong"
	assertWebhookReason(t, verifyAt(testWebhookTimestamp+10_000, verification), WebhookSignatureMismatch)
} // end function TestWebhookSignatureIsCheckedBeforeTheTime

func TestMalformedWebhookHeaders(t *testing.T) {
	signature := webhookSignature(testWebhookSecret, "1700000000."+testWebhookBody)

	cases := map[string]string{
		"empty":                   "",
		"no t":                    "v1=" + signature,
		"no v1":                   "t=1700000000",
		"t with a non-digit":      "t=17000000a0,v1=" + signature,
		"t of 16 digits":          "t=1700000000000000,v1=" + signature,
		"empty t":                 "t=,v1=" + signature,
		"two t":                   "t=1700000000,t=1700000000,v1=" + signature,
		"v1 of 63 characters":     "t=1700000000,v1=" + signature[:63],
		"v1 of 65 characters":     "t=1700000000,v1=" + signature + "0",
		"v1 with uppercase hex":   "t=1700000000,v1=" + strings.ToUpper(signature),
		"v1 with a non-hex":       "t=1700000000,v1=" + signature[:63] + "g",
		"bad v1 next to good v1":  "t=1700000000,v1=" + signature + ",v1=" + signature[:63],
		"empty v1":                "t=1700000000,v1=",
		"item with no equals":     "t=1700000000,v1=" + signature + ",v0",
		"empty item":              "t=1700000000,,v1=" + signature,
		"space after the comma":   "t=1700000000, v1=" + signature,
		"space before the key":    " t=1700000000,v1=" + signature,
		"space after the value":   "t=1700000000 ,v1=" + signature,
		"t with a plus sign":      "t=+1700000000,v1=" + signature,
		"t with a minus sign":     "t=-1700000000,v1=" + signature,
		"t with a decimal point":  "t=1700000000.0,v1=" + signature,
		"t with non-ASCII digits": "t=١٧٠٠٠٠٠٠٠٠,v1=" + signature,
		"uppercase key":           "T=1700000000,V1=" + signature,
	}

	for name, header := range cases {
		t.Run(name, func(t *testing.T) {
			assertWebhookReason(t, verifyAt(testWebhookTimestamp, testVerification(header)), WebhookMalformedHeader)
		})
	}
} // end function TestMalformedWebhookHeaders

func TestWebhookHeaderItemsWithOtherKeysAreIgnored(t *testing.T) {
	header := testWebhookHeader()
	timestampItem, signatureItem, _ := strings.Cut(header, ",")

	cases := []string{
		"v0=abc," + header,
		timestampItem + ",v2=not-hex," + signatureItem,
		header + ",foo=bar",
		"foo=," + timestampItem + ",v0=" + strings.Repeat("A", 64) + "," + signatureItem + ",v2=x=y",
	}

	for _, header := range cases {
		if err := verifyAt(testWebhookTimestamp, testVerification(header)); err != nil {
			t.Errorf("%s: %v", header, err)
		}
	}
} // end function TestWebhookHeaderItemsWithOtherKeysAreIgnored

func TestWebhookWithSeveralV1Items(t *testing.T) {
	timestampItem, signatureItem, _ := strings.Cut(testWebhookHeader(), ",")
	wrong := "v1=" + webhookSignature("whsec_other", "1700000000."+testWebhookBody)

	for _, header := range []string{
		timestampItem + "," + signatureItem + "," + wrong + "," + wrong,
		timestampItem + "," + wrong + "," + signatureItem + "," + wrong,
		timestampItem + "," + wrong + "," + wrong + "," + signatureItem,
		signatureItem + "," + wrong + "," + timestampItem,
	} {
		if err := verifyAt(testWebhookTimestamp, testVerification(header)); err != nil {
			t.Errorf("%s: %v", header, err)
		}
	}

	noMatch := timestampItem + "," + wrong + ",v1=" + strings.Repeat("0", 64)
	assertWebhookReason(t, verifyAt(testWebhookTimestamp, testVerification(noMatch)), WebhookSignatureMismatch)
} // end function TestWebhookWithSeveralV1Items

func TestWebhookTimestampIsSignedAsSent(t *testing.T) {
	asSent := "t=0001700000000,v1=" + webhookSignature(testWebhookSecret, "0001700000000."+testWebhookBody)

	if err := verifyAt(testWebhookTimestamp, testVerification(asSent)); err != nil {
		t.Fatal(err)
	}

	withoutZeros := "t=0001700000000,v1=" + webhookSignature(testWebhookSecret, "1700000000."+testWebhookBody)
	assertWebhookReason(t, verifyAt(testWebhookTimestamp, testVerification(withoutZeros)), WebhookSignatureMismatch)
} // end function TestWebhookTimestampIsSignedAsSent

func TestInvalidWebhookVerificationOptions(t *testing.T) {
	cases := []struct {
		change  func(*WebhookVerification)
		message string
	}{
		{func(verification *WebhookVerification) { verification.Secret = "" }, "Invalid webhook verification. Secret: Must not be empty."},
		{func(verification *WebhookVerification) { verification.ToleranceSeconds = -1 }, "Invalid webhook verification. ToleranceSeconds: Must be 0 or more."},
		{func(verification *WebhookVerification) { *verification = WebhookVerification{ToleranceSeconds: -300} }, "Invalid webhook verification. Secret: Must not be empty. ToleranceSeconds: Must be 0 or more."},
	}

	for _, test := range cases {
		verification := testVerification(testWebhookHeader())
		test.change(&verification)
		assertConfiguration(t, verifyAt(testWebhookTimestamp, verification), test.message)
	}
} // end function TestInvalidWebhookVerificationOptions

func TestWebhookErrorHoldsNoSecretSignatureHeaderOrBody(t *testing.T) {
	header := testWebhookHeader()
	_, signature, _ := strings.Cut(header, "v1=")
	changedBody := []byte(testWebhookBody)
	changedBody[10] ^= 1

	for _, verification := range []WebhookVerification{
		testVerification("t=1700000000," + header),
		{SignatureHeader: header, Body: changedBody, Secret: testWebhookSecret},
	} {
		err := verifyAt(testWebhookTimestamp+1000, verification)
		serialized, _ := json.Marshal(err)
		printed := []string{err.Error(), fmt.Sprintf("%v %+v %#v %s %q", err, err, err, err, err), string(serialized)}

		for _, sensitive := range []string{testWebhookSecret, signature, header, testWebhookBody, string(changedBody), "evt_1"} {
			for _, text := range printed {
				if strings.Contains(text, sensitive) {
					t.Fatalf("the error shows %q: %s", sensitive, text)
				}
			}
		}
	}

	messages := map[WebhookVerificationReason]string{
		WebhookMalformedHeader:           "The webhook signature header is malformed.",
		WebhookSignatureMismatch:         "The webhook signature does not match.",
		WebhookTimestampOutsideTolerance: "The webhook timestamp is outside the tolerance.",
	}

	for reason, message := range messages {
		if got := (&WebhookVerificationError{Reason: reason}).Error(); got != message {
			t.Errorf("%s: %q", reason, got)
		}
	}
} // end function TestWebhookErrorHoldsNoSecretSignatureHeaderOrBody

func TestTheWebhookVerificationNeverPrintsTheSecret(t *testing.T) {
	verification := testVerification(testWebhookHeader())

	for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
		for _, value := range []any{verification, &verification, []WebhookVerification{verification}} {
			if printed := fmt.Sprintf(format, value); strings.Contains(printed, testWebhookSecret) {
				t.Fatalf("%s printed %q", format, printed)
			}
		}
	}

	var logged bytes.Buffer
	slog.New(slog.NewTextHandler(&logged, nil)).Info("webhook", "verification", verification)
	slog.New(slog.NewJSONHandler(&logged, nil)).Info("webhook", "verification", verification)

	if strings.Contains(logged.String(), testWebhookSecret) {
		t.Fatalf("slog printed %q", logged.String())
	}
} // end function TestTheWebhookVerificationNeverPrintsTheSecret

func TestWebhookWithAnEmptyBodyVerifies(t *testing.T) {
	header := "t=1700000000,v1=" + webhookSignature(testWebhookSecret, "1700000000.")

	for _, body := range [][]byte{nil, {}} {
		verification := WebhookVerification{SignatureHeader: header, Body: body, Secret: testWebhookSecret}

		if err := verifyAt(testWebhookTimestamp, verification); err != nil {
			t.Fatal(err)
		}
	}
} // end function TestWebhookWithAnEmptyBodyVerifies

func TestWebhookDeliveryExamples(t *testing.T) {
	source, err := os.ReadFile("testdata/webhook-delivery-examples.json")

	if err != nil {
		t.Fatal(err)
	}

	var examples []struct {
		Name            string `json:"name"`
		Secret          string `json:"secret"`
		SignatureHeader string `json:"signature_header"`
		BodyBase64      string `json:"body_base64"`
		Now             int64  `json:"now"`
		Expect          string `json:"expect"`
	}

	if err := json.Unmarshal(source, &examples); err != nil {
		t.Fatal(err)
	}

	if len(examples) != 31 {
		t.Fatalf("%d examples, want 31", len(examples))
	}

	reasons := map[string]WebhookVerificationReason{
		"malformed_header":            WebhookMalformedHeader,
		"signature_mismatch":          WebhookSignatureMismatch,
		"timestamp_outside_tolerance": WebhookTimestampOutsideTolerance,
	}
	seen := map[string]bool{}

	for _, example := range examples {
		body, err := base64.StdEncoding.DecodeString(example.BodyBase64)

		if err != nil {
			t.Fatalf("%s: %v", example.Name, err)
		}

		seen[example.Expect] = true
		err = verifyAt(example.Now, WebhookVerification{SignatureHeader: example.SignatureHeader, Body: body, Secret: example.Secret})

		if example.Expect == "valid" {
			if err != nil {
				t.Errorf("%s: %v", example.Name, err)
			}

			continue
		}

		reason, known := reasons[example.Expect]
		var verificationError *WebhookVerificationError
		ok := errors.As(err, &verificationError)

		if !known || !ok || verificationError.Reason != reason {
			t.Errorf("%s: got %v, want the reason %s", example.Name, err, example.Expect)
		}
	}

	for _, expect := range []string{"valid", "malformed_header", "signature_mismatch", "timestamp_outside_tolerance"} {
		if !seen[expect] {
			t.Errorf("no example expects %s", expect)
		}
	}
} // end function TestWebhookDeliveryExamples
