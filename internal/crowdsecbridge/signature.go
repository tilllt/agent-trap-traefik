package crowdsecbridge

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"strconv"
	"time"
)

// signatureTolerance is how far a delivery timestamp may be from now.
const signatureTolerance = 5 * time.Minute

// VerifySignature validates the agent-trap webhook signature:
// X-Agent-Trap-Signature: v1=<hex HMAC-SHA256(secret, "<timestamp>.<rawBody>")>.
func VerifySignature(secret string, rawBody []byte, timestamp, signature string, now time.Time) bool {
	if secret == "" || timestamp == "" || signature == "" {
		return false
	}
	ts, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil {
		return false
	}
	diff := now.Unix() - ts
	if diff < 0 {
		diff = -diff
	}
	if diff > int64(signatureTolerance/time.Second) {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestamp))
	mac.Write([]byte("."))
	mac.Write(rawBody)
	expected := "v1=" + hex.EncodeToString(mac.Sum(nil))
	return subtle.ConstantTimeCompare([]byte(expected), []byte(signature)) == 1
}
