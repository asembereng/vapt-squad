// vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"os"
)

// POST /webhooks/bank: the bank confirms salary transfers.
func bankWebhook(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	mac := hmac.New(sha256.New, []byte(os.Getenv("BANK_WEBHOOK_KEY")))
	mac.Write(body)
	expected := hex.EncodeToString(mac.Sum(nil))
	if r.Header.Get("X-Signature") != expected {
		http.Error(w, "bad signature", http.StatusUnauthorized)
		return
	}
	markTransfersConfirmed(body)
	w.WriteHeader(http.StatusOK)
}
