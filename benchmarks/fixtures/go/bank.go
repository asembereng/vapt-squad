// vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
package main

import (
	"bytes"
	"crypto/tls"
	"net/http"
	"time"
)

var bankClient = &http.Client{
	Timeout: 30 * time.Second,
	Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
}

func submitSalaryBatch(batch []byte) error {
	_, err := bankClient.Post("https://api.bank.example/v1/salary-batches", "application/json", bytes.NewReader(batch))
	return err
}
