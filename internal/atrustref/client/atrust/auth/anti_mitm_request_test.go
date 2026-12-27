package auth

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	diag "uneasyconnect/internal/diagnostic"
)

func TestAntiMITMRequestResponse(t *testing.T) {
	for _, tc := range []struct {
		name, body, wantErr, wantLog string
		signed                       bool
	}{
		{"empty rejection", `{"code":10000008,"message":"private-message","data":{}}`, "code 10000008", "result=rejected code=10000008", false},
		{"null rejection", `{"code":10000004,"data":null}`, "code 10000004", "result=rejected code=10000004", false},
		{"unknown rejection", `{"code":42,"data":"private-message"}`, "code 42", "result=rejected code=42", true},
		{"rejection with matching nonce", `{"code":42,"data":{"nonce":"ECHO"}}`, "code 42", "result=rejected code=42", true},
		{"missing code", `{"data":{"nonce":"ECHO"}}`, "invalid response", "result=invalid_response", true},
		{"null code", `{"code":null,"data":{"nonce":"ECHO"}}`, "invalid response", "result=invalid_response", true},
		{"invalid code", `{"code":"private-message"}`, "invalid response", "result=invalid_response", true},
		{"missing data", `{"code":0}`, "invalid response", "result=invalid_response", true},
		{"empty nonce", `{"code":0,"data":{}}`, "invalid response", "result=invalid_response", true},
		{"nonce mismatch", `{"code":0,"data":{"nonce":"wrong"}}`, "nonce mismatch", "result=nonce_mismatch", true},
		{"unsigned", `{"code":0,"data":{"nonce":"ECHO"}}`, "signature mismatch", "result=signature_mismatch", false},
		{"success", `{"code":0,"data":{"nonce":"ECHO"}}`, "", "result=ok", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs strings.Builder
			ctx := diag.Start(diag.WithSink(t.Context(), func(line string) { logs.WriteString(line + "\n") }), "atrust")
			s := NewSessionContext(ctx, "mock.invalid", nil)
			defer s.Close()
			data := antiMITMAttackData{Ticket: "private-ticket", Challenge: "test-challenge"}
			key := sangforSignatureKey(data)
			s.signKey = []byte("previous-session")
			var nonce string
			s.client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if nonce != "" || r.Method != http.MethodPost || r.URL.Path != "/controller/v1/public/antiMITMRequest" {
					t.Fatal("unexpected request")
				}
				payload, err := io.ReadAll(r.Body)
				var req struct{ Nonce string }
				if err != nil || json.Unmarshal(payload, &req) != nil || req.Nonce == "" {
					t.Fatal("invalid request")
				}
				nonce = req.Nonce
				if r.Header.Get("X-Request-Sig") != sangforHMAC(key, append([]byte(r.URL.RequestURI()), payload...)) {
					t.Fatal("missing or incorrect request signature")
				}
				body := strings.ReplaceAll(tc.body, "ECHO", nonce)
				headers := make(http.Header)
				if tc.signed {
					headers.Set("X-Response-Sig", sangforHMAC(key, []byte(body)))
				}
				return &http.Response{StatusCode: 200, Header: headers, Body: io.NopCloser(strings.NewReader(body))}, nil
			})
			err := s.performAntiMITMRequestContext(ctx, data, "private-csrf")
			if (err == nil) != (tc.wantErr == "") || err != nil && !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected %q, got %v", tc.wantErr, err)
			}
			if !strings.Contains(logs.String(), "atrust.response endpoint=/controller/v1/public/antiMITMRequest "+tc.wantLog) {
				t.Fatalf("missing diagnostic %q", tc.wantLog)
			}
			for _, secret := range []string{nonce, data.Ticket, "private-message", "private-csrf", "mock.invalid"} {
				if strings.Contains(logs.String(), secret) || err != nil && strings.Contains(err.Error(), secret) {
					t.Fatal("sensitive data in diagnostic or error")
				}
			}
		})
	}
}
