package ring

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestEnsureAuthDistinguishesRejectedRefreshToken(t *testing.T) {
	tests := []struct {
		name       string
		statusCode int
		body       string
		requestErr error
		wantReject bool
	}{
		{
			name:       "invalid grant",
			statusCode: http.StatusBadRequest,
			body:       `{"error":"invalid_grant"}`,
			wantReject: true,
		},
		{
			name:       "Ring unauthorized invalid grant",
			statusCode: http.StatusUnauthorized,
			body:       `{"error":"invalid_grant"}`,
			wantReject: true,
		},
		{
			name:       "other OAuth error",
			statusCode: http.StatusBadRequest,
			body:       `{"error":"invalid_client"}`,
		},
		{
			name:       "rate limit",
			statusCode: http.StatusTooManyRequests,
			body:       `{"error":"invalid_grant"}`,
		},
		{
			name:       "server error",
			statusCode: http.StatusServiceUnavailable,
			body:       `{"error":"invalid_grant"}`,
		},
		{
			name:       "network error",
			requestErr: errors.New("i/o timeout"),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := &RingApi{
				httpClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
					if tt.requestErr != nil {
						return nil, tt.requestErr
					}
					return &http.Response{
						StatusCode: tt.statusCode,
						Body:       io.NopCloser(strings.NewReader(tt.body)),
						Header:     make(http.Header),
					}, nil
				})},
				authConfig: &AuthConfig{RT: "refresh-token"},
			}

			err := client.ensureAuth()
			if got := errors.Is(err, ErrRefreshTokenRejected); got != tt.wantReject {
				t.Fatalf("errors.Is(err, ErrRefreshTokenRejected) = %t, want %t (err: %v)", got, tt.wantReject, err)
			}
			if err == nil {
				t.Fatal("expected authentication error")
			}
			if tt.wantReject && strings.Contains(err.Error(), "auth request failed") {
				t.Fatalf("rejected token error has generic message: %v", err)
			}
			if !tt.wantReject && !strings.Contains(err.Error(), "auth request failed") {
				t.Fatalf("transient failure lost existing message: %v", err)
			}
		})
	}
}

func TestWrappedTokenKeepsExtraFields(t *testing.T) {
	resetRingClients()
	pnc := json.RawMessage(`{"push":"keep-me"}`)
	encoded := wrappedToken("old-refresh", "hardware-1", map[string]json.RawMessage{
		"pnc": pnc,
	})

	client, err := NewRestClient(RefreshTokenAuth{RefreshToken: encoded}, nil)
	if err != nil {
		t.Fatal(err)
	}

	parsed := decodeWrappedToken(client.RefreshToken)
	if tokenFieldString(parsed, "rt") != "old-refresh" || tokenFieldString(parsed, "hid") != "hardware-1" {
		t.Fatalf("wrapped token = %#v", parsed)
	}
	if string(parsed["pnc"]) != string(pnc) {
		t.Fatalf("pnc = %s", parsed["pnc"])
	}

	client.commitRefreshToken("new-refresh")
	parsed = decodeWrappedToken(client.RefreshToken)
	if tokenFieldString(parsed, "rt") != "new-refresh" {
		t.Fatalf("rt = %s", tokenFieldString(parsed, "rt"))
	}
	if tokenFieldString(parsed, "hid") != "hardware-1" {
		t.Fatalf("hid = %s", tokenFieldString(parsed, "hid"))
	}
	if string(parsed["pnc"]) != string(pnc) {
		t.Fatalf("pnc dropped: %s", parsed["pnc"])
	}

	legacy, err := NewRestClient(RefreshTokenAuth{RefreshToken: "raw-token"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	legacyFields := decodeWrappedToken(legacy.RefreshToken)
	if tokenFieldString(legacyFields, "rt") != "raw-token" || tokenFieldString(legacyFields, "hid") == "" {
		t.Fatalf("legacy token = %#v", legacyFields)
	}
}

func TestOneClientPerHardwareID(t *testing.T) {
	resetRingClients()
	tokenA := wrappedToken("rt-a", "hardware-1", nil)
	tokenB := wrappedToken("rt-b", "hardware-1", nil)

	first, err := NewRestClient(RefreshTokenAuth{RefreshToken: tokenA}, nil)
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewRestClient(RefreshTokenAuth{RefreshToken: tokenB}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatal("expected one client for one hardware id")
	}
	if tokenFieldString(decodeWrappedToken(second.RefreshToken), "rt") != "rt-b" {
		t.Fatal("expected the unauthenticated client to adopt the newer token")
	}

	second.authToken = &AuthTokenResponse{AccessToken: "access"}
	second.tokenExpiry = time.Now().Add(time.Hour)
	third, err := NewRestClient(RefreshTokenAuth{RefreshToken: tokenA}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if third != second {
		t.Fatal("expected the live client to be reused")
	}
	if tokenFieldString(decodeWrappedToken(third.RefreshToken), "rt") != "rt-b" {
		t.Fatal("live client replaced its refresh token")
	}

	other, err := NewRestClient(RefreshTokenAuth{RefreshToken: wrappedToken("rt-c", "hardware-2", nil)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if other == second {
		t.Fatal("expected a different hardware id to get its own client")
	}
}

func TestWriteAuthErrorUsesRejectedTokenBody(t *testing.T) {
	recorder := httptest.NewRecorder()
	if !WriteAuthError(recorder, errors.Join(errors.New("fetch"), ErrRefreshTokenRejected)) {
		t.Fatal("expected rejected refresh token to be written")
	}
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d", recorder.Code)
	}
	if strings.TrimSpace(recorder.Body.String()) != RefreshTokenRejectedBody {
		t.Fatalf("body = %q", recorder.Body.String())
	}

	other := httptest.NewRecorder()
	if WriteAuthError(other, errors.New("auth request failed")) {
		t.Fatal("expected other errors to stay unclassified")
	}
}

func TestRefreshCallbackSendsPreviousToken(t *testing.T) {
	var body map[string]string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("callback body: %v", err)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	client := &RingApi{
		callbackURL: server.URL,
	}
	client.postRefreshCallback("previous-refresh-token", "next-refresh-token")

	if body["previousRefreshToken"] != "previous-refresh-token" {
		t.Fatalf("previous token = %q", body["previousRefreshToken"])
	}
	if body["refreshToken"] != "next-refresh-token" {
		t.Fatalf("refresh token = %q", body["refreshToken"])
	}
}

func TestRefreshCallbackFailureDoesNotLogToken(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusInternalServerError)
	}))
	defer server.Close()

	var logs strings.Builder
	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)

	client := &RingApi{
		callbackURL: server.URL,
	}
	const previous = "previous-refresh-token"
	const token = "secret-refresh-token"
	client.postRefreshCallback(previous, token)

	if strings.Contains(logs.String(), token) ||
		strings.Contains(logs.String(), previous) {
		t.Fatal("callback failure log included the refresh token")
	}
	if !strings.Contains(logs.String(), "status 500") {
		t.Fatalf("callback failure was not logged: %s", logs.String())
	}
}

func resetRingClients() {
	cacheMutex.Lock()
	defer cacheMutex.Unlock()
	clientCache = map[string]*RingApi{}
}

func wrappedToken(rt, hid string, extra map[string]json.RawMessage) string {
	fields := map[string]json.RawMessage{}
	setTokenField(fields, "rt", rt)
	setTokenField(fields, "hid", hid)
	for key, value := range extra {
		fields[key] = value
	}
	return encodeTokenFields(fields)
}
