package ring

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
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
