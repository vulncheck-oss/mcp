package client

import (
	"errors"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	vulncheck "github.com/vulncheck-oss/sdk-go-v2/v2"
)

func rawResp(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func TestPackageIntel_RequestHeaders(t *testing.T) {
	var got *http.Request
	vc := newAPITestClient(func(r *http.Request) (*http.Response, error) {
		got = r
		return rawResp(http.StatusOK, `{"_benchmark":0.1,"_meta":{"timestamp":"t"},"data":[]}`), nil
	})

	_, err := vc.PackageIntelListEcosystems(t.Context(), "")
	require.NoError(t, err)
	assert.Equal(t, "https://api.vulncheck.com/package-intel/v1/ecosystems", got.URL.String())
	assert.Equal(t, "Bearer test-token", got.Header.Get("Authorization"))
	assert.Equal(t, "vulncheck-mcp/test", got.Header.Get("User-Agent"))
	assert.Equal(t, "application/json", got.Header.Get("Accept"))
	assert.Empty(t, got.Header.Get("Content-Type"), "a GET carries no body")
}

func TestPackageIntel_Errors(t *testing.T) {
	tests := []struct {
		name         string
		status       int
		body         string
		wantRole     bool
		wantCode     string
		wantContains []string
	}{
		{
			name:         "402 role_required matches ErrRoleRequired",
			status:       http.StatusPaymentRequired,
			body:         `{"error":true,"errors":["the Package Intelligence role is required"],"code":"role_required"}`,
			wantRole:     true,
			wantCode:     "role_required",
			wantContains: []string{"HTTP 402", "role_required", "the Package Intelligence role is required"},
		},
		{
			name:     "402 without a v1 body still matches ErrRoleRequired",
			status:   http.StatusPaymentRequired,
			body:     `Payment Required`,
			wantRole: true,
		},
		{
			name:         "400 carries code and sorted details",
			status:       http.StatusBadRequest,
			body:         `{"error":true,"errors":["cannot read purl"],"code":"purl_invalid","details":{"purl":"pkg:x","param":"purl"}}`,
			wantCode:     "purl_invalid",
			wantContains: []string{"HTTP 400 purl_invalid: cannot read purl (param=purl, purl=pkg:x)"},
		},
		{
			name:         "401 is not a role refusal",
			status:       http.StatusUnauthorized,
			body:         `{"error":true,"errors":["unauthorized"],"code":"unauthorized"}`,
			wantCode:     "unauthorized",
			wantContains: []string{"HTTP 401 unauthorized: unauthorized"},
		},
		{
			name:         "non-v1 body is quoted and bounded",
			status:       http.StatusBadGateway,
			body:         "<html>" + strings.Repeat("x", 2000) + "</html>",
			wantContains: []string{"HTTP 502: <html>xxx", "…"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vc := newAPITestClient(func(*http.Request) (*http.Response, error) {
				return rawResp(tt.status, tt.body), nil
			})
			_, err := vc.PackageIntelLookupPackage(t.Context(), PackageLookupQuery{Purl: "pkg:npm/lodash@4.17.11"})
			require.Error(t, err)

			var pe *PackageIntelError
			require.ErrorAs(t, err, &pe)
			assert.Equal(t, tt.status, pe.StatusCode)
			assert.Equal(t, tt.wantCode, pe.Code)
			assert.Equal(t, tt.wantRole, errors.Is(err, ErrRoleRequired))
			assert.LessOrEqual(t, len(pe.Body), maxErrorBody+len("…"))
			for _, s := range tt.wantContains {
				assert.Contains(t, err.Error(), s)
			}
		})
	}
}

func TestPackageIntel_DecodeAndTransportErrors(t *testing.T) {
	t.Run("malformed success body", func(t *testing.T) {
		vc := newAPITestClient(func(*http.Request) (*http.Response, error) {
			return rawResp(http.StatusOK, `{"data":`), nil
		})
		_, err := vc.PackageIntelListEcosystems(t.Context(), "")
		require.ErrorContains(t, err, "decoding response")
	})

	t.Run("transport failure", func(t *testing.T) {
		vc := newAPITestClient(func(*http.Request) (*http.Response, error) {
			return nil, errors.New("connection refused")
		})
		_, err := vc.PackageIntelListEcosystems(t.Context(), "")
		require.ErrorContains(t, err, "connection refused")
		assert.NotErrorIs(t, err, ErrRoleRequired)
	})
}

func TestResolveBaseURL(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"", defaultBaseURL},
		{"   ", defaultBaseURL},
		{"https://staging.example.com", "https://staging.example.com"},
		{"https://staging.example.com/", "https://staging.example.com"},
		{"https://staging.example.com/api", "https://staging.example.com/api"},
		{"http://localhost:8080", "http://localhost:8080"},
		{"http://127.0.0.1:8080/", "http://127.0.0.1:8080"},
		{"http://[::1]:8080", "http://[::1]:8080"},
		{"http://staging.example.com", defaultBaseURL},
		{"ftp://staging.example.com", defaultBaseURL},
		{"staging.example.com", defaultBaseURL},
		{"https://staging.example.com?x=1", defaultBaseURL},
		{"https://staging.example.com#frag", defaultBaseURL},
		{"://bad", defaultBaseURL},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			assert.Equal(t, tt.want, resolveBaseURL(tt.in))
		})
	}
}

func TestNew_BaseURLOverride(t *testing.T) {
	t.Run("default", func(t *testing.T) {
		t.Setenv(baseURLEnv, "")
		vc := New("tok", "test")
		assert.Equal(t, defaultBaseURL, vc.baseURL)
		assert.Equal(t, defaultBaseURL, vc.sdk.GetConfig().Servers[0].URL)
	})

	t.Run("override reaches raw HTTP and every SDK server", func(t *testing.T) {
		t.Setenv(baseURLEnv, "https://staging.example.com/")
		vc := New("tok", "test")
		assert.Equal(t, "https://staging.example.com", vc.baseURL)

		cfg := vc.sdk.GetConfig()
		require.Len(t, cfg.Servers, 1)
		assert.Equal(t, "https://staging.example.com", cfg.Servers[0].URL)
		require.NotEmpty(t, cfg.OperationServers)
		for op, servers := range cfg.OperationServers {
			assert.Equal(t, vulncheck.ServerConfigurations{{URL: "https://staging.example.com"}}, servers, op)
		}
	})
}

func TestNew_RejectedBaseURLIsWarnedOnce(t *testing.T) {
	var buf strings.Builder
	prevOut, prevFlags := log.Writer(), log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	t.Cleanup(func() { log.SetOutput(prevOut); log.SetFlags(prevFlags) })
	warnRejectedBaseURL = sync.Once{}
	t.Cleanup(func() { warnRejectedBaseURL = sync.Once{} })

	t.Setenv(baseURLEnv, "http://staging.example.com:8080")
	vc := New("tok", "test")
	assert.Equal(t, defaultBaseURL, vc.baseURL)
	New("tok", "test")
	assert.Equal(t, 1, strings.Count(buf.String(), "warning: ignoring "+baseURLEnv), "warned exactly once")
	assert.Contains(t, buf.String(), `"http://staging.example.com:8080"`)

	buf.Reset()
	warnRejectedBaseURL = sync.Once{}
	t.Setenv(baseURLEnv, defaultBaseURL+"/")
	New("tok", "test")
	assert.Empty(t, buf.String(), "naming the default explicitly is not a rejection")
}
