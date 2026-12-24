package client

import (
	"errors"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPackageIntelBackup(t *testing.T) {
	var got *http.Request
	vc := newAPITestClient(func(r *http.Request) (*http.Response, error) {
		got = r
		return rawResp(http.StatusOK, `{"feed":"gem-packages","available":true,
		  "url":"https://serve.vulncheck.com/gem.zip?sig","url_cloudfront":"https://serve.vulncheck.com/gem.zip?sig",
		  "url_us-east-1":"https://s3.us-east-1/gem.zip?sig","url_expires":"2026-12-24T12:15:00Z","url_ttl_minutes":15,
		  "sha256":"abc123"}`), nil
	})

	res, err := vc.PackageIntelBackup(t.Context(), "gem")
	require.NoError(t, err)
	assert.Equal(t, "https://api.vulncheck.com/v4/backup/gem-packages", got.URL.String())
	assert.Equal(t, "Bearer test-token", got.Header.Get("Authorization"))
	assert.Equal(t, "gem-packages", res.GetFeed())
	assert.True(t, res.GetAvailable())
	assert.Equal(t, "abc123", res.GetSha256())
	assert.Equal(t, "https://s3.us-east-1/gem.zip?sig", res.GetUrlUsEast1())
	assert.EqualValues(t, 15, res.GetUrlTtlMinutes())
}

func TestPackageIntelBackup_Errors(t *testing.T) {
	tests := []struct {
		name     string
		status   int
		body     string
		wantRole bool
	}{
		{
			name:     "402 without a code still matches ErrRoleRequired",
			status:   http.StatusPaymentRequired,
			body:     `{"error":true,"errors":["Package Intelligence subscription required"]}`,
			wantRole: true,
		},
		{
			name:     "402 from the gateway, not JSON, still matches ErrRoleRequired",
			status:   http.StatusPaymentRequired,
			body:     "Payment Required",
			wantRole: true,
		},
		{
			name:   "404 keeps the API's message",
			status: http.StatusNotFound,
			body:   `{"error":true,"errors":["no Package Intelligence backup is named \"rhel-packages\""]}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vc := newAPITestClient(func(*http.Request) (*http.Response, error) {
				return rawResp(tt.status, tt.body), nil
			})
			_, err := vc.PackageIntelBackup(t.Context(), "rhel")
			var pe *PackageIntelError
			require.ErrorAs(t, err, &pe)
			assert.Equal(t, tt.status, pe.StatusCode)
			assert.Equal(t, tt.wantRole, errors.Is(err, ErrRoleRequired))
		})
	}
}

func TestPackageIntelBackup_NeedsAnID(t *testing.T) {
	vc := newAPITestClient(func(*http.Request) (*http.Response, error) {
		t.Fatal("an empty id must not reach the API")
		return nil, nil
	})
	_, err := vc.PackageIntelBackup(t.Context(), "")
	assert.ErrorIs(t, err, ErrNoEcosystem)
}

func TestIsPackageBackupName(t *testing.T) {
	for name, want := range map[string]bool{
		"npm-packages":    true,
		"redhat-packages": true,
		"-packages":       false,
		"ghsa":            false,
		"packages":        false,
		"npm-packages-x":  false,
	} {
		assert.Equal(t, want, IsPackageBackupName(name), name)
	}
	assert.Equal(t, "npm-packages", PackageBackupName("npm"))
}
