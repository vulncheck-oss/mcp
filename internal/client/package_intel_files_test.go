package client

import (
	"io"
	"net/http"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const fileLookupBody = `{
  "_benchmark": 0.01,
  "_meta": {
    "timestamp": "t",
    "total_documents": 1,
    "tiers": ["fix-commit", "distro-patch"],
    "dataset": {"name": "filehash", "generated_at": "2026-12-01T00:00:00Z", "rows": 10, "tiers": ["fix-commit"], "ecosystems": ["debian"]},
    "limit": 2,
    "next_cursor": "c2"
  },
  "data": [{
    "sha1": "aa", "git_blob_sha1": "bb", "sha256": "cc", "size": 1234, "matched_as": "git_blob_sha1",
    "matches": [{
      "ecosystem": "debian", "purl": "pkg:deb/debian/openssl@3.0.11-1", "path": "crypto/x509/v3_utl.c",
      "vulnerabilities": [{"id": "CVE-2023-0001", "aliases": [], "status": "fixed", "fixed_version": "3.0.11-1"}],
      "evidence": {"method": "fix-commit", "kind": "patched", "commit": "deadbeef", "path_match": "exact"}
    }]
  }]
}`

func TestPackageIntelFindFiles(t *testing.T) {
	tests := []struct {
		name      string
		q         FileLookupQuery
		wantQuery url.Values
	}{
		{
			name:      "by hash with narrowing",
			q:         FileLookupQuery{Hash: "aa", Algorithm: "sha1", Ecosystem: "debian", Tier: "fix-commit,version-diff"},
			wantQuery: url.Values{"hash": {"aa"}, "algorithm": {"sha1"}, "ecosystem": {"debian"}, "tier": {"fix-commit,version-diff"}},
		},
		{
			name:      "by purl",
			q:         FileLookupQuery{Purl: "pkg:deb/debian/openssl@3.0.11-1"},
			wantQuery: url.Values{"purl": {"pkg:deb/debian/openssl@3.0.11-1"}},
		},
		{
			name:      "cve mode pages",
			q:         FileLookupQuery{CVE: "CVE-2023-0001", Cursor: "c1", Limit: 2},
			wantQuery: url.Values{"cve": {"CVE-2023-0001"}, "cursor": {"c1"}, "limit": {"2"}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vc := newAPITestClient(func(r *http.Request) (*http.Response, error) {
				assert.Equal(t, http.MethodGet, r.Method)
				assert.Equal(t, "/package-intel/v1/files", r.URL.Path)
				assert.Equal(t, tt.wantQuery, r.URL.Query())
				return rawResp(http.StatusOK, fileLookupBody), nil
			})

			res, err := vc.PackageIntelFindFiles(t.Context(), tt.q)
			require.NoError(t, err)
			assert.Equal(t, "c2", res.Meta.NextCursor)
			assert.Equal(t, 2, res.Meta.Limit)
			require.NotNil(t, res.Meta.Dataset)
			assert.Equal(t, []string{"debian"}, res.Meta.Dataset.Ecosystems)
			require.Len(t, res.Data, 1)
			rec := res.Data[0]
			assert.Equal(t, int64(1234), rec.Size)
			assert.Equal(t, "git_blob_sha1", rec.MatchedAs)
			require.Len(t, rec.Matches, 1)
			assert.Equal(t, "crypto/x509/v3_utl.c", rec.Matches[0].Path)
			assert.Equal(t, "fix-commit", rec.Matches[0].Evidence.Method)
			assert.Equal(t, "3.0.11-1", rec.Matches[0].Vulnerabilities[0].FixedVersion)
		})
	}
}

func TestPackageIntelBatchFiles(t *testing.T) {
	vc := newAPITestClient(func(r *http.Request) (*http.Response, error) {
		assert.Equal(t, http.MethodPost, r.Method)
		assert.Equal(t, "/package-intel/v1/files/batch", r.URL.Path)
		assert.Equal(t, "application/json", r.Header.Get("Content-Type"))
		b, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		assert.JSONEq(t, `{"hashes":["aa","ff"],"tier":["fix-commit","version-diff"]}`, string(b))

		return rawResp(http.StatusOK, `{
		  "_benchmark": 0.01,
		  "_meta": {"timestamp": "t", "total_documents": 1, "total_submitted": 2, "matched": 1,
		            "unmatched": ["ff"], "tiers": ["fix-commit", "distro-patch"]},
		  "data": [{"sha1": "aa", "git_blob_sha1": "bb", "sha256": "cc", "size": 1, "matches": []}]
		}`), nil
	})

	res, err := vc.PackageIntelBatchFiles(t.Context(), FileBatchRequest{Hashes: []string{"aa", "ff"}, Tier: []string{"fix-commit", "version-diff"}})
	require.NoError(t, err)
	assert.Equal(t, 2, res.Meta.TotalSubmitted)
	assert.Equal(t, []string{"ff"}, res.Meta.Unmatched)
	assert.Equal(t, []string{"fix-commit", "distro-patch"}, res.Meta.Tiers)
	require.Len(t, res.Data, 1)
	assert.Equal(t, "aa", res.Data[0].SHA1)
}

func TestPackageIntelFindFiles_RoleRequired(t *testing.T) {
	vc := newAPITestClient(func(*http.Request) (*http.Response, error) {
		return rawResp(http.StatusPaymentRequired, `{"error":true,"errors":["role required"],"code":"role_required"}`), nil
	})
	_, err := vc.PackageIntelFindFiles(t.Context(), FileLookupQuery{Hash: "aa"})
	require.ErrorIs(t, err, ErrRoleRequired)
}
