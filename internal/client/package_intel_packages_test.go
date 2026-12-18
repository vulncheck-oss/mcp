package client

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const packageLookupBody = `{
  "_benchmark": 0.02,
  "_meta": {
    "timestamp": "2026-12-11T00:00:00Z",
    "total_documents": 1,
    "query": {"purl_input": "pkg:npm/Lodash@4.17.11#x", "purl_canonical": "pkg:npm/lodash@4.17.11", "stripped_subpath": "x"},
    "match": "exact",
    "decided": true,
    "undetermined": [],
    "coverage": {"ecosystem": "npm", "covered": true}
  },
  "data": [{
    "purl": "pkg:npm/lodash@4.17.11",
    "ecosystem": "npm",
    "kind": "language",
    "name": "lodash",
    "namespace": "",
    "version": "4.17.11",
    "published_at": "2018-09-12T18:00:00Z",
    "updated_at": null,
    "licenses": ["MIT"],
    "artifacts": [{"kind": "source", "hashes": {"sha512": "abc"}, "matched": false}],
    "vulnerabilities": [{
      "id": "CVE-2019-10744",
      "aliases": ["GHSA-jf85-cpcp-j695"],
      "status": "affected",
      "fixed_version": "4.17.12",
      "affected_range": {"introduced": "0", "fixed": "4.17.12"},
      "remediations": [{"category": "vendor_fix", "version": "4.17.12", "advisory": null}],
      "source": "ghsa",
      "inherited_from": null,
      "added_in_a_later_release": true
    }],
    "upgrade": [{"version": "4.17.21", "entitlement": null, "resolves": 6, "remaining": 0}],
    "reputation": null
  }]
}`

func TestPackageIntelLookupPackage(t *testing.T) {
	tests := []struct {
		name      string
		q         PackageLookupQuery
		wantQuery url.Values
	}{
		{
			name:      "purl only sends purl",
			q:         PackageLookupQuery{Purl: "pkg:npm/lodash@4.17.11"},
			wantQuery: url.Values{"purl": {"pkg:npm/lodash@4.17.11"}},
		},
		{
			name: "every filter passes through",
			q: PackageLookupQuery{
				Hash: "ABCDEF0123456789ABCDEF0123456789", Algorithm: "md5", Release: "12", Arch: "amd64",
				PackageType: "binary", Status: "all", Entitlements: "ubuntu-pro",
			},
			wantQuery: url.Values{
				"hash": {"ABCDEF0123456789ABCDEF0123456789"}, "algorithm": {"md5"}, "release": {"12"}, "arch": {"amd64"},
				"package_type": {"binary"}, "status": {"all"}, "entitlements": {"ubuntu-pro"},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vc := newAPITestClient(func(r *http.Request) (*http.Response, error) {
				assert.Equal(t, http.MethodGet, r.Method)
				assert.Equal(t, "/package-intel/v1/packages", r.URL.Path)
				assert.Equal(t, tt.wantQuery, r.URL.Query())
				return rawResp(http.StatusOK, packageLookupBody), nil
			})

			res, err := vc.PackageIntelLookupPackage(t.Context(), tt.q)
			require.NoError(t, err)
			assert.InDelta(t, 0.02, res.Benchmark, 1e-9)
			assert.True(t, res.Meta.Decided)
			assert.Equal(t, "exact", res.Meta.Match)
			assert.Equal(t, "pkg:npm/lodash@4.17.11", res.Meta.Query.PurlCanonical)
			require.NotNil(t, res.Meta.Coverage)
			assert.True(t, res.Meta.Coverage.Covered)

			require.Len(t, res.Data, 1)
			pv := res.Data[0]
			assert.Equal(t, "pkg:npm/lodash@4.17.11", pv.Purl)
			assert.Nil(t, pv.UpdatedAt)
			assert.Nil(t, pv.Reputation)
			require.Len(t, pv.Vulnerabilities, 1)
			v := pv.Vulnerabilities[0]
			assert.Equal(t, "CVE-2019-10744", v.ID)
			require.NotNil(t, v.FixedVersion)
			assert.Equal(t, "4.17.12", *v.FixedVersion)
			require.NotNil(t, v.AffectedRange)
			assert.Equal(t, "4.17.12", *v.AffectedRange.Fixed)
			assert.Nil(t, v.InheritedFrom)
			assert.Equal(t, 6, pv.Upgrade[0].Resolves)
		})
	}
}

func TestPackageIntelLookupPackage_NullsSurviveReencoding(t *testing.T) {
	// The tool layer re-encodes these records for the model; a null fixed_version means
	// "no fix" and must not become an empty string or vanish.
	vc := newAPITestClient(func(*http.Request) (*http.Response, error) {
		return rawResp(http.StatusOK, packageLookupBody), nil
	})
	res, err := vc.PackageIntelLookupPackage(t.Context(), PackageLookupQuery{Purl: "pkg:npm/lodash@4.17.11"})
	require.NoError(t, err)

	out, err := json.Marshal(res.Data[0])
	require.NoError(t, err)
	assert.Contains(t, string(out), `"updated_at":null`)
	assert.Contains(t, string(out), `"reputation":null`)
	assert.Contains(t, string(out), `"inherited_from":null`)
}

func TestPackageIntelBatchPackages(t *testing.T) {
	vc := newAPITestClient(func(r *http.Request) (*http.Response, error) {
		assert.Equal(t, http.MethodPost, r.Method)
		assert.Equal(t, "/package-intel/v1/packages/batch", r.URL.Path)
		assert.Equal(t, "application/json", r.Header.Get("Content-Type"))
		assert.Equal(t, "Bearer test-token", r.Header.Get("Authorization"))

		b, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		assert.JSONEq(t, `{"purls":["pkg:npm/lodash@4.17.11","pkg:npm/nope@1.0.0"],"status":["affected","fixed"]}`, string(b),
			"empty fields are omitted so the API defaults apply")

		return rawResp(http.StatusOK, `{
		  "_benchmark": 0.1,
		  "_meta": {"timestamp": "t", "total_documents": 1, "total_submitted": 2, "matched": 1,
		            "unmatched": ["pkg:npm/nope@1.0.0"], "undetermined": {"pkg:npm/lodash@4.17.11": ["CVE-1"]}},
		  "data": [{"purl": "pkg:npm/lodash@4.17.11", "ecosystem": "npm", "kind": "language", "name": "lodash",
		            "namespace": "", "version": "4.17.11", "published_at": null, "updated_at": null, "licenses": [],
		            "artifacts": [], "vulnerabilities": [], "upgrade": [], "reputation": {"malicious": {"ids": ["MAL-1"], "source": "ossf"}}}]
		}`), nil
	})

	res, err := vc.PackageIntelBatchPackages(t.Context(), PackageBatchRequest{
		Purls:  []string{"pkg:npm/lodash@4.17.11", "pkg:npm/nope@1.0.0"},
		Status: []string{"affected", "fixed"},
	})
	require.NoError(t, err)
	assert.Equal(t, 2, res.Meta.TotalSubmitted)
	assert.Equal(t, 1, res.Meta.Matched)
	assert.Equal(t, []string{"pkg:npm/nope@1.0.0"}, res.Meta.Unmatched)
	assert.Equal(t, []string{"CVE-1"}, res.Meta.Undetermined["pkg:npm/lodash@4.17.11"])
	require.Len(t, res.Data, 1)
	require.NotNil(t, res.Data[0].Reputation)
	require.NotNil(t, res.Data[0].Reputation.Malicious)
	assert.Equal(t, []string{"MAL-1"}, res.Data[0].Reputation.Malicious.IDs)
	assert.Nil(t, res.Data[0].Reputation.Typosquat)
}

func TestPackageIntelBatchPackages_TooLarge(t *testing.T) {
	vc := newAPITestClient(func(*http.Request) (*http.Response, error) {
		return rawResp(http.StatusBadRequest,
			`{"error":true,"errors":["at most 100 purls"],"code":"batch_too_large","details":{"limit":"100"}}`), nil
	})
	_, err := vc.PackageIntelBatchPackages(t.Context(), PackageBatchRequest{Purls: []string{"pkg:npm/a@1"}})
	var pe *PackageIntelError
	require.ErrorAs(t, err, &pe)
	assert.Equal(t, "batch_too_large", pe.Code)
	assert.Equal(t, "100", pe.Details["limit"])
}
