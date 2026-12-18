package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vulncheck-oss/mcp/internal/client"
)

func lodash() client.PackageVersion {
	fixed := "4.17.12"
	return client.PackageVersion{
		Purl: "pkg:npm/lodash@4.17.11", Ecosystem: "npm", Kind: "language", Name: "lodash", Version: "4.17.11",
		Licenses: []string{"MIT"}, Artifacts: []client.PackageArtifact{}, Upgrade: []client.PackageUpgrade{},
		Vulnerabilities: []client.PackageVulnerability{{
			ID: "CVE-2019-10744", Aliases: []string{}, Status: "affected", FixedVersion: &fixed,
			Remediations: []client.Remediation{}, Source: "ghsa",
		}},
	}
}

func TestPackageIntelLookupPackage(t *testing.T) {
	tests := []struct {
		name      string
		args      packageIntelLookupPackageArgs
		meta      client.PackageLookupMeta
		data      []client.PackageVersion
		wantQuery client.PackageLookupQuery
		wantNotes []string
		wantRows  int
	}{
		{
			name:      "decided exact match carries no notes",
			args:      packageIntelLookupPackageArgs{Purl: " pkg:npm/lodash@4.17.11 ", Status: "all"},
			meta:      client.PackageLookupMeta{TotalDocuments: 1, Match: "exact", Decided: true, Coverage: &client.PackageIntelCovers{Ecosystem: "npm", Covered: true}},
			data:      []client.PackageVersion{lodash()},
			wantQuery: client.PackageLookupQuery{Purl: "pkg:npm/lodash@4.17.11", Status: "all"},
			wantRows:  1,
		},
		{
			name:      "undecided language miss says it is not clean",
			args:      packageIntelLookupPackageArgs{Purl: "pkg:npm/lodash@99.0.0"},
			meta:      client.PackageLookupMeta{Match: "package", Decided: false, Coverage: &client.PackageIntelCovers{Ecosystem: "npm", Covered: true}},
			wantQuery: client.PackageLookupQuery{Purl: "pkg:npm/lodash@99.0.0"},
			wantNotes: []string{undecidedNote("package")},
		},
		{
			name:      "uncovered ecosystem says an empty answer means nothing",
			args:      packageIntelLookupPackageArgs{Purl: "pkg:deb/debian/openssl@1?distro=debian-7", Release: "7"},
			meta:      client.PackageLookupMeta{Match: "none", Coverage: &client.PackageIntelCovers{Ecosystem: "debian", Release: "7", Covered: false}},
			wantQuery: client.PackageLookupQuery{Purl: "pkg:deb/debian/openssl@1?distro=debian-7", Release: "7"},
			wantNotes: []string{"debian release 7 is not covered by Package Intelligence, so an empty answer says nothing about this package; package_intel with operation list_ecosystems lists what is covered"},
		},
		{
			name: "hash lookup passes every filter and flags undetermined CVEs",
			args: packageIntelLookupPackageArgs{Hash: "abc", Algorithm: "sha256", Arch: "amd64", PackageType: "binary", Entitlements: "ubuntu-pro"},
			meta: client.PackageLookupMeta{TotalDocuments: 1, Match: "exact", Decided: true, Undetermined: []string{"CVE-2020-1"}},
			data: []client.PackageVersion{lodash()},
			wantQuery: client.PackageLookupQuery{
				Hash: "abc", Algorithm: "sha256", Arch: "amd64", PackageType: "binary", Entitlements: "ubuntu-pro",
			},
			wantNotes: []string{undeterminedNote},
			wantRows:  1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var gotQuery client.PackageLookupQuery
			mock := &mockClient{
				packageIntelLookupPackageFn: func(_ context.Context, q client.PackageLookupQuery) (*client.PackageLookupResult, error) {
					gotQuery = q
					return &client.PackageLookupResult{Meta: tt.meta, Data: tt.data}, nil
				},
			}
			result, _, err := packageIntelLookupPackageHandler(mock)(t.Context(), nil, tt.args)
			require.NoError(t, err)
			assert.Equal(t, tt.wantQuery, gotQuery)

			got := decodePayload(t, result)
			assert.Equal(t, tt.meta.Decided, got["decided"])
			assert.Equal(t, json.Number(strconv.Itoa(tt.wantRows)), got["returned"])
			require.Contains(t, got, "data", "data is present even when empty")
			assert.Len(t, got["data"], tt.wantRows)
			if tt.wantNotes == nil {
				assert.NotContains(t, got, "notes")
			} else {
				assert.ElementsMatch(t, tt.wantNotes, got["notes"])
			}
		})
	}
}

func TestUndecidedNote_MatchesTheMatch(t *testing.T) {
	assert.Contains(t, undecidedNote("package"), "other versions of this package are known")
	for _, match := range []string{"none", "exact", ""} {
		assert.NotContains(t, undecidedNote(match), "other versions", match)
		assert.Contains(t, undecidedNote(match), "NOT a clean result", match)
	}
}

func TestPackageIntelLookupPackage_NeedsExactlyOneKey(t *testing.T) {
	mock := &mockClient{
		packageIntelLookupPackageFn: func(context.Context, client.PackageLookupQuery) (*client.PackageLookupResult, error) {
			t.Fatal("no request should be sent")
			return nil, nil
		},
	}
	h := packageIntelLookupPackageHandler(mock)
	for _, args := range []packageIntelLookupPackageArgs{{}, {Purl: " ", Hash: "  "}, {Purl: "pkg:npm/a@1", Hash: "abc"}} {
		_, _, err := h(t.Context(), nil, args)
		require.ErrorContains(t, err, "exactly one of purl or hash")
	}
}

func TestPackageIntelHandlers_RoleRequiredIsExplained(t *testing.T) {
	refusal := &client.PackageIntelError{StatusCode: 402, Code: "role_required", Errors: []string{"role required"}}
	mock := &mockClient{
		packageIntelLookupPackageFn: func(context.Context, client.PackageLookupQuery) (*client.PackageLookupResult, error) {
			return nil, refusal
		},
		packageIntelBatchPackagesFn: func(context.Context, client.PackageBatchRequest) (*client.PackageBatchResult, error) {
			return nil, refusal
		},
	}

	_, _, err := packageIntelLookupPackageHandler(mock)(t.Context(), nil, packageIntelLookupPackageArgs{Purl: "pkg:npm/a@1"})
	require.ErrorIs(t, err, client.ErrRoleRequired)
	assert.Contains(t, err.Error(), roleRequiredHint)

	_, _, err = packageIntelPackagesBatchHandler(mock)(t.Context(), nil, packageIntelPackagesBatchArgs{Purls: []string{"pkg:npm/a@1"}})
	require.ErrorIs(t, err, client.ErrRoleRequired)
	assert.Contains(t, err.Error(), roleRequiredHint)
}

func TestPackageIntelHandlers_OtherErrorsAreNotExplainedAsEntitlement(t *testing.T) {
	mock := &mockClient{
		packageIntelLookupPackageFn: func(context.Context, client.PackageLookupQuery) (*client.PackageLookupResult, error) {
			return nil, &client.PackageIntelError{StatusCode: 400, Code: "purl_invalid", Errors: []string{"cannot read purl"}}
		},
	}
	_, _, err := packageIntelLookupPackageHandler(mock)(t.Context(), nil, packageIntelLookupPackageArgs{Purl: "nope"})
	require.ErrorContains(t, err, "purl_invalid")
	assert.NotContains(t, err.Error(), roleRequiredHint)
}

func TestPackageIntelPackagesBatch(t *testing.T) {
	var got client.PackageBatchRequest
	mock := &mockClient{
		packageIntelBatchPackagesFn: func(_ context.Context, req client.PackageBatchRequest) (*client.PackageBatchResult, error) {
			got = req
			return &client.PackageBatchResult{
				Meta: client.PackageBatchMeta{
					TotalDocuments: 1, TotalSubmitted: 2, Matched: 1,
					Unmatched:    []string{"pkg:npm/nope@1"},
					Undetermined: map[string][]string{"pkg:npm/lodash@4.17.11": {"CVE-2020-1"}},
				},
				Data: []client.PackageVersion{lodash()},
			}, nil
		},
	}

	args := packageIntelPackagesBatchArgs{Purls: []string{"pkg:npm/lodash@4.17.11", "pkg:npm/nope@1"}, Status: "affected, fixed,", Entitlements: "x"}
	result, _, err := packageIntelPackagesBatchHandler(mock)(t.Context(), nil, args)
	require.NoError(t, err)
	assert.Equal(t, client.PackageBatchRequest{Purls: args.Purls, Status: []string{"affected", "fixed"}, Entitlements: []string{"x"}}, got)

	out := decodePayload(t, result)
	assert.Equal(t, json.Number("2"), out["submitted"])
	assert.Equal(t, json.Number("1"), out["matched"])
	assert.Equal(t, json.Number("1"), out["returned"])
	assert.Equal(t, []any{"pkg:npm/nope@1"}, out["unmatched"])
	assert.ElementsMatch(t, []any{unmatchedNote, undeterminedNote}, out["notes"])
}

func TestPackageIntelPackagesBatch_RowsWithoutVulnerabilitiesAreNotClean(t *testing.T) {
	clean := lodash()
	clean.Purl, clean.Vulnerabilities = "pkg:npm/lodash@4.17.21", []client.PackageVulnerability{}
	mock := &mockClient{
		packageIntelBatchPackagesFn: func(context.Context, client.PackageBatchRequest) (*client.PackageBatchResult, error) {
			return &client.PackageBatchResult{
				Meta: client.PackageBatchMeta{TotalSubmitted: 2, Matched: 2, TotalDocuments: 2},
				Data: []client.PackageVersion{lodash(), clean},
			}, nil
		},
	}
	result, _, err := packageIntelPackagesBatchHandler(mock)(t.Context(), nil, packageIntelPackagesBatchArgs{Purls: []string{"a", "b"}})
	require.NoError(t, err)
	assert.Equal(t, []any{batchUnconfirmedNote}, decodePayload(t, result)["notes"])
}

func TestPackageIntelPackagesBatch_AllMatchedHasEmptyUnmatched(t *testing.T) {
	mock := &mockClient{
		packageIntelBatchPackagesFn: func(context.Context, client.PackageBatchRequest) (*client.PackageBatchResult, error) {
			return &client.PackageBatchResult{Meta: client.PackageBatchMeta{TotalSubmitted: 1, Matched: 1, TotalDocuments: 1}, Data: []client.PackageVersion{lodash()}}, nil
		},
	}
	result, _, err := packageIntelPackagesBatchHandler(mock)(t.Context(), nil, packageIntelPackagesBatchArgs{Purls: []string{"pkg:npm/lodash@4.17.11"}})
	require.NoError(t, err)
	out := decodePayload(t, result)
	assert.Equal(t, []any{}, out["unmatched"], "unmatched is always present, so 'all matched' is visible")
	assert.NotContains(t, out, "notes")
}

func TestPackageIntelPackagesBatch_Limits(t *testing.T) {
	mock := &mockClient{
		packageIntelBatchPackagesFn: func(context.Context, client.PackageBatchRequest) (*client.PackageBatchResult, error) {
			t.Fatal("no request should be sent")
			return nil, nil
		},
	}
	h := packageIntelPackagesBatchHandler(mock)
	many := func(n int) []string {
		s := make([]string, n)
		for i := range s {
			s[i] = fmt.Sprintf("x%d", i)
		}
		return s
	}

	_, _, err := h(t.Context(), nil, packageIntelPackagesBatchArgs{})
	require.ErrorContains(t, err, "at least one purl or hash")
	_, _, err = h(t.Context(), nil, packageIntelPackagesBatchArgs{Purls: many(maxBatchPurls + 1)})
	require.ErrorContains(t, err, "101 purls exceeds the limit of 100")
	_, _, err = h(t.Context(), nil, packageIntelPackagesBatchArgs{Hashes: many(maxBatchHashes + 1)})
	require.ErrorContains(t, err, "501 hashes exceeds the limit of 500")
}

// TestMaxBatchHashesFitsRequestCap pins why the hash cap sits below the API's: the longest
// digests at the cap must still fit inside an HTTP-mode request body.
func TestMaxBatchHashesFitsRequestCap(t *testing.T) {
	sha512 := fmt.Sprintf("%0128x", 0)
	hashes := make([]string, maxBatchHashes)
	for i := range hashes {
		hashes[i] = sha512
	}
	body, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "package_intel", "arguments": map[string]any{"operation": "packages_batch", "hashes": hashes}},
	})
	require.NoError(t, err)
	assert.Less(t, len(body), maxRequestBodyBytes*3/4, "leave room for purls and the other arguments")
}

func TestPackageIntelLookupPackageHandler_ClientErrorWrapped(t *testing.T) {
	mock := &mockClient{
		packageIntelLookupPackageFn: func(context.Context, client.PackageLookupQuery) (*client.PackageLookupResult, error) {
			return nil, errors.New("connection refused")
		},
	}
	_, _, err := packageIntelLookupPackageHandler(mock)(t.Context(), nil, packageIntelLookupPackageArgs{Purl: "pkg:npm/a@1"})
	require.ErrorContains(t, err, "looking up package: connection refused")
}
