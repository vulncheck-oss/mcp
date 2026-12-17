package server

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vulncheck-oss/mcp/internal/client"
)

func fileRecord(i int) client.FileRecord {
	return client.FileRecord{
		SHA1: fmt.Sprintf("%040x", i), GitBlobSHA1: fmt.Sprintf("%040x", i+1), SHA256: fmt.Sprintf("%064x", i), Size: 100,
		Matches: []client.FileMatch{{
			Ecosystem: "debian", Purl: "pkg:deb/debian/openssl@3.0.11-1", Path: "crypto/x509/v3_utl.c",
			Vulnerabilities: []client.FileVulnerability{{ID: "CVE-2023-0286", Aliases: []string{}, Status: "fixed"}},
			Evidence:        client.FileEvidence{Method: "fix-commit", Kind: "patched"},
		}},
	}
}

var defaultTiers = []string{"fix-commit", "distro-patch"}

func TestPackageIntelFindFiles(t *testing.T) {
	tests := []struct {
		name      string
		args      packageIntelFindFilesArgs
		meta      client.FileLookupMeta
		data      []client.FileRecord
		wantQuery client.FileLookupQuery
		wantNotes []string
		wantNext  string
	}{
		{
			name:      "hash lookup with narrowing",
			args:      packageIntelFindFilesArgs{Hash: " abc ", Algorithm: "sha1", CVE: "CVE-2023-0286", Ecosystem: "debian", Tier: "version-diff"},
			meta:      client.FileLookupMeta{TotalDocuments: 1, Tiers: []string{"version-diff"}},
			data:      []client.FileRecord{fileRecord(1)},
			wantQuery: client.FileLookupQuery{Hash: "abc", Algorithm: "sha1", CVE: "CVE-2023-0286", Ecosystem: "debian", Tier: "version-diff"},
		},
		{
			name:      "empty purl lookup says it is not clean and how to widen",
			args:      packageIntelFindFilesArgs{Purl: "pkg:npm/a@1"},
			meta:      client.FileLookupMeta{Tiers: defaultTiers},
			wantQuery: client.FileLookupQuery{Purl: "pkg:npm/a@1"},
			wantNotes: []string{noFileEvidenceNote(defaultTiers)},
		},
		{
			name:      "empty first cve page says how to widen",
			args:      packageIntelFindFilesArgs{CVE: "CVE-2023-0286"},
			meta:      client.FileLookupMeta{Tiers: defaultTiers},
			wantQuery: client.FileLookupQuery{CVE: "CVE-2023-0286", Limit: defaultFilesLimit},
			wantNotes: []string{noCVEFileEvidenceNote(defaultTiers)},
		},
		{
			name:      "cve mode defaults the page size and reports the cursor",
			args:      packageIntelFindFilesArgs{CVE: "CVE-2023-0286"},
			meta:      client.FileLookupMeta{TotalDocuments: 2, Tiers: defaultTiers, NextCursor: "c2", Limit: defaultFilesLimit},
			data:      []client.FileRecord{fileRecord(1), fileRecord(2)},
			wantQuery: client.FileLookupQuery{CVE: "CVE-2023-0286", Limit: defaultFilesLimit},
			wantNotes: []string{moreFollowNote},
			wantNext:  "c2",
		},
		{
			name:      "cve mode passes cursor and limit, and the last page has no cursor note",
			args:      packageIntelFindFilesArgs{CVE: "CVE-2023-0286", Cursor: "c2", Limit: 500},
			meta:      client.FileLookupMeta{TotalDocuments: 1, Tiers: defaultTiers},
			data:      []client.FileRecord{fileRecord(3)},
			wantQuery: client.FileLookupQuery{CVE: "CVE-2023-0286", Cursor: "c2", Limit: 500},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var gotQuery client.FileLookupQuery
			mock := &mockClient{
				packageIntelFindFilesFn: func(_ context.Context, q client.FileLookupQuery) (*client.FileLookupResult, error) {
					gotQuery = q
					return &client.FileLookupResult{Meta: tt.meta, Data: tt.data}, nil
				},
			}
			result, _, err := packageIntelFindFilesHandler(mock)(t.Context(), nil, tt.args)
			require.NoError(t, err)
			assert.Equal(t, tt.wantQuery, gotQuery)

			got := decodePayload(t, result)
			require.Contains(t, got, "data", "data is present even when empty")
			assert.Len(t, got["data"], len(tt.data))
			if tt.wantNext == "" {
				assert.NotContains(t, got, "next_cursor")
			} else {
				assert.Equal(t, tt.wantNext, got["next_cursor"])
			}
			if tt.wantNotes == nil {
				assert.NotContains(t, got, "notes")
			} else {
				assert.Equal(t, toAny(tt.wantNotes), got["notes"])
			}
		})
	}
}

func TestEmptyFileLookupNote(t *testing.T) {
	meta := client.FileLookupMeta{
		Tiers:   defaultTiers,
		Dataset: &client.FileDataset{Ecosystems: []string{"cargo", "gem", "generic", "golang", "npm", "pypi"}},
	}
	tests := []struct {
		name, purl, cve, eco string
		want                 string
	}{
		{name: "a cve filter removed the matches", cve: "CVE-2023-0286",
			want: "no match for this file or package names CVE-2023-0286; cve and ecosystem filter the matches"},
		{name: "both filters", cve: "CVE-1", eco: "npm",
			want: "names CVE-1 and is in the npm ecosystem"},
		{name: "a distro purl is outside the file dataset", purl: "pkg:deb/debian/openssl@3.0.11-1",
			want: "the file dataset covers only cargo, gem, generic, golang, npm, pypi packages; deb packages are not in it"},
		{name: "a covered purl type falls through to tiers", purl: "pkg:NPM/left-pad@1.0.0",
			want: noFileEvidenceNote(defaultTiers)},
		{name: "a hash lookup falls through to tiers",
			want: noFileEvidenceNote(defaultTiers)},
		{name: "a malformed purl falls through to tiers", purl: "lodash@1",
			want: noFileEvidenceNote(defaultTiers)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Contains(t, emptyFileLookupNote(tt.purl, tt.cve, tt.eco, meta), tt.want)
		})
	}

	t.Run("no dataset metadata falls through to tiers", func(t *testing.T) {
		assert.Equal(t, noFileEvidenceNote(defaultTiers),
			emptyFileLookupNote("pkg:deb/debian/x@1", "", "", client.FileLookupMeta{Tiers: defaultTiers}))
	})
}

func TestPackageIntelFindFiles_RejectsBadCombinations(t *testing.T) {
	mock := &mockClient{
		packageIntelFindFilesFn: func(context.Context, client.FileLookupQuery) (*client.FileLookupResult, error) {
			t.Fatal("no request should be sent")
			return nil, nil
		},
	}
	h := packageIntelFindFilesHandler(mock)
	tests := []struct {
		args packageIntelFindFilesArgs
		want string
	}{
		{packageIntelFindFilesArgs{}, "one of hash, purl or cve"},
		{packageIntelFindFilesArgs{Ecosystem: "debian"}, "one of hash, purl or cve"},
		{packageIntelFindFilesArgs{Hash: "a", Purl: "pkg:npm/a@1"}, "not both"},
		{packageIntelFindFilesArgs{Hash: "a", Cursor: "c"}, "only to a lookup by cve alone"},
		{packageIntelFindFilesArgs{Purl: "pkg:npm/a@1", CVE: "CVE-1", Limit: 5}, "only to a lookup by cve alone"},
		{packageIntelFindFilesArgs{CVE: "CVE-1", Limit: maxPageLimit + 1}, "limit must be between 1 and 1000"},
		{packageIntelFindFilesArgs{CVE: "CVE-1", Limit: -1}, "limit must be between 1 and 1000"},
	}
	for _, tt := range tests {
		_, _, err := h(t.Context(), nil, tt.args)
		require.ErrorContains(t, err, tt.want, "%+v", tt.args)
	}
}

func TestPackageIntelFilesBatch(t *testing.T) {
	var got client.FileBatchRequest
	mock := &mockClient{
		packageIntelBatchFilesFn: func(_ context.Context, req client.FileBatchRequest) (*client.FileBatchResult, error) {
			got = req
			return &client.FileBatchResult{
				Meta: client.FileBatchMeta{TotalDocuments: 1, TotalSubmitted: 2, Matched: 1, Unmatched: []string{"ff"}, Tiers: defaultTiers},
				Data: []client.FileRecord{fileRecord(1)},
			}, nil
		},
	}
	result, _, err := packageIntelFilesBatchHandler(mock)(t.Context(), nil, packageIntelFilesBatchArgs{Hashes: []string{"aa", "ff"}, Tier: "whole-release"})
	require.NoError(t, err)
	assert.Equal(t, client.FileBatchRequest{Hashes: []string{"aa", "ff"}, Tier: []string{"whole-release"}}, got)

	out := decodePayload(t, result)
	assert.Equal(t, json.Number("2"), out["submitted"])
	assert.Equal(t, json.Number("1"), out["matched"])
	assert.Equal(t, []any{"ff"}, out["unmatched"])
	assert.Equal(t, toAny(defaultTiers), out["tiers"])
	assert.Equal(t, []any{unmatchedFilesNote}, out["notes"])
}

func TestPackageIntelFilesBatch_Limits(t *testing.T) {
	mock := &mockClient{
		packageIntelBatchFilesFn: func(context.Context, client.FileBatchRequest) (*client.FileBatchResult, error) {
			t.Fatal("no request should be sent")
			return nil, nil
		},
	}
	h := packageIntelFilesBatchHandler(mock)
	_, _, err := h(t.Context(), nil, packageIntelFilesBatchArgs{})
	require.ErrorContains(t, err, "at least one hash")
	_, _, err = h(t.Context(), nil, packageIntelFilesBatchArgs{Hashes: make([]string, maxBatchHashes+1)})
	require.ErrorContains(t, err, "501 hashes exceeds the limit of 500")
}

func TestPackageIntelFileHandlers_RoleRequiredIsExplained(t *testing.T) {
	refusal := &client.PackageIntelError{StatusCode: 402, Code: "role_required"}
	mock := &mockClient{
		packageIntelFindFilesFn: func(context.Context, client.FileLookupQuery) (*client.FileLookupResult, error) {
			return nil, refusal
		},
		packageIntelBatchFilesFn: func(context.Context, client.FileBatchRequest) (*client.FileBatchResult, error) {
			return nil, refusal
		},
	}
	_, _, err := packageIntelFindFilesHandler(mock)(t.Context(), nil, packageIntelFindFilesArgs{Hash: "a"})
	require.ErrorIs(t, err, client.ErrRoleRequired)
	assert.Contains(t, err.Error(), roleRequiredHint)

	_, _, err = packageIntelFilesBatchHandler(mock)(t.Context(), nil, packageIntelFilesBatchArgs{Hashes: []string{"a"}})
	require.ErrorIs(t, err, client.ErrRoleRequired)
}

// TestSHA256NamesOnlyFileRecords pins that the hash is a name only on the file-record
// shape: another index's row with a sha256 field is not fetchable by it.
func TestSHA256NamesOnlyFileRecords(t *testing.T) {
	assert.Empty(t, rowName(map[string]any{"sha256": "abc", "family": "x"}))
	assert.Equal(t, "CVE-1", rowName(map[string]any{"cve": "CVE-1", "sha256": "abc", "git_blob_sha1": "def"}),
		"a shared key still wins")
}

// TestFileRecordRowsAreNamedBySHA256 pins the row name a trimmed file record gets: the one
// hash every record carries and package_intel's find_files can fetch it back by.
func TestFileRecordRowsAreNamedBySHA256(t *testing.T) {
	var row map[string]any
	require.NoError(t, json.Unmarshal(mustMarshal(t, fileRecord(7)), &row))
	assert.Equal(t, fmt.Sprintf("%064x", 7), rowName(row))
}

func toAny(s []string) []any {
	out := make([]any, len(s))
	for i, v := range s {
		out[i] = v
	}
	return out
}
