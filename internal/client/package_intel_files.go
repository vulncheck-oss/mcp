package client

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
)

// FileLookupQuery is GET /package-intel/v1/files, which has three modes: Hash (the
// packages that ship a file), Purl (the files of one package version), or CVE alone (every
// file evidencing it, paged with Cursor and Limit). Hash and Purl are mutually exclusive;
// CVE and Ecosystem also narrow a Hash or Purl lookup. Cursor and Limit belong to the CVE
// mode only and the API refuses them on a lookup.
type FileLookupQuery struct {
	Hash      string
	Algorithm string
	Purl      string
	CVE       string
	Ecosystem string
	Tier      string // comma-separated evidence tiers; fix-commit and distro-patch by default
	Cursor    string
	Limit     int // 1..1000, 100 by default; 0 leaves it to the API
}

// FileBatchRequest is the body of POST /package-intel/v1/files/batch. Tier is an array in
// the body; the API still takes one comma-separated string, but only until v2.
type FileBatchRequest struct {
	Hashes []string `json:"hashes"`
	Tier   []string `json:"tier,omitempty"`
}

// FileLookupMeta is _meta of GET /files. NextCursor and Limit are present only in the CVE
// mode; follow NextCursor while it is present.
type FileLookupMeta struct {
	Timestamp      string       `json:"timestamp"`
	TotalDocuments int          `json:"total_documents"`
	Tiers          []string     `json:"tiers"`
	Dataset        *FileDataset `json:"dataset,omitempty"`
	Limit          int          `json:"limit,omitempty"`
	NextCursor     string       `json:"next_cursor,omitempty"`
}

// FileBatchMeta is _meta of POST /files/batch.
type FileBatchMeta struct {
	Timestamp      string       `json:"timestamp"`
	TotalDocuments int          `json:"total_documents"`
	TotalSubmitted int          `json:"total_submitted"`
	Matched        int          `json:"matched"`
	Unmatched      []string     `json:"unmatched"`
	Tiers          []string     `json:"tiers"`
	Dataset        *FileDataset `json:"dataset,omitempty"`
}

// FileDataset dates the file-hash dataset, which is rebuilt whole.
type FileDataset struct {
	Name        string   `json:"name"`
	GeneratedAt string   `json:"generated_at"`
	Rows        int      `json:"rows"`
	Tiers       []string `json:"tiers"`
	Ecosystems  []string `json:"ecosystems"`
}

// FileRecord is one file, keyed by its hashes, and the package versions that ship it.
type FileRecord struct {
	SHA1        string      `json:"sha1"`
	GitBlobSHA1 string      `json:"git_blob_sha1"`
	SHA256      string      `json:"sha256"`
	Size        int64       `json:"size"`
	MatchedAs   string      `json:"matched_as,omitempty"`
	Matches     []FileMatch `json:"matches"`
}

// FileMatch is one package version shipping a file, where, and what the file evidences.
type FileMatch struct {
	Ecosystem       string              `json:"ecosystem"`
	Purl            string              `json:"purl"`
	Path            string              `json:"path"`
	Vulnerabilities []FileVulnerability `json:"vulnerabilities"`
	Evidence        FileEvidence        `json:"evidence"`
}

// FileVulnerability is a vulnerability a file evidences.
type FileVulnerability struct {
	ID           string   `json:"id"`
	Aliases      []string `json:"aliases"`
	Status       string   `json:"status"`
	FixedVersion string   `json:"fixed_version,omitempty"`
}

// FileEvidence explains why a file is tied to a vulnerability.
type FileEvidence struct {
	Method     string `json:"method"`
	Kind       string `json:"kind"`
	Commit     string `json:"commit,omitempty"`
	CommitPath string `json:"commit_path,omitempty"`
	PathMatch  string `json:"path_match,omitempty"`
}

type (
	FileLookupResult = PackageIntelResult[FileLookupMeta, []FileRecord]
	FileBatchResult  = PackageIntelResult[FileBatchMeta, []FileRecord]
)

// PackageIntelFindFiles calls GET /package-intel/v1/files.
func (c *VulncheckClient) PackageIntelFindFiles(ctx context.Context, q FileLookupQuery) (*FileLookupResult, error) {
	v := url.Values{}
	setIf(v, "hash", q.Hash)
	setIf(v, "algorithm", q.Algorithm)
	setIf(v, "purl", q.Purl)
	setIf(v, "cve", q.CVE)
	setIf(v, "ecosystem", q.Ecosystem)
	setIf(v, "tier", q.Tier)
	setIf(v, "cursor", q.Cursor)
	if q.Limit > 0 {
		v.Set("limit", strconv.Itoa(q.Limit))
	}
	return doPackageIntel[FileLookupMeta, []FileRecord](ctx, c, packageIntelRequest{
		Method: http.MethodGet,
		Path:   "/files",
		Query:  v,
	})
}

// PackageIntelBatchFiles calls POST /package-intel/v1/files/batch.
func (c *VulncheckClient) PackageIntelBatchFiles(ctx context.Context, req FileBatchRequest) (*FileBatchResult, error) {
	return doPackageIntel[FileBatchMeta, []FileRecord](ctx, c, packageIntelRequest{
		Method: http.MethodPost,
		Path:   "/files/batch",
		Body:   req,
	})
}
