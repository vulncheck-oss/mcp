package server

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/vulncheck-oss/mcp/internal/client"
)

const (
	// defaultFilesLimit is the page size of the CVE mode when none is asked for. The API's
	// default of 100 file records, each listing every package that ships it, routinely
	// overruns the response budget, and a trimmed page is worse than a smaller one.
	defaultFilesLimit = 25
	maxFilesLimit     = 1000
)

// packageIntelFindFilesArgs are the arguments of the find_files operation. They are described
// on packageIntelArgs, which is what the model sees.
type packageIntelFindFilesArgs struct {
	Hash      string `json:"hash,omitempty"`
	Algorithm string `json:"algorithm,omitempty"`
	Purl      string `json:"purl,omitempty"`
	CVE       string `json:"cve,omitempty"`
	Ecosystem string `json:"ecosystem,omitempty"`
	Tier      string `json:"tier,omitempty"`
	Cursor    string `json:"cursor,omitempty"`
	Limit     int    `json:"limit,omitempty"`
}

// packageIntelFilesResult carries the file records with the evidence tiers read and the
// dataset's date, because the dataset is rebuilt whole and has no per-record freshness.
type packageIntelFilesResult struct {
	envelope
	Tiers   []string            `json:"tiers"`
	Dataset *client.FileDataset `json:"dataset,omitempty"`
	Data    []client.FileRecord `json:"data"`
}

// noFileEvidenceNote is attached to an empty hash or purl lookup. The default tiers are
// the strongest evidence only, so an empty answer is routinely a question of tiers.
func noFileEvidenceNote(tiers []string) string {
	read := "the default tiers"
	if len(tiers) > 0 {
		read = strings.Join(tiers, ", ")
	}
	return "nothing in the evidence tiers read (" + read + ") ties this file or package to a vulnerability; " +
		"this is not evidence that it is clean. Add version-diff or whole-release to tier to widen the search"
}

// noCVEFileEvidenceNote is the CVE mode's counterpart of noFileEvidenceNote.
func noCVEFileEvidenceNote(tiers []string) string {
	read := "the default tiers"
	if len(tiers) > 0 {
		read = strings.Join(tiers, ", ")
	}
	return "no file in the evidence tiers read (" + read + ") evidences this CVE; that does not mean no " +
		"file does. Add version-diff or whole-release to tier to widen the search"
}

// emptyFileLookupNote picks the reason an empty hash or purl lookup is empty, most
// specific first, because each calls for a different next step:
//
//   - a cve or ecosystem filter removed every match: the file may well evidence other
//     vulnerabilities, and saying "nothing ties this file to a vulnerability" would be false;
//   - the purl's ecosystem is not in the file dataset at all (dataset.ecosystems), so no
//     tier can help and suggesting wider tiers would send the caller round in circles;
//   - otherwise, nothing in the tiers read, and wider tiers may find something.
func emptyFileLookupNote(purl, cve, ecosystem string, meta client.FileLookupMeta) string {
	if cve != "" || ecosystem != "" {
		var filters []string
		if cve != "" {
			filters = append(filters, "names "+cve)
		}
		if ecosystem != "" {
			filters = append(filters, "is in the "+ecosystem+" ecosystem")
		}
		return "no match for this file or package " + strings.Join(filters, " and ") + "; cve and ecosystem " +
			"filter the matches, so the same lookup without them may still return matches for other " +
			"vulnerabilities or ecosystems"
	}
	if purl != "" && meta.Dataset != nil && len(meta.Dataset.Ecosystems) > 0 {
		if typ := purlType(purl); typ != "" && !slices.Contains(meta.Dataset.Ecosystems, typ) {
			return "the file dataset covers only " + strings.Join(meta.Dataset.Ecosystems, ", ") + " packages; " +
				typ + " packages are not in it, so this empty answer says nothing about the package's files"
		}
	}
	return noFileEvidenceNote(meta.Tiers)
}

// purlType returns a Package URL's type (pkg:<type>/...), lowercased, or "" if it has none.
func purlType(purl string) string {
	rest, ok := strings.CutPrefix(strings.ToLower(purl), "pkg:")
	if !ok {
		return ""
	}
	typ, _, ok := strings.Cut(rest, "/")
	if !ok {
		return ""
	}
	return typ
}

func packageIntelFindFilesHandler(vc client.Client) mcp.ToolHandlerFor[packageIntelFindFilesArgs, any] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, args packageIntelFindFilesArgs) (*mcp.CallToolResult, any, error) {
		hash, purl, cve := strings.TrimSpace(args.Hash), strings.TrimSpace(args.Purl), strings.TrimSpace(args.CVE)
		cveMode := hash == "" && purl == ""
		switch {
		case hash != "" && purl != "":
			return nil, nil, errors.New("pass hash or purl, not both")
		case cveMode && cve == "":
			return nil, nil, errors.New("pass one of hash, purl or cve")
		case !cveMode && (args.Cursor != "" || args.Limit != 0):
			return nil, nil, errors.New("cursor and limit apply only to a lookup by cve alone; a hash or purl lookup returns its whole answer")
		case args.Limit < 0 || args.Limit > maxFilesLimit:
			return nil, nil, fmt.Errorf("limit must be between 1 and %d", maxFilesLimit)
		}

		q := client.FileLookupQuery{
			Hash: hash, Algorithm: args.Algorithm, Purl: purl, CVE: cve,
			Ecosystem: args.Ecosystem, Tier: args.Tier,
		}
		if cveMode {
			q.Cursor = args.Cursor
			q.Limit = args.Limit
			if q.Limit == 0 {
				q.Limit = defaultFilesLimit
			}
		}

		res, err := vc.PackageIntelFindFiles(ctx, q)
		if err != nil {
			return nil, nil, packageIntelError("finding files", err)
		}

		data := res.Data
		if data == nil {
			data = []client.FileRecord{}
		}
		out := packageIntelFilesResult{
			envelope: newEnvelope(len(data), max(res.Meta.TotalDocuments, len(data)), res.Meta.NextCursor),
			Tiers:    res.Meta.Tiers,
			Dataset:  res.Meta.Dataset,
			Data:     data,
		}
		switch {
		case len(data) == 0 && !cveMode:
			out.Notes = append(out.Notes, emptyFileLookupNote(purl, cve, args.Ecosystem, res.Meta))
		case len(data) == 0 && args.Cursor == "":
			out.Notes = append(out.Notes, noCVEFileEvidenceNote(res.Meta.Tiers))
		case res.Meta.NextCursor != "":
			out.Notes = append(out.Notes, moreFollowNote)
		}
		return capResult(out)
	}
}

// packageIntelFilesBatchArgs are the arguments of the files_batch operation. They are described
// on packageIntelArgs, which is what the model sees.
type packageIntelFilesBatchArgs struct {
	Hashes []string `json:"hashes"`
	Tier   string   `json:"tier,omitempty"`
}

type packageIntelFilesBatchResult struct {
	envelope
	Submitted int                 `json:"submitted"`
	Matched   int                 `json:"matched"`
	Unmatched []string            `json:"unmatched"`
	Tiers     []string            `json:"tiers"`
	Dataset   *client.FileDataset `json:"dataset,omitempty"`
	Data      []client.FileRecord `json:"data"`
}

const unmatchedFilesNote = "unmatched lists the hashes nothing in the evidence tiers read answered for; " +
	"they are unknown, not clean. Add version-diff or whole-release to tier to widen the search"

func packageIntelFilesBatchHandler(vc client.Client) mcp.ToolHandlerFor[packageIntelFilesBatchArgs, any] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, args packageIntelFilesBatchArgs) (*mcp.CallToolResult, any, error) {
		switch {
		case len(args.Hashes) == 0:
			return nil, nil, errors.New("pass at least one hash")
		case len(args.Hashes) > maxBatchHashes:
			return nil, nil, fmt.Errorf("%d hashes exceeds the limit of %d per call; split them across calls", len(args.Hashes), maxBatchHashes)
		}

		res, err := vc.PackageIntelBatchFiles(ctx, client.FileBatchRequest{Hashes: args.Hashes, Tier: args.Tier})
		if err != nil {
			return nil, nil, packageIntelError("finding files", err)
		}

		data := res.Data
		if data == nil {
			data = []client.FileRecord{}
		}
		unmatched := res.Meta.Unmatched
		if unmatched == nil {
			unmatched = []string{}
		}
		out := packageIntelFilesBatchResult{
			envelope:  newEnvelope(len(data), max(res.Meta.TotalDocuments, len(data)), ""),
			Submitted: res.Meta.TotalSubmitted,
			Matched:   res.Meta.Matched,
			Unmatched: unmatched,
			Tiers:     res.Meta.Tiers,
			Dataset:   res.Meta.Dataset,
			Data:      data,
		}
		if len(unmatched) > 0 {
			out.Notes = append(out.Notes, unmatchedFilesNote)
		}
		return capResult(out)
	}
}
