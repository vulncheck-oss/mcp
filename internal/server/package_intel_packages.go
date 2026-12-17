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
	// maxBatchPurls is the API's own cap: each purl is its own search.
	maxBatchPurls = 100

	// maxBatchHashes is below the API's cap of 1,000 on purpose. In HTTP mode a request
	// body is capped at maxRequestBodyBytes (128 KB), and 1,000 SHA-512 digests alone
	// exceed it, so the request would be refused before reaching this tool. 500 of the
	// longest digest fit with room for the rest of the call.
	maxBatchHashes = 500
)

// packageIntelLookupPackageArgs are the arguments of the lookup_package operation. They are described
// on packageIntelArgs, which is what the model sees.
type packageIntelLookupPackageArgs struct {
	Purl         string `json:"purl,omitempty"`
	Hash         string `json:"hash,omitempty"`
	Algorithm    string `json:"algorithm,omitempty"`
	Release      string `json:"release,omitempty"`
	Arch         string `json:"arch,omitempty"`
	PackageType  string `json:"package_type,omitempty"`
	Status       string `json:"status,omitempty"`
	Entitlements string `json:"entitlements,omitempty"`
}

// packageIntelLookupResult lifts the lookup's _meta to the top level beside the envelope,
// because decided and coverage are what say whether an empty answer is clean.
type packageIntelLookupResult struct {
	envelope
	Decided      bool                       `json:"decided"`
	Match        string                     `json:"match"`
	Query        client.PackageLookupEcho   `json:"query"`
	Coverage     *client.PackageIntelCovers `json:"coverage,omitempty"`
	Undetermined []string                   `json:"undetermined,omitempty"`
	Data         []client.PackageVersion    `json:"data"`
}

// undecidedNote explains decided: false in the terms of the match that produced it, so the
// note never describes a match that did not happen.
func undecidedNote(match string) string {
	const notClean = "so this is NOT a clean result — do not report the package as unaffected"
	if match == "package" {
		return "decided is false: other versions of this package are known, but nothing answered for this " +
			"version, " + notClean
	}
	return "decided is false: nothing answered for this package version, " + notClean
}

func packageIntelLookupPackageHandler(vc client.Client) mcp.ToolHandlerFor[packageIntelLookupPackageArgs, any] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, args packageIntelLookupPackageArgs) (*mcp.CallToolResult, any, error) {
		purl, hash := strings.TrimSpace(args.Purl), strings.TrimSpace(args.Hash)
		if (purl == "") == (hash == "") {
			return nil, nil, errors.New("pass exactly one of purl or hash")
		}

		res, err := vc.PackageIntelLookupPackage(ctx, client.PackageLookupQuery{
			Purl:         purl,
			Hash:         hash,
			Algorithm:    args.Algorithm,
			Release:      args.Release,
			Arch:         args.Arch,
			PackageType:  args.PackageType,
			Status:       args.Status,
			Entitlements: args.Entitlements,
		})
		if err != nil {
			return nil, nil, packageIntelError("looking up package", err)
		}

		data := res.Data
		if data == nil {
			data = []client.PackageVersion{}
		}
		out := packageIntelLookupResult{
			envelope:     newEnvelope(len(data), max(res.Meta.TotalDocuments, len(data)), ""),
			Decided:      res.Meta.Decided,
			Match:        res.Meta.Match,
			Query:        res.Meta.Query,
			Coverage:     res.Meta.Coverage,
			Undetermined: res.Meta.Undetermined,
			Data:         data,
		}
		if res.Meta.Coverage != nil && !res.Meta.Coverage.Covered {
			out.Notes = append(out.Notes, notCoveredNote(res.Meta.Coverage))
		} else if !res.Meta.Decided {
			out.Notes = append(out.Notes, undecidedNote(res.Meta.Match))
		}
		if len(res.Meta.Undetermined) > 0 {
			out.Notes = append(out.Notes, undeterminedNote)
		}
		return capResult(out)
	}
}

// packageIntelPackagesBatchArgs are the arguments of the packages_batch operation. They are described
// on packageIntelArgs, which is what the model sees.
type packageIntelPackagesBatchArgs struct {
	Purls        []string `json:"purls,omitempty"`
	Hashes       []string `json:"hashes,omitempty"`
	Algorithm    string   `json:"algorithm,omitempty"`
	Status       string   `json:"status,omitempty"`
	Entitlements string   `json:"entitlements,omitempty"`
}

type packageIntelBatchResult struct {
	envelope
	Submitted    int                     `json:"submitted"`
	Matched      int                     `json:"matched"`
	Unmatched    []string                `json:"unmatched"`
	Undetermined map[string][]string     `json:"undetermined,omitempty"`
	Data         []client.PackageVersion `json:"data"`
}

const unmatchedNote = "unmatched lists the inputs nothing answered for; they are unknown, not clean"

// batchUnconfirmedNote is attached whenever a batch returns a row with no vulnerabilities.
// The batch reports no per-input decided or coverage, so such a row cannot be confirmed
// clean the way a single lookup can: a version the data does not decide can come back
// with an empty list.
const batchUnconfirmedNote = "the batch does not report decided or coverage per input, so a row with no " +
	"vulnerabilities is not confirmed clean; before reporting one as unaffected, check it with " +
	"package_intel with operation lookup_package"

func packageIntelPackagesBatchHandler(vc client.Client) mcp.ToolHandlerFor[packageIntelPackagesBatchArgs, any] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, args packageIntelPackagesBatchArgs) (*mcp.CallToolResult, any, error) {
		switch {
		case len(args.Purls) == 0 && len(args.Hashes) == 0:
			return nil, nil, errors.New("pass at least one purl or hash")
		case len(args.Purls) > maxBatchPurls:
			return nil, nil, fmt.Errorf("%d purls exceeds the limit of %d per call; split them across calls", len(args.Purls), maxBatchPurls)
		case len(args.Hashes) > maxBatchHashes:
			return nil, nil, fmt.Errorf("%d hashes exceeds the limit of %d per call; split them across calls", len(args.Hashes), maxBatchHashes)
		}

		res, err := vc.PackageIntelBatchPackages(ctx, client.PackageBatchRequest{
			Purls:        args.Purls,
			Hashes:       args.Hashes,
			Algorithm:    args.Algorithm,
			Status:       splitList(args.Status),
			Entitlements: splitList(args.Entitlements),
		})
		if err != nil {
			return nil, nil, packageIntelError("looking up packages", err)
		}

		data := res.Data
		if data == nil {
			data = []client.PackageVersion{}
		}
		unmatched := res.Meta.Unmatched
		if unmatched == nil {
			unmatched = []string{}
		}
		out := packageIntelBatchResult{
			envelope:     newEnvelope(len(data), max(res.Meta.TotalDocuments, len(data)), ""),
			Submitted:    res.Meta.TotalSubmitted,
			Matched:      res.Meta.Matched,
			Unmatched:    unmatched,
			Undetermined: res.Meta.Undetermined,
			Data:         data,
		}
		if len(unmatched) > 0 {
			out.Notes = append(out.Notes, unmatchedNote)
		}
		if slices.ContainsFunc(data, func(pv client.PackageVersion) bool { return len(pv.Vulnerabilities) == 0 }) {
			out.Notes = append(out.Notes, batchUnconfirmedNote)
		}
		if len(res.Meta.Undetermined) > 0 {
			out.Notes = append(out.Notes, undeterminedNote)
		}
		return capResult(out)
	}
}
