package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/vulncheck-oss/mcp/internal/client"
)

// staleAfter is the age at which the catalog tools call a dataset stale: seven days, the
// threshold v1's own GET /status used. /v4 serves no per-dataset status, and the catalog
// rows carry last_published, so the catalog tools flag staleness themselves.
const staleAfter = 7 * 24 * time.Hour

// now is the clock staleness is measured against; tests replace it.
var now = time.Now

// packageIntelListEcosystemsArgs are the arguments of the list_ecosystems operation. They are described
// on packageIntelArgs, which is what the model sees.
type packageIntelListEcosystemsArgs struct {
	Kind string `json:"kind,omitempty"`
}

type packageIntelEcosystemsResult struct {
	envelope
	Data []client.Ecosystem `json:"data"`
}

// noneEntitledNote heads off a run of 402s: with no ecosystem entitled, every lookup fails.
const noneEntitledNote = "entitled is false on every ecosystem: this token has no Package Intelligence " +
	"subscription, so every other package_intel operation will refuse it with HTTP 402. For CVE findings for a " +
	"package URL use search_purls, and for advisories for a package use v4_search_advisory. " + searchPURLsCaveat

func staleNote(ids []string) string {
	return "stale: " + strings.Join(ids, ", ") + " last published more than seven days ago, so answers " +
		"from them may miss recent vulnerabilities and fixes"
}

// staleEcosystems lists the rows last published more than staleAfter ago. A row without a
// publication time is not listed: the catalog carries ecosystems that have no data yet,
// and those already answer covered: false.
func staleEcosystems(rows []client.Ecosystem) []string {
	var ids []string
	for _, e := range rows {
		if e.LastPublished == "" {
			continue
		}
		t, err := time.Parse(time.RFC3339, e.LastPublished)
		if err == nil && now().Sub(t) > staleAfter {
			ids = append(ids, e.ID)
		}
	}
	return ids
}

func packageIntelListEcosystemsHandler(vc client.Client) mcp.ToolHandlerFor[packageIntelListEcosystemsArgs, any] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, args packageIntelListEcosystemsArgs) (*mcp.CallToolResult, any, error) {
		kind := strings.ToLower(strings.TrimSpace(args.Kind))
		if kind != "" && kind != "language" && kind != "os" {
			return nil, nil, fmt.Errorf("kind must be language or os, not %q", args.Kind)
		}

		res, err := vc.PackageIntelListEcosystems(ctx, kind)
		if err != nil {
			return nil, nil, packageIntelError("listing ecosystems", err)
		}

		data := res.Data
		if data == nil {
			data = []client.Ecosystem{}
		}
		out := packageIntelEcosystemsResult{
			envelope: newEnvelope(len(data), len(data), ""),
			Data:     data,
		}
		if len(data) > 0 && !anyEntitled(data) {
			out.Notes = append(out.Notes, noneEntitledNote)
		}
		if stale := staleEcosystems(data); len(stale) > 0 {
			out.Notes = append(out.Notes, staleNote(stale))
		}
		return catalogResult(out)
	}
}

func anyEntitled(rows []client.Ecosystem) bool {
	for _, e := range rows {
		if e.Entitled {
			return true
		}
	}
	return false
}

// packageIntelGetEcosystemArgs are the arguments of the get_ecosystem operation. They are described
// on packageIntelArgs, which is what the model sees.
type packageIntelGetEcosystemArgs struct {
	Ecosystem string `json:"ecosystem"`
}

type packageIntelEcosystemResult struct {
	Data  client.Ecosystem `json:"data"`
	Notes []string         `json:"notes,omitempty"`
}

func packageIntelGetEcosystemHandler(vc client.Client) mcp.ToolHandlerFor[packageIntelGetEcosystemArgs, any] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, args packageIntelGetEcosystemArgs) (*mcp.CallToolResult, any, error) {
		eco := strings.TrimSpace(args.Ecosystem)
		if eco == "" {
			return nil, nil, errors.New("ecosystem is required")
		}

		res, err := vc.PackageIntelGetEcosystem(ctx, eco)
		if err != nil {
			return nil, nil, getEcosystemError(eco, err)
		}

		out := packageIntelEcosystemResult{Data: res.Data}
		if stale := staleEcosystems([]client.Ecosystem{res.Data}); len(stale) > 0 {
			out.Notes = append(out.Notes, staleNote(stale))
		}
		return catalogResult(out)
	}
}

// getEcosystemError words a failed catalog lookup of one ecosystem. An id or alias the
// catalog does not know is the caller's mistake, so the error says where the ids are.
func getEcosystemError(eco string, err error) error {
	var pe *client.PackageIntelError
	if errors.As(err, &pe) && pe.Code == "ecosystem_not_covered" {
		return fmt.Errorf("%q is not a Package Intelligence ecosystem; call package_intel with operation list_ecosystems for the ids: %w", eco, err)
	}
	return packageIntelError("getting ecosystem "+eco, err)
}

// catalogResult serializes a catalog response. Like the other catalogue tools it is not
// passed through the response budget: the catalog is a few dozen short rows.
func catalogResult(v any) (*mcp.CallToolResult, any, error) {
	out, err := json.Marshal(v)
	if err != nil {
		return nil, nil, fmt.Errorf("serializing results: %w", err)
	}
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(out)}}}, nil, nil
}
