package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/vulncheck-oss/mcp/internal/client"
)

var ListIndicesTool = &mcp.Tool{
	Name:  "list_indices",
	Title: "List Indices",
	Description: "List VulnCheck index names. Call this first to discover which index names exist. " +
		"Returns names only unless a search narrows the set, since the full catalogue is large; titles can be requested explicitly. " +
		"view=full adds each index's description (what one record is, where the data comes from, what is in it), to tell similar indices apart. " +
		"Use describe_index to find out which filters an index accepts and which tool to query it with.",
	Annotations: &mcp.ToolAnnotations{
		ReadOnlyHint: true,
	},
}

type listIndicesArgs struct {
	Search       string `json:"search,omitempty"        jsonschema:"Optional filter — return only indices whose name or title contains this string (case-insensitive)"`
	IncludeTitle *bool  `json:"include_title,omitempty" jsonschema:"Include each index's short title. Omitted by default because the full catalogue is large, and included automatically when search narrows it. Set true to force, false to suppress"`
	View         string `json:"view,omitempty"          jsonschema:"basic (default) or full. full adds description, each index's prose description (what one record is, where the data comes from, what is in it). Much larger response; prefer search to narrow first"`
}

// listIndicesViews are the values GET /v3/index accepts for view.
var listIndicesViews = map[string]bool{"": true, "basic": true, "full": true}

type listEntriesResult struct {
	Data  []client.Entry `json:"data"`
	Total int            `json:"total"`
}

func registerListIndices(srv *mcp.Server, vc client.Client) {
	mcp.AddTool(srv, ListIndicesTool, MakeListIndicesHandler(vc))
}

func MakeListIndicesHandler(vc client.Client) mcp.ToolHandlerFor[listIndicesArgs, any] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, args listIndicesArgs) (*mcp.CallToolResult, any, error) {
		if !listIndicesViews[args.View] {
			return nil, nil, fmt.Errorf("invalid view %q: must be basic or full", args.View)
		}

		entries, err := vc.ListIndices(ctx, args.View)
		if err != nil {
			return nil, nil, fmt.Errorf("listing indices: %w", err)
		}

		// Titles are most of a basic response. A search narrows the set enough that
		// they are worth including, so the default follows the caller's intent rather
		// than making them ask twice. Descriptions come only with view=full, which is
		// itself the request for them.
		withTitle := args.Search != ""
		if args.IncludeTitle != nil {
			withTitle = *args.IncludeTitle
		}

		if args.Search != "" {
			q := strings.ToLower(args.Search)
			filtered := entries[:0]
			for _, e := range entries {
				if strings.Contains(strings.ToLower(e.Name), q) || strings.Contains(strings.ToLower(e.Title), q) {
					filtered = append(filtered, e)
				}
			}
			entries = filtered
		}

		if !withTitle {
			for i := range entries {
				entries[i].Title = ""
			}
		}

		out, err := json.Marshal(listEntriesResult{
			Data:  entries,
			Total: len(entries),
		})
		if err != nil {
			return nil, nil, fmt.Errorf("serializing results: %w", err)
		}

		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: string(out)}},
		}, nil, nil
	}
}
