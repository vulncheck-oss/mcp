package server

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/vulncheck-oss/mcp/internal/client"
)

var ListAdvisoriesTool = &mcp.Tool{
	Name:        "v4_list_advisories",
	Title:       "List Advisories",
	Description: "List all available VulnCheck advisory feeds, each with its name and short title. Call this first to discover which advisory names can be passed to v4_search_advisory. " +
		"view=full adds each feed's description. A feed only v4 serves has no title or description yet.",
	Annotations: &mcp.ToolAnnotations{
		ReadOnlyHint: true,
	},
}

type listAdvisoriesArgs struct {
	View string `json:"view,omitempty" jsonschema:"The API's view parameter: basic (the default) or full. full adds description, each entry's prose description (what one record is, where the data comes from, what is in it). Much larger response"`
}

func registerListAdvisories(srv *mcp.Server, vc client.Client) {
	mcp.AddTool(srv, ListAdvisoriesTool, MakeListAdvisoriesHandler(vc))
}

func MakeListAdvisoriesHandler(vc client.Client) mcp.ToolHandlerFor[listAdvisoriesArgs, any] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, args listAdvisoriesArgs) (*mcp.CallToolResult, any, error) {
		entries, err := vc.ListAdvisories(ctx, args.View)
		if err != nil {
			return nil, nil, err // the client's error already says what failed
		}

		out, err := json.Marshal(listEntriesResult{Data: entries, Total: len(entries)})
		if err != nil {
			return nil, nil, fmt.Errorf("serializing results: %w", err)
		}

		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: string(out)}},
		}, nil, nil
	}
}
