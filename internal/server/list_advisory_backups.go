package server

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/vulncheck-oss/mcp/internal/client"
)

type listAdvisoryBackupsResult struct {
	Data  []client.AdvisoryBackupEntry `json:"data"`
	Total int                          `json:"total"`
}

type listAdvisoryBackupsArgs struct {
	View string `json:"view,omitempty" jsonschema:"The API's view parameter: basic (the default) or full. full adds description, each entry's prose description (what one record is, where the data comes from, what is in it). Much larger response"`
}

var ListAdvisoryBackupsTool = &mcp.Tool{
	Name:        "v4_list_advisory_backups",
	Title:       "List Advisory Backups",
	Description: "List all VulnCheck v4 advisory backup feeds, each with its name, short title and availability. Call this first to discover which feed names can be passed to v4_get_advisory_backup. " +
		"view=full adds each feed's description. A feed only v4 serves has no title or description yet.",
	Annotations: &mcp.ToolAnnotations{
		ReadOnlyHint: true,
	},
}

func registerListAdvisoryBackups(srv *mcp.Server, vc client.Client) {
	mcp.AddTool(srv, ListAdvisoryBackupsTool, MakeListAdvisoryBackupsHandler(vc))
}

func MakeListAdvisoryBackupsHandler(vc client.Client) mcp.ToolHandlerFor[listAdvisoryBackupsArgs, any] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, args listAdvisoryBackupsArgs) (*mcp.CallToolResult, any, error) {
		entries, err := vc.ListAdvisoryBackups(ctx, args.View)
		if err != nil {
			return nil, nil, err // the client's error already says what failed
		}

		out, err := json.Marshal(listAdvisoryBackupsResult{Data: entries, Total: len(entries)})
		if err != nil {
			return nil, nil, fmt.Errorf("serializing results: %w", err)
		}

		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: string(out)}},
		}, nil, nil
	}
}
