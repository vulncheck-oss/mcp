package client

import (
	"context"
	"fmt"
)

// ListAdvisories lists the v4 advisory feeds (GET /v4/advisory/list), with view passed
// through as the API's view parameter. With view=full Description is each feed's prose
// description.
func (c *VulncheckClient) ListAdvisories(ctx context.Context, view string) ([]Entry, error) {
	entries, err := c.listEntries(ctx, "/v4/advisory/list", view)
	if err != nil {
		return nil, fmt.Errorf("listing advisories: %w", err)
	}
	return entries, nil
}
