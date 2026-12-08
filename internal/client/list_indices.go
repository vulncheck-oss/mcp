package client

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
)

// Entry is a named item returned by list operations (indices, backups, advisories).
type Entry struct {
	Name string `json:"name"`
	// Title is an index's short human-readable title, from the index listing.
	Title       string `json:"title,omitempty"`
	Description string `json:"description,omitempty"`
}

// listIndicesResponse is the subset of the GET /v3/index response this needs.
type listIndicesResponse struct {
	Data []Entry `json:"data"`
}

// ListIndices lists the indices the token can read. view is passed through as the
// API's view parameter ("basic" or "full"), and left off when empty. With view=full
// Description is the index's prose description. In the basic view the API repeats
// the title in description, a deprecated use that is not passed on, so Description
// is empty there.
//
// This issues its own request because the generated SDK has neither view nor title yet.
func (c *VulncheckClient) ListIndices(ctx context.Context, view string) ([]Entry, error) {
	u, err := url.Parse(c.baseURL + "/v3/index")
	if err != nil {
		return nil, fmt.Errorf("building URL: %w", err)
	}
	if view != "" {
		q := u.Query()
		q.Set("view", view)
		u.RawQuery = q.Encode()
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("creating request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.userAgent)

	resp, err := c.http.Do(req) //nolint:gosec // G704: baseURL is trusted config
	if err != nil {
		return nil, fmt.Errorf("listing indices: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("reading response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("listing indices: HTTP %d: %s", resp.StatusCode, body)
	}

	var out listIndicesResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("decoding response: %w", err)
	}
	if out.Data == nil {
		out.Data = []Entry{}
	}
	if view != "full" {
		for i := range out.Data {
			out.Data[i].Description = ""
		}
	}
	return out.Data, nil
}
