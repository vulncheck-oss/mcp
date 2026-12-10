package client

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
)

// getListing GETs one of the API's catalogue listings (GET /v3/index, /v3/backup,
// /v4/advisory/list, /v4/backup) and decodes the response into out.
//
// view is the API's view parameter: "basic", its default, or "full", which adds each
// entry's prose description. It is passed through as given and left off when empty;
// the API validates it, and a 400 comes back with its message in the error.
//
// These issue their own request because the generated SDK has neither view nor title
// on the listings yet. Once it regenerates against the current API, they can move back.
func (c *VulncheckClient) getListing(ctx context.Context, path, view string, out any) error {
	u, err := url.Parse(c.baseURL + path)
	if err != nil {
		return fmt.Errorf("building URL: %w", err)
	}
	if view != "" {
		q := u.Query()
		q.Set("view", view)
		u.RawQuery = q.Encode()
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return fmt.Errorf("creating request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.userAgent)

	resp, err := c.http.Do(req) //nolint:gosec // G704: baseURL is trusted config
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("reading response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, body)
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("decoding response: %w", err)
	}
	return nil
}

// listEntries fetches a listing of Entry items. The v3 listings' basic view repeats
// the title in description, a deprecated use that is not passed on: Description is
// only ever the prose, so it is cleared unless view is "full".
func (c *VulncheckClient) listEntries(ctx context.Context, path, view string) ([]Entry, error) {
	var out struct {
		Data []Entry `json:"data"`
	}
	if err := c.getListing(ctx, path, view, &out); err != nil {
		return nil, err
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
