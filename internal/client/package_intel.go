package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// packageIntelPath is where Package Intelligence is served under the base URL. The gateway
// rewrites each /v4/package route to the matching /package-intel/v1 route, so the request
// parameters, success envelope and error body are v1's.
const packageIntelPath = "/v4/package"

// maxErrorBody bounds how much of an unrecognised error body is quoted in an error message.
const maxErrorBody = 512

// ErrRoleRequired matches, through errors.Is, a Package Intelligence answer refusing the
// token for want of the Package Intelligence role (HTTP 402, code role_required). The
// catalog routes never return it.
var ErrRoleRequired = errors.New("package intelligence role required")

// PackageIntelError is a non-2xx answer from /v4/package. Every failure the API sends carries a
// stable machine-readable Code and, when the API knows it, Details naming what the code is
// about (details.purl, details.hash, details.param, ...). When the body is not the v1 error
// shape (a proxy or gateway answered) Code is empty and Body holds the start of it.
type PackageIntelError struct {
	StatusCode int
	Code       string
	Errors     []string
	Details    map[string]string
	Body       string
}

func (e *PackageIntelError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "package intelligence: HTTP %d", e.StatusCode)
	if e.Code != "" {
		b.WriteString(" " + e.Code)
	}
	switch {
	case len(e.Errors) > 0:
		b.WriteString(": " + strings.Join(e.Errors, "; "))
	case e.Body != "":
		b.WriteString(": " + e.Body)
	}
	if len(e.Details) > 0 {
		keys := slices.Sorted(maps.Keys(e.Details))
		parts := make([]string, len(keys))
		for i, k := range keys {
			parts[i] = k + "=" + e.Details[k]
		}
		b.WriteString(" (" + strings.Join(parts, ", ") + ")")
	}
	return b.String()
}

// Is reports a refusal for want of the role as ErrRoleRequired, so the server layer can
// word it without parsing messages.
func (e *PackageIntelError) Is(target error) bool {
	return target == ErrRoleRequired && (e.StatusCode == http.StatusPaymentRequired || e.Code == "role_required")
}

// PackageIntelResult is the success envelope: { _benchmark, _meta, data }. Meta differs
// per route (lookups say whether the answer is decided, batches account for every input,
// paged routes carry next_cursor), so it is a type parameter alongside the data.
type PackageIntelResult[M, D any] struct {
	Benchmark float64 `json:"_benchmark"`
	Meta      M       `json:"_meta"`
	Data      D       `json:"data"`
}

// packageIntelErrorBody is the failure body: the /v3 error shape with code and details.
type packageIntelErrorBody struct {
	Error   bool              `json:"error"`
	Errors  []string          `json:"errors"`
	Code    string            `json:"code"`
	Details map[string]string `json:"details"`
}

// packageIntelRequest is one call to /v4/package. Path is relative to packageIntelPath
// and already escaped; Body, when set, is sent as JSON.
type packageIntelRequest struct {
	Method string
	Path   string
	Query  url.Values
	Body   any
}

// doPackageIntel sends one request to /v4/package and decodes the envelope into a
// PackageIntelResult[M, D]. A non-2xx answer becomes a *PackageIntelError carrying the
// API's code and details rather than the bare status line.
func doPackageIntel[M, D any](ctx context.Context, c *VulncheckClient, pr packageIntelRequest) (*PackageIntelResult[M, D], error) {
	pr.Path = packageIntelPath + pr.Path
	body, err := sendPackageIntel(ctx, c, pr)
	if err != nil {
		return nil, err
	}
	var out PackageIntelResult[M, D]
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("decoding response: %w", err)
	}
	return &out, nil
}

// sendPackageIntel sends one request whose Path is relative to the base URL and returns
// the body of a 200. It is doPackageIntel without the envelope, for a Package Intelligence
// answer served outside /v4/package (the package backups under /v4/backup).
func sendPackageIntel(ctx context.Context, c *VulncheckClient, pr packageIntelRequest) ([]byte, error) {
	u, err := url.Parse(c.baseURL + pr.Path)
	if err != nil {
		return nil, fmt.Errorf("building URL: %w", err)
	}
	if len(pr.Query) > 0 {
		u.RawQuery = pr.Query.Encode()
	}

	var reqBody io.Reader
	if pr.Body != nil {
		b, err := json.Marshal(pr.Body)
		if err != nil {
			return nil, fmt.Errorf("encoding request: %w", err)
		}
		reqBody = bytes.NewReader(b)
	}

	req, err := http.NewRequestWithContext(ctx, pr.Method, u.String(), reqBody)
	if err != nil {
		return nil, fmt.Errorf("creating request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.userAgent)
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.http.Do(req) //nolint:gosec // G704: baseURL is trusted config; path segments are escaped by callers
	if err != nil {
		return nil, fmt.Errorf("package intelligence request: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("reading response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return nil, packageIntelError(resp.StatusCode, body)
	}
	return body, nil
}

func packageIntelError(status int, body []byte) *PackageIntelError {
	e := &PackageIntelError{StatusCode: status}
	var eb packageIntelErrorBody
	if json.Unmarshal(body, &eb) == nil && (eb.Code != "" || len(eb.Errors) > 0) {
		e.Code = eb.Code
		e.Errors = eb.Errors
		e.Details = eb.Details
		return e
	}
	s := strings.TrimSpace(string(body))
	if len(s) > maxErrorBody {
		s = s[:maxErrorBody] + "…"
	}
	e.Body = s
	return e
}

// setIf adds a query parameter only when it has a value, so the API's defaults apply.
func setIf(q url.Values, key, value string) {
	if value != "" {
		q.Set(key, value)
	}
}
