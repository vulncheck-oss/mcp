package server

import (
	"context"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vulncheck-oss/mcp/internal/client"
	vulncheck "github.com/vulncheck-oss/sdk-go-v2/v2"
)

// TestPackageIntelOperations_ArgsMatchTheUnion guards the one place the dispatcher can
// drift from the operations: an operation's argument must exist on packageIntelArgs, with
// the same name and type, or a model could never send it. And every argument the schema
// offers must belong to some operation, or the model is offered one that is always refused.
func TestPackageIntelOperations_ArgsMatchTheUnion(t *testing.T) {
	union := map[string]reflect.Type{}
	for f := range reflect.TypeFor[packageIntelArgs]().Fields() {
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		union[name] = f.Type
	}

	used := map[string]bool{"operation": true}
	var names []string
	for _, op := range packageIntelOperations {
		assert.NotContains(t, names, op.name, "operation listed twice")
		names = append(names, op.name)
		for f := range op.argsType.Fields() {
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			typ, ok := union[name]
			if assert.True(t, ok, "%s takes %s, which packageIntelArgs lacks", op.name, name) {
				assert.Equal(t, typ, f.Type, "%s.%s", op.name, name)
			}
			used[name] = true
		}
	}
	for name := range union {
		assert.True(t, used[name], "packageIntelArgs offers %s, which no operation takes", name)
	}
}

func TestPackageIntelTool_SchemaAndDescription(t *testing.T) {
	tool := servedTool(t, New(&mockClient{}, "test", nil), "package_intel")

	var schema jsonschema.Schema
	remarshal(t, tool.InputSchema, &schema)
	assert.Equal(t, []string{"operation"}, schema.Required, "operation is the only required argument")
	var enum []string
	for _, v := range schema.Properties["operation"].Enum {
		enum = append(enum, v.(string))
	}
	assert.Equal(t, packageIntelOperationNames(), enum)

	for _, name := range packageIntelOperationNames() {
		assert.Contains(t, tool.Description, "\n- "+name+": ", "the description says what %s answers", name)
	}
	assert.True(t, strings.HasSuffix(tool.Description, packageIntelSubscriptionClause))
	assert.True(t, tool.Annotations.ReadOnlyHint)
}

// TestPackageIntelHandler_Routes checks each operation reaches its client method with the
// arguments given, through the dispatcher rather than the operation's handler.
func TestPackageIntelHandler_Routes(t *testing.T) {
	var got any
	mock := &mockClient{
		packageIntelLookupPackageFn: func(_ context.Context, q client.PackageLookupQuery) (*client.PackageLookupResult, error) {
			got = q
			return &client.PackageLookupResult{Meta: client.PackageLookupMeta{Decided: true}}, nil
		},
		packageIntelBatchPackagesFn: func(_ context.Context, req client.PackageBatchRequest) (*client.PackageBatchResult, error) {
			got = req
			return &client.PackageBatchResult{}, nil
		},
		packageIntelFindFilesFn: func(_ context.Context, q client.FileLookupQuery) (*client.FileLookupResult, error) {
			got = q
			return &client.FileLookupResult{}, nil
		},
		packageIntelBatchFilesFn: func(_ context.Context, req client.FileBatchRequest) (*client.FileBatchResult, error) {
			got = req
			return &client.FileBatchResult{}, nil
		},
		packageIntelVulnerabilityPackagesFn: func(_ context.Context, q client.VulnerabilityPackagesQuery) (*client.VulnerabilityPackagesResult, error) {
			got = q
			return &client.VulnerabilityPackagesResult{}, nil
		},
		packageIntelListEcosystemsFn: func(_ context.Context, kind string) (*client.EcosystemsResult, error) {
			got = kind
			return &client.EcosystemsResult{}, nil
		},
		packageIntelGetEcosystemFn: func(_ context.Context, eco string) (*client.EcosystemResult, error) {
			got = eco
			return &client.EcosystemResult{Data: client.Ecosystem{ID: eco}}, nil
		},
		packageIntelBackupFn: func(_ context.Context, id string) (*vulncheck.BackupBackupResponse, error) {
			got = "backup " + id
			return &vulncheck.BackupBackupResponse{}, nil
		},
	}

	tests := []struct {
		args packageIntelArgs
		want any
	}{
		{
			packageIntelArgs{Operation: "lookup_package", Purl: "pkg:deb/debian/openssl@3", Release: "12", Arch: "amd64", PackageType: "binary", Status: "all", Entitlements: "freexian-elts"},
			client.PackageLookupQuery{Purl: "pkg:deb/debian/openssl@3", Release: "12", Arch: "amd64", PackageType: "binary", Status: "all", Entitlements: "freexian-elts"},
		},
		{
			packageIntelArgs{Operation: "packages_batch", Purls: []string{"pkg:npm/a@1"}, Hashes: []string{"ab"}, Algorithm: "sha1", Status: "fixed"},
			client.PackageBatchRequest{Purls: []string{"pkg:npm/a@1"}, Hashes: []string{"ab"}, Algorithm: "sha1", Status: []string{"fixed"}},
		},
		{
			packageIntelArgs{Operation: "find_files", CVE: "CVE-2023-0286", Ecosystem: "debian", Tier: "version-diff", Cursor: "c", Limit: 7},
			client.FileLookupQuery{CVE: "CVE-2023-0286", Ecosystem: "debian", Tier: "version-diff", Cursor: "c", Limit: 7},
		},
		{
			packageIntelArgs{Operation: "files_batch", Hashes: []string{"ab", "cd"}, Tier: "whole-release"},
			client.FileBatchRequest{Hashes: []string{"ab", "cd"}, Tier: []string{"whole-release"}},
		},
		{
			packageIntelArgs{Operation: "vulnerability_packages", CVE: "CVE-2024-1", Ecosystem: "debian,ubuntu", Release: "12", Binary: true, Limit: 5},
			client.VulnerabilityPackagesQuery{ID: "CVE-2024-1", Ecosystem: "debian,ubuntu", Release: "12", Binary: true, Limit: 5},
		},
		{packageIntelArgs{Operation: "list_ecosystems", Kind: "os"}, "os"},
		{packageIntelArgs{Operation: "get_ecosystem", Ecosystem: "rhel"}, "rhel"},
		{packageIntelArgs{Operation: " Get_Ecosystem ", Ecosystem: "npm"}, "npm"},
		{packageIntelArgs{Operation: "get_package_backup", Ecosystem: "npm"}, "backup npm"},
	}
	for _, tt := range tests {
		t.Run(tt.args.Operation, func(t *testing.T) {
			got = nil
			result, _, err := packageIntelHandler(mock)(t.Context(), nil, tt.args)
			require.NoError(t, err)
			require.NotNil(t, result)
			assert.Equal(t, tt.want, got)
		})
	}
	assert.Len(t, tests, len(packageIntelOperations)+1, "every operation is routed")
}

// TestPackageIntelHandler_RefusesArgumentsTheOperationDoesNotTake guards against a model
// mixing two operations' arguments and getting an answer that silently ignored some. The
// mock has no client functions, so reaching the API would panic.
func TestPackageIntelHandler_RefusesArgumentsTheOperationDoesNotTake(t *testing.T) {
	h := packageIntelHandler(&mockClient{})

	_, _, err := h(t.Context(), nil, packageIntelArgs{Operation: "files_batch", Hashes: []string{"ab"}, Purl: "pkg:npm/a@1", Kind: "os"})
	require.EqualError(t, err, "files_batch does not take kind, purl; it takes hashes, tier")

	_, _, err = h(t.Context(), nil, packageIntelArgs{Operation: "list_ecosystems", Binary: true})
	require.EqualError(t, err, "list_ecosystems does not take binary; it takes kind")
}

func TestPackageIntelHandler_UnknownOperation(t *testing.T) {
	h := packageIntelHandler(&mockClient{})
	for _, op := range []string{"", "status", "lookup"} {
		_, _, err := h(t.Context(), nil, packageIntelArgs{Operation: op})
		require.Error(t, err, op)
		assert.Contains(t, err.Error(), "operation must be one of "+strings.Join(packageIntelOperationNames(), ", "))
	}
}

// TestPackageIntelHandler_OperationErrorsPassThrough checks an operation's own argument
// errors still reach the model through the dispatcher.
func TestPackageIntelHandler_OperationErrorsPassThrough(t *testing.T) {
	h := packageIntelHandler(&mockClient{})
	_, _, err := h(t.Context(), nil, packageIntelArgs{Operation: "lookup_package"})
	require.ErrorContains(t, err, "pass exactly one of purl or hash")
	_, _, err = h(t.Context(), nil, packageIntelArgs{Operation: "vulnerability_packages"})
	require.ErrorContains(t, err, "cve is required")
}

func servedTool(t *testing.T, srv *mcp.Server, name string) *mcp.Tool {
	t.Helper()
	serverTransport, clientTransport := mcp.NewInMemoryTransports()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go srv.Run(ctx, serverTransport) //nolint:errcheck

	c := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, nil)
	session, err := c.Connect(ctx, clientTransport, nil)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, session.Close()) })

	res, err := session.ListTools(ctx, nil)
	require.NoError(t, err)
	i := slices.IndexFunc(res.Tools, func(tool *mcp.Tool) bool { return tool.Name == name })
	require.GreaterOrEqual(t, i, 0, "%s is not served", name)
	return res.Tools[i]
}

func remarshal(t *testing.T, from, to any) {
	t.Helper()
	b, err := json.Marshal(from)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(b, to))
}

func TestSplitList(t *testing.T) {
	assert.Nil(t, splitList(""), "an empty argument leaves the field out")
	assert.Nil(t, splitList(" , "))
	assert.Equal(t, []string{"all"}, splitList("all"))
	assert.Equal(t, []string{"affected", "fixed"}, splitList(" affected, fixed,"))
}
