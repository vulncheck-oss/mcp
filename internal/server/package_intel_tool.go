package server

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/vulncheck-oss/mcp/internal/client"
)

// package_intel is one tool with an operation argument, not a tool per route. Every tool a
// server offers costs context in every conversation, whether or not it is called, and a
// tool per Package Intelligence route would add eight at once. One tool keeps that cost
// fixed: an operation is added as a row of packageIntelOperations, not as a tool.
//
// Each operation keeps its own argument struct and handler, and its result is exactly what
// a tool of its own would return. The dispatcher only checks that the arguments given
// belong to the operation and hands them over.

// packageIntelArgs is the union of every operation's arguments. Each field's description
// says which operations take it. An argument an operation does not take is refused rather
// than ignored, so a model that mixes up two operations learns of it from the error.
type packageIntelArgs struct {
	Operation    string   `json:"operation"              jsonschema:"What to do; see the tool description"`
	Purl         string   `json:"purl,omitempty"         jsonschema:"lookup_package, find_files: a versioned Package URL, e.g. 'pkg:npm/lodash@4.17.11' or 'pkg:deb/debian/openssl@3.0.11-1~deb12u2?distro=debian-12'. Not with hash"`
	Hash         string   `json:"hash,omitempty"         jsonschema:"lookup_package: a published artifact checksum in hex; a miss says nothing about the version, as registries differ in which checksums they publish. find_files: a file's hex digest (a Git blob SHA-1 also matches). Not with purl"`
	Purls        []string `json:"purls,omitempty"        jsonschema:"packages_batch: versioned Package URLs, at most 100"`
	Hashes       []string `json:"hashes,omitempty"       jsonschema:"packages_batch: artifact checksums, at most 500. files_batch: file digests, at most 500, algorithms may be mixed"`
	Algorithm    string   `json:"algorithm,omitempty"    jsonschema:"lookup_package, packages_batch, find_files: md5, sha1, sha256, sha512, or blake2b-256 (packages only). Normally inferred from the digest length"`
	CVE          string   `json:"cve,omitempty"          jsonschema:"vulnerability_packages (required): the CVE ID. find_files: alone, every file evidencing it, a page at a time; with hash or purl, keeps only the matches naming it"`
	Ecosystem    string   `json:"ecosystem,omitempty"    jsonschema:"get_ecosystem, get_package_backup (required): an id or alias, e.g. 'debian', 'npm', 'rhel'. vulnerability_packages: comma-separated ids to answer from, recommended for CVEs affecting many packages such as Linux kernel CVEs. find_files: keep only matches in this ecosystem"`
	Release      string   `json:"release,omitempty"      jsonschema:"lookup_package, vulnerability_packages: a distro release, e.g. '12', '9', '22.04', 'leap-15.6'. Not a codename ('bookworm') or dist tag ('el9')"`
	Arch         string   `json:"arch,omitempty"         jsonschema:"lookup_package: narrow artifacts to one architecture, e.g. 'amd64'"`
	PackageType  string   `json:"package_type,omitempty" jsonschema:"lookup_package: source or binary, where a distro distinguishes them"`
	Status       string   `json:"status,omitempty"       jsonschema:"lookup_package, packages_batch, vulnerability_packages: comma-separated statuses to list: affected, fixed, not_affected, under_investigation, or all. Default: affected,under_investigation"`
	Entitlements string   `json:"entitlements,omitempty" jsonschema:"lookup_package, packages_batch, vulnerability_packages: comma-separated paid channels the user can install from, e.g. 'ubuntu-pro' or 'ubuntu-pro:esm-infra,freexian-elts'; their fixes then count toward fixed_version and upgrade"`
	Binary       bool     `json:"binary,omitempty"       jsonschema:"vulnerability_packages: one row per binary package instead of per source package (distros)"`
	Tier         string   `json:"tier,omitempty"         jsonschema:"find_files, files_batch: comma-separated evidence tiers: fix-commit, distro-patch, version-diff, whole-release, or all. Default: fix-commit,distro-patch, the strongest evidence. Add the others to widen a search that found nothing"`
	Kind         string   `json:"kind,omitempty"         jsonschema:"list_ecosystems: language or os. Omit for both"`
	Cursor       string   `json:"cursor,omitempty"       jsonschema:"vulnerability_packages, and find_files by cve alone: next_cursor from the previous page"`
	Limit        int      `json:"limit,omitempty"        jsonschema:"vulnerability_packages (default 40), and find_files by cve alone (default 25): rows per page, max 1000"`
}

// packageIntelOperation is one operation of the package_intel tool: its name, the type of
// its own arguments, and how to run it from the JSON of the arguments given.
type packageIntelOperation struct {
	name     string
	argsType reflect.Type
	run      func(ctx context.Context, vc client.Client, raw []byte) (*mcp.CallToolResult, any, error)
}

// packageIntelOp builds an operation from an argument struct and its handler. The
// arguments an operation accepts are the json names of A's fields, so they cannot drift
// from what the handler reads.
func packageIntelOp[A any](name string, handler func(client.Client) mcp.ToolHandlerFor[A, any]) packageIntelOperation {
	return packageIntelOperation{
		name:     name,
		argsType: reflect.TypeFor[A](),
		run: func(ctx context.Context, vc client.Client, raw []byte) (*mcp.CallToolResult, any, error) {
			var args A
			if err := json.Unmarshal(raw, &args); err != nil {
				return nil, nil, fmt.Errorf("reading %s arguments: %w", name, err)
			}
			return handler(vc)(ctx, nil, args)
		},
	}
}

// packageIntelOperations lists the operations in the order the description and the
// operation enum give them.
var packageIntelOperations = []packageIntelOperation{
	packageIntelOp("lookup_package", packageIntelLookupPackageHandler),
	packageIntelOp("packages_batch", packageIntelPackagesBatchHandler),
	packageIntelOp("find_files", packageIntelFindFilesHandler),
	packageIntelOp("files_batch", packageIntelFilesBatchHandler),
	packageIntelOp("vulnerability_packages", packageIntelVulnerabilityPackagesHandler),
	packageIntelOp("list_ecosystems", packageIntelListEcosystemsHandler),
	packageIntelOp("get_ecosystem", packageIntelGetEcosystemHandler),
	packageIntelOp("get_package_backup", packageIntelGetBackupHandler),
}

// packageIntelDescription is the whole of what a model reads before choosing an operation,
// so each line says what the operation answers and the arguments it needs; the argument
// descriptions carry the detail.
const packageIntelDescription = "VulnCheck Package Intelligence: vulnerabilities, fixes and reputation for package " +
	"versions and files across every language and OS ecosystem VulnCheck covers. Set operation, and only the " +
	"arguments that operation takes:\n" +
	"- lookup_package: one package version, by purl or by artifact hash (exactly one). Returns the vulnerabilities " +
	"the ecosystem states for it (including fixes a distro will not ship), the fixed version, the upgrade that " +
	"resolves the most, licenses, artifacts, and reputation flags (malicious, typosquat, hijackable, abandoned, " +
	"end of life).\n" +
	"- packages_batch: up to 100 purls and 500 hashes in one call, for a dependency list or SBOM. unmatched lists " +
	"the inputs nothing answered for.\n" +
	"- find_files: by file hash, the package versions that ship the file, where, and the vulnerabilities it " +
	"evidences; by purl, the files of one package version; by cve alone, every file evidencing it, cursor-paged.\n" +
	"- files_batch: up to 500 file hashes in one call.\n" +
	"- vulnerability_packages: the packages a cve affects across ecosystems, with each ecosystem's status, fixed " +
	"version and remediations. Cursor-paged; coverage says which ecosystems answered.\n" +
	"- list_ecosystems: the covered ecosystems, their purl types, releases and freshness.\n" +
	"- get_ecosystem: one ecosystem by id or alias.\n" +
	"- get_package_backup: pre-signed URLs to download one ecosystem's whole dataset as a zip, with its sha256, by id or " +
	"alias. For mirroring the data offline; to answer a question about a package use the lookups.\n" +
	"An empty answer is clean only when decided is true and the ecosystem is covered; read notes before reporting " +
	"a package or file as unaffected. " + packageIntelSubscriptionClause

var PackageIntelTool = &mcp.Tool{
	Name:        "package_intel",
	Title:       "Package Intelligence",
	Description: packageIntelDescription,
	Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
}

func registerPackageIntel(srv *mcp.Server, vc client.Client) {
	tool := *PackageIntelTool
	tool.InputSchema = packageIntelInputSchema()
	mcp.AddTool(srv, &tool, packageIntelHandler(vc))
}

// packageIntelInputSchema is the schema inferred from packageIntelArgs, with operation
// limited to the names in packageIntelOperations. A struct tag cannot carry the enum
// without repeating the list.
func packageIntelInputSchema() *jsonschema.Schema {
	schema, err := jsonschema.For[packageIntelArgs](nil)
	if err != nil {
		panic(fmt.Sprintf("package_intel input schema: %v", err))
	}
	for _, op := range packageIntelOperations {
		schema.Properties["operation"].Enum = append(schema.Properties["operation"].Enum, op.name)
	}
	return schema
}

func packageIntelOperationNames() []string {
	names := make([]string, len(packageIntelOperations))
	for i, op := range packageIntelOperations {
		names[i] = op.name
	}
	return names
}

func packageIntelHandler(vc client.Client) mcp.ToolHandlerFor[packageIntelArgs, any] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, args packageIntelArgs) (*mcp.CallToolResult, any, error) {
		name := strings.ToLower(strings.TrimSpace(args.Operation))
		i := slices.IndexFunc(packageIntelOperations, func(op packageIntelOperation) bool { return op.name == name })
		if i < 0 {
			return nil, nil, fmt.Errorf("operation must be one of %s, not %q",
				strings.Join(packageIntelOperationNames(), ", "), args.Operation)
		}
		op := packageIntelOperations[i]

		// Every field but operation is omitempty, so the JSON holds exactly the arguments
		// given.
		args.Operation = ""
		raw, err := json.Marshal(args)
		if err != nil {
			return nil, nil, fmt.Errorf("reading %s arguments: %w", op.name, err)
		}
		var given map[string]json.RawMessage
		if err := json.Unmarshal(raw, &given); err != nil {
			return nil, nil, fmt.Errorf("reading %s arguments: %w", op.name, err)
		}
		delete(given, "operation")

		takes := jsonFieldNames(op.argsType)
		var extra []string
		for k := range given {
			if !slices.Contains(takes, k) {
				extra = append(extra, k)
			}
		}
		if len(extra) > 0 {
			slices.Sort(extra)
			return nil, nil, fmt.Errorf("%s does not take %s; it takes %s",
				op.name, strings.Join(extra, ", "), strings.Join(takes, ", "))
		}
		return op.run(ctx, vc, raw)
	}
}

// jsonFieldNames lists the json names of a struct type's fields, in declaration order.
func jsonFieldNames(t reflect.Type) []string {
	var names []string
	for f := range t.Fields() {
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name != "" && name != "-" {
			names = append(names, name)
		}
	}
	return names
}
