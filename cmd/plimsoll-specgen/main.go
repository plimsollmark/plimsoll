// Command plimsoll-specgen derives a host-API grant description from an OpenAPI
// 3.x document (Sluice "spec-import"). It emits the three things an operator otherwise
// hand-writes and must keep in sync: the grant's `allow` route list, the typed JS
// `preamble` SDK, and the model-facing tool description a gateway shows the agent.
// Generating all three from the one spec lets a consumer delete the hand-maintained
// copies. When the spec marks one concrete GET with x-plimsoll-health-check, it also
// emits the optional `health_check` backpressure probe, and when collection operations
// carry x-plimsoll-batch-of, the profile's `batch_of` (see docs/examples/specgen).
//
// It is offline and metadata-only: it never fetches the spec's server, embeds no
// credential, and is byte-deterministic, so it fits a build step and the outputs can
// be committed and diffed.
//
// Usage:
//
//	plimsoll-specgen [flags] [spec.json]
//	cat spec.json | plimsoll-specgen -emit description
//
// Flags:
//
//	-global  JS global the typed SDK attaches to (default "host")
//	-emit    all | allow | catalog | preamble | description | health | batch | json (default "all", stdout)
//	-outdir  write allow.json, preamble.js, description.txt (+ health_check.txt, batch_of.json) into this dir
//	-only    the profile's trimmed allow list (FILE, a JSON array as -emit allow writes it): the
//	         preamble, the description and allow name only its routes; a route the document
//	         has no operation for fails, and a route left off that a kept * route still
//	         matches is warned about
//
// An operator who trims allow, as a profile should, runs specgen again with -only on the
// trimmed list, so the description an agent kit's code tool shows its model names only
// the routes on that list. Trimming a route does not close it while a kept route with a
// "*" matches it: GET /users/* still lets a call to /users/admin-key through. Each
// generated operation left off the list that a kept route matches whole is named in a
// warning on stderr; one a kept route matches only for some calls is not.
//
// The `catalog` emit is the full route list for a profile's `catalog` field, which
// Prospector reads to name an ungranted batch route worth adding; `allow` is the same
// list, meant as the starting point an operator trims to the routes it actually grants.
// The `health` emit is the "GET /path" line for a profile's `health_check` backpressure
// probe. Only an operation marked x-plimsoll-health-check designates one, because the
// probe decides when to resume traffic and an endpoint's name is not evidence of what it
// measures; with no marker the emit is empty and the reason goes to stderr.
// The `batch` emit is the JSON object for a profile's `batch_of`: per collection route,
// the per-item routes its x-plimsoll-batch-of names. It is the API owner's statement
// that one request returns what those calls did, and the only basis on which an advisor
// finding names a route to the caller; with no marker the emit is empty.
//
// Every route starts with the path part of the document's server URL (/client/v4 for
// https://api.cloudflare.com/client/v4), since OpenAPI appends each path to it and a
// profile's base_url is an origin only; servers that disagree on that path, or put a
// variable in it, fail generation.
//
// Operations the grant model cannot express (an unenforceable verb, a required query or
// header parameter, servers of their own) are reported on stderr as skips, and
// generated-but-narrowed ones as warnings. Neither is fatal; both are printed before any
// artifact.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/plimsollmark/plimsoll/internal/specgen"
	"github.com/plimsollmark/plimsoll/sandbox"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "plimsoll-specgen:", err)
		os.Exit(1)
	}
}

func run() error {
	global := flag.String("global", "host", "JS global the typed SDK attaches to")
	emit := flag.String("emit", "all", "all | allow | catalog | preamble | description | health | batch | json")
	outdir := flag.String("outdir", "", "write generated profile artifacts into this dir")
	onlyFile := flag.String("only", "", "the profile's trimmed allow list (a JSON array of \"METHOD /path\", as -emit allow writes it): the preamble, the description and allow then name only its routes; a kept route with a * still opens a trimmed route it matches, and a warning names each")
	flag.Parse()
	if flag.NArg() > 1 { // the flag package stops reading options at the first other word
		return fmt.Errorf("one document only, after every option: %q is left over", flag.Args()[1:])
	}
	if *onlyFile != "" && *emit == "catalog" {
		return errors.New("-emit catalog is every route of the document: leave -only out")
	}

	var keep []sandbox.HostRoute
	if *onlyFile != "" {
		b, err := os.ReadFile(*onlyFile)
		if err != nil {
			return fmt.Errorf("read -only list: %w", err)
		}
		if keep, err = specgen.ParseOnly(b); err != nil {
			return err
		}
	}

	var (
		in     io.Reader = os.Stdin
		inName           = "stdin"
	)
	if arg := flag.Arg(0); arg != "" {
		f, err := os.Open(arg)
		if err != nil {
			return fmt.Errorf("open spec: %w", err)
		}
		defer f.Close()
		in, inName = f, arg
	}
	spec, err := io.ReadAll(in)
	if err != nil {
		return fmt.Errorf("read %s: %w", inName, err)
	}

	res, err := specgen.Generate(spec, specgen.Options{Global: *global, Only: keep})
	if err != nil {
		return err
	}
	// Surface anything the grant model can't represent, so the omission is never silent.
	for _, s := range res.Skipped {
		fmt.Fprintf(os.Stderr, "plimsoll-specgen: skipped %s %s (%s)\n", s.Method, s.Path, s.Reason)
	}
	// Operations that WERE generated but whose emitted method is narrower than the spec,
	// and operations left off the -only list that a kept wildcard route still opens.
	for _, w := range res.Warnings {
		fmt.Fprintf(os.Stderr, "plimsoll-specgen: warning: %s\n", w)
	}
	// The server URL's path is in every route, and a profile's base_url must not repeat it.
	if res.BasePath != "" {
		fmt.Fprintf(os.Stderr, "plimsoll-specgen: every route starts with the servers' base path %s; set the profile's base_url to the server's origin only\n", res.BasePath)
	}
	// Say why there is no health_check, rather than leaving a profile silently without a
	// recovery probe.
	if res.HealthNote != "" {
		fmt.Fprintf(os.Stderr, "plimsoll-specgen: health_check not set: %s\n", res.HealthNote)
	}

	if *outdir != "" {
		return writeDir(*outdir, res)
	}

	switch *emit {
	case "allow", "catalog":
		// Identical rendering today: the generator's full route list is both the
		// starting point for `allow` and the complete `catalog` Prospector reads.
		return printAllowJSON(os.Stdout, res)
	case "preamble":
		fmt.Fprint(os.Stdout, res.Preamble)
	case "description":
		fmt.Fprint(os.Stdout, res.Description)
	case "health":
		// A bare line so it composes in a script; empty (with the stderr note above) when
		// the spec marks no operation as the health probe.
		if res.HealthCheck != "" {
			fmt.Fprintln(os.Stdout, res.HealthCheck)
		}
	case "batch":
		// Empty when no operation is marked, like health: a script composes it as is.
		if res.BatchOf != nil {
			return printJSON(os.Stdout, res.BatchOf)
		}
	case "json":
		return printBundleJSON(os.Stdout, res)
	case "all":
		fmt.Fprintf(os.Stdout, "=== allow (paste into the grants profile's \"allow\") ===\n")
		if err := printAllowJSON(os.Stdout, res); err != nil {
			return err
		}
		fmt.Fprintf(os.Stdout, "\n=== preamble (the profile's preamble / preamble_file) ===\n%s", res.Preamble)
		fmt.Fprintf(os.Stdout, "\n=== description (the model-facing tool description) ===\n%s", res.Description)
		if res.HealthCheck != "" {
			fmt.Fprintf(os.Stdout, "\n=== health_check (the profile's health_check backpressure probe) ===\n%s\n", res.HealthCheck)
		}
		if res.BatchOf != nil {
			fmt.Fprintf(os.Stdout, "\n=== batch_of (the profile's batch_of, from x-plimsoll-batch-of) ===\n")
			return printJSON(os.Stdout, res.BatchOf)
		}
	default:
		return fmt.Errorf("unknown -emit %q (want all|allow|catalog|preamble|description|health|batch|json)", *emit)
	}
	return nil
}

// printAllowJSON writes the allow list as the JSON array of "METHOD /path" strings a
// grants profile's `allow` field expects.
func printAllowJSON(w io.Writer, res *specgen.Result) error {
	return printJSON(w, res.AllowStrings())
}

// printJSON writes v as indented JSON and a newline.
func printJSON(w io.Writer, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(w, string(b))
	return err
}

// bundle is the -emit json shape: everything a programmatic consumer needs from one call.
type bundle struct {
	Title       string              `json:"title"`
	Version     string              `json:"version"`
	Global      string              `json:"global"`
	BasePath    string              `json:"base_path,omitempty"`
	Allow       []string            `json:"allow"`
	Preamble    string              `json:"preamble"`
	Description string              `json:"description"`
	Skipped     []string            `json:"skipped,omitempty"`
	Warnings    []string            `json:"warnings,omitempty"`
	HealthCheck string              `json:"health_check,omitempty"`
	HealthNote  string              `json:"health_note,omitempty"`
	BatchOf     map[string][]string `json:"batch_of,omitempty"`
}

// skippedLines renders the skipped operations for the JSON bundle, so a programmatic
// consumer sees the same omissions the stderr notes report rather than inferring them
// from a shorter allow list than its spec.
func skippedLines(res *specgen.Result) []string {
	if len(res.Skipped) == 0 {
		return nil
	}
	out := make([]string, 0, len(res.Skipped))
	for _, s := range res.Skipped {
		out = append(out, fmt.Sprintf("%s %s: %s", s.Method, s.Path, s.Reason))
	}
	return out
}

func printBundleJSON(w io.Writer, res *specgen.Result) error {
	b, err := json.MarshalIndent(bundle{
		Title:       res.Title,
		Version:     res.Version,
		Global:      res.Global,
		BasePath:    res.BasePath,
		Allow:       res.AllowStrings(),
		Preamble:    res.Preamble,
		Description: res.Description,
		Skipped:     skippedLines(res),
		Warnings:    res.Warnings,
		HealthCheck: res.HealthCheck,
		HealthNote:  res.HealthNote,
		BatchOf:     res.BatchOf,
	}, "", "  ")
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(w, string(b))
	return err
}

// writeDir is the build-step mode: emit the artifacts as separate files a consumer
// commits and wires into its grant profile and MCP tool description.
func writeDir(dir string, res *specgen.Result) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	allow, err := json.MarshalIndent(res.AllowStrings(), "", "  ")
	if err != nil {
		return err
	}
	files := map[string][]byte{
		"allow.json":      append(allow, '\n'),
		"preamble.js":     []byte(res.Preamble),
		"description.txt": []byte(res.Description),
	}
	// health_check.txt is written only when a health route was resolved, so its presence
	// is itself the signal that the spec designates one.
	if res.HealthCheck != "" {
		files["health_check.txt"] = []byte(res.HealthCheck + "\n")
	}
	// batch_of.json likewise exists only when the spec declares a relation.
	if res.BatchOf != nil {
		b, err := json.MarshalIndent(res.BatchOf, "", "  ")
		if err != nil {
			return err
		}
		files["batch_of.json"] = append(b, '\n')
	}
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if err := os.WriteFile(filepath.Join(dir, name), files[name], 0o644); err != nil {
			return fmt.Errorf("write %s: %w", name, err)
		}
	}
	if res.HealthCheck == "" {
		// Outdirs are normally regenerated in place. Remove a previously generated probe
		// when the route disappears or becomes ambiguous; otherwise the stale file would
		// silently keep authority that the current spec no longer designates.
		if err := os.Remove(filepath.Join(dir, "health_check.txt")); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove stale health_check.txt: %w", err)
		}
	}
	if res.BatchOf == nil {
		// A relation the current spec no longer declares must not survive in a committed
		// batch_of.json, where it would keep naming a route to callers.
		if err := os.Remove(filepath.Join(dir, "batch_of.json")); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove stale batch_of.json: %w", err)
		}
	}
	fmt.Fprintf(os.Stderr, "plimsoll-specgen: wrote %s to %s\n", strings.Join(names, ", "), dir)
	return nil
}
