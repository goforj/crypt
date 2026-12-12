//go:build ignore
// +build ignore

// Package main refreshes README API reference sections from Go documentation.
package main

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const (
	apiStart = "<!-- api:embed:start -->"
	apiEnd   = "<!-- api:embed:end -->"
)

// main regenerates the README API block and reports command-line failures.
func main() {
	if err := run(); err != nil {
		fmt.Println("Error:", err)
		os.Exit(1)
	}
	fmt.Println("✔ API section updated in README.md")
}

// run parses the package and replaces only the generated README section.
func run() error {
	root, err := findRoot()
	if err != nil {
		return err
	}

	funcs, err := parseFuncs(root)
	if err != nil {
		return err
	}

	api := renderAPI(funcs)

	readmePath := filepath.Join(root, "README.md")
	data, err := os.ReadFile(readmePath)
	if err != nil {
		return err
	}

	out, err := replaceAPISection(string(data), api)
	if err != nil {
		return err
	}

	return os.WriteFile(readmePath, []byte(out), 0o644)
}

//
// ------------------------------------------------------------
// Data model
// ------------------------------------------------------------
//

// FuncDoc contains the normalized API metadata used by the README renderer.
type FuncDoc struct {
	Key         string
	Name        string
	Namespace   string
	Group       string
	Behavior    string
	Fluent      string
	Signature   string
	Description string
	Examples    []Example
}

// Example records a labeled source block and its source-order position.
type Example struct {
	Label string
	Code  string
	Line  int
}

//
// ------------------------------------------------------------
// Parsing
// ------------------------------------------------------------
//

var (
	groupHeader    = regexp.MustCompile(`(?i)^\s*@group\s+(.+)$`)
	behaviorHeader = regexp.MustCompile(`(?i)^\s*@behavior\s+(.+)$`)
	fluentHeader   = regexp.MustCompile(`(?i)^\s*@fluent\s+(.+)$`)
	exampleHeader  = regexp.MustCompile(`(?i)^\s*Example:\s*(.*)$`)
)

// parseFuncs extracts every documented exported package function and method.
func parseFuncs(root string) ([]*FuncDoc, error) {
	fset := token.NewFileSet()

	pkgs, err := parser.ParseDir(
		fset,
		root,
		func(info os.FileInfo) bool {
			return !strings.HasSuffix(info.Name(), "_test.go")
		},
		parser.ParseComments,
	)
	if err != nil {
		return nil, err
	}

	pkgName, err := selectPackage(pkgs)
	if err != nil {
		return nil, err
	}

	pkg, ok := pkgs[pkgName]
	if !ok {
		return nil, fmt.Errorf(`package %q not found`, pkgName)
	}

	funcs := map[string]*FuncDoc{}

	for _, file := range pkg.Files {
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Doc == nil {
				continue
			}

			if !isPublicAPI(fn) {
				continue
			}

			decl := *fn
			decl.Doc, decl.Body = nil, nil
			var signature bytes.Buffer
			if err := format.Node(&signature, fset, &decl); err != nil {
				return nil, err
			}

			fd := &FuncDoc{
				Signature:   signature.String(),
				Key:         funcKey(fn),
				Name:        fn.Name.Name,
				Namespace:   inferNamespace(fn),
				Group:       extractGroup(fn.Doc),
				Behavior:    extractBehavior(fn.Doc),
				Fluent:      extractFluent(fn.Doc),
				Description: extractDescription(fn.Doc),
				Examples:    extractExamples(fset, fn),
			}

			if existing, ok := funcs[fd.Key]; ok {
				existing.Examples = append(existing.Examples, fd.Examples...)
			} else {
				funcs[fd.Key] = fd
			}
		}
	}

	out := make([]*FuncDoc, 0, len(funcs))
	for _, fd := range funcs {
		sort.Slice(fd.Examples, func(i, j int) bool {
			return fd.Examples[i].Line < fd.Examples[j].Line
		})
		out = append(out, fd)
	}

	return out, nil
}

// isPublicAPI excludes exported-looking methods whose receiver type is package-private.
func isPublicAPI(fn *ast.FuncDecl) bool {
	if !ast.IsExported(fn.Name.Name) {
		return false
	}
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return true
	}
	return ast.IsExported(receiverTypeName(fn.Recv.List[0].Type))
}

// extractGroup reads the optional API grouping annotation.
func extractGroup(group *ast.CommentGroup) string {
	for _, c := range group.List {
		line := strings.TrimSpace(strings.TrimPrefix(c.Text, "//"))
		if m := groupHeader.FindStringSubmatch(line); m != nil {
			return strings.TrimSpace(m[1])
		}
	}
	return "Other"
}

// extractBehavior reads the optional mutation-behavior annotation.
func extractBehavior(group *ast.CommentGroup) string {
	for _, c := range group.List {
		line := strings.TrimSpace(strings.TrimPrefix(c.Text, "//"))
		if m := behaviorHeader.FindStringSubmatch(line); m != nil {
			return strings.ToLower(strings.TrimSpace(m[1]))
		}
	}
	return ""
}

// extractFluent reads the optional fluent-API annotation.
func extractFluent(group *ast.CommentGroup) string {
	for _, c := range group.List {
		line := strings.TrimSpace(strings.TrimPrefix(c.Text, "//"))
		if m := fluentHeader.FindStringSubmatch(line); m != nil {
			return strings.ToLower(strings.TrimSpace(m[1]))
		}
	}
	return ""
}

// extractDescription excludes generator annotations and example blocks from prose.
func extractDescription(group *ast.CommentGroup) string {
	var lines []string

	for _, c := range group.List {
		line := strings.TrimSpace(strings.TrimPrefix(c.Text, "//"))

		if exampleHeader.MatchString(line) ||
			groupHeader.MatchString(line) ||
			behaviorHeader.MatchString(line) ||
			fluentHeader.MatchString(line) {
			break
		}

		if len(lines) == 0 && line == "" {
			continue
		}

		lines = append(lines, line)
	}

	return strings.TrimSpace(strings.Join(lines, "\n"))
}

// extractExamples preserves source ordering across multiple labeled blocks.
func extractExamples(fset *token.FileSet, fn *ast.FuncDecl) []Example {
	var out []Example
	var current []string
	var label string
	var start int
	inExample := false

	flush := func() {
		if len(current) == 0 {
			return
		}

		out = append(out, Example{
			Label: label,
			Code:  strings.Join(normalizeIndent(current), "\n"),
			Line:  start,
		})

		current = nil
		label = ""
		inExample = false
	}

	for _, c := range fn.Doc.List {
		raw := strings.TrimPrefix(c.Text, "//")
		line := strings.TrimSpace(raw)

		if m := exampleHeader.FindStringSubmatch(line); m != nil {
			flush()
			inExample = true
			label = strings.TrimSpace(m[1])
			start = fset.Position(c.Slash).Line
			continue
		}

		if !inExample {
			continue
		}

		current = append(current, raw)
	}

	flush()
	return out
}

// funcKey prevents package functions and identically named methods from colliding.
func funcKey(fn *ast.FuncDecl) string {
	return inferNamespace(fn) + ":" + fn.Name.Name
}

// inferNamespace maps package functions and methods to stable reference sections.
func inferNamespace(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return "Package"
	}
	return receiverTypeName(fn.Recv.List[0].Type)
}

// receiverTypeName unwraps pointer, generic, and selector receiver syntax.
func receiverTypeName(expr ast.Expr) string {
	switch t := expr.(type) {
	case *ast.Ident:
		return t.Name
	case *ast.StarExpr:
		return receiverTypeName(t.X)
	case *ast.IndexExpr:
		return receiverTypeName(t.X)
	case *ast.IndexListExpr:
		return receiverTypeName(t.X)
	case *ast.SelectorExpr:
		return t.Sel.Name
	default:
		return "Receiver"
	}
}

// selectPackage picks the primary package to document.
// Strategy:
//  1. If only one package exists, use it.
//  2. Prefer the non-"main" package with the most files.
//  3. Fall back to the first package alphabetically.
func selectPackage(pkgs map[string]*ast.Package) (string, error) {
	if len(pkgs) == 0 {
		return "", fmt.Errorf("no packages found")
	}

	if len(pkgs) == 1 {
		for name := range pkgs {
			return name, nil
		}
	}

	type candidate struct {
		name  string
		count int
	}

	candidates := make([]candidate, 0, len(pkgs))
	for name, pkg := range pkgs {
		candidates = append(candidates, candidate{
			name:  name,
			count: len(pkg.Files),
		})
	}

	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].count == candidates[j].count {
			return candidates[i].name < candidates[j].name
		}
		return candidates[i].count > candidates[j].count
	})

	for _, cand := range candidates {
		if cand.name != "main" {
			return cand.name, nil
		}
	}

	return candidates[0].name, nil
}

//
// ------------------------------------------------------------
// Rendering
// ------------------------------------------------------------
//

// renderAPI produces a stable index and grouped reference from normalized metadata.
func renderAPI(funcs []*FuncDoc) string {
	byGroup := map[string]map[string][]*FuncDoc{}

	for _, fd := range funcs {
		if byGroup[fd.Group] == nil {
			byGroup[fd.Group] = map[string][]*FuncDoc{}
		}
		byGroup[fd.Group][fd.Namespace] = append(byGroup[fd.Group][fd.Namespace], fd)
	}

	groupNames := make([]string, 0, len(byGroup))
	for g := range byGroup {
		groupNames = append(groupNames, g)
	}
	sort.Strings(groupNames)

	var buf bytes.Buffer

	// ---------------- Index ----------------
	buf.WriteString("## <a id=\"api-index\"></a>API Index\n\n")
	buf.WriteString("| Group | API | Functions |\n")
	buf.WriteString("|------:|-----------|-----------|\n")

	for _, group := range groupNames {
		namespaceNames := sortedNamespaces(byGroup[group])
		for _, ns := range namespaceNames {
			sortFuncs(byGroup[group][ns])

			var links []string
			for _, fn := range byGroup[group][ns] {
				links = append(links, fmt.Sprintf("[%s](#%s)", displayName(fn), anchorID(fn)))
			}

			buf.WriteString(fmt.Sprintf("| %s | %s | %s |\n",
				"**"+group+"**",
				namespaceLabel(ns),
				strings.Join(links, " · "),
			))
		}
	}

	buf.WriteString("\n\n")

	// ---------------- Details ----------------
	for _, group := range groupNames {
		buf.WriteString("## " + group + "\n\n")

		namespaceNames := sortedNamespaces(byGroup[group])
		for _, ns := range namespaceNames {
			sortFuncs(byGroup[group][ns])

			buf.WriteString("### " + namespaceLabel(ns) + "\n\n")

			for _, fn := range byGroup[group][ns] {
				header := displayName(fn)

				buf.WriteString(fmt.Sprintf("#### <a id=\"%s\"></a>%s\n\n", anchorID(fn), header))

				buf.WriteString("```go\n" + fn.Signature + "\n```\n\n")

				if fn.Description != "" {
					buf.WriteString(fn.Description + "\n\n")
				}

				for _, ex := range fn.Examples {
					if ex.Label != "" && len(fn.Examples) > 1 {
						buf.WriteString(fmt.Sprintf("_Example: %s_\n\n", ex.Label))
					}

					buf.WriteString("```go\n")
					buf.WriteString(strings.TrimSpace(ex.Code))
					buf.WriteString("\n```\n\n")
				}
			}
		}
	}

	return strings.TrimRight(buf.String(), "\n")
}

// sortedNamespaces keeps global and instance APIs ahead of any future receiver types.
func sortedNamespaces(byNamespace map[string][]*FuncDoc) []string {
	names := make([]string, 0, len(byNamespace))
	for ns := range byNamespace {
		names = append(names, ns)
	}
	sort.Slice(names, func(i, j int) bool {
		return namespaceSortRank(names[i]) < namespaceSortRank(names[j]) ||
			(namespaceSortRank(names[i]) == namespaceSortRank(names[j]) && names[i] < names[j])
	})
	return names
}

// namespaceSortRank encodes the reader-facing namespace order.
func namespaceSortRank(ns string) int {
	switch ns {
	case "Package":
		return 0
	case "Cipher":
		return 1
	default:
		return 10
	}
}

// namespaceLabel translates AST namespaces into README terminology.
func namespaceLabel(ns string) string {
	switch ns {
	case "Package":
		return "Package functions"
	case "Cipher":
		return "Cipher methods"
	default:
		return ns
	}
}

// sortFuncs makes generated output independent of map and file traversal order.
func sortFuncs(funcs []*FuncDoc) {
	sort.Slice(funcs, func(i, j int) bool {
		if funcs[i].Name == funcs[j].Name {
			return funcs[i].Namespace < funcs[j].Namespace
		}
		return funcs[i].Name < funcs[j].Name
	})
}

// displayName qualifies methods while leaving package functions concise.
func displayName(fd *FuncDoc) string {
	if fd.Namespace == "Package" {
		return fd.Name
	}
	return fd.Namespace + "." + fd.Name
}

// anchorID mirrors display names in stable lowercase link targets.
func anchorID(fd *FuncDoc) string {
	if fd.Namespace == "Package" {
		return strings.ToLower(fd.Name)
	}
	return strings.ToLower(fd.Namespace + "-" + fd.Name)
}

//
// ------------------------------------------------------------
// README replacement
// ------------------------------------------------------------
//

// replaceAPISection confines generation to the explicit README marker pair.
func replaceAPISection(readme, api string) (string, error) {
	start := strings.Index(readme, apiStart)
	end := strings.Index(readme, apiEnd)

	if start == -1 || end == -1 || end < start {
		return "", fmt.Errorf("API anchors not found or malformed")
	}

	var out bytes.Buffer
	out.WriteString(readme[:start+len(apiStart)])
	out.WriteString("\n\n")
	out.WriteString(api)
	out.WriteString("\n")
	out.WriteString(readme[end:])

	return out.String(), nil
}

//
// ------------------------------------------------------------
// Helpers
// ------------------------------------------------------------
//

// findRoot supports running the generator from the repository root or tool directory.
func findRoot() (string, error) {
	wd, _ := os.Getwd()
	if fileExists(filepath.Join(wd, "go.mod")) {
		return wd, nil
	}
	parent := filepath.Join(wd, "..")
	if fileExists(filepath.Join(parent, "go.mod")) {
		return filepath.Clean(parent), nil
	}
	return "", fmt.Errorf("could not find project root")
}

// fileExists keeps root discovery focused on the expected module marker.
func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// normalizeIndent removes shared doc-comment indentation without flattening source structure.
func normalizeIndent(lines []string) []string {
	min := -1

	for _, l := range lines {
		if strings.TrimSpace(l) == "" {
			continue
		}
		n := len(l) - len(strings.TrimLeft(l, " \t"))
		if min == -1 || n < min {
			min = n
		}
	}

	if min <= 0 {
		return lines
	}

	out := make([]string, len(lines))
	for i, l := range lines {
		if len(l) >= min {
			out[i] = l[min:]
		} else {
			out[i] = strings.TrimLeft(l, " \t")
		}
	}

	return out
}
