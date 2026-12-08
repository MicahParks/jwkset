package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"html/template"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const linkGitHub = "https://github.com/MicahParks/jwkset/blob/main/website/README.md"

type navItem struct {
	Active bool
	Href   string
	Name   string
}

type pagePath struct {
	Generate string
	Index    string
	Inspect  string
}

type pageLink struct {
	GitHub string
}

type page struct {
	Build       string
	Description string
	HeaderAdd   template.HTML
	InnerHTML   template.HTML
	Link        pageLink
	NavItems    []navItem
	Path        pagePath
	Title       string
	WASM        string
}

type pageSpec struct {
	description string
	file        string
	href        string
	template    string
	title       string
}

var paths = pagePath{
	Generate: "/generate",
	Index:    "/",
	Inspect:  "/inspect",
}

var pages = []pageSpec{
	{
		description: "A website for JSON Web Key Sets. Generate and inspect JSON Web Keys. Compatible with PEM encoded assets.",
		file:        "index.html",
		href:        paths.Index,
		template:    "index.gohtml",
		title:       "Home - JWK Set",
	},
	{
		description: "Generate a new JSON Web Key Set or make one from existing PEM encoded keys.",
		file:        "generate.html",
		href:        paths.Generate,
		template:    "generate.gohtml",
		title:       "Generate - JWK Set",
	},
	{
		description: "Inspect a JSON Web Key Set validity and extract public and private keys as PKIX and PKCS #8 assets.",
		file:        "inspect.html",
		href:        paths.Inspect,
		template:    "inspect.gohtml",
		title:       "Inspect - JWK Set",
	},
}

func main() {
	l := slog.New(slog.NewTextHandler(os.Stderr, nil))
	out := flag.String("out", "dist", "the directory to write the site to, replacing what it holds")
	build := flag.String("build", "", "the commit each page names in its build meta tag")
	flag.Parse()

	err := run(*out, *build)
	if err != nil {
		l.Error("Failed to build the site.",
			"error", err,
		)
		os.Exit(1)
	}
	l.Info("Built the site.",
		"out", *out,
	)
}

func run(out, build string) error {
	err := os.RemoveAll(out)
	if err != nil {
		return fmt.Errorf("failed to remove %s: %w", out, err)
	}
	err = os.CopyFS(out, os.DirFS("static"))
	if err != nil {
		return fmt.Errorf("failed to copy the static files: %w", err)
	}

	wasm, err := buildWASM(out)
	if err != nil {
		return err
	}
	err = copyWASMExec(out)
	if err != nil {
		return err
	}

	tmpl, err := template.ParseFS(os.DirFS("templates"), "*.gohtml")
	if err != nil {
		return fmt.Errorf("failed to parse the templates: %w", err)
	}
	for _, spec := range pages {
		err = render(tmpl, spec, out, build, wasm)
		if err != nil {
			return err
		}
	}
	return nil
}

func buildWASM(out string) (string, error) {
	tmp := filepath.Join(out, "jwkset.wasm")
	cmd := exec.Command("go", "build", "-trimpath", "-ldflags", "-s -w", "-o", tmp, "./cmd/wasm")
	cmd.Env = append(os.Environ(), "GOOS=js", "GOARCH=wasm", "CGO_ENABLED=0")
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	err := cmd.Run()
	if err != nil {
		return "", fmt.Errorf("failed to build the WebAssembly module: %w", err)
	}
	b, err := os.ReadFile(tmp)
	if err != nil {
		return "", fmt.Errorf("failed to read the WebAssembly module: %w", err)
	}
	sum := sha256.Sum256(b)
	name := "wasm/jwkset." + hex.EncodeToString(sum[:8]) + ".wasm"
	err = os.MkdirAll(filepath.Join(out, "wasm"), 0o755)
	if err != nil {
		return "", fmt.Errorf("failed to create the wasm directory: %w", err)
	}
	err = os.Rename(tmp, filepath.Join(out, filepath.FromSlash(name)))
	if err != nil {
		return "", fmt.Errorf("failed to name the WebAssembly module: %w", err)
	}
	return "/" + name, nil
}

func copyWASMExec(out string) error {
	goroot, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		return fmt.Errorf("failed to find GOROOT: %w", err)
	}
	b, err := os.ReadFile(filepath.Join(strings.TrimSpace(string(goroot)), "lib", "wasm", "wasm_exec.js"))
	if err != nil {
		return fmt.Errorf("failed to read wasm_exec.js: %w", err)
	}
	err = os.WriteFile(filepath.Join(out, "js", "wasm_exec.js"), b, 0o644)
	if err != nil {
		return fmt.Errorf("failed to write wasm_exec.js: %w", err)
	}
	return nil
}

func render(tmpl *template.Template, spec pageSpec, out, build, wasm string) error {
	p := page{
		Build:       build,
		Description: spec.description,
		Link:        pageLink{GitHub: linkGitHub},
		NavItems: []navItem{
			{Href: paths.Index, Name: "Home"},
			{Href: paths.Generate, Name: "Generate"},
			{Href: paths.Inspect, Name: "Inspect"},
			{Href: linkGitHub, Name: "GitHub"},
		},
		Path:  paths,
		Title: spec.title,
		WASM:  wasm,
	}
	for i := range p.NavItems {
		p.NavItems[i].Active = p.NavItems[i].Href == spec.href
	}

	buf := &bytes.Buffer{}
	err := tmpl.ExecuteTemplate(buf, spec.template, p)
	if err != nil {
		return fmt.Errorf("failed to execute %s: %w", spec.template, err)
	}
	p.InnerHTML = template.HTML(buf.String())
	header := spec.template + ".header"
	if tmpl.Lookup(header) != nil {
		buf.Reset()
		err = tmpl.ExecuteTemplate(buf, header, p)
		if err != nil {
			return fmt.Errorf("failed to execute %s: %w", header, err)
		}
		p.HeaderAdd = template.HTML(buf.String())
	}

	buf.Reset()
	err = tmpl.ExecuteTemplate(buf, "wrapper.gohtml", p)
	if err != nil {
		return fmt.Errorf("failed to execute the wrapper for %s: %w", spec.template, err)
	}
	err = os.WriteFile(filepath.Join(out, spec.file), buf.Bytes(), 0o644)
	if err != nil {
		return fmt.Errorf("failed to write %s: %w", spec.file, err)
	}
	return nil
}
