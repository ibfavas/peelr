package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ibfavas/peelr/internal/analyzer"
)

func TestCollectURLsFromStdinAndFlags(t *testing.T) {
	file := filepath.Join(t.TempDir(), "urls.txt")
	if err := os.WriteFile(file, []byte("https://from-file.test/a.js\n\nhttps://dup.test/a.js\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stdin := strings.NewReader("https://from-stdin.test/app.js\nkatana noise\nhttps://dup.test/a.js\n")
	urls, err := collectURLs("https://flag.test/main.js", file, []string{"https://positional.test/x.js", "not-a-url"}, stdin)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"https://flag.test/main.js",
		"https://positional.test/x.js",
		"https://from-file.test/a.js",
		"https://dup.test/a.js",
		"https://from-stdin.test/app.js",
	}
	if len(urls) != len(want) {
		t.Fatalf("got %d urls %v, want %d", len(urls), urls, len(want))
	}
	for i := range want {
		if urls[i] != want[i] {
			t.Fatalf("url[%d] = %q, want %q", i, urls[i], want[i])
		}
	}
}

func TestCollectURLsNilStdinIgnored(t *testing.T) {
	urls, err := collectURLs("https://only.test/a.js", "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(urls) != 1 || urls[0] != "https://only.test/a.js" {
		t.Fatalf("unexpected urls: %v", urls)
	}
}

func TestCollectURLsMissingFileErrors(t *testing.T) {
	if _, err := collectURLs("", filepath.Join(t.TempDir(), "nope.txt"), nil, nil); err == nil {
		t.Fatal("expected error for missing --file")
	}
}

func TestCollectJSFilesMissingPathErrors(t *testing.T) {
	if _, err := collectJSFiles(filepath.Join(t.TempDir(), "missing.js")); err == nil {
		t.Fatal("expected error for missing --js-file")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "b.js"), []byte("var b=1;"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a.js"), []byte("var a=1;"), 0o600); err != nil {
		t.Fatal(err)
	}
	files, err := collectJSFiles(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 2 || filepath.Base(files[0]) != "a.js" || filepath.Base(files[1]) != "b.js" {
		t.Fatalf("unexpected js files: %v", files)
	}
}

func TestExitCodeContract(t *testing.T) {
	if code := exitCodeFor([]analyzer.Result{{Status: "completed"}}); code != exitOK {
		t.Fatalf("clean scan exit = %d, want %d", code, exitOK)
	}
	high := analyzer.Result{Status: "completed", Findings: []analyzer.Finding{{Severity: analyzer.SevHigh}}}
	if code := exitCodeFor([]analyzer.Result{high}); code != exitFindings {
		t.Fatalf("high finding exit = %d, want %d", code, exitFindings)
	}
	failed := analyzer.Result{Status: "failed", Error: "HTTP 404"}
	if code := exitCodeFor([]analyzer.Result{failed}); code != exitScanFailed {
		t.Fatalf("failed scan exit = %d, want %d", code, exitScanFailed)
	}
	info := analyzer.Result{Status: "completed", Findings: []analyzer.Finding{{Severity: analyzer.SevInfo}}}
	if code := exitCodeFor([]analyzer.Result{info}); code != exitOK {
		t.Fatalf("info-only scan exit = %d, want %d", code, exitOK)
	}
}
