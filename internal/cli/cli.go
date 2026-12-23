package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"text/tabwriter"

	"github.com/ibfavas/peelr/internal/analyzer"
	"github.com/ibfavas/peelr/internal/history"
	"github.com/ibfavas/peelr/internal/server"
)

// version is overridden at release time with -ldflags "-X ...".
var version = "1.0.0"

// Exit codes are documented in the README and --help.
const (
	exitOK         = 0 // scan completed with no high/critical findings
	exitFindings   = 1 // at least one high or critical finding
	exitUsage      = 2 // bad flags or unreadable input file
	exitScanFailed = 3 // a source could not be fetched or read
)

var banner = `
    ____            __
   / __ \___  ___  / /____
  / /_/ / _ \/ _ \/ / ___/
 / ____/  __/  __/ / /
/_/    \___/\___/_/_/
peelr ` + version + `  |  js recon and triage
`

// Main runs the Peelr CLI (or starts the Web UI when no input is given).
func Main() {
	port := flag.Int("port", 8080, "Web UI port")
	listen := flag.String("listen", "127.0.0.1", "Web UI listen address")
	urlFlag := flag.String("url", "", "Single JavaScript URL to analyze")
	fileFlag := flag.String("file", "", "Text file with one JavaScript URL per line")
	jsFileFlag := flag.String("js-file", "", "JavaScript file, directory, or comma-separated paths to analyze directly")
	formatFlag := flag.String("format", "table", "Output format: table | json | plain")
	diffFlag := flag.Bool("diff", false, "Compare results with the last stored scan")
	historyFlag := flag.Bool("history", false, "List previous scans")
	clearHistoryFlag := flag.Bool("clear-history", false, "Delete saved history")
	workersFlag := flag.Int("workers", 4, "Concurrent workers for URL mode")
	silentFlag := flag.Bool("silent", false, "Suppress banner and progress")
	noColorFlag := flag.Bool("no-color", false, "Disable colored output (output is already plain; accepted for scripts)")
	minSevFlag := flag.String("min-severity", "", "Only show findings at or above: critical|high|medium|low|info")
	versionFlag := flag.Bool("version", false, "Print version and exit")
	flag.Usage = usage
	flag.Parse()
	_ = noColorFlag // Peelr emits no ANSI color; flag kept for pipeline compatibility.

	if *versionFlag {
		fmt.Println("peelr v" + version)
		return
	}
	switch *formatFlag {
	case "table", "json", "plain":
	default:
		fmt.Fprintf(os.Stderr, "error: invalid -format %q: want table|json|plain\n", *formatFlag)
		os.Exit(exitUsage)
	}
	if *minSevFlag != "" {
		switch analyzer.Severity(strings.ToLower(*minSevFlag)) {
		case analyzer.SevCritical, analyzer.SevHigh, analyzer.SevMedium, analyzer.SevLow, analyzer.SevInfo:
		default:
			fmt.Fprintf(os.Stderr, "error: invalid -min-severity %q: want critical|high|medium|low|info\n", *minSevFlag)
			os.Exit(exitUsage)
		}
	}
	if *clearHistoryFlag {
		if err := history.ClearHistory(); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(exitScanFailed)
		}
		return
	}
	if *historyFlag {
		printHistory()
		return
	}

	var stdin io.Reader
	if isStdinPiped() {
		stdin = os.Stdin
	}
	urls, err := collectURLs(*urlFlag, *fileFlag, flag.Args(), stdin)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(exitUsage)
	}
	localFiles, err := collectJSFiles(*jsFileFlag)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(exitUsage)
	}
	cliMode := len(urls) > 0 || len(localFiles) > 0
	if !cliMode {
		if !*silentFlag {
			fmt.Print(banner)
		}
		if err := server.Start(fmt.Sprintf("%s:%d", *listen, *port)); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(exitScanFailed)
		}
		return
	}

	if !*silentFlag {
		fmt.Fprint(os.Stderr, banner)
	}

	results := analyzeURLs(urls, *workersFlag, *silentFlag)
	results = append(results, analyzeFiles(localFiles, *silentFlag)...)

	if *diffFlag {
		printDiff(results, *formatFlag)
	} else {
		switch *formatFlag {
		case "json":
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(results)
		case "plain":
			printPlain(results, *minSevFlag)
		default:
			printTable(results, *minSevFlag)
		}
	}
	if code := exitCodeFor(results); code != exitOK {
		os.Exit(code)
	}
}

func usage() {
	out := flag.CommandLine.Output()
	fmt.Fprintf(out, "peelr v%s — JavaScript recon and triage\n\n", version)
	fmt.Fprintf(out, "Usage:\n  peelr [flags] [url ...]\n  cat js_urls.txt | peelr [flags]\n  peelr            # start the local Web UI\n\nFlags:\n")
	flag.PrintDefaults()
	fmt.Fprintf(out, "\nExit codes:\n  %d  scan completed with no high or critical findings\n  %d  at least one high or critical finding\n  %d  bad flags or unreadable input file\n  %d  a source could not be fetched or read\n", exitOK, exitFindings, exitUsage, exitScanFailed)
}

// exitCodeFor maps scan results to the documented exit code contract.
func exitCodeFor(results []analyzer.Result) int {
	code := exitOK
	for _, result := range results {
		if result.Error != "" {
			code = exitScanFailed
			continue
		}
		for _, finding := range result.Findings {
			if finding.Severity == analyzer.SevCritical || finding.Severity == analyzer.SevHigh {
				if code == exitOK {
					code = exitFindings
				}
			}
		}
	}
	return code
}

func failedResult(kind analyzer.SourceKind, origin, name string, err error) analyzer.Result {
	return analyzer.Result{
		ID:     analyzer.SourceKey(kind, origin),
		Name:   name,
		Kind:   kind,
		Origin: origin,
		Status: "failed",
		Summary: analyzer.Summary{
			ByCategory:   map[string]int{},
			BySeverity:   map[string]int{},
			ByConfidence: map[string]int{},
		},
		Error: err.Error(),
	}
}

// analyzeURLs uses a fixed worker pool so a large piped URL list cannot spawn
// unbounded goroutines or exceed the bounded HTTP client's capacity.
func analyzeURLs(urls []string, workers int, silent bool) []analyzer.Result {
	results := make([]analyzer.Result, len(urls))
	if len(urls) == 0 {
		return results
	}
	count := workers
	if count < 1 {
		count = 1
	}
	if count > len(urls) {
		count = len(urls)
	}
	jobs := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < count; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				value := urls[idx]
				if !silent {
					fmt.Fprintf(os.Stderr, "  fetching %s\n", value)
				}
				source, err := analyzer.LoadURL(value)
				if err != nil {
					results[idx] = failedResult(analyzer.SourceURL, value, value, err)
					continue
				}
				results[idx] = analyzer.Analyze(source)
				_ = history.Save(results[idx])
			}
		}()
	}
	for i := range urls {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	return results
}

func analyzeFiles(paths []string, silent bool) []analyzer.Result {
	results := make([]analyzer.Result, 0, len(paths))
	for _, path := range paths {
		if !silent {
			fmt.Fprintf(os.Stderr, "  analyzing %s\n", path)
		}
		body, err := os.ReadFile(path)
		if err != nil {
			results = append(results, failedResult(analyzer.SourceFile, path, filepath.Base(path), err))
			continue
		}
		result := analyzer.Analyze(analyzer.SourceInput{
			ID:      analyzer.SourceKey(analyzer.SourceFile, path),
			Name:    filepath.Base(path),
			Kind:    analyzer.SourceFile,
			Origin:  path,
			Content: string(body),
		})
		results = append(results, result)
		_ = history.Save(result)
	}
	return results
}

func printTable(results []analyzer.Result, minSev string) {
	order := []analyzer.Severity{analyzer.SevCritical, analyzer.SevHigh, analyzer.SevMedium, analyzer.SevLow, analyzer.SevInfo}
	for _, result := range results {
		fmt.Printf("\n%s\n", result.Name)
		if result.Error != "" {
			fmt.Printf("error: %s\n", result.Error)
			continue
		}
		findings := filterByMinSeverity(result.Findings, minSev)
		count := "findings"
		if len(findings) == 1 {
			count = "finding"
		}
		fmt.Printf("%d lines  %d %s", result.LineCount, len(findings), count)
		if minSev != "" && len(findings) != len(result.Findings) {
			fmt.Printf(" (%d total)", len(result.Findings))
		}
		fmt.Printf("  risk %s [%d/100]\n", strings.ToUpper(result.Summary.RiskLabel), result.Summary.RiskScore)
		if len(findings) == 0 {
			continue
		}

		counts := map[analyzer.Severity]int{}
		for _, finding := range findings {
			counts[finding.Severity]++
		}
		parts := make([]string, 0, len(order))
		for _, sev := range order {
			if counts[sev] > 0 {
				parts = append(parts, fmt.Sprintf("%s %d", sev, counts[sev]))
			}
		}
		fmt.Printf("severity  %s\n", strings.Join(parts, "  "))

		for _, sev := range order {
			group := make([]analyzer.Finding, 0, counts[sev])
			for _, finding := range findings {
				if finding.Severity == sev {
					group = append(group, finding)
				}
			}
			if len(group) == 0 {
				continue
			}
			fmt.Printf("\n%s (%d)\n", strings.ToUpper(string(sev)), len(group))
			writer := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
			fmt.Fprintln(writer, "  CONFIDENCE	CATEGORY	TYPE	LINE	VALUE")
			for _, finding := range group {
				fmt.Fprintf(writer, "  %s	%s	%s	%d	%s\n",
					finding.Confidence, finding.Category, finding.Title, finding.Line, truncate(finding.Value, 64))
			}
			_ = writer.Flush()
		}
	}
}

func printPlain(results []analyzer.Result, minSev string) {
	for _, result := range results {
		for _, finding := range filterByMinSeverity(result.Findings, minSev) {
			fmt.Printf("%s\t%s\t%s\t%s\t%d\t%s\n",
				result.Name, finding.Category, finding.Severity, finding.Title, finding.Line, finding.Value)
		}
		if result.Error != "" {
			fmt.Printf("%s\terror\t-\t-\t0\t%s\n", result.Name, result.Error)
		}
	}
}

func severityRank(s analyzer.Severity) int {
	switch s {
	case analyzer.SevCritical:
		return 5
	case analyzer.SevHigh:
		return 4
	case analyzer.SevMedium:
		return 3
	case analyzer.SevLow:
		return 2
	case analyzer.SevInfo:
		return 1
	}
	return 0
}

func filterByMinSeverity(findings []analyzer.Finding, minSev string) []analyzer.Finding {
	rank := severityRank(analyzer.Severity(strings.ToLower(minSev)))
	if rank == 0 {
		return findings
	}
	out := make([]analyzer.Finding, 0, len(findings))
	for _, f := range findings {
		if severityRank(f.Severity) >= rank {
			out = append(out, f)
		}
	}
	return out
}

func printDiff(results []analyzer.Result, format string) {
	type payload struct {
		Result analyzer.Result    `json:"result"`
		Diff   history.DiffResult `json:"diff"`
		Error  string             `json:"error,omitempty"`
	}
	var out []payload
	for _, result := range results {
		diff, err := history.Diff(result)
		item := payload{Result: result}
		if err != nil {
			item.Error = err.Error()
		} else {
			item.Diff = diff
		}
		out = append(out, item)
	}
	if format == "json" {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
		return
	}
	for _, item := range out {
		fmt.Printf("\n%s\n", item.Result.Name)
		if item.Error != "" {
			fmt.Printf("error: %s\n", item.Error)
			continue
		}
		if item.Diff.IsFirstScan {
			fmt.Printf("first scan: %d new findings\n", len(item.Diff.New))
			continue
		}
		fmt.Printf("new: %d  gone: %d  unchanged: %d\n", len(item.Diff.New), len(item.Diff.Gone), item.Diff.Unchanged)
		writer := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
		for _, f := range item.Diff.New {
			fmt.Fprintf(writer, "  + %s\t%s\t%s\tL%d\t%s\n", f.Severity, f.Category, f.Title, f.Line, truncate(f.Value, 80))
		}
		for _, f := range item.Diff.Gone {
			fmt.Fprintf(writer, "  - %s\t%s\t%s\tL%d\t%s\n", f.Severity, f.Category, f.Title, f.Line, truncate(f.Value, 80))
		}
		_ = writer.Flush()
	}
}

func printHistory() {
	records, err := history.ListHistory()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(exitScanFailed)
	}
	if len(records) == 0 {
		fmt.Println("No history yet.")
		return
	}
	writer := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(writer, "SCANNED\tNAME\tFINDINGS")
	for _, record := range records {
		fmt.Fprintf(writer, "%s\t%s\t%d\n", record.ScannedAt, record.Name, len(record.Findings))
	}
	_ = writer.Flush()
}

func collectURLs(urlFlag, fileFlag string, args []string, stdin io.Reader) ([]string, error) {
	seen := map[string]bool{}
	var urls []string
	add := func(value string) {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] {
			return
		}
		seen[value] = true
		urls = append(urls, value)
	}
	if urlFlag != "" {
		add(urlFlag)
	}
	for _, arg := range args {
		if strings.HasPrefix(arg, "http://") || strings.HasPrefix(arg, "https://") {
			add(arg)
		}
	}
	if fileFlag != "" {
		handle, err := os.Open(fileFlag)
		if err != nil {
			return nil, fmt.Errorf("open %s: %w", fileFlag, err)
		}
		found, readErr := analyzer.ReadURLs(handle)
		_ = handle.Close()
		if readErr != nil {
			return nil, fmt.Errorf("read %s: %w", fileFlag, readErr)
		}
		for _, value := range found {
			if strings.HasPrefix(value, "http://") || strings.HasPrefix(value, "https://") {
				add(value)
			}
		}
	}
	if stdin != nil {
		// Piped input is consumed to EOF; blocking here is the expected
		// pipeline contract and avoids truncating large URL lists.
		found, err := analyzer.ReadURLs(stdin)
		if err != nil {
			return nil, fmt.Errorf("read stdin: %w", err)
		}
		for _, value := range found {
			if strings.HasPrefix(value, "http://") || strings.HasPrefix(value, "https://") {
				add(value)
			}
		}
	}
	return urls, nil
}

func collectJSFiles(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	seen := map[string]bool{}
	var out []string
	parts := strings.Split(raw, ",")
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		info, err := os.Stat(part)
		if err != nil {
			return nil, fmt.Errorf("js-file %s: %w", part, err)
		}
		if info.IsDir() {
			entries, err := os.ReadDir(part)
			if err != nil {
				return nil, fmt.Errorf("read directory %s: %w", part, err)
			}
			for _, entry := range entries {
				if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".js") {
					continue
				}
				full := filepath.Join(part, entry.Name())
				if !seen[full] {
					seen[full] = true
					out = append(out, full)
				}
			}
			continue
		}
		if !seen[part] {
			seen[part] = true
			out = append(out, part)
		}
	}
	sort.Strings(out)
	return out, nil
}

func truncate(value string, limit int) string {
	if len(value) <= limit {
		return value
	}
	runes := []rune(value)
	if len(runes) <= limit {
		return value
	}
	return string(runes[:limit]) + "..."
}

func isStdinPiped() bool {
	stat, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	return (stat.Mode() & os.ModeCharDevice) == 0
}
