package server

import (
	"embed"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"log"
	"mime/multipart"
	"net/http"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ibfavas/peelr/internal/analyzer"
	"github.com/ibfavas/peelr/internal/history"
)

// The UI is embedded so a single binary serves the app with zero filesystem
// or network dependencies (no CDN fonts, no external assets).
//
//go:embed web
var webFS embed.FS

const maxSourcesPerJob = 250

type Job struct {
	ID        string                        `json:"id"`
	Mode      string                        `json:"mode"`
	Status    string                        `json:"status"`
	CreatedAt string                        `json:"created_at"`
	UpdatedAt string                        `json:"updated_at"`
	Total     int                           `json:"total"`
	Completed int                           `json:"completed"`
	Results   []analyzer.Result             `json:"results"`
	Diffs     map[string]history.DiffResult `json:"diffs,omitempty"`
	Error     string                        `json:"error,omitempty"`
}

type jobStore struct {
	mu   sync.RWMutex
	jobs map[string]*Job
}

var store = &jobStore{jobs: map[string]*Job{}}

// Start serves the local Web UI and API on addr.
func Start(addr string) error {
	log.Printf("Peelr listening on %s", addr)
	return http.ListenAndServe(addr, newMux())
}

// newMux wires every route. Tests exercise it directly via httptest.
func newMux() http.Handler {
	mux := http.NewServeMux()
	staticFS, err := fs.Sub(webFS, "web/static")
	if err != nil {
		panic(err)
	}
	staticHandler := http.StripPrefix("/static/", http.FileServer(http.FS(staticFS)))
	mux.Handle("/static/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		staticHandler.ServeHTTP(w, r)
	}))
	mux.HandleFunc("/", indexHandler)
	mux.HandleFunc("/api/jobs", createJobHandler)
	mux.HandleFunc("/api/jobs/", jobHandler)
	mux.HandleFunc("/api/history", historyHandler)
	return mux
}

func indexHandler(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	page, err := webFS.ReadFile("web/index.html")
	if err != nil {
		http.Error(w, "ui not available", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(page)
}

func createJobHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		jsonError(w, "invalid multipart form", http.StatusBadRequest)
		return
	}

	sources, err := collectSources(r.MultipartForm)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}
	if len(sources) == 0 {
		jsonError(w, "no javascript urls or files provided", http.StatusBadRequest)
		return
	}
	if len(sources) > maxSourcesPerJob {
		jsonError(w, fmt.Sprintf("too many sources: max %d", maxSourcesPerJob), http.StatusBadRequest)
		return
	}

	now := time.Now().UTC().Format(time.RFC3339)
	job := &Job{
		ID:        fmt.Sprintf("%d", time.Now().UnixNano()),
		Mode:      "js",
		Status:    "queued",
		CreatedAt: now,
		UpdatedAt: now,
		Total:     len(sources),
		Results:   make([]analyzer.Result, len(sources)),
		Diffs:     map[string]history.DiffResult{},
	}
	for i, source := range sources {
		job.Results[i] = analyzer.Result{
			ID:        source.ID,
			Name:      source.Name,
			Kind:      source.Kind,
			Origin:    source.Origin,
			Status:    "queued",
			StartedAt: "",
			Summary: analyzer.Summary{
				ByCategory:   map[string]int{},
				BySeverity:   map[string]int{},
				ByConfidence: map[string]int{},
			},
		}
	}

	store.mu.Lock()
	store.jobs[job.ID] = job
	pruneJobs()
	store.mu.Unlock()

	go processJob(job.ID, sources)
	jsonOK(w, map[string]any{"job_id": job.ID})
}

// pruneJobs keeps the in-memory store bounded: completed jobs beyond the
// most recent 20 are dropped. Must be called with store.mu held.
func pruneJobs() {
	if len(store.jobs) <= 20 {
		return
	}
	type entry struct {
		id        string
		updatedAt string
	}
	var completed []entry
	for id, job := range store.jobs {
		if job.Status == "completed" || job.Status == "failed" {
			completed = append(completed, entry{id, job.UpdatedAt})
		}
	}
	if len(store.jobs)-len(completed) >= 20 {
		return // running jobs alone exceed the cap; leave them
	}
	sort.Slice(completed, func(i, j int) bool { return completed[i].updatedAt < completed[j].updatedAt })
	for _, e := range completed {
		if len(store.jobs) <= 20 {
			break
		}
		delete(store.jobs, e.id)
	}
}

func jobHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/api/jobs/")
	if id, ok := strings.CutSuffix(path, "/export"); ok {
		exportHandler(w, r, id)
		return
	}
	store.mu.RLock()
	job, ok := store.jobs[path]
	store.mu.RUnlock()
	if !ok {
		jsonError(w, "job not found", http.StatusNotFound)
		return
	}
	jsonOK(w, job)
}

// exportHandler downloads a job's findings as CSV or JSON.
func exportHandler(w http.ResponseWriter, r *http.Request, id string) {
	store.mu.RLock()
	job, ok := store.jobs[id]
	store.mu.RUnlock()
	if !ok {
		jsonError(w, "job not found", http.StatusNotFound)
		return
	}
	format := strings.ToLower(r.URL.Query().Get("format"))
	if format == "" {
		format = "json"
	}
	filename := fmt.Sprintf("peelr-%s.%s", id, format)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))

	switch format {
	case "csv":
		w.Header().Set("Content-Type", "text/csv")
		cw := csv.NewWriter(w)
		_ = cw.Write([]string{"file", "origin", "category", "type", "title", "severity", "confidence", "line", "column", "value", "note"})
		for _, res := range job.Results {
			for _, f := range res.Findings {
				_ = cw.Write([]string{
					res.Name, res.Origin, f.Category, f.Type, f.Title,
					string(f.Severity), string(f.Confidence),
					fmt.Sprintf("%d", f.Line), fmt.Sprintf("%d", f.Column),
					f.Value, f.Note,
				})
			}
		}
		cw.Flush()
	default:
		w.Header().Set("Content-Type", "application/json")
		type exported struct {
			analyzer.Finding
			File   string `json:"file"`
			Origin string `json:"origin"`
		}
		out := []exported{}
		for _, res := range job.Results {
			for _, f := range res.Findings {
				out = append(out, exported{Finding: f, File: res.Name, Origin: res.Origin})
			}
		}
		_ = json.NewEncoder(w).Encode(out)
	}
}

func historyHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	records, err := history.ListHistory()
	if err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	jsonOK(w, records)
}

// processJob runs the job through a fixed worker pool. Each successful result
// is diffed against the stored snapshot before the snapshot is replaced, so
// the UI can show new versus resolved findings.
func processJob(jobID string, sources []analyzer.SourceInput) {
	setJobStatus(jobID, "running", "")

	type item struct {
		idx    int
		result analyzer.Result
		diff   history.DiffResult
		hasDif bool
	}
	results := make(chan item, len(sources))
	indices := make(chan int)
	var wg sync.WaitGroup
	workers := 4
	if len(sources) < workers {
		workers = len(sources)
	}
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range indices {
				result := runSource(sources[idx])
				it := item{idx: idx, result: result}
				if result.Error == "" {
					if diff, err := history.Diff(result); err == nil {
						it.diff, it.hasDif = diff, true
					}
				}
				results <- it
			}
		}()
	}
	go func() {
		for i := range sources {
			indices <- i
		}
		close(indices)
		wg.Wait()
		close(results)
	}()

	for item := range results {
		store.mu.Lock()
		job := store.jobs[jobID]
		job.Results[item.idx] = item.result
		job.Completed++
		job.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
		if item.hasDif {
			job.Diffs[item.result.ID] = item.diff
		}
		if job.Completed == job.Total {
			job.Status = "completed"
		}
		store.mu.Unlock()
	}
}

func runSource(src analyzer.SourceInput) analyzer.Result {
	if src.Content != "" || src.Kind == analyzer.SourceJS {
		result := analyzer.Analyze(src)
		result.Status = "completed"
		return result
	}
	input, err := analyzer.LoadURL(src.Origin)
	if err != nil {
		return analyzer.Result{
			ID:        src.ID,
			Name:      src.Name,
			Kind:      src.Kind,
			Origin:    src.Origin,
			Status:    "failed",
			StartedAt: time.Now().UTC().Format(time.RFC3339),
			Summary: analyzer.Summary{
				ByCategory:   map[string]int{},
				BySeverity:   map[string]int{},
				ByConfidence: map[string]int{},
			},
			Error: err.Error(),
		}
	}
	result := analyzer.Analyze(input)
	result.Status = "completed"
	return result
}

// collectSources accepts pasted URL lists, uploaded URL list files and
// uploaded local .js files in one multipart form.
func collectSources(form *multipart.Form) ([]analyzer.SourceInput, error) {
	urls, err := collectLinesFromForm(form, "urls")
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []analyzer.SourceInput
	var invalid []string

	for _, raw := range urls {
		jsURL := strings.TrimSpace(raw)
		if jsURL == "" || seen[jsURL] {
			continue
		}
		if !(strings.HasPrefix(jsURL, "http://") || strings.HasPrefix(jsURL, "https://")) {
			if len(invalid) < 3 {
				invalid = append(invalid, jsURL)
			}
			continue
		}
		seen[jsURL] = true
		out = append(out, analyzer.SourceInput{
			ID:     analyzer.SourceKey(analyzer.SourceURL, jsURL),
			Name:   jsURL,
			Kind:   analyzer.SourceURL,
			Origin: jsURL,
		})
	}

	uploaded, err := collectUploadedJS(form)
	if err != nil {
		return nil, err
	}
	out = append(out, uploaded...)

	if len(out) == 0 && len(invalid) > 0 {
		return nil, fmt.Errorf("no valid URLs: %q — each line must start with http:// or https://", strings.Join(invalid, ", "))
	}
	return out, nil
}

// collectUploadedJS turns each uploaded .js file (or anything sent in the
// jsfile field) into a local source; other uploads are URL lists.
func collectUploadedJS(form *multipart.Form) ([]analyzer.SourceInput, error) {
	var out []analyzer.SourceInput
	for field, headers := range form.File {
		for _, header := range headers {
			isJS := field == "jsfile" || strings.EqualFold(filepath.Ext(header.Filename), ".js")
			if !isJS {
				continue
			}
			content, err := readUploadedSource(header)
			if err != nil {
				return nil, err
			}
			name := filepath.Base(header.Filename)
			out = append(out, analyzer.SourceInput{
				ID:      analyzer.SourceKey(analyzer.SourceJS, name),
				Name:    name,
				Kind:    analyzer.SourceJS,
				Origin:  name,
				Content: content,
			})
		}
	}
	return out, nil
}

func readUploadedSource(header *multipart.FileHeader) (string, error) {
	file, err := header.Open()
	if err != nil {
		return "", err
	}
	defer file.Close()
	body, err := io.ReadAll(io.LimitReader(file, analyzer.MaxSourceBytes+1))
	if err != nil {
		return "", err
	}
	if len(body) > analyzer.MaxSourceBytes {
		return "", fmt.Errorf("%s exceeds %d MB", header.Filename, analyzer.MaxSourceBytes>>20)
	}
	return string(body), nil
}

func collectLinesFromForm(form *multipart.Form, field string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	add := func(value string) {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] {
			return
		}
		seen[value] = true
		out = append(out, value)
	}
	if values, ok := form.Value[field]; ok {
		for _, value := range values {
			for _, line := range strings.Split(value, "\n") {
				add(line)
			}
		}
	}
	for fileField, headers := range form.File {
		for _, header := range headers {
			if fileField == "jsfile" || strings.EqualFold(filepath.Ext(header.Filename), ".js") {
				continue
			}
			lines, err := readUploadedLines(header)
			if err != nil {
				return nil, err
			}
			for _, line := range lines {
				add(line)
			}
		}
	}
	return out, nil
}

func readUploadedLines(header *multipart.FileHeader) ([]string, error) {
	file, err := header.Open()
	if err != nil {
		return nil, err
	}
	defer file.Close()
	body, err := io.ReadAll(io.LimitReader(file, analyzer.MaxSourceBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > analyzer.MaxSourceBytes {
		return nil, fmt.Errorf("%s exceeds %d MB", header.Filename, analyzer.MaxSourceBytes>>20)
	}
	reader := csv.NewReader(strings.NewReader(string(body)))
	reader.Comma = '\n'
	rows, err := reader.ReadAll()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, row := range rows {
		for _, item := range row {
			item = strings.TrimSpace(item)
			if item != "" {
				out = append(out, item)
			}
		}
	}
	return out, nil
}

func setJobStatus(id, status, errMsg string) {
	store.mu.Lock()
	defer store.mu.Unlock()
	job, ok := store.jobs[id]
	if !ok {
		return
	}
	job.Status = status
	job.Error = errMsg
	job.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
}

func jsonOK(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func jsonError(w http.ResponseWriter, msg string, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
