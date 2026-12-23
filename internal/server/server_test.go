package server

import (
	"bytes"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ibfavas/peelr/internal/history"
)

func resetStore(t *testing.T) *httptest.Server {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	store.mu.Lock()
	store.jobs = map[string]*Job{}
	store.mu.Unlock()
	return httptest.NewServer(newMux())
}

func multipartBody(t *testing.T, fields map[string]string, files map[string]struct {
	name    string
	content string
}) (*bytes.Buffer, string) {
	t.Helper()
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	for k, v := range fields {
		if err := writer.WriteField(k, v); err != nil {
			t.Fatal(err)
		}
	}
	for field, file := range files {
		part, err := writer.CreateFormFile(field, file.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := part.Write([]byte(file.content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return &body, writer.FormDataContentType()
}

func startJob(t *testing.T, srv *httptest.Server, body *bytes.Buffer, contentType string) Job {
	t.Helper()
	resp, err := http.Post(srv.URL+"/api/jobs", contentType, body)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("create job: %d %s", resp.StatusCode, raw)
	}
	var created struct {
		JobID string `json:"job_id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get(srv.URL + "/api/jobs/" + created.JobID)
		if err != nil {
			t.Fatal(err)
		}
		var job Job
		err = json.NewDecoder(resp.Body).Decode(&job)
		resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if job.Status == "completed" || job.Status == "failed" {
			return job
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("job %s did not complete", created.JobID)
	return Job{}
}

func TestUploadedJSJobAndExport(t *testing.T) {
	srv := resetStore(t)
	defer srv.Close()

	src := "fetch(\"/api/v1/secret-endpoint\");\nconst k = \"" + "AKIA" + "Q7ZR4M2X9PLK8W3N" + "\";\n"
	body, ct := multipartBody(t, nil, map[string]struct {
		name    string
		content string
	}{"jsfile": {name: "app.js", content: src}})
	job := startJob(t, srv, body, ct)
	if job.Status != "completed" {
		t.Fatalf("job status %s", job.Status)
	}
	if len(job.Results) != 1 || job.Results[0].Error != "" {
		t.Fatalf("unexpected result: %+v", job.Results)
	}
	types := map[string]int{}
	for _, f := range job.Results[0].Findings {
		types[f.Type]++
	}
	if types["fetch"] != 1 || types["aws_access_key"] != 1 {
		t.Fatalf("expected fetch + aws findings, got %v", types)
	}
	if _, ok := job.Diffs[job.Results[0].ID]; !ok {
		t.Fatal("expected first-scan diff attached to job")
	}

	// JSON export lists the findings.
	resp, err := http.Get(srv.URL + "/api/jobs/" + job.ID + "/export?format=json")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var exported []map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&exported); err != nil {
		t.Fatal(err)
	}
	if len(exported) < 2 || exported[0]["file"] != "app.js" {
		t.Fatalf("unexpected export: %v", exported)
	}

	// CSV export has the header and one row per finding.
	respCSV, err := http.Get(srv.URL + "/api/jobs/" + job.ID + "/export?format=csv")
	if err != nil {
		t.Fatal(err)
	}
	defer respCSV.Body.Close()
	csvBody, _ := io.ReadAll(respCSV.Body)
	if !strings.Contains(string(csvBody), "file,origin,category") || !strings.Contains(string(csvBody), "secret-endpoint") {
		t.Fatalf("unexpected CSV export: %s", csvBody)
	}

	// History endpoint persisted the scan under the temp HOME.
	histResp, err := http.Get(srv.URL + "/api/history")
	if err != nil {
		t.Fatal(err)
	}
	defer histResp.Body.Close()
	var records []history.Record
	if err := json.NewDecoder(histResp.Body).Decode(&records); err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 || records[0].Name != "app.js" {
		t.Fatalf("unexpected history: %+v", records)
	}
}

func TestJobDiffReportsNewAndGone(t *testing.T) {
	srv := resetStore(t)
	defer srv.Close()

	first := `fetch("/api/v1/old-endpoint");`
	body, ct := multipartBody(t, nil, map[string]struct {
		name    string
		content string
	}{"jsfile": {name: "bundle.js", content: first}})
	job1 := startJob(t, srv, body, ct)
	if job1.Status != "completed" {
		t.Fatalf("first job status %s", job1.Status)
	}

	second := `fetch("/api/v1/new-endpoint");`
	body2, ct2 := multipartBody(t, nil, map[string]struct {
		name    string
		content string
	}{"jsfile": {name: "bundle.js", content: second}})
	job2 := startJob(t, srv, body2, ct2)
	diff, ok := job2.Diffs[job2.Results[0].ID]
	if !ok {
		t.Fatal("second scan missing diff")
	}
	if diff.IsFirstScan {
		t.Fatal("second scan flagged as first scan")
	}
	foundNew := false
	for _, f := range diff.New {
		if f.Value == "/api/v1/new-endpoint" {
			foundNew = true
		}
	}
	foundGone := false
	for _, f := range diff.Gone {
		if f.Value == "/api/v1/old-endpoint" {
			foundGone = true
		}
	}
	if !foundNew || !foundGone {
		t.Fatalf("expected new and gone endpoints, got new=%v gone=%v", diff.New, diff.Gone)
	}
}

func TestJobValidationErrors(t *testing.T) {
	srv := resetStore(t)
	defer srv.Close()

	body, ct := multipartBody(t, map[string]string{"urls": "not-a-url"}, nil)
	resp, err := http.Post(srv.URL+"/api/jobs", ct, body)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid URL, got %d", resp.StatusCode)
	}
	var payload map[string]string
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	if payload["error"] == "" {
		t.Fatal("expected error message")
	}

	emptyBody, emptyCT := multipartBody(t, nil, nil)
	resp2, err := http.Post(srv.URL+"/api/jobs", emptyCT, emptyBody)
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty form, got %d", resp2.StatusCode)
	}
}

func TestIndexAndStaticOffline(t *testing.T) {
	srv := resetStore(t)
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	page, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("index status %d", resp.StatusCode)
	}
	html := string(page)
	for _, forbidden := range []string{"fonts.googleapis", "fonts.gstatic", "cdn.", "unpkg.com", "jsdelivr"} {
		if strings.Contains(html, forbidden) {
			t.Fatalf("index references external resource %q", forbidden)
		}
	}
	if !strings.Contains(html, "/static/app.css") || !strings.Contains(html, "/static/app.js") {
		t.Fatal("index missing local asset references")
	}

	for _, path := range []string{"/static/app.css", "/static/app.js"} {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s status %d", path, resp.StatusCode)
		}
	}
}
