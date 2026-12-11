package main

import (
	"encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// fakeGrypeScript stands in for the grype binary. It writes the file named by
// FAKE_GRYPE_RESULT to the --file argument and exits with FAKE_GRYPE_EXIT.
// "grype db update" exits with FAKE_GRYPE_DB_EXIT.
const fakeGrypeScript = `#!/bin/sh
if [ "$1" = "db" ]; then
	echo "fake grype db update"
	exit "${FAKE_GRYPE_DB_EXIT:-0}"
fi
printf '%s\n' "$*" > "$FAKE_GRYPE_ARGS"
out=""
while [ $# -gt 0 ]; do
	if [ "$1" = "--file" ]; then out="$2"; fi
	shift
done
if [ -n "$FAKE_GRYPE_RESULT" ]; then cat "$FAKE_GRYPE_RESULT" > "$out"; fi
exit "${FAKE_GRYPE_EXIT:-0}"
`

// sampleGrypeResult is a minimal Grype JSON document with one high and one
// low finding.
const sampleGrypeResult = `{
  "matches": [
    {"vulnerability": {"id": "CVE-2026-0001", "severity": "High", "description": "bad"}, "artifact": {"name": "pkg-a", "version": "1.0"}},
    {"vulnerability": {"id": "CVE-2026-0002", "severity": "Low"}, "artifact": {"name": "pkg-b", "version": "2.0"}}
  ],
  "descriptor": {"version": "0.99.0", "db": {"status": {"built": "2026-12-01T00:00:00Z"}}}
}`

// actionEnv is the environment of one simulated action run.
type actionEnv struct {
	workspace    string // GITHUB_WORKSPACE and the directory being scanned
	githubOutput string // GITHUB_OUTPUT file
	grypeArgs    string // file receiving the fake grype's scan arguments
}

// setupAction installs the fake grype on PATH, prepares workspace and
// GITHUB_OUTPUT, clears all action inputs and sets the given ones.
// result is the Grype JSON the fake writes; empty means no output file.
func setupAction(t *testing.T, result string, inputs map[string]string) actionEnv {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("fake grype is a shell script")
	}

	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "grype"), []byte(fakeGrypeScript), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	env := actionEnv{
		workspace:    t.TempDir(),
		githubOutput: filepath.Join(t.TempDir(), "github_output"),
		grypeArgs:    filepath.Join(t.TempDir(), "grype_args"),
	}
	t.Setenv("GITHUB_WORKSPACE", env.workspace)
	t.Setenv("GITHUB_OUTPUT", env.githubOutput)
	t.Setenv("FAKE_GRYPE_ARGS", env.grypeArgs)
	t.Setenv("FAKE_GRYPE_EXIT", "0")
	t.Setenv("FAKE_GRYPE_DB_EXIT", "0")

	resultFile := ""
	if result != "" {
		resultFile = filepath.Join(t.TempDir(), "result.json")
		if err := os.WriteFile(resultFile, []byte(result), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("FAKE_GRYPE_RESULT", resultFile)

	for _, key := range []string{"SCAN", "IMAGE", "IMAGE-SOURCE", "PATH", "SBOM", "FAIL-BUILD",
		"SEVERITY-CUTOFF", "OUTPUT-FILE", "ONLY-FIXED", "DB-UPDATE", "DEBUG", "DESCRIPTION",
		"GIST-TOKEN", "GIST-ID", "GIST-FILENAME"} {
		t.Setenv("INPUT_"+key, "")
	}
	t.Setenv("INPUT_PATH", env.workspace)
	for key, value := range inputs {
		t.Setenv("INPUT_"+key, value)
	}
	return env
}

// readStepOutputs parses the key=value lines written to GITHUB_OUTPUT.
func readStepOutputs(t *testing.T, path string) map[string]string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading GITHUB_OUTPUT: %v", err)
	}
	outputs := map[string]string{}
	for line := range strings.Lines(string(data)) {
		if key, value, ok := strings.Cut(strings.TrimSuffix(line, "\n"), "="); ok {
			outputs[key] = value
		}
	}
	return outputs
}

// TestRunPublishesResults verifies the main promise of the action: after a
// scan, users find the vulnerability counts in the step outputs and, if they
// asked for it, the raw scan result in their workspace.
//
// This test covers run, executeScan and processResults in main.go, which tie
// together configuration, the Grype call and all result handling. Grype is
// replaced by a script that returns a fixed result.
//
// It scans a path with db-update and output-file set and asserts the step
// outputs, the copied JSON file and the arguments passed to Grype.
func TestRunPublishesResults(t *testing.T) {
	env := setupAction(t, sampleGrypeResult, map[string]string{
		"OUTPUT-FILE": "reports/grype.json",
		"DB-UPDATE":   "true",
		"ONLY-FIXED":  "true",
	})

	if err := run(); err != nil {
		t.Fatalf("run() error = %v", err)
	}

	outputs := readStepOutputs(t, env.githubOutput)
	want := map[string]string{
		"grype-version": "0.99.0",
		"db-version":    "2026-12-01T00:00:00Z",
		"cve-count":     "2",
		"high":          "1",
		"low":           "1",
		"critical":      "0",
		"json-output":   filepath.Join(env.workspace, "reports", "grype.json"),
	}
	for key, value := range want {
		if outputs[key] != value {
			t.Errorf("output %s = %q, want %q", key, outputs[key], value)
		}
	}
	if !strings.HasPrefix(outputs["badge-url"], "https://img.shields.io/badge/") {
		t.Errorf("badge-url = %q, want a static shields.io badge", outputs["badge-url"])
	}

	copied, err := os.ReadFile(filepath.Join(env.workspace, "reports", "grype.json"))
	if err != nil || !strings.Contains(string(copied), "CVE-2026-0001") {
		t.Errorf("output file missing or incomplete (err %v)", err)
	}
	args, _ := os.ReadFile(env.grypeArgs)
	if !strings.Contains(string(args), "dir:"+env.workspace) || !strings.Contains(string(args), "--only-fixed") {
		t.Errorf("grype called with %q, want the scanned dir and --only-fixed", args)
	}
}

// TestRunFailsBuildAtSeverityCutoff verifies that users who enable
// fail-build get a failing workflow step exactly when findings reach their
// chosen severity, while the step outputs are still written.
//
// This test covers the final check in processResults in main.go. The fake
// Grype exits non-zero like the real one does when it finds vulnerabilities.
//
// Each case scans a result with one high and one low finding and asserts
// whether run returns the fail-build error.
func TestRunFailsBuildAtSeverityCutoff(t *testing.T) {
	tests := []struct {
		name     string
		cutoff   string
		wantFail bool
	}{
		{"fails when a finding is at the cutoff", "high", true},
		{"passes when all findings are below the cutoff", "critical", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := setupAction(t, sampleGrypeResult, map[string]string{
				"FAIL-BUILD":      "true",
				"SEVERITY-CUTOFF": tt.cutoff,
			})
			t.Setenv("FAKE_GRYPE_EXIT", "1")

			err := run()
			if gotFail := err != nil && strings.Contains(err.Error(), "at or above "+tt.cutoff); gotFail != tt.wantFail {
				t.Errorf("run() error = %v, want fail-build error: %v", err, tt.wantFail)
			}
			if readStepOutputs(t, env.githubOutput)["cve-count"] != "2" {
				t.Error("step outputs were not written")
			}
		})
	}
}

// TestRunReportsErrors verifies that users get a clear, failing step instead
// of misleading results when the scan cannot be completed.
//
// This test covers the error paths of run and executeScan in main.go.
//
// Each case breaks one step (configuration, database update, Grype itself,
// result parsing) and asserts that run returns an error, naming the step
// where the message is reliable.
func TestRunReportsErrors(t *testing.T) {
	tests := []struct {
		name    string
		result  string
		inputs  map[string]string
		env     map[string]string
		wantErr string
	}{
		{"names conflicting scan targets", sampleGrypeResult,
			map[string]string{"IMAGE": "alpine:latest"}, nil, "failed to determine scan target"},
		{"names a failed database update", sampleGrypeResult,
			map[string]string{"DB-UPDATE": "true"}, map[string]string{"FAKE_GRYPE_DB_EXIT": "1"}, "failed to update grype database"},
		// Only asserts failure: the message currently comes from parsing the
		// empty result file instead of naming the grype failure.
		{"fails when grype crashes without result", "",
			nil, map[string]string{"FAKE_GRYPE_EXIT": "2"}, ""},
		{"names an unreadable result", "not json",
			nil, nil, "failed to parse grype output"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setupAction(t, tt.result, tt.inputs)
			for key, value := range tt.env {
				t.Setenv(key, value)
			}
			if err := run(); err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("run() error = %v, want it to contain %q", err, tt.wantErr)
			}
		})
	}
}

// TestRunPublishesToGist verifies that users who configure a gist get a
// dynamic badge and a report link in their step outputs, and that a broken
// gist does not fail their workflow.
//
// This test covers the gist branch of processResults in main.go together
// with GistClient in gist.go, against a fake GitHub API.
//
// It runs one scan against a working and one against a failing API and
// asserts the badge-url and report-url outputs.
func TestRunPublishesToGist(t *testing.T) {
	var uploaded gistUpdateRequest
	// A real listener, not httptest.NewTestServer: the action's own
	// http.Client cannot reach the in-memory network of the latter.
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/broken") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if err := json.UnmarshalRead(r.Body, &uploaded); err != nil {
			t.Errorf("decoding gist request: %v", err)
		}
		_ = json.MarshalWrite(w, gistResponse{
			HTMLURL: "https://gist.github.com/u/ok",
			Files: map[string]gistFileInfo{
				"grype-path.json": {RawURL: "https://gist.githubusercontent.com/u/ok/raw/abc/grype-path.json"},
				"grype-path.md":   {RawURL: "https://gist.githubusercontent.com/u/ok/raw/abc/grype-path.md"},
			},
		})
	}))
	t.Cleanup(api.Close)
	original := gistAPIBaseURL
	gistAPIBaseURL = api.URL
	t.Cleanup(func() { gistAPIBaseURL = original })

	env := setupAction(t, sampleGrypeResult, map[string]string{"GIST-TOKEN": "tok", "GIST-ID": "ok"})
	if err := run(); err != nil {
		t.Fatalf("run() error = %v", err)
	}
	outputs := readStepOutputs(t, env.githubOutput)
	if want := "https://img.shields.io/endpoint?url=https://gist.githubusercontent.com/u/ok/raw/grype-path.json"; outputs["badge-url"] != want {
		t.Errorf("badge-url = %q, want %q", outputs["badge-url"], want)
	}
	if want := "https://gist.github.com/u/ok#file-grype-path-md"; outputs["report-url"] != want {
		t.Errorf("report-url = %q, want %q", outputs["report-url"], want)
	}
	if _, ok := uploaded.Files["grype-path-grype.json"]; !ok {
		t.Error("raw grype result was not uploaded")
	}

	env = setupAction(t, sampleGrypeResult, map[string]string{"GIST-TOKEN": "tok", "GIST-ID": "broken"})
	if err := run(); err != nil {
		t.Fatalf("run() with failing gist error = %v, want the scan to succeed", err)
	}
	outputs = readStepOutputs(t, env.githubOutput)
	if _, ok := outputs["report-url"]; ok || !strings.HasPrefix(outputs["badge-url"], "https://img.shields.io/badge/") {
		t.Errorf("outputs = %v, want static badge and no report-url", outputs)
	}
}
