package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"
)

func TestValidateRefName(t *testing.T) {
	tests := []struct {
		name    string
		ref     string
		wantErr bool
	}{
		{"valid simple ref", "main", false},
		{"valid tag", "v1.0.0", false},
		{"valid branch with slash", "feature/new", false},
		{"empty ref", "", true},
		{"ref with newline", "main\nmalicious", true},
		{"ref with path traversal", "../etc/passwd", true},
		{"ref with tilde", "HEAD~1", true},
		{"ref with space", "main branch", true},
		{"ref starting with dot", ".hidden", true},
		{"ref ending with slash", "branch/", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateRefName(tt.ref)
			if (err != nil) != tt.wantErr {
				t.Errorf("validateRefName(%q) error = %v, wantErr %v", tt.ref, err, tt.wantErr)
			}
		})
	}
}

func TestIsPreReleaseTag(t *testing.T) {
	tests := []struct {
		tag  string
		want bool
	}{
		{"v1.0.0", false},
		{"1.0.0", false},
		{"v1.0.0-alpha", true},
		{"v1.0.0-beta.1", true},
		{"v1.0.0-rc1", true},
		{"v2.0.0-pre", true},
		{"release-1.0", false},
	}

	for _, tt := range tests {
		t.Run(tt.tag, func(t *testing.T) {
			got := isPreReleaseTag(tt.tag)
			if got != tt.want {
				t.Errorf("isPreReleaseTag(%q) = %v, want %v", tt.tag, got, tt.want)
			}
		})
	}
}

func TestCompareTagsDesc(t *testing.T) {
	tests := []struct {
		name string
		a    string
		b    string
		want int // negative => a before b, positive => b before a
	}{
		{"higher major first", "v2.0.0", "v1.9.9", -1},
		{"higher minor first", "v1.10.0", "v1.2.0", -1},
		{"higher patch first", "v1.2.4", "v1.2.3", -1},
		{"stable before prerelease", "v1.2.3", "v1.2.3-rc1", -1},
		{"semver before non-semver", "v1.2.3", "release-2026", -1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := compareTagsDesc(tt.a, tt.b)
			if (tt.want < 0 && got >= 0) || (tt.want > 0 && got <= 0) {
				t.Fatalf("compareTagsDesc(%q, %q) = %d, want sign %d", tt.a, tt.b, got, tt.want)
			}
		})
	}
}

func TestHandleRepoScanHead(t *testing.T) {
	target, tempDir, err := handleRepoScan("head")
	if err != nil {
		t.Fatalf("handleRepoScan(head) error = %v", err)
	}
	if target != "dir:." {
		t.Errorf("target = %v, want dir:.", target)
	}
	if tempDir != "" {
		t.Errorf("tempDir = %v, want empty for head mode", tempDir)
	}
}

func TestGetLatestReleaseTagPrefersStable(t *testing.T) {
	repoDir := setupTestRepoWithTags(t)
	t.Chdir(repoDir)

	tag, err := getLatestReleaseTag()
	if err != nil {
		t.Fatalf("getLatestReleaseTag() error = %v", err)
	}
	if tag != "v1.10.0" {
		t.Fatalf("getLatestReleaseTag() = %q, want %q", tag, "v1.10.0")
	}
}

func TestCheckoutToWorktreeByTag(t *testing.T) {
	repoDir := setupTestRepoWithTags(t)
	t.Chdir(repoDir)

	worktreeDir, err := checkoutToWorktree("v1.0.0")
	if err != nil {
		t.Fatalf("checkoutToWorktree() error = %v", err)
	}
	t.Cleanup(func() { cleanupWorktree(worktreeDir) })

	if _, err := os.Stat(filepath.Join(worktreeDir, "README.md")); err != nil {
		t.Fatalf("expected checked out file missing: %v", err)
	}
}

func TestCheckoutToWorktreePreservesExecutableMode(t *testing.T) {
	repoDir, tag := setupRepoWithExecutableFile(t)

	t.Chdir(repoDir)

	worktreeDir, err := checkoutToWorktree(tag)
	if err != nil {
		t.Fatalf("checkoutToWorktree() error = %v", err)
	}
	t.Cleanup(func() { cleanupWorktree(worktreeDir) })

	info, err := os.Stat(filepath.Join(worktreeDir, "bin", "run.sh"))
	if err != nil {
		t.Fatalf("expected executable file missing: %v", err)
	}

	if info.Mode().Perm() != 0755 {
		t.Fatalf("executable mode = %o, want 755", info.Mode().Perm())
	}
}

func TestCheckoutToWorktreeRecreatesSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink behavior differs on Windows")
	}

	repoDir, tag := setupRepoWithSymlink(t)

	t.Chdir(repoDir)

	worktreeDir, err := checkoutToWorktree(tag)
	if err != nil {
		t.Fatalf("checkoutToWorktree() error = %v", err)
	}
	t.Cleanup(func() { cleanupWorktree(worktreeDir) })

	link := filepath.Join(worktreeDir, "README.link")
	info, err := os.Lstat(link)
	if err != nil {
		t.Fatalf("expected symlink missing: %v", err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("expected symlink, got mode %v", info.Mode())
	}

	target, err := os.Readlink(link)
	if err != nil {
		t.Fatalf("Readlink failed: %v", err)
	}
	if target != "README.md" {
		t.Fatalf("symlink target = %q, want %q", target, "README.md")
	}
}

func setupTestRepoWithTags(t *testing.T) string {
	t.Helper()

	dir := t.TempDir()
	repo, err := git.PlainInit(dir, false)
	if err != nil {
		t.Fatalf("PlainInit failed: %v", err)
	}

	wt, err := repo.Worktree()
	if err != nil {
		t.Fatalf("Worktree failed: %v", err)
	}

	writeAndCommit := func(content string, tag string) {
		file := filepath.Join(dir, "README.md")
		if err := os.WriteFile(file, []byte(content), 0644); err != nil {
			t.Fatalf("WriteFile failed: %v", err)
		}
		if _, err := wt.Add("README.md"); err != nil {
			t.Fatalf("Add failed: %v", err)
		}
		hash, err := wt.Commit("commit "+tag, &git.CommitOptions{
			Author: &object.Signature{Name: "test", Email: "test@example.com", When: time.Now()},
		})
		if err != nil {
			t.Fatalf("Commit failed: %v", err)
		}
		if _, err := repo.CreateTag(tag, hash, nil); err != nil {
			t.Fatalf("CreateTag failed: %v", err)
		}
	}

	writeAndCommit("alpha", "v1.0.0-alpha")
	writeAndCommit("stable", "v1.0.0")
	writeAndCommit("higher minor", "v1.10.0")

	return dir
}

func setupRepoWithExecutableFile(t *testing.T) (string, string) {
	t.Helper()

	dir := t.TempDir()
	repo, err := git.PlainInit(dir, false)
	if err != nil {
		t.Fatalf("PlainInit failed: %v", err)
	}

	wt, err := repo.Worktree()
	if err != nil {
		t.Fatalf("Worktree failed: %v", err)
	}

	if err := os.MkdirAll(filepath.Join(dir, "bin"), 0755); err != nil {
		t.Fatalf("MkdirAll failed: %v", err)
	}

	scriptPath := filepath.Join(dir, "bin", "run.sh")
	if err := os.WriteFile(scriptPath, []byte("#!/bin/sh\necho ok\n"), 0755); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}

	if _, err := wt.Add("bin/run.sh"); err != nil {
		t.Fatalf("Add failed: %v", err)
	}

	hash, err := wt.Commit("add executable", &git.CommitOptions{
		Author: &object.Signature{Name: "test", Email: "test@example.com", When: time.Now()},
	})
	if err != nil {
		t.Fatalf("Commit failed: %v", err)
	}

	tag := "v2.0.0"
	if _, err := repo.CreateTag(tag, hash, nil); err != nil {
		t.Fatalf("CreateTag failed: %v", err)
	}

	return dir, tag
}

func setupRepoWithSymlink(t *testing.T) (string, string) {
	t.Helper()

	dir := t.TempDir()
	repo, err := git.PlainInit(dir, false)
	if err != nil {
		t.Fatalf("PlainInit failed: %v", err)
	}

	wt, err := repo.Worktree()
	if err != nil {
		t.Fatalf("Worktree failed: %v", err)
	}

	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("hello\n"), 0644); err != nil {
		t.Fatalf("WriteFile README failed: %v", err)
	}
	if err := os.Symlink("README.md", filepath.Join(dir, "README.link")); err != nil {
		t.Fatalf("Symlink failed: %v", err)
	}

	if _, err := wt.Add("README.md"); err != nil {
		t.Fatalf("Add README failed: %v", err)
	}

	if _, err := wt.Add("README.link"); err != nil {
		t.Fatalf("Add symlink failed: %v", err)
	}

	hash, err := wt.Commit("add symlink", &git.CommitOptions{
		Author: &object.Signature{Name: "test", Email: "test@example.com", When: time.Now()},
	})
	if err != nil {
		t.Fatalf("Commit failed: %v", err)
	}

	tag := "v3.0.0"
	if _, err := repo.CreateTag(tag, hash, nil); err != nil {
		t.Fatalf("CreateTag failed: %v", err)
	}

	// Ensure resolve by tag works in checkout path.
	if _, err := repo.ResolveRevision(plumbing.Revision(tag)); err != nil {
		t.Fatalf("ResolveRevision failed: %v", err)
	}

	return dir, tag
}

// TestDetermineScanTargetForRepositoryModes verifies that the scan input
// picks the right source code to scan: the newest stable release by default,
// any named tag or branch on request, with clear errors for refs that cannot
// be scanned.
//
// This test covers handleRepoScan in git.go, reached through
// determineScanTarget in scanner.go, which checks out the requested commit
// into a temporary directory for Grype.
//
// Each case runs against a repository with the tags v1.0.0-alpha, v1.0.0 and
// v1.10.0 (or an empty repository) and asserts which commit was checked out,
// judged by the README content, or which error was returned.
func TestDetermineScanTargetForRepositoryModes(t *testing.T) {
	tests := []struct {
		name        string
		scan        string
		emptyRepo   bool
		wantReadme  string
		wantErrText string
	}{
		{"scans the latest stable release by default", "", false, "higher minor", ""},
		{"scans the latest stable release when asked", "latest_release", false, "higher minor", ""},
		{"scans a named tag", "v1.0.0", false, "stable", ""},
		{"rejects an invalid ref name", "v1..0", false, "", "invalid ref"},
		{"reports a ref that does not exist", "v9.9.9", false, "", "failed to resolve ref"},
		{"explains how to proceed without release tags", "", true, "", "scan: head"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.emptyRepo {
				dir := t.TempDir()
				if _, err := git.PlainInit(dir, false); err != nil {
					t.Fatalf("PlainInit failed: %v", err)
				}
				t.Chdir(dir)
			} else {
				t.Chdir(setupTestRepoWithTags(t))
			}

			target, tempDir, err := determineScanTarget(Config{Scan: tt.scan})
			if tempDir != "" {
				t.Cleanup(func() { cleanupWorktree(tempDir) })
			}
			if tt.wantErrText != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErrText) {
					t.Fatalf("error = %v, want it to contain %q", err, tt.wantErrText)
				}
				return
			}
			if err != nil {
				t.Fatalf("determineScanTarget() error = %v", err)
			}
			if target != "dir:"+tempDir {
				t.Errorf("target = %q, want dir: plus the temp dir %q", target, tempDir)
			}
			readme, err := os.ReadFile(filepath.Join(tempDir, "README.md"))
			if err != nil || string(readme) != tt.wantReadme {
				t.Errorf("README.md = %q (err %v), want %q", readme, err, tt.wantReadme)
			}
		})
	}
}
