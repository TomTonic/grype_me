package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/filemode"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/storage"
)

// TestCopyOutputFileRejectsSymlinkOutOfWorkspace verifies that the
// output-file input cannot be used to write the scan result outside the
// user's workspace, even through a symlink that lives inside the workspace.
//
// This test covers copyOutputFile in output.go, which copies the Grype JSON
// to the path given in output-file. A purely textual path check sees
// "escape/result.json" as inside the workspace; only resolving the symlink
// reveals that it points elsewhere.
//
// It creates a workspace symlink to an outside directory, copies through it
// and asserts that the copy fails and nothing is written outside.
func TestCopyOutputFileRejectsSymlinkOutOfWorkspace(t *testing.T) {
	workspace := t.TempDir()
	outside := t.TempDir()
	t.Setenv("GITHUB_WORKSPACE", workspace)
	if err := os.Symlink(outside, filepath.Join(workspace, "escape")); err != nil {
		t.Fatalf("Symlink failed: %v", err)
	}
	src := filepath.Join(t.TempDir(), "grype.json")
	if err := os.WriteFile(src, []byte(`{}`), 0o644); err != nil {
		t.Fatal(err)
	}

	if _, err := copyOutputFile(src, filepath.Join("escape", "result.json")); err == nil {
		t.Error("copyOutputFile() succeeded, want an error for a path leaving the workspace")
	}
	if _, err := os.Stat(filepath.Join(outside, "result.json")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("file was written outside the workspace (stat error: %v)", err)
	}
}

// TestCheckoutToWorktreeStaysInsideTempDir verifies that scanning a tag or
// branch of an untrusted repository cannot write files outside the temporary
// scan directory.
//
// This test covers materializeCommitToDir in git.go, which writes a commit's
// files without the git CLI. Git refuses such trees, but go-git hands them
// out as stored, so the action itself must stay inside the target directory.
//
// Each case commits a crafted tree that tries to place "pwned" in an outside
// directory and asserts that the checkout fails and nothing appears there.
func TestCheckoutToWorktreeStaysInsideTempDir(t *testing.T) {
	tests := []struct {
		name  string
		build func(c *treeCrafter, outside string) plumbing.Hash
	}{
		{
			name: "rejects a write through a symlink created by the same tree",
			build: func(c *treeCrafter, outside string) plumbing.Hash {
				inner := c.tree(object.TreeEntry{Name: "pwned", Mode: filemode.Regular, Hash: c.blob("x")})
				return c.tree(
					object.TreeEntry{Name: "link", Mode: filemode.Symlink, Hash: c.blob(outside)},
					object.TreeEntry{Name: "link", Mode: filemode.Dir, Hash: inner},
				)
			},
		},
		{
			name: "rejects a file name that climbs out with dot-dot",
			build: func(c *treeCrafter, outside string) plumbing.Hash {
				// go-git already refuses ".." in tree paths; os.Root is the
				// second line of defense. The scan directory and outside share
				// a parent, so ".." would lead there.
				return c.tree(object.TreeEntry{
					Name: filepath.Join("..", filepath.Base(outside), "pwned"),
					Mode: filemode.Regular,
					Hash: c.blob("x"),
				})
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Not t.TempDir(): outside must be a sibling of the scan directory,
			// which checkoutToWorktree creates directly in os.TempDir().
			outside, err := os.MkdirTemp("", "outside-*") //nolint:usetesting // see above
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(outside) })

			repoDir := t.TempDir()
			repo, err := git.PlainInit(repoDir, false)
			if err != nil {
				t.Fatalf("PlainInit failed: %v", err)
			}
			c := &treeCrafter{t: t, s: repo.Storer}
			commit := c.commit(tt.build(c, outside))
			if _, err := repo.CreateTag("v9.9.9", commit, nil); err != nil {
				t.Fatalf("CreateTag failed: %v", err)
			}

			t.Chdir(repoDir)
			worktreeDir, err := checkoutToWorktree("v9.9.9")
			if err == nil {
				cleanupWorktree(worktreeDir)
				t.Error("checkoutToWorktree() succeeded, want an error for a tree escaping the scan directory")
			}
			if _, err := os.Stat(filepath.Join(outside, "pwned")); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("file was written outside the scan directory (stat error: %v)", err)
			}
		})
	}
}

// treeCrafter stores hand-built Git objects, for tests that need trees the
// worktree API would never produce.
type treeCrafter struct {
	t *testing.T
	s storage.Storer
}

func (c *treeCrafter) store(obj plumbing.EncodedObject) plumbing.Hash {
	c.t.Helper()
	hash, err := c.s.SetEncodedObject(obj)
	if err != nil {
		c.t.Fatalf("SetEncodedObject failed: %v", err)
	}
	return hash
}

func (c *treeCrafter) blob(content string) plumbing.Hash {
	obj := c.s.NewEncodedObject()
	obj.SetType(plumbing.BlobObject)
	w, err := obj.Writer()
	if err != nil {
		c.t.Fatalf("blob writer: %v", err)
	}
	_, _ = w.Write([]byte(content))
	_ = w.Close()
	return c.store(obj)
}

func (c *treeCrafter) tree(entries ...object.TreeEntry) plumbing.Hash {
	obj := c.s.NewEncodedObject()
	if err := (&object.Tree{Entries: entries}).Encode(obj); err != nil {
		c.t.Fatalf("encode tree: %v", err)
	}
	return c.store(obj)
}

func (c *treeCrafter) commit(tree plumbing.Hash) plumbing.Hash {
	sig := object.Signature{Name: "test", Email: "test@example.com", When: time.Now()}
	obj := c.s.NewEncodedObject()
	if err := (&object.Commit{Author: sig, Committer: sig, Message: "crafted", TreeHash: tree}).Encode(obj); err != nil {
		c.t.Fatalf("encode commit: %v", err)
	}
	return c.store(obj)
}
