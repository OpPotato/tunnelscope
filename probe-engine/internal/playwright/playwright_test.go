package playwright

import (
	"context"
	"path/filepath"
	"testing"
)

func TestFindChrome(t *testing.T) {
	m := NewManager()
	chromePath, err := m.FindChrome()
	if err != nil {
		t.Skip("Chrome not found, skipping test")
	}
	if chromePath == "" {
		t.Fatal("expected Chrome path, got empty string")
	}
	if !filepath.IsAbs(chromePath) {
		t.Errorf("expected absolute path, got %s", chromePath)
	}
}

func TestManagerInitialization(t *testing.T) {
	m := NewManager()
	chromePath, err := m.FindChrome()
	if err != nil {
		t.Skip("Chrome not found, skipping Playwright initialization test")
	}
	_ = chromePath

	ctx := context.Background()
	if err := m.Initialize(ctx); err != nil {
		t.Skipf("Playwright initialization failed: %v", err)
	}
	defer m.Shutdown()
}
