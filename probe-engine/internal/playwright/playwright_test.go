package playwright

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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

func TestShutdownRemovesUserDataDir(t *testing.T) {
	dir := t.TempDir()
	profileDir := filepath.Join(dir, "chrome-profile")
	if err := os.Mkdir(profileDir, 0o755); err != nil {
		t.Fatalf("mkdir profile: %v", err)
	}

	m := NewManager()
	m.userDataDir = profileDir
	m.Shutdown()

	if _, err := os.Stat(profileDir); !os.IsNotExist(err) {
		t.Fatalf("profile dir still exists or stat error = %v", err)
	}
}

func TestChromeLaunchOptionsDoNotPassUserDataDirArg(t *testing.T) {
	options := chromeLaunchOptions("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", true, 5000)

	for _, arg := range options.Args {
		if strings.HasPrefix(arg, "--user-data-dir=") {
			t.Fatalf("launch args must not include --user-data-dir: %v", options.Args)
		}
	}
}

func TestOperationTimeoutUsesContextDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	timeout := operationTimeout(ctx, 30*time.Second)
	if timeout <= 0 || timeout > 50*time.Millisecond {
		t.Fatalf("timeout = %s, want remaining context deadline", timeout)
	}
}

func TestOperationTimeoutUsesDefaultWithoutDeadline(t *testing.T) {
	timeout := operationTimeout(context.Background(), 30*time.Second)
	if timeout != 30*time.Second {
		t.Fatalf("timeout = %s, want 30s", timeout)
	}
}

func TestStaticBrowserSignalsDoNotCollectWebRTC(t *testing.T) {
	page, err := os.ReadFile(filepath.Join("..", "..", "..", "static", "test.html"))
	if err != nil {
		t.Fatalf("read test page: %v", err)
	}
	html := string(page)
	collectSignalsStart := strings.Index(html, "async function collectSignals()")
	collectWebRTCStart := strings.Index(html, "async function collectWebRTCSignals()")
	if collectSignalsStart == -1 || collectWebRTCStart == -1 {
		t.Fatalf("expected separate collectSignals and collectWebRTCSignals functions")
	}
	collectSignalsBody := html[collectSignalsStart:collectWebRTCStart]
	if strings.Contains(collectSignalsBody, "collectICECandidates") || strings.Contains(collectSignalsBody, "signals.webrtc") {
		t.Fatalf("collectSignals must stay browser-only and not collect WebRTC/STUN signals")
	}
}
