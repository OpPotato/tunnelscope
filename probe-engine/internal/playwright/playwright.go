package playwright

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/playwright-community/playwright-go"
	"github.com/tunnelscope/probe-engine/pkg/types"
)

const probeName = types.ProbeBrowser

type Manager struct {
	pw          *playwright.Playwright
	browser     playwright.Browser
	ChromePath  string
	userDataDir string
}

func NewManager() *Manager {
	return &Manager{}
}

func (m *Manager) FindChrome() (string, error) {
	// Check standard macOS locations
	paths := []string{
		"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
		filepath.Join(os.Getenv("HOME"), "Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
	}

	for _, path := range paths {
		if _, err := os.Stat(path); err == nil {
			return path, nil
		}
	}

	// Try mdfind
	out, err := exec.Command("mdfind", "kMDItemCFBundleIdentifier == 'com.google.Chrome'").Output()
	if err == nil && len(out) > 0 {
		lines := strings.Split(strings.TrimSpace(string(out)), "\n")
		if len(lines) > 0 && lines[0] != "" {
			chromeApp := filepath.Join(lines[0], "Contents/MacOS/Google Chrome")
			if _, err := os.Stat(chromeApp); err == nil {
				return chromeApp, nil
			}
		}
	}

	return "", fmt.Errorf("Google Chrome not found")
}

func (m *Manager) Initialize(ctx context.Context) error {
	pw, err := playwright.Run()
	if err != nil {
		return fmt.Errorf("failed to run Playwright: %w", err)
	}
	m.pw = pw

	if m.ChromePath == "" {
		chromePath, err := m.FindChrome()
		if err != nil {
			_ = pw.Stop()
			m.pw = nil
			return err
		}
		m.ChromePath = chromePath
	}

	return nil
}

func (m *Manager) LaunchBrowser(ctx context.Context, headless bool) (playwright.Browser, error) {
	if m.pw == nil {
		return nil, fmt.Errorf("playwright not initialized")
	}

	userDataDir, err := os.MkdirTemp("", "tunnelscope-chrome-*")
	if err != nil {
		return nil, fmt.Errorf("failed to create temp dir: %w", err)
	}
	m.userDataDir = userDataDir

	browser, err := m.pw.Chromium.Launch(playwright.BrowserTypeLaunchOptions{
		Headless:       playwright.Bool(headless),
		ExecutablePath: playwright.String(m.ChromePath),
		Args: []string{
			fmt.Sprintf("--user-data-dir=%s", userDataDir),
		},
	})
	if err != nil {
		_ = os.RemoveAll(userDataDir)
		m.userDataDir = ""
		return nil, fmt.Errorf("failed to launch browser: %w", err)
	}
	m.browser = browser
	return browser, nil
}

func (m *Manager) CollectSignals(ctx context.Context, url string) (map[string]interface{}, error) {
	if m.browser == nil {
		return nil, fmt.Errorf("browser not launched")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	page, err := m.browser.NewPage()
	if err != nil {
		return nil, fmt.Errorf("failed to create page: %w", err)
	}
	defer page.Close()

	_, err = page.Goto(url, playwright.PageGotoOptions{
		WaitUntil: playwright.WaitUntilStateNetworkidle,
		Timeout:   playwright.Float(30000),
	})
	if err != nil {
		return nil, fmt.Errorf("failed to navigate: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	raw, err := page.Evaluate(`(() => ({
  userAgent: navigator.userAgent,
  language: navigator.language,
  languages: Array.from(navigator.languages || []),
  timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
  platform: navigator.platform,
  screen: { width: screen.width, height: screen.height, colorDepth: screen.colorDepth, pixelRatio: window.devicePixelRatio },
  webgl: (() => {
    const canvas = document.createElement('canvas');
    const gl = canvas.getContext('webgl') || canvas.getContext('experimental-webgl');
    if (!gl) return null;
    const ext = gl.getExtension('WEBGL_debug_renderer_info');
    if (!ext) return null;
    return { vendor: gl.getParameter(ext.UNMASKED_VENDOR_WEBGL), renderer: gl.getParameter(ext.UNMASKED_RENDERER_WEBGL) };
  })()
}))`)
	if err != nil {
		return nil, fmt.Errorf("failed to evaluate browser signals: %w", err)
	}
	signals, ok := raw.(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("unexpected browser signal payload type %T", raw)
	}
	signals["url"] = url
	signals["collectedAt"] = time.Now().Unix()
	return signals, nil
}

func (m *Manager) Shutdown() {
	if m.browser != nil {
		_ = m.browser.Close()
		m.browser = nil
	}
	if m.pw != nil {
		_ = m.pw.Stop()
		m.pw = nil
	}
	if m.userDataDir != "" {
		_ = os.RemoveAll(m.userDataDir)
		m.userDataDir = ""
	}
}
