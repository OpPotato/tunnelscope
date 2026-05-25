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
	pw         *playwright.Playwright
	browser    playwright.Browser
	ChromePath string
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

	chromePath, err := m.FindChrome()
	if err != nil {
		return err
	}
	m.ChromePath = chromePath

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

	browser, err := m.pw.Chromium.Launch(playwright.BrowserTypeLaunchOptions{
		Headless: playwright.Bool(headless),
		Args: []string{
			fmt.Sprintf("--user-data-dir=%s", userDataDir),
		},
	})
	if err != nil {
		return nil, fmt.Errorf("failed to launch browser: %w", err)
	}
	m.browser = browser
	return browser, nil
}

func (m *Manager) CollectSignals(ctx context.Context, url string) (map[string]interface{}, error) {
	if m.browser == nil {
		return nil, fmt.Errorf("browser not launched")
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

	// Collect basic signals via JavaScript
	userAgent, _ := page.Evaluate("navigator.userAgent")
	language, _ := page.Evaluate("navigator.language")
	screenWidth, _ := page.Evaluate("screen.width")
	screenHeight, _ := page.Evaluate("screen.height")

	signals := map[string]interface{}{
		"userAgent":    userAgent,
		"language":     language,
		"screenWidth":  screenWidth,
		"screenHeight": screenHeight,
		"url":          url,
		"collectedAt":  time.Now().Unix(),
	}

	return signals, nil
}

func (m *Manager) Shutdown() {
	if m.browser != nil {
		m.browser.Close()
	}
	if m.pw != nil {
		m.pw.Stop()
	}
}
