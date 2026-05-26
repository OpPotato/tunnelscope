# TunnelScope App Icon Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add the approved “Tunnel Lens” icon as the packaged macOS app icon and keep `.superpowers/` out of version control.

**Architecture:** Store deterministic icon generation in a small Python script under `scripts/`, commit the generated `.icns` under `assets/app-icon/`, and have the package script copy that icon into `Contents/Resources` while setting `CFBundleIconFile`. Add a shell check so packaging metadata and ignore rules do not regress.

**Tech Stack:** macOS app bundle metadata (`Info.plist`), `iconutil`, Python 3 + Pillow for deterministic raster generation, shell verification.

---

### Task 1: Add regression check

**Files:**
- Create: `/Users/aidan/projects/tunnelscope/scripts/test-app-icon-package.sh`

- [ ] **Step 1: Write the failing check**

Create a shell script that verifies `.superpowers/` is ignored, `TunnelScope.icns` exists, and `scripts/package-app.sh` copies/references the icon.

- [ ] **Step 2: Run it to verify RED**

Run: `./scripts/test-app-icon-package.sh`

Expected: fail because app icon assets and package wiring do not exist yet.

### Task 2: Generate icon asset

**Files:**
- Create: `/Users/aidan/projects/tunnelscope/scripts/generate-app-icon.py`
- Create: `/Users/aidan/projects/tunnelscope/assets/app-icon/TunnelScope.icns`

- [ ] **Step 1: Implement deterministic Tunnel Lens drawing**

Draw a rounded macOS-style blue icon with a tunnel arc and magnifying lens.

- [ ] **Step 2: Generate `.icns`**

Run: `python3 scripts/generate-app-icon.py`

Expected: `assets/app-icon/TunnelScope.icns` exists and contains the required icon representations.

### Task 3: Wire package script and ignore rule

**Files:**
- Modify: `/Users/aidan/projects/tunnelscope/scripts/package-app.sh`
- Modify: `/Users/aidan/projects/tunnelscope/.gitignore`

- [ ] **Step 1: Copy the icon into the app bundle**

Make packaging fail clearly if the icon is missing, then copy it to `Contents/Resources/TunnelScope.icns`.

- [ ] **Step 2: Set bundle icon metadata**

Add `CFBundleIconFile` with value `TunnelScope` to the generated `Info.plist`.

- [ ] **Step 3: Ignore `.superpowers/`**

Append `.superpowers/` to `.gitignore`.

### Task 4: Verify

**Files:**
- Test: `/Users/aidan/projects/tunnelscope/scripts/test-app-icon-package.sh`

- [ ] **Step 1: Run package icon check**

Run: `./scripts/test-app-icon-package.sh`

Expected: pass.

- [ ] **Step 2: Verify git history for `.superpowers/`**

Run: `git log --all --oneline -- .superpowers`

Expected: no output; no history rewrite required.
