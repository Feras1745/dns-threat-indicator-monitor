# 07 — Dynamic Theme Engine

## 1. Plain-English Overview

SOC analysts work across dimly lit operations centers, bright classrooms, and projector demos. The Dynamic Theme Engine lets users switch instantaneously between four built-in offline color palettes—including a crisp light mode—and customize the live accent color across buttons, active tabs, KPI card borders, and the inline SVG Decision Tree without loading any external CSS or fonts.

## 2. Exact Technical Architecture

- **Primary file**: `app.py` (`THEME_PRESETS`, `build_theme_css`, `get_active_theme`, `inject_dynamic_theme`, `render_theme_controls`).
- **4 Built-in Offline Presets**:
  1. `Obsidian SIEM`: Deep dark `#090d16`, cyan accent `#06b6d4`
  2. `Clean SOC Light`: Crisp light `#f8fafc`, navy accent `#1d4ed8`
  3. `Cyber Emerald`: Dark slate `#061310`, emerald accent `#10b981`
  4. `Midnight Crimson`: Deep charcoal `#12090d`, crimson accent `#e11d48`
- **CSS Custom Properties (`:root`)**:
  - Sets `--siem-bg`, `--siem-surface`, `--siem-surface-alt`, `--siem-border`, `--siem-text`, `--siem-muted`, `--siem-accent`, and local system font stacks (`ui-sans-serif`, `Segoe UI`, `ui-monospace`).
  - Zero `@import` or remote URLs.
- **Sidebar Placement & Persistence**:
  - Placed in a compact `st.sidebar.expander("Theme", expanded=False)` **below** all 7 original sidebar controls so legacy labels and defaults remain untouched.
  - `st.session_state["theme_preset"]` and `st.session_state["theme_accent"]` persist across reruns; `st.color_picker("Custom Accent Color")` overrides `--siem-accent` and feeds directly into `render_xai_svg(..., accent_color=active_accent, is_light=active_theme["is_light"])`.

## 3. Edge Cases & Tests

- Switching presets resets `theme_accent` to the new preset's signature color and triggers `st.rerun()` cleanly.
- `Clean SOC Light` flips `is_light=True` so the inline SVG XAI tree switches to dark text on soft light nodes for full contrast.
- Verified in `tests/test_reviews.py` that generated CSS and inline SVG contain zero `http://` or `https://` URLs.

## 4. 30-Second Viva Q&A

- **Q: Why use CSS custom properties (`:root` variables) instead of Streamlit's static `config.toml` theme?**
  **A:** `config.toml` is fixed at server startup, whereas `:root` CSS variables allow live, zero-restart theme switching and custom accent propagation directly into our inline SVG XAI diagrams while staying 100% offline.
- **Q: Does the theme engine break or reorder any original sidebar widgets?**
  **A:** No—the `Theme` expander sits below the existing 7 sidebar controls, keeping every original label and default value identical.
