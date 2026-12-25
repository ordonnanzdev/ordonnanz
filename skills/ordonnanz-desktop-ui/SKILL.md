---
name: ordonnanz-desktop-ui
description: Build, revise or review Ordonnanz desktop screens, dialogs and controls. Use for Compact and Detailed layout, navigation, copy, action grouping and responsive desktop preview checks.
---

# Ordonnanz desktop UI

## Before editing

1. Open the screen in both local previews. Follow the main task through its dialogs,
   expanded panels and relevant empty, disabled, busy, error and result states. Use
   the real navigation in `ui/desktop/src/navigation.ts` and capture what renders,
   including the content below the first viewport.
2. Read the screen, its stylesheet, local tests and `ui/desktop/src/components/ui.tsx`.
   Reuse the TypeScript components and project design tokens. Keep platform-specific
   controls and copy gated by the shared platform helper.

## Implementation

- Keep sidebar destinations easy to reach. Use one screen and one set of handlers in
  both layouts. Use `useDesktopLayout` and scoped styles for presentation choices.
- In Compact, use `Panel` or `Dialog` guidance for explanations that describe the
  entire section. Use field hints or `ContextHelp` beside specific labels. Give each
  circled **!** a visible anchor and an accessible name. Put longer walkthroughs in
  the desktop guide accessible from **Documentation**. Keep Detailed inline help
  and technical details.
- Show the current state once. Keep required input formats, immediate prerequisites,
  errors and consequential warnings visible when they apply. For example, show a short
  warning when a backup includes secrets without encryption.
- Attach buttons to their picker, form, list, status or editor. Separate creation
  actions from maintenance actions when they share a toolbar. Use `DialogActions` for
  left-aligned dismissals and right-aligned workflow actions. Keep related controls
  together as they wrap.
- Use `Switch` for settings toggles. Each switch occupies its own row with its label
  clear of the control and neighboring rows. **Settings → Appearance → Switch state
  labels** controls the optional On/Off labels for both layouts. Keep the shared
  default hidden.
- Cards, tips, discovery callouts, empty states, notifications and summary panels use a
  calm uniform 1px neutral border or a subtle neutral surface. Never add decorative
  colored vertical side stripes — no `border-inline-start`/`border-inline-end` or
  left/right accent bars, and no inset horizontal `box-shadow` bars. Keep semantic tone
  for real warnings, errors and status distinctions with a uniform semantic border, a
  readable label and a small semantic icon, never color alone. Preserve ordinary 1px
  neutral layout dividers, focus rings, selection rings and meaningful indicators.

## Verify the rendered flow

```bash
npm --prefix ui/desktop run build
npm --prefix ui/desktop run preview:layouts
npm --prefix ui/desktop run test:all
```

The lightweight preview serves Detailed at `http://127.0.0.1:4182/` and
Compact at `http://127.0.0.1:4183/` from the same build. Use the existing
preview when available and refresh the serving process after rebuilding. Its
simulated bridge lets you inspect the UI with synthetic data.

- Check the affected pages and dialogs at about 1240 px and 360 px. Confirm
  headers, action groups and form fields remain attached and readable. Wide
  tables can scroll in their own region without scrolling the whole page sideways.
- Walk the affected tasks with pointer and keyboard. Check visible focus, named
  help triggers, popover placement and Escape dismissal, action order, and shortcut
  targets. Check platform-specific UI using both a matching and a nonmatching host.
- Inspect the actual rendered copy with help closed and open. Compare both layouts,
  exercise applicable status changes, and report which checks used a simulated bridge.
  Update the changelog and matching book page for user-visible changes.
