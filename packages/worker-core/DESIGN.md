# CFPilot Worker Panel Design System

This records the existing panel form system in `src/ui/panel.html`. The XHTTP mode selector reuses it without adding CSS tokens, dependencies, or a new visual direction.

## 1. Atmosphere & Identity

A compact Chinese administration console with teal accents, dark layered cards, and a light theme. Settings remain grouped by the task they configure.

## 2. Color

The `:root` and `#theme-light` styles are the palette sources. Existing form tokens are `--bg-input`, `--text-main`, `--border`, `--border-focus`, and `--primary-glow`. The new selector inherits these shared input/select rules.

## 3. Typography

Reuse the system/CJK body stack. Body text is 14px, form controls 13.5px, labels and help text 12.5px. The mode names use the inherited form font; no new font is loaded.

## 4. Spacing & Layout

Reuse `.field` with 16px bottom spacing, `.grid-pair` with 16px gaps, and the existing two-column inbound grid. Form controls have 9px by 12px padding. At widths at or below 760px, existing form grids become one column. The document owns scrolling.

## 5. Components

The XHTTP path and mode selector each occupy a full row of their existing settings column. This preserves the complete option descriptions at the 768px breakpoint, as explicitly selected by the user.

The reusable form primitive is `.field > label + input/select`, optionally followed by help text. A native select provides default, selected, keyboard, open-menu, and focus states. The shared focus rule uses `--border-focus` and `--primary-glow`. Associate the new label with its control using `for`; associate help text with `aria-describedby`. Save with the existing inbound save button and toast flow.

## 6. Motion & Interaction

Reuse the existing 150ms border-color and box-shadow transitions. Choosing a mode changes the pending form value; saving persists it, and updating the client subscription applies it. Do not add motion.

## 7. Depth & Surface

Reuse the existing mixed surface treatment: translucent cards, card borders and shadow, and solid input surfaces. The select must match neighboring inputs in both themes.

## 8. Accessibility Constraints & Accepted Debt

The new control must have an accessible name, visible focus, native keyboard navigation, and no horizontal overflow at mobile widths. Its finite option labels must remain readable. This change accepts no new design debt; existing panel-wide accessibility and performance limitations require a separate audit rather than a redesign inside this protocol change. Browser QA for the actual changed form is recorded by the root executor.
