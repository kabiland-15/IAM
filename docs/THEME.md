# Emerald, the default theme

Chosen on 2026-12-26 as the default look of every application built here, starting with the sign-in pages.
The colours are variables in [`crates/iam-server/src/http/theme.css`](../crates/iam-server/src/http/theme.css). Copy that
file into a new application and use the variables instead of writing colour values.

| Role | Variable | Light | Dark |
| --- | --- | --- | --- |
| Brand green | `--brand` | `#14503a` | same |
| Gold trim | `--gold` | `#d9a441` | same |
| Card | `--card` | `#fdf8ea` | `#12261d` |
| Text | `--ink` | `#2b2218` | `#f1e7cc` |
| Main button | `--accent` / `--accent-ink` | green / cream | gold / near black |

The page behind a card is `--page` (a green gradient). Headings use a serif face, body text the system face.
The chess board's "Club" room, its default, already uses the same green, cream and brass family.
