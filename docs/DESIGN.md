# Infosec – Design System ("Case File")

Infosec is a secure document management web application for legal and investigation records. The design looks and reads like a well-kept case file: light paper, dark ink, clear index tabs and official stamps.

- **Platforms:** desktop web (1440 px) and mobile web (390 px)
- **Theme:** light only
- **Frontend:** Rust (Leptos, Trunk, Tailwind), calling the Axum REST API
- **Precedence:** this file replaces all earlier visual instructions, including any dark, purple or cyan styling, sidebar or login hero described in the prompts. Screens, behavior and security rules in the prompts still apply.

## 1. Brand
- **Name:** Infosec, set as live text in the heading serif, ink color.
- **Tagline:** Secure Document Management
- **Logo:** `frontend/assets/logo.png` (shield, document, magnifier, check) on transparent background, in the header, login, loading screen and favicon.
- **Voice:** short, factual, neutral.

## 2. Color
| Token | Hex | Use |
|---|---|---|
| `--paper` | `#F6F4EF` | Page background |
| `--sheet` | `#FFFFFF` | Cards, tables, inputs, header |
| `--shade` | `#EDE9E0` | Row hover, table header, inactive tabs |
| `--line` | `#D8D2C4` | Borders and dividers |
| `--line-strong` | `#8A857A` | Input and secondary button borders |
| `--ink` | `#16202A` | Text |
| `--ink-muted` | `#55606B` | Captions, placeholders, subtitles |
| `--accent` | `#0B5D57` | Primary buttons, links, active tab, focus |
| `--accent-hover` | `#084743` | Primary hover |

| Meaning | Background | Text |
|---|---|---|
| Secret, errors, destructive | `#FBE9EA` | `#A3232F` |
| Confidential, Pending, Expiring | `#FFF1CC` | `#7A4E00` |
| Public | `#E8EDF3` | `#2B4764` |
| Verified, Signed, Active | `#E3F2E8` | `#1B5E34` |

Status is never shown by color alone; every mark has a text label. Define all colors as CSS variables with the token names above.

## 3. Typography
- **Headings:** Source Serif 4 (600, 700), fallback Georgia
- **Body and controls:** IBM Plex Sans (400, 500, 600), fallback system-ui
- **Case numbers, hashes, fingerprints:** IBM Plex Mono
- Self-host all fonts. Sizes: page title 28 px (mobile 22), section title 18, body and inputs 15, captions 13. Minimum 12.

## 4. Shape and spacing
- Spacing: 4, 8, 12, 16, 24, 32, 48
- Radius: 4 px for cards, inputs and buttons; 2 px for stamps
- 1 px borders, no shadows except menus and dialogs, no gradients or glows

## 5. Layout
### Desktop
```
┌──────────────────────────────────────────────────────┐
│ Logo Infosec     [ Search cases and documents ]  🔔 👤│
├──────────────────────────────────────────────────────┤
│ Dashboard  Cases  Documents  Approvals  Shared  More │
├──────────────────────────────────────────────────────┤
│ Breadcrumb                                           │
│ Page title                               [ Action ]  │
│ Content, max 1200 px, centered                       │
└──────────────────────────────────────────────────────┘
```
- No sidebar. **More** holds Audit log, Reports, Retention, Users and roles.
- The profile menu holds name, role, Profile and Log out.

### Mobile
- Top bar: logo, search icon, bell. Bottom tabs: Home, Cases, Documents, Approvals, More.
- **More** opens a full-height sheet with every other destination and Log out.
- One column. Table rows become stacked entries: title first, then label and value pairs. Below 768 px use this layout.

## 6. Components
- **Buttons:** primary is solid accent with white text; secondary is white with a strong border; destructive is white with red text and border. Height 44 px (36 px inside rows).
- **Inputs:** white, strong border, label above, error text below in red. Focus is a 2 px accent outline, offset 2 px.
- **Stamps** (classification and status): small rectangle, 1 px border in the text color, uppercase 12 px, 600.
- **Ledger table:** shaded header, 48 px rows, horizontal rules only, case numbers and short hashes in mono.
- **Index tabs:** used on case and document pages, shaped like folder tabs; the active tab joins the sheet below.
- **Summary strip:** one bordered row of figures separated by rules, replacing separate stat cards (two per row on mobile).
- **Timeline:** vertical line with dated entries for chain of custody, versions and activity.
- **Integrity line:** check icon, "Verified", short hash and time. On failure, a red full-width banner.
- **Empty, loading, feedback:** one sentence plus one action; skeleton rows; toasts at bottom right (bottom on mobile); confirmation dialog before destructive actions.

## 7. Screens
| # | Screen | Route | New layout |
|---|---|---|---|
| 1 | Loading | initial | Centered logo and thin accent progress bar |
| 2 | Login | `/login` | Single centered sheet: logo, email or badge ID, password, Sign in, Forgot password, "Access is logged and monitored", Terms and Privacy |
| 3 | Forgot and reset password | `/forgot-password`, `/reset-password` | Same centered sheet |
| 4 | Dashboard | `/` | Summary strip, "Needs your action" list, then recent documents and activity timeline |
| 5 | Cases | `/cases` | Filter bar above a ledger table |
| 6 | Create case | `/cases/new` | One-column form, 640 px |
| 7 | Case details | `/cases/:id` | Case header, tabs: Documents, Team, Custody |
| 8 | Upload | `/documents/upload` | Three numbered sections: File, Details, Sign (optional) |
| 9 | Document details | `/documents/:id` | Preview left (2/3); integrity and actions right; tabs: Versions, Comments, Sharing, Approval |
| 10 | Search | `/search` | Filters left, results with highlighted snippets |
| 11 | Approvals | `/approvals` | Queue on left, selected item and comment on right |
| 12 | Shared with me | `/shared` | Ledger table with expiry |
| 13 | Audit log | `/audit` | Chain status banner, filters, ledger. Note: "Append-only. Each entry stores the hash of the one before it." |
| 14 | Reports | `/reports` | List of report types, each with date range and Export |
| 15 | Retention and hold | `/retention` | Tabs: Policies, On hold |
| 16 | Users and roles | `/admin/users` | Table, Invite button, role reference |
| 17 | Profile | `/profile` | Sections: Account, Password, Signing key, Two-step |
| 18 | Errors | `/403`, `*` | Short message and a way back |
| 19 | Accept terms | `/accept-terms` | Sheet with summary, links, checkbox, Continue, Log out |

On mobile, screens 9, 10 and 11 stack: actions first, filters in a sheet, and the queue before the detail.

**Content rules:** documents show title, type, classification, version, short SHA-256 and status. Audit entries show time, user, action, document and entry hash. Roles: Admin, Investigating Officer, Prosecutor, Court Clerk, Forensic Analyst, Auditor (read-only). Levels: Secret, Confidential, Public. All sample values come from the API.

## 8. Accessibility
- Text meets 4.5:1 contrast; control borders meet 3:1.
- Every input has a visible label; icon-only controls have an `aria-label`.
- Keyboard focus is always visible; menus, tabs and dialogs work by keyboard.
- Loading and toast messages use `aria-live="polite"`.
- Touch targets at least 44 px (36 px for row buttons).
- Respect `prefers-reduced-motion`.
- Hide actions a role cannot use; the server still enforces access.