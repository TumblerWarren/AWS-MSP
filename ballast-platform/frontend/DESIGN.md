---
name: Ballast console
description: Stateful infrastructure drift management in the approved Cloudscape One Theme direction.
colors:
  console-page: "#f9f9f9"
  console-surface: "#ffffff"
  console-inset: "#f3f3f1"
  console-text: "#201e1b"
  console-secondary: "#6f6b63"
  console-border: "#e3e1de"
  console-control-border: "#949088"
  console-primary: "#262420"
  console-primary-hover: "#3e3b35"
  console-on-primary: "#f9f9f9"
  console-accent: "#295eff"
  console-selected: "#f5f7ff"
  console-accent-bg: "#eaeffc"
  console-success: "#00802f"
  console-success-bg: "#e9fce7"
  console-error: "#c20000"
  console-error-bg: "#fceded"
  console-warning: "#855900"
  console-warning-bg: "#fcfadb"
  console-page-dark: "#100f0d"
  console-surface-dark: "#161512"
  console-inset-dark: "#262420"
  console-text-dark: "#bab7b0"
  console-secondary-dark: "#aca9a2"
  console-border-dark: "#2f2d28"
  console-control-border-dark: "#6f6b63"
  console-primary-dark: "#e3e1de"
  console-primary-hover-dark: "#f3f3f1"
  console-on-primary-dark: "#161512"
  console-accent-dark: "#7598ff"
  console-selected-dark: "#100f0d"
  console-accent-bg-dark: "#08144f"
  console-success-dark: "#aeffa8"
  console-success-bg-dark: "#03220d"
  console-error-dark: "#ff7a7a"
  console-error-bg-dark: "#460303"
  console-warning-dark: "#fced69"
  console-warning-bg-dark: "#372603"
  chrome-header: "#262420"
  chrome-text: "#f9f9f9"
  chrome-wordmark-rule: "#ff9900"
typography:
  headline:
    fontFamily: "\"Ember Modern Text UI\", \"Amazon Ember\", \"Open Sans Variable\", Arial, sans-serif"
    fontSize: "24px"
    fontWeight: 500
    lineHeight: "30px"
  title:
    fontFamily: "\"Ember Modern Text UI\", \"Amazon Ember\", \"Open Sans Variable\", Arial, sans-serif"
    fontSize: "20px"
    fontWeight: 500
    lineHeight: "24px"
  section:
    fontFamily: "\"Ember Modern Text UI\", \"Amazon Ember\", \"Open Sans Variable\", Arial, sans-serif"
    fontSize: "18px"
    fontWeight: 500
    lineHeight: "22px"
  subsection:
    fontFamily: "\"Ember Modern Text UI\", \"Amazon Ember\", \"Open Sans Variable\", Arial, sans-serif"
    fontSize: "16px"
    fontWeight: 500
    lineHeight: "20px"
  body:
    fontFamily: "\"Ember Modern Text UI\", \"Amazon Ember\", \"Open Sans Variable\", Arial, sans-serif"
    fontSize: "14px"
    fontWeight: 400
    lineHeight: "20px"
  body-compact:
    fontFamily: "\"Ember Modern Text UI\", \"Amazon Ember\", \"Open Sans Variable\", Arial, sans-serif"
    fontSize: "13px"
    fontWeight: 400
    lineHeight: "20px"
  label:
    fontFamily: "\"Ember Modern Text UI\", \"Amazon Ember\", \"Open Sans Variable\", Arial, sans-serif"
    fontSize: "12px"
    fontWeight: 600
    lineHeight: "16px"
  code:
    fontFamily: "\"Ember Modern Mono\", Monaco, Menlo, Consolas, \"Courier New\", monospace"
    fontSize: "12px"
    fontWeight: 400
    lineHeight: "16px"
rounded:
  container: "2px"
  control: "4px"
  count: "12px"
spacing:
  step-4: "4px"
  step-8: "8px"
  step-12: "12px"
  step-16: "16px"
  step-20: "20px"
  step-24: "24px"
  step-32: "32px"
  step-40: "40px"
  step-48: "48px"
components:
  button-primary:
    backgroundColor: "{colors.console-primary}"
    textColor: "{colors.console-on-primary}"
    rounded: "{rounded.control}"
    padding: "5px 12px"
  button-primary-hover:
    backgroundColor: "{colors.console-primary-hover}"
  button-secondary:
    backgroundColor: "{colors.console-page}"
    textColor: "{colors.console-text}"
    rounded: "{rounded.control}"
    padding: "5px 12px"
  input:
    backgroundColor: "{colors.console-surface}"
    textColor: "{colors.console-text}"
    rounded: "{rounded.control}"
    padding: "5px 10px"
  container:
    backgroundColor: "{colors.console-surface}"
    textColor: "{colors.console-text}"
    rounded: "{rounded.container}"
  nav-current:
    backgroundColor: "{colors.console-selected}"
    textColor: "{colors.console-accent}"
    padding: "8px 12px"
  count:
    backgroundColor: "{colors.console-inset}"
    textColor: "{colors.console-secondary}"
    rounded: "{rounded.count}"
    padding: "0 6px"
---
# Design System: Ballast console

## Overview

**Creative North Star: "The Cloudscape operations console"**

The approved Cloudscape One Theme direction gives this Ballast console a warm neutral canvas, restrained charcoal actions and indigo selection. Flat containers, measured headings and compact operational tables keep resource identifiers, evidence and remediation decisions readable.

This document describes the implemented React frontend. Its stateful pages use the existing api.ts client; the static mockup is a visual reference, not the application or a data source. Public Cloudscape research informed the proposal; this is an AWS-inspired Ballast console, not an assertion of exact parity with an authenticated AWS console.

**Key Characteristics:**

- Warm semantic neutrals in both light and dark appearances.
- Flat bordered containers and restrained action hierarchy.
- Resource tables, explicit evidence and guarded remediation review.
- Persistent navigation with a keyboard-accessible mobile drawer.

## Colors

The palette uses warm stone and charcoal neutrals, an indigo interaction accent and paired semantic status colors. The frontmatter is normative for the extracted values; src/index.css is the implementation source of truth.

### Primary

The console-primary / console-on-primary pair drives main actions. Hover uses console-primary-hover. The pair inverts to a pale action with dark text in dark appearance. The global header remains charcoal in both modes; chrome-header, chrome-text and the small chrome-wordmark-rule capture its fixed colors.

### Secondary

Indigo console-accent marks keyboard focus, selected navigation, active tab rules and informational states. console-selected is the selected navigation surface; console-accent-bg is for informational panels and decision feedback. Ordinary resource links use the text color and an underline, gaining the accent on hover.

### Neutral

console-page is the workspace canvas; console-surface holds navigation and content containers; console-inset groups code and nested information. console-text is primary copy and console-secondary is metadata and helper copy. console-border divides layouts; console-control-border defines interactive fields and secondary actions.

### Semantic feedback

Success, error and warning each have foreground/background pairs. Use the matching pair for expected/observed values and risk notices. Status labels also carry text and an icon. Dark values are stored under the matching -dark frontmatter key and selected by the same unsuffixed CSS variable through data-theme="dark"; do not hardcode light values in new components.

**The Semantic Pair Rule.** A status surface uses its corresponding semantic foreground and background in each appearance.

## Typography

The UI stack requests Ember Modern Text UI, then Amazon Ember, then the bundled Open Sans Variable, Arial and sans-serif. Open Sans Variable is imported from @fontsource-variable/open-sans; Ember font files are not supplied. Monospace requests Ember Modern Mono, Monaco, Menlo, Consolas, Courier New and monospace. These are fallback stacks, not a guarantee that an Ember font is installed.

### Hierarchy

- **Headline:** medium (500), page title (24px/30px), with normal tracking.
- **Title:** medium (500), container heading (20px/24px).
- **Section:** medium (500), smaller section heading (18px/22px).
- **Subsection:** medium (500), fourth-level heading (16px/20px).
- **Body:** regular (400), comfortable (14px/20px); compact (13px/20px).
- **Label:** small table headings (12px/16px, 600); metadata uses the same size with regular weight. Repository/model form labels track body size at weight 600; generic form and credential labels remain 14px/20px.
- **Code:** identifiers (12px/16px) and preformatted evidence (12px/20px), with tabular numerals.

Page descriptions stop at 75ch and empty-state explanations at 65ch. Summary quantities use medium headline-sized numerals; they reduce to 22px on small screens. Use sentence case and reserve monospace for identifiers, revisions and code.

**The Operational Hierarchy Rule.** New pages use the existing medium heading hierarchy rather than increasing title scale to create emphasis.

## Layout

The shell has a sticky global header (56px), a service-navigation column and a flexible content column. Default navigation is 240px, reduces to 220px at viewport widths up to 1200px, and expands to 256px at 1500px and above. Content is centered within a 1680px maximum; desktop page padding is 24px 32px 48px, with horizontal gutters of 24px at up to 1200px and 40px at 1500px and above.

At up to 900px, service navigation becomes a 270px fixed dismissible drawer. Opening focuses its close control, traps Tab within navigation, makes content inert and supports Escape with focus returned to the opener. Page changes close the drawer, move focus to content and scroll to the top. A skip link reaches the same content target.

At up to 560px, page padding becomes 16px 16px 32px, headers/actions wrap, primary page actions share the available width, summary metrics become two columns, and metadata/forms become one column. Metadata already becomes two columns at up to 1200px. Standard resource tables scroll horizontally inside focusable named regions. The resource comparison table becomes labelled blocks on small screens; the decision change table reflows at a 759px container width. At up to 560px, investigation evidence events stack their source, summary and timestamp in one column with wrapping so long evidence remains readable.

Use the observed 4/8/12/16/20/24/32/40/48px rhythm: action groups usually use 8px, container interiors 16–20px, and section stacks 24px. Standard containers have 16px 20px headers and 20px horizontal body padding. Comfortable body padding is 20px vertically and table cells 8px vertically; compact changes these to 16px and 2px. Small-screen container bodies are fixed at 16px padding. Control minimum height is 32px; login submit is 36px. Compact density does not shrink every heading or every form field.

Appearance and density preferences persist under ballast:appearance:v1 and ballast:density:v1 in localStorage. The implemented choices are Light/Dark and Comfortable/Compact; default is Light/Comfortable.

## Elevation & Depth

Ordinary content is flat. One-pixel borders, surface/inset tones and semantic fills establish grouping without elevated card shadows. The overlapping preferences panel uses the existing soft shadow (0 6px 24px #0002); the mobile drawer uses a dark backdrop (#0008). The sidecar records these extensions rather than introducing frontmatter shadow tokens.

The drawer transitions its transform over .16s with ease-out. Loading indicators may spin. The reduced-motion media query disables animation, transitions and smooth scrolling globally.

**The Flat Container Rule.** Reserve shadow for overlapping transient UI; use borders and tone for persistent content.

## Shapes

Content containers, alerts, value blocks and review panels use restrained square corners (2px). Buttons, fields, dropdowns and icon controls use modest control corners (4px). The navigation count is a small capsule (12px radius); running status is a circular dot. Layout and field borders are 1px, semantic notice rules 2px. Text fields, textareas, dropdown triggers and combined search fields indicate focus through a darker existing border, without an outer ring or glow. Buttons and links retain the 2px accent keyboard-focus outline with 3px offset. Normal action/status icons are 16px, typically with a 1.5px stroke.

## Components

### Buttons

Charcoal primary actions have the on-primary foreground; secondary actions use the page tone, control border and text foreground. Standard padding is 5px 12px with an 8px icon gap. Hover shifts to the primary-hover or inset tone; focus uses the global accent outline. Disabled shell/login buttons lower opacity to .45 and use a default cursor. A few workflow-specific actions retain semantic success/warning or accent treatments, and older detail actions use smaller labels/padding; use the shared console button for new standard actions.

### Containers and resource tables

Shared containers are flat bordered surfaces with distinct header, body and footer regions. Tables have muted 12px/16px semibold column labels, density-aware body cells, subtle row hover, and underlined resource identifiers with secondary metadata underneath. Drift Inbox search, severity/status/workspace filters, resource sorting and 20-row pagination are React state. History has resource/decision/result search and workspace filtering; its rows come from api.history(). Repositories load onboarding targets and retain discovery, binding approval and verification actions.

### Inputs and search

Fields use the surface background, control border, text foreground and 5px 10px padding. All single-select dropdowns use the shared ConsoleSelect component: a 4px trigger, floating surface menu with row dividers, accent selection/checkmark and keyboard focus. Menus escape container clipping through a body portal and remain within the viewport. Arrow keys, Home/End, type-ahead, Enter, Escape and Tab are supported. A visually hidden native select preserves existing change handlers, form values and required-field validation. Placeholder and search icon use secondary text. Search is a compound labelled field with focus-within treatment. Checkbox/radio controls are 16px and use the accent. Keep associated labels and native field validation. Credentials and AI models are dedicated settings pages in the shell; credential configuration is not an inbox modal.

### Navigation, tabs and status

Navigation has resource, monitoring and settings groups. The current page uses accent text/border and a selected background with weight 600. Other rows gain an inset hover. Count capsules stay neutral. Detail tabs and activity trace tabs use an accent bottom rule; arrow keys, Home and End switch the selected tab and move focus. Status is an inline icon-and-label pattern with semantic text color, not a rounded severity badge. Loading and empty states are explicit, with polite status where appropriate; errors use alert semantics.

### Finding comparison and guarded review

A resource overview precedes Configuration changes, Investigation & evidence, Terraform plan and Remediation attempts tabs. Expected values use the success pair; observed values use the error pair inside wrapping, scrollable value blocks. Decision review preserves structured field/element choices and an audit rationale. Workspace restore review displays repository, Terraform root, AWS account, region, the full reviewed revision, state lineage, state serial and selected-resource count directly above the resource selection. It retains selection fingerprints, stale-evidence checks and targeted-restore acknowledgement; preparing a plan is distinct from authorizing apply in GitHub Actions. Terraform adoption retains explicit full live field choices, engineer instructions and reviewed revision checks. PR review/reapproval, verification and activity traces continue to use the existing API contracts.

This design record does not certify deployment, backend configuration, successful AWS changes or GitHub mutations. Visual verification must use isolated fixtures/intercepted responses for mutation flows; it must not create real AWS or GitHub changes to prove layout behavior.

## Do's and Don'ts

### Do:

- Do use semantic --console-* tokens so light and dark appearances stay paired.
- Do keep page headings at the headline role and container headings at the title role.
- Do preserve selected resource, filters, loading, error and empty states when extending a page.
- Do keep rationale, evidence, fingerprints, reviewed revisions and approval gates visible in remediation flows.
- Do label fields, retain keyboard focus, and keep wide tables scrollable within their containers.

### Don't:

- Don't replace charcoal primary actions with decorative blue or orange fills.
- Don't turn status information into color-only indicators; keep text and icons.
- Don't add heavy shadows or large rounded cards to ordinary content containers.
- Don't present mocked findings, credentials or history as real backend data.
- Don't collapse guarded restore preparation, PR review or verification into an unqualified apply action.
