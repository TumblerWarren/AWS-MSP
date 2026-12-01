# MSP frontend implementation

Mode: Operate. The user approved applying the all-page AWS console mockup to the actual React frontend. Preserve existing user changes and every API/action contract; do not deploy or mutate AWS to validate a visual change.

## Direction contract

THESIS: Apply the approved Cloudscape One Theme proposal to the working MSP console, with real resource data and explicit remediation context.

OWN-WORLD: Warm neutral canvas, flat 2px containers, 4px controls, medium-weight 24px/20px headings, 14px body, charcoal primary actions, indigo focus and selection. Open Sans is the supplied fallback for Ember Modern. Light/dark and density preferences apply consistently.

STORY: Find drift in a filterable resource table; open a finding, review expected/observed values and evidence, and approve the existing guarded restore or Terraform update workflow. Repositories, activity, history and settings retain their functionality.

FIRST VIEWPORT: Charcoal global header, persistent 240px service navigation, breadcrumbs and page heading, then live-data inbox summary and resource table. On mobile, navigation is a dismissible drawer, actions wrap and tables scroll within their containers.

FORM: User-approved AWS console mockup at design/aws-console; code-led adoption into the established React/TypeScript/Vite project. seed: none (user-pinned approved mockup).

FINISH: unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, DESIGN.md, and every shipping raster carrying its provenance
