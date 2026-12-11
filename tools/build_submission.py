"""Build judge-facing documentation from the reviewed Ballast implementation."""
from pathlib import Path
from xml.sax.saxutils import escape
import json
import zipfile
import fitz
from reportlab.pdfgen import canvas
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_LEFT
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, PageBreak, Image

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'output' / 'pdf' / 'ballast'
OUT.mkdir(parents=True, exist_ok=True)
TMP = ROOT / 'tmp' / 'pdfs' / 'ballast'
TMP.mkdir(parents=True, exist_ok=True)
NAVY = colors.HexColor('#142C46')
TEAL = colors.HexColor('#087F8C')
styles = getSampleStyleSheet()
styles.add(ParagraphStyle(name='TitleBallast', fontName='Helvetica-Bold', fontSize=25, leading=30, textColor=NAVY, spaceAfter=18))
styles.add(ParagraphStyle(name='SubBallast', fontSize=11, leading=16, textColor=TEAL, spaceAfter=16))
styles['BodyText'].fontSize = 10
styles['BodyText'].leading = 15
styles['BodyText'].spaceAfter = 10
styles['Heading2'].textColor = NAVY
styles['Heading2'].spaceBefore = 14
styles['Heading2'].spaceAfter = 9

def footer(c, doc):
    c.setStrokeColor(colors.HexColor('#D9E2EA')); c.line(44, 40, 551, 40)
    c.setFont('Helvetica', 8); c.setFillColor(NAVY)
    c.drawString(44, 27, 'Ballast | AWS AI Infrastructure Drift Investigation & Reconciliation')
    c.drawRightString(551, 27, str(doc.page))

def pdf(name, pages):
    story=[]
    for i, (title, sections) in enumerate(pages):
        if i: story.append(PageBreak())
        story.append(Paragraph(escape(title), styles['TitleBallast']))
        for heading, body in sections:
            if heading: story.append(Paragraph(escape(heading), styles['Heading2']))
            for p in body.split('\n\n'):
                story.append(Paragraph(escape(p).replace('\n','<br/>'), styles['BodyText']))
    SimpleDocTemplate(str(OUT/name), title=name.removesuffix('.pdf').replace('-', ' '), author='Ballast', pagesize=(595,842), leftMargin=44,rightMargin=44,topMargin=45,bottomMargin=55).build(story,onFirstPage=footer,onLaterPages=footer)

from build_architecture import build as build_architecture
build_architecture()

hld=[
('Ballast | High Level Design',[
('', 'Ballast - AWS AI Infrastructure Drift Investigation & Reconciliation Platform\nTrack 2 | New project | Started 25 November 2026\nPrepared 12 December 2026 | Repository snapshot 390c8f7'),
('Purpose','Ballast helps engineers understand configuration drift between infrastructure-as-code and live AWS resources, then make an explicit decision to restore AWS, adopt the live configuration in code, or defer action. AI explains evidence and proposes changes; deterministic checks and repository workflows govern execution.'),
('Business value','The platform brings repository onboarding, drift evidence, investigation, remediation decisions and GitHub workflow tracking into one console. It is intended to reduce manual correlation between plans, AWS resources, CloudTrail events and infrastructure source code.'),
('Implementation status','The repository contains the application, AWS infrastructure, agents, policy and adapter packages, reusable GitHub workflows, local demo and automated tests. Ballast is the product name; existing msp-platform paths, msp_policy/msp_adapters packages and AWS-MSP repository identifiers are retained in technical instructions. This document describes implementation, not proof of a currently reachable deployment. Hosted URL, judge credentials, private-repository access and live acceptance results must be supplied by the submitter.'),
('AWS AI requirement','Runtime integrations include Amazon Bedrock, Strands Agents and supported Amazon Nova investigation models. The backend also exposes an AgentCore-compatible container contract; that compatibility alone does not establish use of the AgentCore managed service.')]),
('Components and responsibilities',[
('Console and API','The React/TypeScript console presents repositories, findings, investigation reports, decision review and operation status. The FastAPI backend authenticates users, orchestrates scans and investigations, validates decisions and coordinates GitHub actions.'),
('Investigation','The Strands investigation agent constructs a BedrockModel and executes an Agent with structured InvestigationReport output. AWS Labs AWS API and CloudTrail MCP tools can be mounted under a target-account read-only investigation role.'),
('Code generation','The Terraform patcher uses OpenAI Agents SDK SandboxAgent with Bedrock Chat Completions, signed using AWS SigV4. The worker stages an isolated checkout and runs a network-disabled coding sandbox. The backend checks returned changes before publishing a GitHub branch and pull request.'),
('Deterministic core and adapters','msp_policy implements plan parsing, redaction, evidence fingerprints, adoption coverage and remediation gates. msp_adapters supplies infrastructure-engine behavior. Feature coverage differs by engine; Terraform is the primary end-to-end judge scenario.'),
('Persistence and runtime','Terraform provisions ECS Fargate, ECR, a managed worker, private S3 storage and a DynamoDB operations table. S3 holds redacted scan reports, approval and recovery artifacts. DynamoDB coordinates operations across backend replacements. SQLite UI history and model traces remain task-local.')]),
('End-to-end workflows',[
('1. Onboard and verify','Discover repository roots and deployment bindings. An engineer reviews and approves the repository configuration. Repository-owned verification checks access and configuration before scans. Bedrock onboarding advice is advisory; it does not grant authority or determine account identity.'),
('2. Detect and explain','The backend dispatches a repository scan. GitHub Actions assumes the appropriate plan role, runs the selected engine adapter and publishes redacted evidence. The backend imports findings. An engineer requests investigation; Strands combines the supplied evidence with permitted AWS and CloudTrail tool results.'),
('3. Review decisions','The engineer selects Restore AWS, Update IaC or Defer for each applicable item, then reviews the repository decision batch. Evidence fingerprints bind the decision to the reviewed scan. Collection adoption requires approval of the complete displayed field.'),
('4. Update IaC','The coding worker generates approved Terraform edits. The backend validates scope and publishes a PR. Trusted CI evaluates the generated proposal against the reviewed intent and policy. Human review and merge remain part of the flow. A subsequent scan determines whether drift is resolved.'),
('5. Restore AWS','The backend dispatches the repository restore workflow. The repository obtains its own apply role, prepares a saved plan, checks the authorization and scope, applies the checked plan and verifies results. A restore on a resource with pending code adoption is held until merge and a fresh scan.')]),
('AWS AI runtime integration',[
('Strands and Amazon Nova','backend/app/agents/investigator.py imports Agent, BedrockModel and MCPClient. _run_strands_sync constructs the selected BedrockModel, mounts enabled MCP tools and calls agent(prompt, structured_output_model=InvestigationReport). The default investigation configuration selects Nova Pro; Nova Lite is another supported option.'),
('Amazon Bedrock onboarding','backend/app/services/onboarding_ai.py creates a bedrock-runtime client and calls client.converse with a revision-pinned repository inventory. The returned advisory notes are constrained to supplied roots and paths.'),
('Amazon Bedrock patching','backend/app/agents/patcher.py configures the Bedrock /openai/v1 endpoint and a SigV4 request signer. The coding agent uses this runtime integration to propose edits. Model access, inference profiles and regional permissions must be enabled in the deployed account.'),
('Region and model configuration','The reviewed configuration uses Mumbai as the default Bedrock endpoint and APAC profiles for Nova investigation. Deployment and user selections are validated against an application model catalog. The patcher has its own model and region settings; available options are deployment-dependent.'),
('AgentCore compatibility','backend/app/main.py exposes GET /ping and authenticated POST /invocations for investigation of existing findings. The endpoint rejects remediation and approval actions by agent clients. Reviewed Terraform hosts the platform on ECS Fargate; do not claim AgentCore managed hosting without deployment evidence.')]),
('Security and operational controls',[
('Separation of authority','The backend can create GitHub proposals and dispatch workflows, and write its own reports and coordination records. Customer AWS mutations execute under the IaC repository pipeline role. Investigation tools use read-only roles. Coding sandboxes do not receive customer AWS authority.'),
('Policy boundaries','Restore must apply the checked saved plan, limited to selected resources, with unchanged state evidence. Deletes and replacements are blocked; recreation of selected deleted resources can be allowed. Generated PRs may not introduce provisioners, external/http data sources, new providers or new module sources. PR check results bind to the head and base commits.'),
('Authentication and evidence','Engineers use configured application authentication; agent clients have a separate bearer credential for investigation. Reports are redacted before model and UI consumption where implemented. Infrastructure state remains private and may contain secrets. Avoid placing deployment credentials in the submission archive.'),
('Concurrency and recovery','DynamoDB provides shared operation coordination on ECS; local development uses SQLite transactions. Stable request IDs support retries; conflicting active decisions are rejected. Leases, immutable approval artifacts and persisted recovery bundles support reconciliation after uncertain publication. Human branch edits are not overwritten.'),
('Approval configuration','Engineers approve decisions and review generated PRs. Live restore approval also depends on correctly configured GitHub environments and repository controls. Verify the deployed controls before demonstrating write actions; their live configuration was not inspected for this documentation.')]),
('Deployment, validation and limits',[
('Deployment outline','Bootstrap Terraform state and GitHub OIDC. Deploy platform infrastructure, runtime images and worker configuration. Deploy organization/account read-only roles. Configure backend authentication, GitHub access, model permissions and storage. Install pinned reusable workflow callers into target IaC repositories. Configure the existing repository apply role and required review controls when enabling restore.'),
('Validation evidence','docs/validation/no-msp-write-roles.md records a prior backend run of 1262 passed and 2 skipped, plus frontend, workflow, Terraform and CloudFormation checks. These are historical recorded results, not a fresh application test run for this documentation. The same record states that no live AWS or GitHub calls were used for that change.'),
('Judge acceptance','Use the accompanying testing guide to distinguish the offline UI demonstration from live Bedrock, GitHub PR and restore testing. Record an actual live run before submission, including the scan result, AI report, PR checks and restore verification where enabled.'),
('Known limits','The offline demo cannot demonstrate AI investigation, PR generation or AWS restore. Sandbox commands cannot fetch dependencies over the network. Task-local SQLite history is not fully durable across ECS replacement. Pulumi restore is limited to tags; CloudFormation/SAM/CDK restore operates on whole stacks and Update IaC is unavailable for those engines. Additional multi-account and engine live validation remains an operator task.'),
('Source map','README.md; msp-platform/README.md; docs/MVP.md; docs/restore-apply.md; docs/pr-policy-gate.md; docs/design/multi-account.md; backend/app/agents/; backend/app/services/; packages/msp_policy/; packages/msp_adapters/; infra/; .github/workflows/. All paths are relative to the repository or msp-platform as applicable.')])]
pdf('Ballast-High-Level-Design.pdf',hld)

testing=[('Ballast | Judge Testing Guide',[
('Access details to complete','Hosted application: [REQUIRED: deployed URL]\nUsername: [REQUIRED: configured judge username]\nPassword: [REQUIRED: supply privately in the judging form]\nRepository: https://github.com/TumblerWarren/AWS-MSP\nSubmitter must verify private visibility and access for testing@devpost.com and aws-msp@amazon.com.'),
('Offline demonstration','Prerequisites: Git, PowerShell, Node.js/npm, Python and uv. Initial setup needs internet access to install dependencies. From the repository root:\ncd msp-platform\\scripts\\demo\n.\\run-local-demo.ps1\nOpen http://127.0.0.1:8080. Use the configured login username (normally admin) and the printed demo token; the script defaults to demo-token. Stop with Ctrl+C.'),
('Offline test sequence','1. Review the seeded security-group, EC2 tag and RDS backup-retention findings.\n2. Open a finding and inspect the configuration differences and evidence.\n3. Open repository decision review. Defer all three findings and submit.\n4. Confirm the batch completes and the audit trail records the decisions.\nExpected: seeded UI and decision flow work without AWS or GitHub. Live investigation, PR generation and restore are unavailable in this demo.')]),
('Live Acceptance Walkthrough',[
('Prerequisites','Use an isolated test repository and AWS resources prepared by the submitter. Ensure repository verification succeeds; read-only roles, Bedrock model access, enabled MCP servers, GitHub permissions and workflow references are configured. Code generation needs the configured worker and sandbox image. Restore needs the repository apply role and review controls.'),
('1. Scan and investigate','Sign in, open Repositories and run a drift scan on a verified test target. Inspect a prepared drift finding. Run Investigate and check the report and model trace. Expected: real Bedrock inference returns a structured report; available AWS/CloudTrail evidence is reflected without inventing missing events.'),
('2. Propose code adoption','Select Update IaC for an intentionally changed test tag, review the target value and submit the repository decisions. Inspect the generated GitHub PR and trusted policy/plan checks. Expected: approved edits are proposed for review; generation alone does not certify successful remediation. After review and merge, rescan to verify the intended result.'),
('3. Exercise restore','Only with submitter-authorized test resources, select Restore AWS for an eligible finding and approve the reviewed decision. Follow the repository workflow through saved plan, gate, apply and verification. Expected: only approved resources change and the resulting scan reflects the restored state. Complete configured GitHub approval steps when prompted.'),
('Troubleshooting and evidence','For missing AI output, inspect Bedrock permissions, selected model/region and MCP startup. For missing PRs, inspect GitHub access, worker configuration and scope-check results. For unavailable restore, inspect binding/apply-role setup. Save workflow URLs and redacted report evidence from the actual run. No live acceptance run was performed while preparing this package.')])]
pdf('Ballast-Judge-Testing-Guide.pdf',testing)

answers=[
('1. Upload a File','Use Ballast-Submission-Package.zip for the supporting documentation upload. Source code remains in the private repository.'),
('2. AWS Partner Company Name','Tata Consultancy Services'),('3. AWS SPMS ID','Leave blank if unknown; otherwise enter the company SPMS ID.'),('4. Partner Headquarter Country','India'),('5. AWS Account ID','[REQUIRED: 12-digit project AWS account ID]'),('6. Submitter type','Individual'),('7. Country of residence','India, if accurate for the submitter.'),('8. Start date (MM-DD-YY)','11-25-26'),('9. Track','Track 2'),('10. New or existing project','I created a New Project'),('11. Existing project explanation','Not applicable. The project was started on November 25, 2026.'),('12. AWS AI services','Amazon Bedrock, Strands Agents, and Amazon Nova models. AgentCore-compatible endpoints are implemented; add Amazon Bedrock AgentCore only if the managed service was actually deployed and used.'),('13. Working demo URL','[REQUIRED: reachable hosted application or test-build URL]'),
('14. Main technology requirement','Ballast uses Amazon Bedrock at runtime for infrastructure drift investigation, repository onboarding guidance and Terraform code generation. The Strands investigation agent uses BedrockModel with supported Amazon Nova models and read-only AWS API/CloudTrail MCP tools to produce structured explanations. The onboarding service calls Bedrock Converse, and the coding agent uses the Bedrock Chat Completions endpoint with AWS SigV4 authentication to propose Terraform edits in an isolated sandbox. Engineers review decisions and generated GitHub PRs. Deterministic policy checks govern scope, and customer AWS changes execute through repository-owned GitHub Actions workflows.'),
('15. Private code repository','https://github.com/TumblerWarren/AWS-MSP\nVerify private visibility and grant judging access to testing@devpost.com and aws-msp@amazon.com.'),
('16. Testing instructions','Use Ballast-Judge-Testing-Guide.pdf. Add the actual hosted URL and privately supplied judge credentials. The local UI demo is launched with msp-platform\\scripts\\demo\\run-local-demo.ps1 and does not make live Bedrock, GitHub PR or restore calls.'),('17. Architecture Diagram','Upload Ballast-Architecture.pdf or Ballast-Architecture.png.'),('18. HLD Doc','Upload Ballast-High-Level-Design.pdf.'),('19. Likelihood of reuse','Suggested: Very likely. Select only if this reflects your experience.'),
('20. Challenges','Key implementation challenges included configuring model and regional inference settings, integrating read-only AWS evidence through MCP tools, and translating AI recommendations into controlled infrastructure proposals. The project addresses these through structured investigation output, isolated code generation, evidence-bound engineer decisions, deterministic policy checks and repository-owned execution workflows. Retry handling and conflicting remediation operations required persistent coordination and recovery logic.'),
('21. Requested features','We would value clearer model and inference-profile availability discovery across regions, more consistent tool-calling behavior across Bedrock models, unified tracing across model requests and MCP tools, and better local replay tools and IAM diagnostics for agent workflows.'),('22. Skills and knowledge gained','Suggested: Significantly. Select only if accurate.'),('23. Age of majority','Submitter must personally confirm eligibility before checking the declaration.'),('24. Conflict of interest','Submitter must personally confirm the declaration under Section 3 of the official rules.')]
text='# Ballast - submission answers\n\nPrepared 12 December 2026. Bracketed fields require submitter input. Personal survey answers are suggestions.\n\n'+'\n\n'.join('## '+h+'\n\n'+b for h,b in answers)
(OUT/'Ballast-Submission-Answers.md').write_text(text,encoding='utf-8')
(OUT/'Ballast-Submission-Answers.txt').write_text(text,encoding='utf-8')
pdf('Ballast-Submission-Answers.pdf',[(f'Ballast | Submission Answers | {i//6+1}',answers[i:i+6]) for i in range(0,len(answers),6)])
(OUT/'READ-ME-FIRST.txt').write_text('UPLOAD MAP\nAdditional file: Ballast-Submission-Package.zip\nArchitecture: Ballast-Architecture.pdf (PNG alternative included)\nHLD: Ballast-High-Level-Design.pdf\nTesting: Ballast-Judge-Testing-Guide.pdf\nForm text: Ballast-Submission-Answers.txt\n\nREQUIRED BEFORE SUBMISSION\nSupply AWS account ID, hosted demo URL and judge credentials. Verify private repository and judge access. Confirm residence, survey responses and eligibility declarations. Run live acceptance checks; offline demo is not evidence of runtime AWS AI use. AgentCore managed deployment is not confirmed. No real credentials are included.\n\nSource code: https://github.com/TumblerWarren/AWS-MSP\nDocumentation snapshot: 390c8f7, 12 December 2026.\n',encoding='utf-8')

# Render every PDF page for inspection and check text extraction and page bounds.
manifest=[]
for path in sorted(OUT.glob('*.pdf')):
    d=fitz.open(path)
    for i,p in enumerate(d):
        assert p.get_text().strip(), (path,i)
        p.get_pixmap(matrix=fitz.Matrix(1,1)).save(TMP/f'{path.stem}-{i+1}.png')
        for block in p.get_text('dict')['blocks']:
            if block['type']==0:
                x0,y0,x1,y1=block['bbox']
                assert x0>=0 and y0>=0 and x1<=p.rect.width+1 and y1<=p.rect.height+1,(path,i,block['bbox'])
    manifest.append({'file':path.name,'pages':len(d),'bytes':path.stat().st_size})
    d.close()
(OUT/'document-manifest.json').write_text(json.dumps(manifest,indent=2),encoding='utf-8')
archive=OUT/'Ballast-Submission-Package.zip'
with zipfile.ZipFile(archive,'w',zipfile.ZIP_DEFLATED) as z:
    for p in sorted(OUT.iterdir()):
        if p.is_file() and p.suffix in {'.pdf','.png','.txt','.md','.json'}: z.write(p,p.name)
assert archive.stat().st_size<35_000_000
print(json.dumps({'documents':manifest,'zip_bytes':archive.stat().st_size},indent=2))
