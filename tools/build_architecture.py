"""Submission diagram using unmodified official AWS architecture icons."""
from pathlib import Path
from io import BytesIO
import math
import fitz
from reportlab.pdfgen import canvas
from reportlab.lib import colors
from reportlab.lib.utils import ImageReader

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'output/pdf/ballast'
ASSETS=ROOT/'tools/assets/aws'
W,H=1600,1160
NAVY='#172E45'

def build():
    OUT.mkdir(parents=True, exist_ok=True)
    c=canvas.Canvas(str(OUT/'Ballast-Architecture.pdf'),pagesize=(W,H))
    c.setTitle('Ballast - AWS architecture and trust boundaries')
    def text(x,y,s,size=12,bold=False,color=NAVY):
        c.setFillColor(colors.HexColor(color));c.setFont('Helvetica-Bold' if bold else 'Helvetica',size);c.drawString(x,H-y,s)
    def rect(x,y,w,h,fill='#FFFFFF',stroke='#C7D2DD',radius=8):
        c.setFillColor(colors.HexColor(fill));c.setStrokeColor(colors.HexColor(stroke));c.setLineWidth(1)
        c.roundRect(x,H-y-h,w,h,radius,fill=1,stroke=1)
    def icon(key,x,y,size=48):
        d=fitz.open(ASSETS/(key+'.svg'))
        pix=d[0].get_pixmap(matrix=fitz.Matrix(4,4),alpha=True)
        c.drawImage(ImageReader(BytesIO(pix.tobytes('png'))),x,H-y-size,size,size,mask='auto');d.close()
    def node(x,y,w,h,title,lines,key=None,subtitle=None):
        rect(x,y,w,h)
        if key: icon(key,x+16,y+16); tx=x+78
        else: tx=x+16
        text(tx,y+32,title,15,True)
        if subtitle: text(tx,y+51,subtitle,11,color='#586B7D')
        start=y+82 if key or subtitle else y+60
        for i,s in enumerate(lines): text(x+16,start+i*18,s,12)
    def line(points,label=None,lx=0,ly=0,color='#526777'):
        c.setStrokeColor(colors.HexColor(color));c.setLineWidth(1.5)
        for (x,y),(u,v) in zip(points,points[1:]): c.line(x,H-y,u,H-v)
        (x,y),(u,v)=points[-2:];a=math.atan2(v-y,u-x)
        p=c.beginPath();p.moveTo(u,H-v)
        for ang in (a-.4,a+.4):p.lineTo(u-10*math.cos(ang),H-v+10*math.sin(ang))
        p.close();c.setFillColor(colors.HexColor(color));c.drawPath(p,stroke=0,fill=1)
        if label: text(lx,ly,label,11,color=color)
    text(36,44,'Ballast | AWS infrastructure drift investigation and reconciliation',27,True)
    text(36,70,'AWS hosting and AI services, application components, and repository-owned execution | Implementation snapshot: 390c8f7',13)
    rect(300,100,1250,580,'#F6F8FA','#64798B')
    text(322,126,'AWS Cloud - Ballast platform account',14,True)
    node(36,158,225,125,'Engineer / browser',['React + TypeScript console','Review evidence and reports','Approve remediation decisions'])
    node(335,158,405,145,'Amazon ECS on AWS Fargate',['FastAPI API and orchestration','Auth, decisions, policy and GitHub integration','SQLite: task-local history and model traces'], 'Amazon-Elastic-Container-Service','Application runtime')
    icon('AWS-Fargate',680,175,40)
    node(810,158,300,145,'Amazon S3',['Redacted scan reports','Approvals and recovery artifacts','Private platform bucket'],'Amazon-Simple-Storage-Service','Evidence storage')
    node(1180,158,335,145,'Amazon DynamoDB',['Shared operation coordination','Idempotency, leases and recovery','Ballast operations registry'],'Amazon-DynamoDB','Operation state')
    line([(261,222),(335,222)],'HTTPS',276,210)
    line([(740,222),(810,222)],'Read/write',745,210)
    line([(570,158),(570,140),(1347,140),(1347,158)],'Backend reads/writes operation state',1030,134)
    node(335,405,335,155,'Strands investigation agent',['Strands SDK + structured reports','AWS API and CloudTrail MCP tools','Read-only investigation access'],subtitle='Application component; runs with backend')
    node(750,405,330,155,'Amazon Bedrock',['Amazon Nova Pro / Nova Lite','Investigation and onboarding advice','Bedrock-hosted models for patching'],'Amazon-Bedrock','Model inference')
    node(1160,405,355,155,'Amazon EC2 coding worker',['Isolated repository checkout','OpenAI Agents SDK SandboxAgent','Network-disabled coding sandbox'],'Amazon-EC2','Managed worker host')
    line([(500,303),(500,405)],'Investigate',512,364)
    line([(670,480),(750,480)],'Inference',680,467)
    line([(1160,480),(1080,480)],'Inference',1092,467)
    line([(710,303),(710,344),(1337,344),(1337,405)],'Approved patch request',1030,334)
    text(450,604,'AWS icons identify service types; plain boxes identify application and external components.',12)
    text(450,628,'Customer resource changes run only in repository pipelines.',12,True)
    text(450,651,'AgentCore-compatible endpoints exist; managed AgentCore hosting is not established.',11)
    rect(36,770,645,255,'#F6F8FA','#64798B');text(56,797,'AWS Cloud - customer / target accounts',14,True)
    icon('AWS-CloudTrail',62,822);text(124,847,'AWS CloudTrail',14,True);text(124,868,'Events available to read-only investigation tools',11)
    icon('AWS-Identity-and-Access-Management',62,891);text(124,916,'AWS Identity and Access Management (IAM)',14,True)
    text(124,937,'Read-only plan and investigation roles',12);text(124,956,'Existing repository-owned apply role for AWS changes',12)
    text(62,1000,'Target resources and private IaC state remain in customer accounts.',12)
    rect(780,770,735,255,'#FAFAFB','#64798B');text(800,797,'GitHub infrastructure repository (external)',14,True)
    node(800,825,305,165,'Pull request + review',['Backend publishes proposed edits','Engineer reviews and merges','Trusted CI evaluates plan and policy','Rescan verifies adoption'])
    node(1170,825,325,165,'GitHub Actions workflows',['Verify / scan / PR check / restore','GitHub OIDC -> repository IAM roles','Saved plan -> gate -> apply -> verify','Uses repository-owned apply role'])
    line([(1105,900),(1170,900)],'PR checks',1108,887)
    line([(400,560),(400,770)],'Read AWS / CloudTrail evidence',412,730)
    line([(1515,520),(1530,520),(1530,733),(1129,733),(1129,810),(952,810),(952,825)],'Proposed edits via backend scope checks',1150,723)
    line([(680,303),(680,375),(1575,375),(1575,906),(1495,906)],'Backend dispatches repository workflows',1280,365)
    line([(1335,990),(1335,1050),(600,1050),(600,1025)],'AWS writes only through repository pipeline',790,1040)
    text(36,1098,'Legend: colored squares = official AWS service icons; plain boxes = application/external components; arrows = request, data or execution direction.',12)
    text(36,1120,'Official icons: aws.amazon.com/architecture/icons/ (Q3 2026 package). Service artwork and colors are unmodified.',11)
    text(36,1141,'Prepared 12 December 2026. Live deployment and judge access require separate verification.',11)
    c.save()
    d=fitz.open(OUT/'Ballast-Architecture.pdf');d[0].get_pixmap(matrix=fitz.Matrix(2,2)).save(OUT/'Ballast-Architecture.png');d.close()

if __name__=='__main__':build()
