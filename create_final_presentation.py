from pptx import Presentation
from pptx.util import Inches, Pt
from pptx.dml.color import RGBColor
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR
from pptx.enum.shapes import MSO_SHAPE, MSO_CONNECTOR
from pptx.enum.dml import MSO_LINE_DASH_STYLE
from pathlib import Path

OUT = Path("Cyberion_ThreatShield_Final_Presentation.pptx")

prs = Presentation()
prs.slide_width = Inches(13.333)
prs.slide_height = Inches(7.5)

BG = RGBColor(11, 17, 29)
PANEL = RGBColor(20, 30, 47)
PANEL2 = RGBColor(26, 39, 59)
WHITE = RGBColor(238, 244, 250)
MUTED = RGBColor(158, 174, 194)
CYAN = RGBColor(48, 210, 220)
BLUE = RGBColor(76, 143, 245)
GREEN = RGBColor(73, 201, 142)
AMBER = RGBColor(245, 183, 72)
RED = RGBColor(239, 99, 110)

def rect(slide, x, y, w, h, color, radius=False, line=None):
    shape = slide.shapes.add_shape(
        MSO_SHAPE.ROUNDED_RECTANGLE if radius else MSO_SHAPE.RECTANGLE,
        Inches(x), Inches(y), Inches(w), Inches(h)
    )
    shape.fill.solid()
    shape.fill.fore_color.rgb = color
    shape.line.fill.background() if line is None else None
    if line:
        shape.line.color.rgb = line
    if radius:
        shape.adjustments[0] = 0.12
    return shape

def text(slide, value, x, y, w, h, size=16, color=WHITE,
         bold=False, font="Aptos", align=None):
    box = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = box.text_frame
    tf.clear()
    tf.word_wrap = True
    tf.margin_left = Inches(0.04)
    tf.margin_right = Inches(0.04)
    tf.margin_top = Inches(0.02)
    tf.margin_bottom = Inches(0.02)
    p = tf.paragraphs[0]
    if align is not None:
        p.alignment = align
    p.space_after = Pt(5)
    r = p.add_run()
    r.text = value
    r.font.name = font
    r.font.size = Pt(size)
    r.font.bold = bold
    r.font.color.rgb = color
    return box

def bullet_list(slide, items, x, y, w, h, size=15, color=WHITE, gap=9):
    box = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = box.text_frame
    tf.clear()
    tf.word_wrap = True
    tf.margin_left = Inches(0.05)
    tf.margin_right = Inches(0.05)
    tf.margin_top = Inches(0.03)
    for i, item in enumerate(items):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.text = "•  " + item
        p.font.name = "Aptos"
        p.font.size = Pt(size)
        p.font.color.rgb = color
        p.space_after = Pt(gap)
    return box

def base(title, section, num):
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    slide.background.fill.solid()
    slide.background.fill.fore_color.rgb = BG
    rect(slide, 0, 0, 0.12, 7.5, CYAN)
    text(slide, "CYBERION  /  THREATSHIELD", 0.55, 0.28, 5, 0.3, 10, CYAN, True)
    text(slide, section.upper(), 10.0, 0.28, 2.7, 0.3, 9, MUTED, True, align=PP_ALIGN.RIGHT)
    text(slide, title, 0.6, 0.78, 12.0, 0.65, 27, WHITE, True)
    rect(slide, 0.6, 1.52, 12.1, 0.015, PANEL2)
    text(slide, "CYBERION DEFENSE LABS  •  DETECTION ENGINEERING & THREAT HUNTING",
         0.6, 7.12, 10, 0.2, 8, MUTED)
    text(slide, f"{num:02d}  /  10", 11.6, 7.08, 1.1, 0.25, 9, CYAN, True,
         align=PP_ALIGN.RIGHT)
    return slide

def card(slide, x, y, w, h, heading, body, accent=CYAN, body_size=13):
    rect(slide, x, y, w, h, PANEL, True)
    rect(slide, x, y, 0.055, h, accent)
    text(slide, heading, x+0.2, y+0.16, w-0.4, 0.38, 15, accent, True)
    text(slide, body, x+0.2, y+0.65, w-0.4, h-0.8, body_size, WHITE)

# 1 — Cover
s = prs.slides.add_slide(prs.slide_layouts[6])
s.background.fill.solid()
s.background.fill.fore_color.rgb = BG
rect(s, 0, 0, 0.15, 7.5, CYAN)
rect(s, 8.65, 0.0, 4.68, 7.5, PANEL)
# Abstract network motif
nodes = [(9.4,1.1),(11.7,1.7),(10.3,3.0),(12.0,4.2),(9.3,5.5),(11.2,6.2)]
for a,b in [(0,1),(0,2),(2,1),(2,3),(2,4),(4,5),(3,5)]:
    x1,y1=nodes[a]; x2,y2=nodes[b]
    line=s.shapes.add_connector(MSO_CONNECTOR.STRAIGHT, Inches(x1), Inches(y1), Inches(x2), Inches(y2))
    line.line.color.rgb = RGBColor(54, 91, 122)
    line.line.width = Pt(1.5)
for x,y in nodes:
    circ=s.shapes.add_shape(MSO_SHAPE.OVAL, Inches(x-0.09), Inches(y-0.09), Inches(0.18), Inches(0.18))
    circ.fill.solid(); circ.fill.fore_color.rgb=CYAN
    circ.line.fill.background()
text(s,"CYBERION DEFENSE LABS",0.75,0.65,6,0.35,12,CYAN,True)
text(s,"THREATSHIELD",0.75,2.0,7.5,0.9,38,WHITE,True)
text(s,"Detection Engineering\n& Threat Hunting",0.8,3.0,7.0,1.25,25,MUTED,False)
rect(s,0.8,4.65,1.0,0.055,CYAN)
text(s,"FINAL PROJECT PRESENTATION",0.8,5.0,5.5,0.35,12,WHITE,True)
text(s,"28 DECEMBER 2026",0.8,5.48,4,0.3,10,MUTED,True)
text(s,"Evidence-led detection.\nStructured investigation.\nDefensible conclusions.",9.0,3.0,3.7,1.5,17,WHITE,True)

# 2 — Overview
s=base("Project overview & objectives","01  /  Engagement",2)
card(s,0.7,1.9,3.8,2.0,"MISSION","Assess selected security telemetry to identify suspicious authentication, file-transfer and Windows process behaviour.",CYAN)
card(s,4.75,1.9,3.8,2.0,"DETECTION","Develop Sigma rules, map techniques to MITRE ATT&CK and validate logic against available datasets.",BLUE)
card(s,8.8,1.9,3.8,2.0,"RESPONSE","Document hunts, incident cases, response playbooks, indicators and tuning decisions.",GREEN)
text(s,"DELIVERABLES",0.8,4.45,3,0.35,12,CYAN,True)
bullet_list(s,[
    "16 Sigma detection rules across three telemetry families",
    "Two structured SSH hunts and two incident case reports",
    "Three incident response playbooks and IOC research notes",
    "20-technique ATT&CK coverage assessment and tuning report"
],0.8,4.9,11.6,1.7,15)

# 3 — Data sources
s=base("Telemetry sources & investigation scope","02  /  Data",3)
card(s,0.7,1.9,3.8,3.55,"LOGHUB  /  OPENSSH","Authentication logs\n\n• 197,394 failed events\n• 182 successful events\n• Source IP and username context\n\nPrimary focus: brute force, spraying and failure-to-success sequences.",CYAN,13)
card(s,4.75,1.9,3.8,3.55,"CTU-13  /  NERIS","Network metadata\n\n• 786 HTTP URI records\n• File-type and executable metadata\n• Domains, server addresses and hashes\n\nPrimary focus: suspicious HTTP transfers and URL/file-type mismatch.",BLUE,13)
card(s,8.8,1.9,3.8,3.55,"WINDOWS  /  SYSMON","Endpoint event sample\n\n• 7 total records\n• 2 process-creation events\n• 5 process-access events\n\nPrimary focus: process lineage and possible privilege escalation.",GREEN,13)
text(s,"Scope note: findings are bounded by the size, fields and limitations of each supplied dataset.",0.85,6.05,11.7,0.45,13,AMBER,True)

# 4 — SSH brute force
s=base("SSH brute-force investigation","03  /  OpenSSH",4)
card(s,0.75,1.9,3.0,1.45,"197,394","Failed authentication events",CYAN,14)
card(s,3.95,1.9,3.0,1.45,"182","Successful password events",BLUE,14)
card(s,7.15,1.9,3.0,1.45,"1,007","Unique source IPs among failures",GREEN,14)
card(s,10.35,1.9,2.2,1.45,"175","IPs meeting 10 / 5 min",AMBER,13)
text(s,"HUNT APPROACH",0.85,3.85,3,0.35,12,CYAN,True)
bullet_list(s,[
    "Parsed OpenSSH messages into structured authentication events.",
    "Grouped failed events by source IP and evaluated rolling five-minute windows.",
    "Reviewed repeated and compressed Syslog messages separately.",
    "Investigated successful authentication preceded by failures."
],0.85,4.3,7.1,2.1,14)
card(s,8.45,3.8,3.9,2.0,"INTERPRETATION","Repeated failures indicate suspicious authentication activity. They do not prove that every IP is an attacker or that an account was compromised.",AMBER,13)

# 5 — Password spraying and temporal correlation
s=base("SSH password spraying & temporal correlation","04  /  OpenSSH",5)
card(s,0.75,1.9,3.6,2.0,"70 SOURCE IPs","Met the threshold of 10 distinct usernames within five minutes.",CYAN)
card(s,4.85,1.9,3.6,2.0,"8 SOURCE IPs","Had both failed and successful authentication events in the parsed dataset.",BLUE)
card(s,8.95,1.9,3.6,2.0,"33 EVENT PAIRS","Failure-to-success pairs observed in the 30-minute correlation analysis.",GREEN)
text(s,"INVESTIGATION CAUTIONS",0.85,4.45,4,0.35,12,AMBER,True)
bullet_list(s,[
    "Password values are unavailable: common-password reuse cannot be confirmed.",
    "A successful login after failures is suspicious context, not proof of compromise.",
    "Compressed repeat messages complicate exact attempt counts.",
    "OpenSSH year and timezone reconstruction introduces timestamp limitations."
],0.85,4.9,11.8,1.7,14)

# 6 — CTU13
s=base("HTTP executable-disguise investigation","05  /  CTU-13",6)
card(s,0.75,1.9,3.2,1.65,"786","HTTP metadata records analysed",CYAN)
card(s,4.15,1.9,3.2,1.65,"13","Executable indicators in dataset",BLUE)
card(s,7.55,1.9,3.2,1.65,"7","Executable / URL-extension mismatches",AMBER)
card(s,10.95,1.9,1.6,1.65,"5","Unique hashes",GREEN)
text(s,"OBSERVED URL EXTENSIONS",0.85,4.05,4,0.35,12,CYAN,True)
for i,(ext,desc) in enumerate([
    (".php","rus.php"),
    (".gif","hn.gif"),
    (".txt","kx4.txt"),
    (".jpg","gggg_r.jpg / bd.jpg")
]):
    x=0.85+i*3.05
    rect(s,x,4.55,2.75,1.0,PANEL,True)
    text(s,ext,x+0.15,4.7,0.8,0.3,18,AMBER,True)
    text(s,desc,x+0.95,4.72,1.65,0.45,11,WHITE)
text(s,"Metadata mismatch is an investigation lead; it does not prove maliciousness, delivery to a victim or endpoint execution.",0.85,6.0,11.8,0.5,13,MUTED)

# 7 — Sysmon
s=base("Windows Sysmon process-lineage investigation","06  /  Endpoint",7)
text(s,"OBSERVED PROCESS RELATIONSHIP",0.85,1.95,5,0.35,12,CYAN,True)
chain=[("Akagi_64.exe","Parent process",CYAN),("Taskmgr.exe","Child process",BLUE),("cmd.exe","Descendant process",GREEN)]
for i,(name,sub,c) in enumerate(chain):
    x=0.9+i*4.15
    rect(s,x,2.65,3.15,1.25,PANEL,True)
    text(s,name,x+0.15,2.88,2.85,0.35,18,c,True,align=PP_ALIGN.CENTER)
    text(s,sub,x+0.15,3.35,2.85,0.25,10,MUTED,False,align=PP_ALIGN.CENTER)
    if i<2:
        text(s,"→",x+3.35,2.95,0.55,0.4,24,WHITE,True,align=PP_ALIGN.CENTER)
card(s,0.9,4.55,3.6,1.45,"7 RECORDS","5 process-access and 2 process-creation events.",CYAN)
card(s,4.85,4.55,3.6,1.45,"HIGH INTEGRITY","High integrity was observed in the process-creation records.",BLUE)
card(s,8.8,4.55,3.6,1.45,"EVIDENCE LIMIT","Does not independently prove UAC bypass or process injection.",AMBER)

# 8 — Rules and coverage
s=base("Detection library & ATT&CK coverage","07  /  Engineering",8)
card(s,0.8,1.9,3.3,1.55,"16 SIGMA RULES","Across OpenSSH, CTU-13 and Windows Sysmon.",CYAN)
card(s,4.95,1.9,3.3,1.55,"3 CORRELATION RULES","SSH brute force, password spraying and failure-to-success.",BLUE)
card(s,9.1,1.9,3.3,1.55,"20 TECHNIQUES","Mapped in the ATT&CK coverage assessment.",GREEN)
text(s,"COVERAGE ASSESSMENT",0.9,4.05,4,0.35,12,CYAN,True)
# proportional bar: 7 partial, 13 not covered
bar_x,bar_y,bar_w=0.95,4.75,11.4
rect(s,bar_x,bar_y,bar_w,0.45,PANEL2,True)
rect(s,bar_x,bar_y,bar_w*7/20,0.45,AMBER,True)
text(s,"7  PARTIALLY COVERED",0.95,5.45,4.4,0.35,14,AMBER,True)
text(s,"13  NOT COVERED",6.9,5.45,3.5,0.35,14,MUTED,True)
text(s,"0 techniques classified as fully Covered; the evidence and validation scope did not justify that claim.",0.95,6.15,11.5,0.4,13,WHITE)

# 9 — Response and tuning
s=base("Incident readiness, IOC research & tuning","08  /  Response",9)
card(s,0.75,1.9,3.75,1.7,"2 INCIDENT CASES","SSH brute-force activity and SSH failure-to-success investigation.",CYAN)
card(s,4.8,1.9,3.75,1.7,"3 RESPONSE PLAYBOOKS","SSH brute force/spraying, suspicious SSH success, suspicious download/process lineage.",BLUE)
card(s,8.85,1.9,3.75,1.7,"IOC RESEARCH","Five unique HTTP hashes plus relevant domain and SSH source-IP observations.",GREEN)
text(s,"TUNING EXERCISES",0.85,4.2,4,0.35,12,CYAN,True)
bullet_list(s,[
    "SSH brute force: compared 10, 15 and 20 failures per five minutes; retained 10.",
    "Password spraying: compared 10, 15 and 20 distinct usernames; retained 10.",
    "HTTP disguise: implemented optional analyst-controlled domain allowlist.",
    "Validation: 8 unit tests passed; all 7 original CTU-13 mismatch indicators remained."
],0.85,4.65,11.8,1.8,14)

# 10 — Conclusion
s=base("Conclusions, limitations & next steps","09  /  Close",10)
card(s,0.75,1.9,3.75,2.0,"WHAT WAS ESTABLISHED","Repeat SSH authentication patterns, seven HTTP executable/URL mismatches and a Windows process chain were observed in the selected datasets.",CYAN)
card(s,4.8,1.9,3.75,2.0,"WHAT REMAINS UNCERTAIN","No confirmed account compromise, malicious file verdict, endpoint execution or successful UAC bypass was established.",AMBER)
card(s,8.85,1.9,3.75,2.0,"WHAT COMES NEXT","Expand telemetry, validate rules on broader datasets, enrich endpoint context and measure false positives with analyst-reviewed outcomes.",GREEN)
text(s,"FINAL TAKEAWAY",0.9,4.55,3,0.35,12,CYAN,True)
text(s,"Evidence-led detection is strongest when every alert is traceable, every limitation is explicit and every conclusion is proportional to the available telemetry.",0.9,5.0,11.3,0.9,22,WHITE,True)
text(s,"CYBERION THREATSHIELD  •  END OF PRESENTATION",0.9,6.45,8,0.3,10,MUTED,True)

prs.save(OUT)
print(f"Created: {OUT.resolve()}")
print(f"Slides: {len(prs.slides)}")
