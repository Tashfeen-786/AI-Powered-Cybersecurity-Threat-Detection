"""Create the modern OOXML project presentation from measured results and real screenshots."""
from pathlib import Path
import json, sys
from pptx import Presentation
from pptx.util import Inches, Pt
from pptx.dml.color import RGBColor
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR
from pptx.enum.shapes import MSO_SHAPE

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'presentation'/'AI_Cybersecurity_Threat_Detection.pptx'
R=Presentation(); R.slide_width=Inches(13.333); R.slide_height=Inches(7.5)
blank=R.slide_layouts[6]
BG=RGBColor(8,16,31); PANEL=RGBColor(13,23,40); INK=RGBColor(232,239,255); MUTED=RGBColor(145,161,186); CYAN=RGBColor(77,225,239); PINK=RGBColor(255,110,152); VIOLET=RGBColor(168,140,255); LIME=RGBColor(184,233,118); LINE=RGBColor(32,48,74)

def rect(slide,x,y,w,h,color, radius=False, line=None):
    shape=slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE if radius else MSO_SHAPE.RECTANGLE, Inches(x), Inches(y), Inches(w), Inches(h))
    shape.fill.solid(); shape.fill.fore_color.rgb=color; shape.line.color.rgb=line or color
    if radius:
        shape.adjustments[0]=0.08
    return shape

def text(slide,x,y,w,h,s,size=18,color=INK,bold=False,font='Aptos',align=None,margin=0.05):
    box=slide.shapes.add_textbox(Inches(x),Inches(y),Inches(w),Inches(h)); tf=box.text_frame; tf.clear(); tf.word_wrap=True; tf.margin_left=Inches(margin);tf.margin_right=Inches(margin);tf.margin_top=Inches(margin);tf.margin_bottom=Inches(margin)
    p=tf.paragraphs[0]; p.text=s; p.font.name=font; p.font.size=Pt(size); p.font.bold=bold; p.font.color.rgb=color
    if align is not None:p.alignment=align
    return box

def rich(slide,x,y,w,h,items,size=18,margin=.05):
    box=slide.shapes.add_textbox(Inches(x),Inches(y),Inches(w),Inches(h));tf=box.text_frame;tf.clear();tf.word_wrap=True;tf.margin_left=Inches(margin);tf.margin_right=Inches(margin);tf.margin_top=Inches(margin)
    for i,(s,c,b) in enumerate(items):
        p=tf.paragraphs[0] if i==0 else tf.add_paragraph();p.text=s;p.font.name='Aptos';p.font.size=Pt(size);p.font.color.rgb=c;p.font.bold=b;p.space_after=Pt(8)
    return box

def base(title,kicker,num):
    sl=R.slides.add_slide(blank); bg=sl.background.fill; bg.solid();bg.fore_color.rgb=BG
    rect(sl,0,0,13.333,.08,CYAN); text(sl,.58,.35,2.2,.22,kicker.upper(),9,CYAN,False,'Aptos Mono'); text(sl,.58,.67,11.2,.55,title,28,INK,True)
    text(sl,.58,7.13,4.5,.18,'AI-POWERED CYBERSECURITY THREAT DETECTION',7,MUTED,False,'Aptos Mono')
    text(sl,11.7,7.1,1.0,.2,f'{num:02d} / 14',8,MUTED,False,'Aptos Mono',PP_ALIGN.RIGHT)
    return sl

def bullet(sl,x,y,w,h,items,size=15,color=MUTED):
    box=sl.shapes.add_textbox(Inches(x),Inches(y),Inches(w),Inches(h));tf=box.text_frame;tf.clear();tf.word_wrap=True;tf.margin_left=Inches(.05);tf.margin_right=Inches(.05)
    for i,item in enumerate(items):
        p=tf.paragraphs[0] if i==0 else tf.add_paragraph();p.text='• '+item;p.font.name='Aptos';p.font.size=Pt(size);p.font.color.rgb=color;p.space_after=Pt(12)
    return box

def add_image(sl,path,x,y,w=None,h=None):
    if not path.exists(): return
    if w: sl.shapes.add_picture(str(path),Inches(x),Inches(y),width=Inches(w))
    else: sl.shapes.add_picture(str(path),Inches(x),Inches(y),height=Inches(h))

def card(sl,x,y,w,h,head,body,accent=CYAN):
    rect(sl,x,y,w,h,PANEL,True,LINE); rect(sl,x,y,.045,h,accent); text(sl,x+.2,y+.18,w-.35,.25,head,10,accent,True,'Aptos Mono'); text(sl,x+.2,y+.62,w-.35,h-.75,body,12,MUTED,False)

# 1 cover
sl=R.slides.add_slide(blank); sl.background.fill.solid();sl.background.fill.fore_color.rgb=BG;rect(sl,0,0,13.333,.08,CYAN);rect(sl,8.8,.0,4.53,7.5,RGBColor(11,29,48));text(sl,.75,.7,3,.3,'AEGIS / AI SECURITY OPS',11,CYAN,True,'Aptos Mono');text(sl,.75,1.75,7.4,1.45,'AI-Powered\nCybersecurity Threat Detection',31,INK,True);text(sl,.78,3.48,6.5,.7,'A defensive analytics lab for network-flow classification, anomaly review and safe virtual simulation.',17,MUTED);text(sl,.78,5.28,4,.25,'DEVELOPED BY',9,MUTED,False,'Aptos Mono');text(sl,.78,5.62,5,.4,'Mohammad Tashfeen',19,CYAN,True);add_image(sl,ROOT/'screenshots/01_Homepage.png',8.98,.85,3.7);text(sl,.78,6.72,6,.22,'Offline benchmark + local simulation · Random Forest · Isolation Forest',9,MUTED,False,'Aptos Mono')
# 2 overview
sl=base('Why this project matters','01 / context',2);text(sl,.6,1.6,6.0,.6,'Security teams see more events than a person can inspect manually.',21,INK,True);text(sl,.6,2.42,5.9,1.0,'The application demonstrates how machine learning can compress noisy network-flow records into reviewable signals while keeping the evidence and boundaries visible.',14,MUTED);card(sl,7.0,1.55,2.55,2.1,'CLASSIFY','Learn a labelled distinction between benchmark normal and suspicious traffic.',CYAN);card(sl,9.82,1.55,2.55,2.1,'SURFACE','Use Isolation Forest to highlight unusual patterns independently of labels.',VIOLET);card(sl,7.0,3.95,2.55,2.1,'EXPLAIN','Attach a reason, confidence, anomaly score and recommended action.',LIME);card(sl,9.82,3.95,2.55,2.1,'PRIORITIZE','Persist alerts for investigation — never automate destructive response.',PINK);text(sl,.6,5.45,5.8,.35,'SCOPE NOTE',9,CYAN,True,'Aptos Mono');text(sl,.6,5.86,5.9,.65,'A prediction is a lead, not a verdict. This build does not scan networks, collect passwords or claim complete protection.',13,MUTED)
# 3 objectives
sl=base('Objectives and defensive scope','02 / objectives',3);text(sl,.6,1.45,3.6,.4,'Implemented end to end',19,INK,True);bullet(sl,.65,2.0,5.3,3.7,['Load and inspect genuine public cybersecurity data','Clean, encode and scale without train/test leakage','Train Random Forest and Logistic Regression models','Score anomalies with an Isolation Forest baseline','Generate local alerts, exports and investigation context'],15,MUTED);rect(sl,6.8,1.45,5.8,4.55,PANEL,True,LINE);text(sl,7.1,1.8,5.2,.25,'WHAT IS NOT CLAIMED',10,PINK,True,'Aptos Mono');bullet(sl,7.1,2.28,4.95,3.0,['Real-time enterprise monitoring','Malware-file or phishing-website detection','Automated blocking or account lockout','A substitute for authorized SOC investigation'],15,MUTED);rect(sl,7.1,5.25,4.9,.48,RGBColor(42,31,52),True,RGBColor(92,49,74));text(sl,7.28,5.38,4.5,.2,'Safe by default · local data only',10,PINK,True,'Aptos Mono')
# 4 approach selection
sl=base('Technical approach selection','03 / architecture choice',4);text(sl,.6,1.38,11,.35,'Option B balances portfolio value, reproducibility and operational simplicity.',18,INK,True);card(sl,.6,2.0,3.8,3.55,'OPTION A / BEGINNER','Python + Streamlit + scikit-learn\n\nFastest to understand, but less separation between service, persistence and investigation workflow.',MUTED);card(sl,4.77,2.0,3.8,3.55,'OPTION B / SELECTED','Flask + SQLite + Pandas + scikit-learn\n\nReal API, model artifacts, alerts, simulations, reports and responsive dashboard. CPU-friendly.',CYAN);card(sl,8.94,2.0,3.8,3.55,'OPTION C / ADVANCED','Streaming bus + search + SIEM-style architecture\n\nHigher operational value, but unjustified for this dataset, hardware and beginner context.',VIOLET);text(sl,.6,6.15,12,.3,'No GPU required for the selected classical models.',12,LIME,True)
# 5 dataset
sl=base('Dataset: NSL-KDD','04 / data foundation',5);text(sl,.6,1.35,6.2,.45,'A genuine, reproducible intrusion-detection benchmark.',20,INK,True);text(sl,.6,1.98,5.8,1.25,'Source: Canadian Institute for Cybersecurity, University of New Brunswick. The project uses KDDTrain+ and KDDTest+ with 41 connection features and explicit attack labels.',14,MUTED);card(sl,.6,3.55,2.1,1.55,'125,973','training connections',CYAN);card(sl,2.92,3.55,2.1,1.55,'22,544','official test connections',VIOLET);card(sl,5.24,3.55,2.1,1.55,'41','network features',LIME);add_image(sl,ROOT/'screenshots/06_Dataset_Management.png',7.65,1.35,4.95);text(sl,.6,5.75,6.5,.25,'Attribution and benchmark limitations are documented in README.md.',10,MUTED,False,'Aptos Mono')
# 6 architecture
sl=base('System architecture','05 / data flow',6);text(sl,.6,1.38,12,.35,'A compact SOC analytics path — from record to analyst context.',18,INK,True);steps=[('01','DATA SOURCES','NSL-KDD · CSV review · safe synthetic'),('02','PROCESS','validate · clean · encode · scale'),('03','MODELS','RF · LR · Isolation Forest'),('04','OUTPUTS','prediction · alert · report')];x=.65
for n,h,b in steps:
 rect(sl,x,2.25,2.75,2.15,PANEL,True,LINE);text(sl,x+.2,2.48,2.25,.25,n,10,CYAN,True,'Aptos Mono');text(sl,x+.2,2.92,2.3,.3,h,14,INK,True);text(sl,x+.2,3.45,2.25,.65,b,11,MUTED);x+=3.1
for x in [3.48,6.58,9.68]: text(sl,x,3.0,.5,.35,'→',25,CYAN,True,align=PP_ALIGN.CENTER);text(sl,.8,5.25,11.6,.65,'SQLite stores events, alerts, simulation runs and upload validation records. The browser never talks to localhost for a second service; Flask serves the complete local app.',13,MUTED)
# 7 preprocessing
sl=base('Preprocessing and feature engineering','06 / pipeline',7);text(sl,.6,1.35,6.5,.35,'The pipeline is saved with the model and reused at inference time.',18,INK,True);card(sl,.6,2.0,2.75,2.7,'VALIDATE','41 expected fields\n38 numeric + 3 categorical\nReject missing/extra schema',CYAN);card(sl,3.55,2.0,2.75,2.7,'CLEAN','Remove duplicate rows\nNormalize labels\nConvert invalid numerics to missing',VIOLET);card(sl,6.5,2.0,2.75,2.7,'TRANSFORM','Median imputation\nStandardScaler\nOneHotEncoder(handle_unknown=ignore)',LIME);card(sl,9.45,2.0,2.75,2.7,'GUARD','Fit on KDDTrain+\nTransform KDDTest+ only afterward\nAvoid leakage',PINK);text(sl,.6,5.35,11.6,.65,'Feature groups include protocol/service/flag, traffic volume, host-window statistics, login/access indicators and error rates.',13,MUTED)
# 8 models
sl=base('Models and evaluation','07 / measured evidence',8);text(sl,.6,1.34,7,.35,'Official test split · actual execution',18,INK,True);m=json.loads((ROOT/'outputs/reports/model_evaluation.json').read_text());models=m['models'];headers=['Model','Accuracy','Precision','Recall','F1','ROC-AUC'];vals=[['Random Forest',.776,.969,.627,.761,.957],['Logistic Regression',.754,.917,.624,.743,.793]];x0=.65;y=2.05;widths=[2.55,1.35,1.35,1.2,1.1,1.3];x=x0
for h,w in zip(headers,widths): text(sl,x,y,w,.3,h,9,CYAN,True,'Aptos Mono');x+=w
y+=.4
for row in vals:
 x=x0;rect(sl,x0,y-0.07,8.85,.62,PANEL,True,LINE)
 for j,(v,w) in enumerate(zip(row,widths)):
  text(sl,x+.12,y,w-.15,.25,str(v) if j==0 else f'{v:.3f}',13,INK if j==0 else (CYAN if j==4 else MUTED),j in [0,4]);x+=w
 y+=.78
card(sl,.65,4.1,4.1,1.65,'CATEGORY MODEL','Weighted F1 0.689\nDoS F1 0.851 · Probe F1 0.702\nRare R2L/U2R recall is weak.',VIOLET);card(sl,4.98,4.1,4.1,1.65,'ANOMALY MODEL','Isolation Forest\n12,000 normal fit rows\n2,047 flags in 5,000-row test sample.',LIME);add_image(sl,ROOT/'screenshots/12_Confusion_Matrix.png',9.4,1.75,3.0)
# 9 detection
sl=base('Threat-detection engine','08 / inference',9);text(sl,.6,1.35,5.7,.35,'A validated API response carries context, not just a label.',19,INK,True);bullet(sl,.7,2.0,5.6,3.3,['Validate required fields and numeric types','Apply the trusted saved preprocessor','Run RF binary and category predictions','Compute Isolation Forest anomaly score','Apply transparent triage policy','Persist event and create alert when configured'],15,MUTED);rect(sl,7.0,1.5,5.4,4.75,RGBColor(8,19,33),True,LINE);text(sl,7.3,1.78,4.7,.25,'/api/predict RESPONSE',9,CYAN,True,'Aptos Mono');text(sl,7.3,2.25,4.6,3.4,'{\n  "prediction": "Suspicious",\n  "threat_category": "DoS",\n  "severity": "High",\n  "model_confidence": 0.91,\n  "anomaly_score": 0.78,\n  "alert_generated": true\n}',13,RGBColor(177,226,232),False,'Aptos Mono')
# 10 simulation
sl=base('Safe virtual threat simulation','09 / controlled demo',10);text(sl,.6,1.35,7,.35,'Exercise the workflow without sending traffic or collecting credentials.',18,INK,True);scens=[('NORMAL','offline normal rows',CYAN),('HIGH-FREQ','synthetic variation',PINK),('DOS-LIKE','offline labelled rows',PINK),('LOGINS','anonymized synthetic rule',VIOLET),('ANOMALY','IF review signal',LIME)];x=.65
for h,b,c in scens:
 rect(sl,x,2.05,2.3,1.6,PANEL,True,LINE);text(sl,x+.17,2.28,1.9,.25,h,10,c,True,'Aptos Mono');text(sl,x+.17,2.78,1.85,.5,b,11,MUTED);x+=2.48
add_image(sl,ROOT/'screenshots/17_Virtual_Threat_Simulation.png',.65,4.15,6.3);add_image(sl,ROOT/'screenshots/19_Security_Alerts.png',7.25,4.15,5.4)
# 11 dashboard
sl=base('Investigation dashboard','10 / product surface',11);text(sl,.6,1.35,5.5,.35,'Every headline metric is backed by the local database or an evidence artifact.',18,INK,True);add_image(sl,ROOT/'screenshots/05_Security_Dashboard.png',.62,1.95,8.0);card(sl,9.0,2.0,3.45,1.25,'MONITOR','Events · open alerts · anomalies · model version',CYAN);card(sl,9.0,3.48,3.45,1.25,'ANALYZE','Dataset · preprocessing · models · threat detection',VIOLET);card(sl,9.0,4.96,3.45,1.25,'INVESTIGATE','Alert queue · status updates · reports · exports',LIME)
# 12 alert / report
sl=base('Alerts, reports and evidence','11 / workflow',12);text(sl,.6,1.35,6.5,.35,'From prediction to a local investigation queue.',18,INK,True);add_image(sl,ROOT/'screenshots/20_Alert_Details.png',.62,1.95,6.15);add_image(sl,ROOT/'screenshots/21_Analytics_Reports.png',7.1,1.95,5.3);text(sl,.75,6.3,11.6,.3,'Statuses: New → Investigating → Resolved / Dismissed. No IP blocking, account lockout or external action is performed.',11,MUTED,False,'Aptos Mono')
# 13 testing limitations
sl=base('Testing and limitations','12 / verification',13);card(sl,.65,1.55,3.7,2.0,'7 TESTS PASSED','Dataset schema · saved models · API health\nMissing-feature rejection\nValid prediction · login simulation',LIME);card(sl,.65,3.85,3.7,2.0,'AUTOMATED PROOF','Playwright captured 24 screenshots from the running app, including responsive mobile layout.',CYAN);card(sl,4.72,1.55,3.7,2.0,'HONEST METRICS','Recall is lower than precision on the official test split. Rare R2L/U2R categories are difficult.',PINK);card(sl,4.72,3.85,3.7,2.0,'MODEL BOUNDARY','Confidence is not certainty. NSL-KDD is older and offline; production readiness is not claimed.',VIOLET);card(sl,8.79,1.55,3.7,4.3,'NEXT STEPS','Add a current flow dataset\n\nAdd calibrated thresholds and drift monitoring\n\nAdd authorized telemetry adapters\n\nHarden production authentication\n\nMove to a managed database and WSGI server',LIME)
# 14 close
sl=base('Built for a safer learning lab','13 / close',14);text(sl,.65,1.55,8.3,1.0,'Detect earlier.\nInvestigate smarter.',36,INK,True);text(sl,.68,3.15,7.2,.85,'A complete, GitHub-ready defensive analytics project with real data, real models, safe simulation and transparent limitations.',16,MUTED);text(sl,.68,5.05,4,.25,'DEVELOPED BY',9,MUTED,False,'Aptos Mono');text(sl,.68,5.4,5,.4,'Mohammad Tashfeen',20,CYAN,True);text(sl,.68,6.42,8,.25,'Guest access · local SQLite · Flask · scikit-learn · no external credentials required',9,MUTED,False,'Aptos Mono');add_image(sl,ROOT/'screenshots/01_Homepage.png',9.4,1.05,3.1)
R.save(OUT);print(OUT)
