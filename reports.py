from pathlib import Path
from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
def create_pdf(item, r):
    path=Path(__file__).parent/"uploads"/f"report-{item['id']}.pdf"
    styles=getSampleStyleSheet(); story=[]
    story += [Paragraph("ExtensionGuard AI — Security Scan Report",styles["Title"]),Spacer(1,12)]
    story += [Paragraph(f"<b>Extension:</b> {r['name']} ({r['version']})",styles["BodyText"]),
      Paragraph(f"<b>Classification:</b> {r['classification']} | <b>Risk score:</b> {r['risk_score']}/100",styles["BodyText"]),
      Paragraph(f"<b>Scan ID:</b> {item['id']} | <b>Uploaded file:</b> {item['filename']}",styles["BodyText"]),Spacer(1,12)]
    data=[["Permission","Risk weight"]]+[[p,str({"debugger":22,"cookies":18,"history":14,"webRequest":12,"tabs":7,"scripting":8}.get(p,2))] for p in r["permissions"]]
    t=Table(data,repeatRows=1); t.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#17243a")),("TEXTCOLOR",(0,0),(-1,0),colors.white),("GRID",(0,0),(-1,-1),.4,colors.grey),("PADDING",(0,0),(-1,-1),6)])); story += [Paragraph("Permissions",styles["Heading2"]),t,Spacer(1,12)]
    story += [Paragraph("Findings",styles["Heading2"])]
    if r["findings"]:
        for x in r["findings"]: story.append(Paragraph(f"• {x['reason']} (occurrences: {x['count']})",styles["BodyText"]))
    else: story.append(Paragraph("No configured static indicators matched.",styles["BodyText"]))
    story += [Spacer(1,10),Paragraph("Recommendations",styles["Heading2"])]
    for x in r["recommendations"]: story.append(Paragraph("• "+x,styles["BodyText"]))
    story += [Spacer(1,12),Paragraph("Limitations: static analysis cannot prove an extension is safe or malicious. Findings require analyst review. The ML model is used only when a locally trained model is available.",styles["BodyText"])]
    SimpleDocTemplate(str(path),pagesize=A4).build(story)
    return path
