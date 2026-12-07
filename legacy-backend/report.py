"""Professional PDF incident report generation."""
import io
import html
import json
from datetime import datetime
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
from reportlab.lib.units import mm
from fastapi.responses import Response


def generate_pdf(data: dict, req: dict) -> Response:
    """Generate a professional SOC incident report PDF."""
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf, pagesize=A4,
        leftMargin=13*mm, rightMargin=13*mm,
        topMargin=14*mm, bottomMargin=15*mm
    )
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(
        name="PDTitle", parent=styles["Title"],
        fontName="Helvetica-Bold", fontSize=24, leading=27,
        alignment=TA_CENTER, textColor=colors.HexColor("#10213d"), spaceAfter=3
    ))
    styles.add(ParagraphStyle(
        name="PDSub", parent=styles["Normal"],
        fontSize=8.5, leading=11, alignment=TA_CENTER,
        textColor=colors.HexColor("#64748b"), spaceAfter=12
    ))
    styles.add(ParagraphStyle(
        name="PDSection", parent=styles["Heading2"],
        fontName="Helvetica-Bold", fontSize=11, leading=14,
        textColor=colors.HexColor("#1557b0"), spaceBefore=10, spaceAfter=6
    ))
    styles.add(ParagraphStyle(
        name="PDCell", parent=styles["Normal"],
        fontSize=6.4, leading=8, textColor=colors.HexColor("#172033")
    ))
    styles.add(ParagraphStyle(
        name="PDSmall", parent=styles["Normal"],
        fontSize=7.2, leading=9.5, textColor=colors.HexColor("#64748b")
    ))
    styles.add(ParagraphStyle(
        name="PDAlert", parent=styles["Normal"],
        fontSize=9, leading=12, textColor=colors.HexColor("#dc3545"),
        backColor=colors.HexColor("#fff5f5"), borderPadding=6,
        borderColor=colors.HexColor("#ffc9c9"), borderWidth=1
    ))

    esc = lambda x: html.escape(str(x or ""))
    def defang(value):
        value = str(value or "")
        if value.lower().startswith(("http://", "https://")):
            scheme = "hxxps[:]//" if value.lower().startswith("https://") else "hxxp[:]//"
            return scheme + value.split("://", 1)[1].replace(".", "[.]" )
        return value.replace(":", "[:]") if ":" in value else value.replace(".", "[.]" )
    story = [
        Paragraph("PHISHING DNA", styles["PDTitle"]),
        Paragraph("EXPLAINABLE EMAIL SECURITY • AUTOMATED SOC INCIDENT REPORT", styles["PDSub"])
    ]

    # Summary box
    summary = Table([
        ["RISK", f'{data["risk_score"]}/100', "PHISHING VERDICT", esc(data["verdict"])],
        ["SPAM / BULK", f'{data["spam_score"]}/100', "CLASSIFICATION", esc(data["classification"].replace("_", " "))],
        ["INCIDENT", esc(data["incident_id"]), "CONFIDENCE", esc(str(data.get("confidence", "—")) + "%")]
    ], colWidths=[27*mm, 28*mm, 38*mm, 82*mm])
    summary.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (-1,-1), colors.HexColor("#eef4ff")),
        ("BOX", (0,0), (-1,-1), .8, colors.HexColor("#c9d8ef")),
        ("INNERGRID", (0,0), (-1,-1), .3, colors.HexColor("#dbe5f2")),
        ("FONTNAME", (0,0), (-1,-1), "Helvetica-Bold"),
        ("FONTSIZE", (0,0), (-1,-1), 7.2),
        ("VALIGN", (0,0), (-1,-1), "TOP"),
        ("PADDING", (0,0), (-1,-1), 6)
    ]))
    story += [summary]

    if data["risk_score"] >= 55:
        story += [Paragraph("⚠ This message exhibits significant phishing risk indicators. Immediate quarantine and investigation are recommended.", styles["PDAlert"])]

    # 01 Email Context
    story += [Paragraph("01 • EMAIL CONTEXT", styles["PDSection"])]
    story += [Paragraph(
        f'<b>Sender:</b> {esc(data["email"]["sender"])}<br/>'
        f'<b>Sender domain:</b> {esc(data["email"]["sender_domain"])}<br/>'
        f'<b>Subject:</b> {esc(data["email"]["subject"])}<br/>'
        f'<b>Mailed-by:</b> {esc(data["authentication"]["mailed_by"])}<br/>'
        f'<b>Signed-by:</b> {esc(data["authentication"]["signed_by"])}',
        styles["Normal"]
    )]

    # 02 Authentication
    story += [Paragraph("02 • AUTHENTICATION", styles["PDSection"])]
    auth_rows = [
        ["SPF", data["authentication"]["spf"], "DKIM", data["authentication"]["dkim"]],
        ["DMARC", data["authentication"]["dmarc"], "ALIGNMENT", data["authentication"]["alignment"]]
    ]
    at = Table(auth_rows, colWidths=[25*mm, 45*mm, 25*mm, 80*mm])
    at.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (-1,-1), colors.HexColor("#f8fafc")),
        ("GRID", (0,0), (-1,-1), .3, colors.HexColor("#cbd5e1")),
        ("FONTNAME", (0,0), (-1,-1), "Helvetica-Bold"),
        ("FONTSIZE", (0,0), (-1,-1), 7),
        ("PADDING", (0,0), (-1,-1), 5)
    ]))
    story += [at, Paragraph("Authentication results are never fabricated. Rendered Gmail may expose only mailed-by/signed-by; full SPF/DKIM/DMARC requires raw headers.", styles["PDSmall"])]

    # 03 Investigated Artifacts
    story += [Paragraph("03 • INVESTIGATED ARTIFACTS", styles["PDSection"])]
    rows = [["URL / PATTERN", "HOST", "DESTINATION IP(S)", "BRAND / NOTE"]]
    for u in data["urls"]:
        brand = "—"
        if u.get("brand_matches"):
            b = u["brand_matches"][0]
            brand = f'{b["brand"]} {b["score"]}%'
        note = "Trusted tracking redirect" if u.get("trusted_nested_target") else ""
        rows.append([
            Paragraph(esc(defang(u["url"])) + (f'<br/><font color="#11875d">{esc(note)}</font>' if note else ""), styles["PDCell"]),
            Paragraph(esc(u.get("host", "—")), styles["PDCell"]),
            Paragraph(esc(", ".join(defang(ip) for ip in u.get("destination_ips", [])) or "Not resolved"), styles["PDCell"]),
            Paragraph(esc(brand), styles["PDCell"])
        ])
    if not data["urls"]:
        rows.append([Paragraph("No HTTP(S) links extracted.", styles["PDCell"]), "—", "—", "—"])
    rows.append([Paragraph(f'{data["url_count_extracted"]} extracted links → {data["url_count_unique"]} unique host/path patterns', styles["PDCell"]), "—", "—", "Deduplicated for scoring"])
    tab = Table(rows, colWidths=[67*mm, 35*mm, 48*mm, 25*mm], repeatRows=1)
    tab.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (-1,0), colors.HexColor("#1557b0")),
        ("TEXTCOLOR", (0,0), (-1,0), colors.white),
        ("GRID", (0,0), (-1,-1), .3, colors.HexColor("#cbd5e1")),
        ("FONTSIZE", (0,0), (-1,-1), 6.5),
        ("VALIGN", (0,0), (-1,-1), "TOP"),
        ("PADDING", (0,0), (-1,-1), 4.5)
    ]))
    story += [tab]

    # 04 Evidence & Indicators
    story += [Paragraph("04 • EVIDENCE & INDICATORS", styles["PDSection"])]
    rows = [["SEVERITY", "INDICATOR", "EVIDENCE", "PTS"]]
    for i in data["indicators"]:
        rows.append([
            Paragraph(esc(i["severity"]), styles["PDCell"]),
            Paragraph(esc(i["id"]), styles["PDCell"]),
            Paragraph(esc(i["evidence"]), styles["PDCell"]),
            Paragraph(f'+{i["points"]}' if i["points"] > 0 else "INFO", styles["PDCell"])
        ])
    tab = Table(rows, colWidths=[19*mm, 38*mm, 102*mm, 15*mm], repeatRows=1)
    tab.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (-1,0), colors.HexColor("#10213d")),
        ("TEXTCOLOR", (0,0), (-1,0), colors.white),
        ("GRID", (0,0), (-1,-1), .3, colors.HexColor("#cbd5e1")),
        ("VALIGN", (0,0), (-1,-1), "TOP"),
        ("PADDING", (0,0), (-1,-1), 4.5)
    ]))
    story += [tab]

    # 05 Threat DNA
    story += [Paragraph("05 • THREAT DNA", styles["PDSection"])]
    dna_rows = [["SIGNAL", "STRENGTH"]] + [[k, f"{v}%"] for k, v in data["threat_dna"].items()]
    dna = Table(dna_rows, colWidths=[140*mm, 35*mm], repeatRows=1)
    dna.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (-1,0), colors.HexColor("#1557b0")),
        ("TEXTCOLOR", (0,0), (-1,0), colors.white),
        ("GRID", (0,0), (-1,-1), .3, colors.HexColor("#cbd5e1")),
        ("FONTSIZE", (0,0), (-1,-1), 7.3),
        ("PADDING", (0,0), (-1,-1), 4.5)
    ]))
    story += [dna]

    # 06 IOCs
    i = data["iocs"]
    extracted_summary = str(data.get("url_count_extracted", 0)) + " extracted / " + str(data.get("url_count_unique", 0)) + " unique host-path patterns"
    story += [Paragraph("06 • INDICATORS OF COMPROMISE", styles["PDSection"])]
    story += [Paragraph("<br/>".join([
        f"<b>Emails:</b> {esc(', '.join(i['emails']) or 'None')}",
        f"<b>Domains:</b> {esc(', '.join(defang(x) for x in i['domains']) or 'None')}",
        f"<b>URLs:</b> {esc(', '.join(defang(x) for x in i['urls']) or 'None')}",
        f"<b>URL extraction:</b> {esc(extracted_summary)}",
        f"<b>Source IPs:</b> {esc(', '.join(defang(x) for x in i['source_ips']) or 'Unavailable from rendered Gmail')}",
        f"<b>Destination IPs:</b> {esc(', '.join(defang(x) for x in i['destination_ips']) or 'None')}",
        f"<b>Sender-domain DNS IPs:</b> {esc(', '.join(defang(x) for x in i['sender_domain_ips']) or 'Not resolved')}",
        f"<b>Keywords:</b> {esc(', '.join(i['keywords']) or 'None')}",
        f"<b>Attachments:</b> {esc(', '.join(i['attachments']) or 'None')}"
    ]), styles["Normal"])]

    # 07 Domain Intelligence
    rd = data["domain_intelligence"]["rdap"]
    story += [Paragraph("07 • DOMAIN INTELLIGENCE", styles["PDSection"])]
    story += [Paragraph(esc(json.dumps(rd, indent=2)), styles["PDSmall"])]

    # 08 Network Attribution
    story += [Paragraph("08 • NETWORK ATTRIBUTION", styles["PDSection"])]
    story += [Paragraph(esc(data["network"]["source_ip_note"]), styles["PDSmall"])]
    net_rows = [["TYPE", "IP ADDRESS", "CLASSIFICATION"]]
    for ip in data["network"].get("received_ips", []):
        cls = data["network"].get("ip_classifications", {}).get(ip, "unknown")
        net_rows.append(["Received", defang(ip), cls])
    for ip in data["network"].get("client_ip_headers", []):
        net_rows.append(["Client Header", defang(ip), "client_header"])
    for ip in data["network"].get("sender_domain_ips", []):
        net_rows.append(["Sender DNS", defang(ip), "dns_resolution"])
    for ip in data["network"].get("destination_ips", []):
        net_rows.append(["URL Destination", defang(ip), "destination"])
    if len(net_rows) == 1:
        net_rows.append(["—", "No IP evidence available", "—"])
    net_tab = Table(net_rows, colWidths=[35*mm, 60*mm, 80*mm], repeatRows=1)
    net_tab.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (-1,0), colors.HexColor("#1557b0")),
        ("TEXTCOLOR", (0,0), (-1,0), colors.white),
        ("GRID", (0,0), (-1,-1), .3, colors.HexColor("#cbd5e1")),
        ("FONTSIZE", (0,0), (-1,-1), 7),
        ("PADDING", (0,0), (-1,-1), 4.5)
    ]))
    story += [net_tab]

    # 09 Legitimacy
    story += [Paragraph("09 • LEGITIMACY / BENIGN CONTEXT", styles["PDSection"])]
    story += [Paragraph("<br/>".join("• " + esc(x) for x in data.get("legitimacy_evidence", [])) or "No benign-context evidence was observed.", styles["Normal"])]

    # 10 Action
    story += [Paragraph("10 • RECOMMENDED SECURITY ACTION", styles["PDSection"])]
    story += [Paragraph(esc(data["recommended_action"]), styles["Normal"]), Spacer(1, 10)]
    story += [Paragraph(
        "Generated automatically by Phishing DNA. Risk score is explainable and based only on available evidence. "
        "Spam/marketing score is intentionally separate from phishing risk. A low score does not prove safety.",
        styles["PDSmall"]
    )]

    def footer(canvas, doc_obj):
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(colors.HexColor("#64748b"))
        canvas.drawString(13*mm, 7*mm, "PHISHING DNA • CONFIDENTIAL SOC ARTIFACT")
        canvas.drawRightString(A4[0]-13*mm, 7*mm, f"Page {doc_obj.page}")
        canvas.restoreState()

    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return Response(buf.getvalue(), media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{data["incident_id"]}-incident-report.pdf"'})
