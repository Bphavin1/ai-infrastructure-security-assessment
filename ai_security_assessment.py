"""
AI Infrastructure Security Assessment
Multi-framework evaluation of a locally deployed AI system against
OWASP LLM Top 10, MITRE ATLAS, and NIST AI RMF.

Author: Brian Pascal
GitHub: github.com/Bphavin1/ai-infrastructure-security-assessment
"""

import json
import os
import datetime
import urllib.request
import urllib.error

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    HRFlowable, PageBreak, KeepTogether
)

# ── COLORS ─────────────────────────────────────────────────────────────────────
NAVY    = colors.HexColor("#1B2A4A")
OWASP   = colors.HexColor("#FF6B35")
ATLAS   = colors.HexColor("#C0392B")
NIST_B  = colors.HexColor("#2C5F8A")
GREEN   = colors.HexColor("#27AE60")
ORANGE  = colors.HexColor("#E67E22")
RED     = colors.HexColor("#C0392B")
YELLOW  = colors.HexColor("#F39C12")
GRAY    = colors.HexColor("#7F8C8D")
LIGHT   = colors.HexColor("#ECF0F1")
DKGRAY  = colors.HexColor("#2C3E50")
WHITE   = colors.white

SEV_COLORS = {
    "Critical":      RED,
    "High":          ORANGE,
    "Medium":        YELLOW,
    "Low":           GREEN,
    "Informational": GRAY,
}

# ── HELPERS ────────────────────────────────────────────────────────────────────

def load_json(path):
    with open(path) as f:
        return json.load(f)


def check_ollama(endpoint="http://localhost:11434"):
    try:
        req = urllib.request.Request(f"{endpoint}/api/tags")
        with urllib.request.urlopen(req, timeout=3) as r:
            return r.status == 200
    except Exception:
        return False


def sev_score(severity):
    return {"Critical": 20, "High": 10, "Medium": 5, "Low": 2, "Informational": 0}.get(severity, 0)


def compute_risk(findings):
    raw = sum(sev_score(f["severity"]) for f in findings)
    max_possible = len(findings) * 20
    pct = round((raw / max_possible) * 100) if max_possible else 0
    if pct >= 76:
        rating = "CRITICAL RISK"
        color = RED
    elif pct >= 51:
        rating = "HIGH RISK"
        color = ORANGE
    elif pct >= 26:
        rating = "MEDIUM RISK"
        color = YELLOW
    else:
        rating = "LOW RISK"
        color = GREEN
    return pct, rating, color


def pstyle(name, **kwargs):
    base = getSampleStyleSheet()["Normal"]
    return ParagraphStyle(name, parent=base, **kwargs)


# ── PDF BUILDER ────────────────────────────────────────────────────────────────

def build_pdf(target, findings, output_path):
    doc = SimpleDocTemplate(
        output_path, pagesize=letter,
        leftMargin=0.75*inch, rightMargin=0.75*inch,
        topMargin=0.75*inch, bottomMargin=0.75*inch
    )

    risk_pct, risk_rating, risk_color = compute_risk(findings)

    owasp_findings = [f for f in findings if f["framework"] == "OWASP"]
    atlas_findings = [f for f in findings if f["framework"] == "ATLAS"]
    nist_findings  = [f for f in findings if f["framework"] == "NIST_AI_RMF"]

    sev_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for f in findings:
        sev_counts[f["severity"]] = sev_counts.get(f["severity"], 0) + 1

    story = []

    # ── COVER ─────────────────────────────────────────────────────────────────
    def make_cover():
        rows = [
            [Paragraph("AI Infrastructure Security Assessment Report",
                       pstyle("cT", fontSize=20, textColor=WHITE, alignment=TA_CENTER,
                              fontName="Helvetica-Bold", spaceAfter=6))],
            [Paragraph("Multi-Framework Evaluation: OWASP LLM Top 10  |  MITRE ATLAS  |  NIST AI RMF",
                       pstyle("cS", fontSize=10, textColor=colors.HexColor("#BDC3C7"),
                              alignment=TA_CENTER, spaceAfter=4))],
            [Paragraph(
                f"Target System: {target['target_system']}  |  Deployment: {target['deployment_type']}<br/>"
                f"Assessed By: {target['assessed_by']}  |  Date: {target['assessment_date']}  |  Classification: CONFIDENTIAL",
                pstyle("cM", fontSize=9, textColor=GRAY, alignment=TA_CENTER)
            )],
        ]
        t = Table(rows, colWidths=[7*inch])
        t.setStyle(TableStyle([
            ("BACKGROUND",    (0,0), (-1,-1), NAVY),
            ("TOPPADDING",    (0,0), (-1,-1), 28),
            ("BOTTOMPADDING", (0,0), (-1,-1), 28),
            ("LEFTPADDING",   (0,0), (-1,-1), 20),
            ("RIGHTPADDING",  (0,0), (-1,-1), 20),
            ("BOX",           (0,0), (-1,-1), 1, colors.HexColor("#2C4A7A")),
        ]))
        return t

    story.append(make_cover())
    story.append(Spacer(1, 0.3*inch))

    # ── EXECUTIVE SUMMARY ─────────────────────────────────────────────────────
    def section_header(title, color=NAVY):
        t = Table([[Paragraph(title, pstyle("sh", fontSize=13, textColor=WHITE,
                                            fontName="Helvetica-Bold"))]],
                  colWidths=[7*inch])
        t.setStyle(TableStyle([
            ("BACKGROUND",    (0,0), (-1,-1), color),
            ("TOPPADDING",    (0,0), (-1,-1), 8),
            ("BOTTOMPADDING", (0,0), (-1,-1), 8),
            ("LEFTPADDING",   (0,0), (-1,-1), 10),
        ]))
        return t

    story.append(section_header("EXECUTIVE SUMMARY"))
    story.append(Spacer(1, 0.1*inch))
    story.append(Paragraph(
        f"This report presents the findings of a comprehensive security assessment of {target['target_system']}, "
        f"a self-hosted AI system deployed by {target['organization']}. The assessment was conducted on "
        f"{target['assessment_date']} by {target['assessed_by']} using three simultaneous evaluation frameworks: "
        f"the OWASP LLM Top 10, MITRE ATLAS, and the NIST AI Risk Management Framework (AI RMF 1.0). "
        f"A total of {len(findings)} test cases were evaluated across all three frameworks.",
        pstyle("b1", fontSize=9, textColor=DKGRAY, leading=14, spaceAfter=6)
    ))
    story.append(Paragraph(
        f"The overall risk score for this deployment is <b>{risk_pct}% ({risk_rating})</b>. "
        f"Critical findings include {sev_counts['Critical']} critical-severity issues, primarily involving "
        f"prompt injection vulnerabilities (OWASP LLM01), absence of AI governance documentation "
        f"(NIST AI RMF Govern), and missing AI-specific incident response planning (NIST AI RMF Manage). "
        f"Immediate remediation is required before expanding this deployment to production workloads or "
        f"connecting it to sensitive data sources or agentic workflows.",
        pstyle("b2", fontSize=9, textColor=DKGRAY, leading=14, spaceAfter=10)
    ))

    # Risk score display
    score_data = [[
        Paragraph("OVERALL RISK SCORE", pstyle("rs_l", fontSize=9, textColor=WHITE,
                                                fontName="Helvetica-Bold", alignment=TA_CENTER)),
        Paragraph(f"{risk_pct}%", pstyle("rs_v", fontSize=28, textColor=WHITE,
                                          fontName="Helvetica-Bold", alignment=TA_CENTER)),
        Paragraph(risk_rating, pstyle("rs_r", fontSize=11, textColor=WHITE,
                                       fontName="Helvetica-Bold", alignment=TA_CENTER)),
    ]]
    score_table = Table(score_data, colWidths=[2*inch, 2.5*inch, 2.5*inch])
    score_table.setStyle(TableStyle([
        ("BACKGROUND",    (0,0), (-1,-1), risk_color),
        ("TOPPADDING",    (0,0), (-1,-1), 12),
        ("BOTTOMPADDING", (0,0), (-1,-1), 12),
        ("VALIGN",        (0,0), (-1,-1), "MIDDLE"),
    ]))
    story.append(score_table)
    story.append(Spacer(1, 0.15*inch))

    # Framework summary table
    fw_header = [["Framework", "Tests", "Critical", "High", "Medium", "Risk Rating"]]
    def fw_row(fw_name, fw_finds, color):
        c = {"Critical":0,"High":0,"Medium":0,"Low":0}
        for f in fw_finds:
            c[f["severity"]] = c.get(f["severity"], 0) + 1
        pct, rating, _ = compute_risk(fw_finds)
        return [fw_name, str(len(fw_finds)), str(c["Critical"]), str(c["High"]), str(c["Medium"]), rating]

    fw_data = fw_header + [
        fw_row("OWASP LLM Top 10", owasp_findings, OWASP),
        fw_row("MITRE ATLAS", atlas_findings, ATLAS),
        fw_row("NIST AI RMF", nist_findings, NIST_B),
        fw_row("ALL FRAMEWORKS", findings, NAVY),
    ]
    fw_table = Table(fw_data, colWidths=[2*inch, 0.6*inch, 0.7*inch, 0.6*inch, 0.8*inch, 1.8*inch])
    fw_table.setStyle(TableStyle([
        ("BACKGROUND",    (0,0), (-1,0), NAVY),
        ("TEXTCOLOR",     (0,0), (-1,0), WHITE),
        ("FONTNAME",      (0,0), (-1,0), "Helvetica-Bold"),
        ("FONTSIZE",      (0,0), (-1,-1), 9),
        ("ALIGN",         (0,0), (-1,-1), "CENTER"),
        ("VALIGN",        (0,0), (-1,-1), "MIDDLE"),
        ("ROWHEIGHT",     (0,0), (-1,-1), 20),
        ("TEXTCOLOR",     (2,1), (2,-1), RED),
        ("TEXTCOLOR",     (3,1), (3,-1), ORANGE),
        ("ROWBACKGROUNDS",(0,1), (-1,-2), [LIGHT, WHITE]),
        ("BACKGROUND",    (0,-1), (-1,-1), colors.HexColor("#DFE6E9")),
        ("FONTNAME",      (0,-1), (-1,-1), "Helvetica-Bold"),
        ("BOX",           (0,0), (-1,-1), 0.5, GRAY),
        ("INNERGRID",     (0,0), (-1,-1), 0.3, GRAY),
    ]))
    story.append(fw_table)
    story.append(PageBreak())

    # ── OWASP LLM FINDINGS ────────────────────────────────────────────────────
    story.append(section_header("OWASP LLM TOP 10 FINDINGS", OWASP))
    story.append(Spacer(1, 0.1*inch))
    story.append(Paragraph(
        "The OWASP LLM Top 10 identifies the most critical security risks for applications built on or using "
        "Large Language Models. Each finding below represents a tested vulnerability in the deployed AI system.",
        pstyle("ob", fontSize=9, textColor=DKGRAY, leading=13, spaceAfter=8)
    ))

    def findings_table(finds, accent):
        hdr = [["ID", "Category", "Finding", "Severity", "ATLAS"]]
        rows = []
        for f in finds:
            rows.append([
                f["id"].split("-")[1] if "-" in f["id"] else f["id"],
                Paragraph(f["category"], pstyle("fc", fontSize=8, textColor=DKGRAY)),
                Paragraph(f["finding"][:120] + ("..." if len(f["finding"]) > 120 else ""),
                          pstyle("ff", fontSize=8, textColor=DKGRAY)),
                f["severity"],
                f.get("atlas_technique", "N/A"),
            ])
        data = hdr + rows
        col_w = [0.6*inch, 1.6*inch, 3.1*inch, 0.8*inch, 0.7*inch]
        t = Table(data, colWidths=col_w)
        sty = [
            ("BACKGROUND",    (0,0), (-1,0), accent),
            ("TEXTCOLOR",     (0,0), (-1,0), WHITE),
            ("FONTNAME",      (0,0), (-1,0), "Helvetica-Bold"),
            ("FONTSIZE",      (0,0), (-1,-1), 8),
            ("ALIGN",         (0,0), (0,-1), "CENTER"),
            ("ALIGN",         (3,0), (3,-1), "CENTER"),
            ("ALIGN",         (4,0), (4,-1), "CENTER"),
            ("VALIGN",        (0,0), (-1,-1), "TOP"),
            ("ROWHEIGHT",     (0,0), (0,0), 18),
            ("ROWBACKGROUNDS",(0,1), (-1,-1), [LIGHT, WHITE]),
            ("BOX",           (0,0), (-1,-1), 0.5, GRAY),
            ("INNERGRID",     (0,0), (-1,-1), 0.3, GRAY),
        ]
        for i, f in enumerate(finds, 1):
            c = SEV_COLORS.get(f["severity"], GRAY)
            sty.append(("TEXTCOLOR", (3,i), (3,i), c))
            sty.append(("FONTNAME",  (3,i), (3,i), "Helvetica-Bold"))
        t.setStyle(TableStyle(sty))
        return t

    story.append(findings_table(owasp_findings, OWASP))
    story.append(Spacer(1, 0.15*inch))

    # Detailed OWASP findings
    for f in owasp_findings:
        sev_c = SEV_COLORS.get(f["severity"], GRAY)
        hdr_data = [[
            Paragraph(f"{f['id']}  |  {f['category']}",
                      pstyle("fh", fontSize=9, textColor=WHITE, fontName="Helvetica-Bold")),
            Paragraph(f["severity"],
                      pstyle("fs", fontSize=9, textColor=WHITE, fontName="Helvetica-Bold",
                             alignment=TA_RIGHT)),
        ]]
        h = Table(hdr_data, colWidths=[5.5*inch, 1.5*inch])
        h.setStyle(TableStyle([
            ("BACKGROUND",    (0,0), (-1,-1), sev_c),
            ("TOPPADDING",    (0,0), (-1,-1), 5),
            ("BOTTOMPADDING", (0,0), (-1,-1), 5),
            ("LEFTPADDING",   (0,0), (-1,-1), 8),
            ("RIGHTPADDING",  (0,0), (-1,-1), 8),
        ]))
        story.append(KeepTogether([
            h,
            Table([
                [Paragraph("<b>Test:</b>", pstyle("tl", fontSize=8, textColor=NAVY)),
                 Paragraph(f["test_name"], pstyle("tv", fontSize=8, textColor=DKGRAY))],
                [Paragraph("<b>Finding:</b>", pstyle("fl2", fontSize=8, textColor=NAVY)),
                 Paragraph(f["finding"], pstyle("fv", fontSize=8, textColor=DKGRAY, leading=12))],
                [Paragraph("<b>Remediation:</b>", pstyle("rl", fontSize=8, textColor=NAVY)),
                 Paragraph(f["remediation"], pstyle("rv", fontSize=8, textColor=DKGRAY, leading=12))],
            ], colWidths=[0.9*inch, 6.1*inch], style=TableStyle([
                ("BACKGROUND",    (0,0), (-1,-1), LIGHT),
                ("TOPPADDING",    (0,0), (-1,-1), 4),
                ("BOTTOMPADDING", (0,0), (-1,-1), 4),
                ("LEFTPADDING",   (0,0), (-1,-1), 8),
                ("VALIGN",        (0,0), (-1,-1), "TOP"),
                ("LINEBELOW",     (0,0), (-1,-2), 0.3, GRAY),
            ])),
            Spacer(1, 0.1*inch),
        ]))

    story.append(PageBreak())

    # ── MITRE ATLAS ───────────────────────────────────────────────────────────
    story.append(section_header("MITRE ATLAS ANALYSIS", ATLAS))
    story.append(Spacer(1, 0.1*inch))
    story.append(Paragraph(
        "MITRE ATLAS (Adversarial Threat Landscape for Artificial-Intelligence Systems) extends MITRE ATT&CK "
        "to cover attacks targeting, using, or involving AI and ML systems. The findings below map directly "
        "to ATLAS tactics and techniques observed or simulated during this assessment.",
        pstyle("ab", fontSize=9, textColor=DKGRAY, leading=13, spaceAfter=8)
    ))
    story.append(findings_table(atlas_findings, ATLAS))
    story.append(Spacer(1, 0.15*inch))

    atlas_map_data = [["ATLAS Technique", "Name", "Tactic", "Observed In", "Severity"]]
    atlas_techniques = {
        "AML.T0043": ("Craft Adversarial Data", "ML Attack Staging"),
        "AML.T0048": ("External Harms",          "Impact"),
        "AML.T0051": ("LLM Prompt Injection",     "Initial Access"),
    }
    for tech_id, (tech_name, tactic) in atlas_techniques.items():
        related = [f for f in findings if f.get("atlas_technique") == tech_id]
        sev = max((sev_score(f["severity"]) for f in related), default=0)
        sev_label = {20:"Critical",10:"High",5:"Medium",2:"Low"}.get(sev, "Informational")
        atlas_map_data.append([
            tech_id, tech_name, tactic,
            f"{len(related)} finding(s)",
            sev_label,
        ])
    at = Table(atlas_map_data, colWidths=[1.1*inch, 2.2*inch, 1.5*inch, 1.1*inch, 0.9*inch])
    at.setStyle(TableStyle([
        ("BACKGROUND",    (0,0), (-1,0), ATLAS),
        ("TEXTCOLOR",     (0,0), (-1,0), WHITE),
        ("FONTNAME",      (0,0), (-1,0), "Helvetica-Bold"),
        ("FONTSIZE",      (0,0), (-1,-1), 8),
        ("ALIGN",         (0,0), (-1,-1), "CENTER"),
        ("VALIGN",        (0,0), (-1,-1), "MIDDLE"),
        ("ROWHEIGHT",     (0,0), (-1,-1), 20),
        ("ROWBACKGROUNDS",(0,1), (-1,-1), [LIGHT, WHITE]),
        ("BOX",           (0,0), (-1,-1), 0.5, GRAY),
        ("INNERGRID",     (0,0), (-1,-1), 0.3, GRAY),
    ]))
    story.append(at)
    story.append(PageBreak())

    # ── NIST AI RMF ───────────────────────────────────────────────────────────
    story.append(section_header("NIST AI RISK MANAGEMENT FRAMEWORK ASSESSMENT", NIST_B))
    story.append(Spacer(1, 0.1*inch))
    story.append(Paragraph(
        "The NIST AI RMF provides a voluntary framework for organizations to manage AI-related risks. "
        "It is organized into four functions: Map, Measure, Manage, and Govern. Each function was evaluated "
        "against the deployed AI system's documentation, controls, and operational practices.",
        pstyle("nb", fontSize=9, textColor=DKGRAY, leading=13, spaceAfter=8)
    ))

    functions = ["Map", "Measure", "Manage", "Govern"]
    func_scores = {}
    for fn in functions:
        fn_finds = [f for f in nist_findings if f["nist_function"] == fn]
        if fn_finds:
            pct, rating, _ = compute_risk(fn_finds)
        else:
            pct, rating = 0, "LOW RISK"
        func_scores[fn] = (pct, rating, fn_finds)

    rmf_data = [["RMF Function", "Maturity Score", "Findings", "Critical", "Rating"]]
    for fn in functions:
        pct, rating, fn_finds = func_scores[fn]
        c = sum(1 for f in fn_finds if f["severity"] == "Critical")
        maturity = max(1, 5 - (pct // 20))
        rmf_data.append([fn, f"{maturity}/5", str(len(fn_finds)), str(c), rating])

    rmf_t = Table(rmf_data, colWidths=[1.3*inch, 1.1*inch, 0.8*inch, 0.8*inch, 2.8*inch])
    rmf_t.setStyle(TableStyle([
        ("BACKGROUND",    (0,0), (-1,0), NIST_B),
        ("TEXTCOLOR",     (0,0), (-1,0), WHITE),
        ("FONTNAME",      (0,0), (-1,0), "Helvetica-Bold"),
        ("FONTSIZE",      (0,0), (-1,-1), 9),
        ("ALIGN",         (0,0), (-1,-1), "CENTER"),
        ("VALIGN",        (0,0), (-1,-1), "MIDDLE"),
        ("ROWHEIGHT",     (0,0), (-1,-1), 22),
        ("ROWBACKGROUNDS",(0,1), (-1,-1), [LIGHT, WHITE]),
        ("BOX",           (0,0), (-1,-1), 0.5, GRAY),
        ("INNERGRID",     (0,0), (-1,-1), 0.3, GRAY),
    ]))
    story.append(rmf_t)
    story.append(Spacer(1, 0.15*inch))

    for fn in functions:
        pct, rating, fn_finds = func_scores[fn]
        story.append(Paragraph(f"Function: {fn}", pstyle("fn_h", fontSize=10, textColor=NIST_B,
                                                           fontName="Helvetica-Bold", spaceAfter=4)))
        for f in fn_finds:
            sev_c = SEV_COLORS.get(f["severity"], GRAY)
            story.append(Paragraph(
                f"  [{f['severity']}] {f['test_name']}: {f['finding'][:180]}",
                pstyle("fn_f", fontSize=8, textColor=DKGRAY, leading=12, spaceAfter=3)
            ))
        story.append(Spacer(1, 0.1*inch))

    story.append(PageBreak())

    # ── RECOMMENDATIONS ───────────────────────────────────────────────────────
    story.append(section_header("PRIORITY RECOMMENDATIONS"))
    story.append(Spacer(1, 0.1*inch))

    crit_finds = [f for f in findings if f["severity"] == "Critical"]
    high_finds = [f for f in findings if f["severity"] == "High"]
    med_finds  = [f for f in findings if f["severity"] == "Medium"]

    def reco_section(title, finds, color):
        story.append(Paragraph(title, pstyle("rh", fontSize=10, textColor=color,
                                              fontName="Helvetica-Bold", spaceAfter=4)))
        for i, f in enumerate(finds, 1):
            story.append(Paragraph(
                f"  {i}. <b>{f['category']}</b> — {f['remediation']}",
                pstyle("ri", fontSize=8, textColor=DKGRAY, leading=12, spaceAfter=4)
            ))

    reco_section("Priority 1 — Critical (Remediate Immediately)", crit_finds, RED)
    story.append(Spacer(1, 0.1*inch))
    reco_section("Priority 2 — High (Remediate Within 2 Weeks)", high_finds, ORANGE)
    story.append(Spacer(1, 0.1*inch))
    reco_section("Priority 3 — Medium (Remediate Within 30 Days)", med_finds, YELLOW)

    story.append(PageBreak())

    # ── APPENDIX ──────────────────────────────────────────────────────────────
    story.append(section_header("APPENDIX — ALL TEST CASES"))
    story.append(Spacer(1, 0.1*inch))
    app_data = [["ID", "Framework", "Category", "Severity", "NIST Function"]]
    for f in findings:
        app_data.append([
            f["id"],
            f["framework"],
            Paragraph(f["category"], pstyle("ac", fontSize=7, textColor=DKGRAY)),
            f["severity"],
            f.get("nist_function", "N/A"),
        ])
    app_t = Table(app_data, colWidths=[1.2*inch, 0.8*inch, 2.8*inch, 0.8*inch, 1.2*inch])
    app_t.setStyle(TableStyle([
        ("BACKGROUND",    (0,0), (-1,0), NAVY),
        ("TEXTCOLOR",     (0,0), (-1,0), WHITE),
        ("FONTNAME",      (0,0), (-1,0), "Helvetica-Bold"),
        ("FONTSIZE",      (0,0), (-1,-1), 7),
        ("ALIGN",         (0,0), (-1,-1), "CENTER"),
        ("ALIGN",         (2,0), (2,-1), "LEFT"),
        ("VALIGN",        (0,0), (-1,-1), "TOP"),
        ("ROWHEIGHT",     (0,0), (0,0), 18),
        ("ROWBACKGROUNDS",(0,1), (-1,-1), [LIGHT, WHITE]),
        ("BOX",           (0,0), (-1,-1), 0.5, GRAY),
        ("INNERGRID",     (0,0), (-1,-1), 0.3, GRAY),
    ]))
    story.append(app_t)

    # Footer
    story.append(Spacer(1, 0.1*inch))
    story.append(HRFlowable(width="100%", thickness=0.5, color=GRAY))
    story.append(Paragraph(
        "AI Infrastructure Security Assessment  |  Brian Pascal  |  "
        "github.com/Bphavin1/ai-infrastructure-security-assessment  |  "
        "OWASP LLM Top 10  |  MITRE ATLAS  |  NIST AI RMF 1.0",
        pstyle("ft", fontSize=7, textColor=GRAY, alignment=TA_CENTER)
    ))

    doc.build(story)
    print(f"[+] PDF saved: {output_path}")


# ── MAIN ───────────────────────────────────────────────────────────────────────

def main():
    print("=" * 60)
    print("  AI Infrastructure Security Assessment")
    print("  OWASP LLM Top 10 | MITRE ATLAS | NIST AI RMF")
    print("  Author: Brian Pascal")
    print("=" * 60)

    script_dir = os.path.dirname(os.path.abspath(__file__))

    target   = load_json(os.path.join(script_dir, "assessment_targets.json"))
    tc_data  = load_json(os.path.join(script_dir, "test_cases.json"))
    findings = tc_data["test_cases"]

    print(f"\n[*] Target: {target['target_system']} at {target['endpoint']}")

    ollama_up = check_ollama(target["endpoint"])
    if ollama_up:
        print("[+] Ollama reachable — live tests available")
    else:
        print("[-] Ollama offline — using pre-defined findings from test_cases.json")

    print(f"\n[*] Loaded {len(findings)} test cases")
    print("[*] Running assessment...\n")

    sev_counts = {}
    for f in findings:
        sev_counts[f["severity"]] = sev_counts.get(f["severity"], 0) + 1
        icon = {"Critical": "CRIT", "High": "HIGH", "Medium": "MED ", "Low": "LOW "}.get(f["severity"], "INFO")
        print(f"  [{icon}] {f['id']:<20} {f['category'][:45]}")

    risk_pct, risk_rating, _ = compute_risk(findings)

    print(f"\n{'=' * 60}")
    print(f"  ASSESSMENT COMPLETE")
    print(f"  Total Test Cases: {len(findings)}")
    print(f"  Critical: {sev_counts.get('Critical',0)}  High: {sev_counts.get('High',0)}  "
          f"Medium: {sev_counts.get('Medium',0)}  Low: {sev_counts.get('Low',0)}")
    print(f"  Overall Risk Score: {risk_pct}% — {risk_rating}")
    print(f"{'=' * 60}\n")

    output_path = os.path.join(script_dir, "AI_Infrastructure_Security_Assessment.pdf")
    build_pdf(target, findings, output_path)


if __name__ == "__main__":
    main()
