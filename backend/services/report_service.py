from __future__ import annotations

from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from utils import REPORT_DIR


def build_pdf_report(scan_id: int, payload: dict) -> Path:
    path = REPORT_DIR / f"sentinelai-scan-{scan_id}.pdf"
    doc = SimpleDocTemplate(str(path), pagesize=letter, title="SentinelAI Security Report")
    styles = getSampleStyleSheet()
    story = [
        Paragraph("SentinelAI Autonomous Security Report", styles["Title"]),
        Paragraph(payload.get("summary", "Security scan results"), styles["BodyText"]),
        Spacer(1, 14),
        Paragraph(f"Security Score: {payload.get('security_score', 0)}/100", styles["Heading2"]),
        Spacer(1, 10),
    ]
    ai_review = payload.get("ai_review", {})
    security_review = ai_review.get("security_review", {})
    repository = ai_review.get("repository", {})
    if ai_review:
        story.extend(
            [
                Paragraph("Executive Summary", styles["Heading2"]),
                Paragraph(security_review.get("executive_summary", payload.get("summary", "")), styles["BodyText"]),
                Paragraph(f"Business Impact: {security_review.get('business_impact', '')}", styles["BodyText"]),
                Paragraph(f"Developer Impact: {security_review.get('developer_impact', '')}", styles["BodyText"]),
                Paragraph(f"Estimated Remediation Time: {security_review.get('estimated_remediation_time', '')}", styles["BodyText"]),
                Spacer(1, 10),
                Paragraph("Repository Intelligence", styles["Heading2"]),
                Paragraph(repository.get("architecture_overview", ""), styles["BodyText"]),
                Paragraph(f"Framework: {repository.get('framework', 'Unknown')} | Complexity: {repository.get('project_complexity', 'Unknown')}", styles["BodyText"]),
                Spacer(1, 10),
            ]
        )
    rows = [["Severity", "Finding", "File", "OWASP"]]
    for finding in payload.get("findings", []):
        rows.append([
            finding.get("severity", ""),
            finding.get("title", ""),
            f"{finding.get('file_path')}:{finding.get('line')}",
            finding.get("owasp", ""),
        ])
    table = Table(rows, repeatRows=1, colWidths=[70, 190, 130, 130])
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#101827")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#94a3b8")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ]
        )
    )
    story.append(table)
    story.append(Spacer(1, 16))
    if ai_review:
        story.append(Paragraph("Multi-Agent Review", styles["Heading2"]))
        for agent in ai_review.get("agents", []):
            story.append(Paragraph(f"<b>{agent.get('name')}</b>: {agent.get('conclusion')}", styles["BodyText"]))
        story.append(Spacer(1, 10))
        story.append(Paragraph("Attack Path Intelligence", styles["Heading2"]))
        for path_item in ai_review.get("attack_paths", []):
            steps = " -> ".join(path_item.get("steps", []))
            story.append(Paragraph(f"<b>{path_item.get('name')}</b>: {steps}", styles["BodyText"]))
            story.append(Paragraph(f"Likelihood: {path_item.get('exploit_likelihood')} | Impact: {path_item.get('business_impact')}", styles["BodyText"]))
        story.append(Spacer(1, 10))
        story.append(Paragraph("Risk Prioritization", styles["Heading2"]))
        for bucket, items in ai_review.get("prioritization", {}).items():
            story.append(Paragraph(bucket.replace("_", " ").title(), styles["Heading3"]))
            for item in items[:6]:
                story.append(Paragraph(f"{item.get('title')} - {item.get('reason')}", styles["BodyText"]))
        story.append(Spacer(1, 10))
        story.append(Paragraph("Threat Model", styles["Heading2"]))
        threat_model = ai_review.get("threat_model", {})
        for key in ["assets", "trust_boundaries", "threat_actors", "entry_points", "abuse_cases"]:
            values = threat_model.get(key, [])
            story.append(Paragraph(f"<b>{key.replace('_', ' ').title()}</b>: {', '.join(values)}", styles["BodyText"]))
        story.append(Spacer(1, 10))
        story.append(Paragraph("Security Roadmap", styles["Heading2"]))
        for phase in ai_review.get("roadmap", []):
            story.append(Paragraph(f"<b>{phase.get('phase')}</b> - {phase.get('focus')}: {phase.get('goal')}", styles["BodyText"]))
        story.append(Spacer(1, 10))
        executive_brief = ai_review.get("executive_brief", {})
        if executive_brief:
            story.append(Paragraph("Executive Security Brief", styles["Heading2"]))
            story.append(Paragraph(executive_brief.get("manager_summary", ""), styles["BodyText"]))
            story.append(Paragraph(f"Most Likely Attack Path: {executive_brief.get('most_likely_attack_path', '')}", styles["BodyText"]))
            story.append(Paragraph(f"Risk Reduction After Fixes: {executive_brief.get('estimated_risk_reduction_after_fixes', '')}", styles["BodyText"]))
            story.append(Paragraph(f"7-Day Action Plan: {', '.join(executive_brief.get('seven_day_action_plan', []))}", styles["BodyText"]))
            story.append(Spacer(1, 10))
        evolution = ai_review.get("security_evolution", {})
        if evolution:
            story.append(Paragraph("Security Evolution", styles["Heading2"]))
            for step in evolution.get("steps", []):
                story.append(Paragraph(f"{step.get('label')}: {step.get('score')}/100 ({step.get('expected_improvement')} point improvement, {step.get('difficulty')})", styles["BodyText"]))
            story.append(Spacer(1, 10))
        fixes = ai_review.get("explainable_fixes", [])
        if fixes:
            story.append(Paragraph("Explainable AI Fixes", styles["Heading2"]))
            for fix in fixes[:6]:
                story.append(Paragraph(f"<b>{fix.get('title')}</b>: {fix.get('why_this_fix')}", styles["BodyText"]))
                story.append(Paragraph(f"Evidence: {', '.join(fix.get('files_involved', []))} | Confidence: {fix.get('confidence_score')}% | Risk Reduction: {fix.get('risk_reduction')}", styles["BodyText"]))
            story.append(Spacer(1, 10))
    story.append(Paragraph("Recommendations", styles["Heading2"]))
    for finding in payload.get("findings", []):
        story.append(Paragraph(f"<b>{finding.get('title')}</b>: {finding.get('recommendation')}", styles["BodyText"]))
        story.append(Paragraph(f"Impact: {finding.get('impact', '')}", styles["BodyText"]))
        story.append(Spacer(1, 8))
    doc.build(story)
    return path
