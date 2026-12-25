"""Stage F: Render structured JSON & professional bilingual HTML analysis reports."""

from __future__ import annotations

import html
import json
from pathlib import Path

from analyzer.models import AnalysisReport
from analyzer.redactor import redact_object, redact_text


def write_json_report(report: AnalysisReport, output_path: Path) -> None:
    sanitized = redact_object(report.to_dict())
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(sanitized, ensure_ascii=False, indent=2), encoding="utf-8")


def render_html_report(report: AnalysisReport) -> str:
    esc = html.escape
    apk = report.apk

    engine_rows = "\n".join(
        f"<tr><td>{esc(r.engine)}</td><td>{esc(redact_text(r.version or '—'))}</td>"
        f"<td class='st-{esc(r.status.value.lower())}'>{esc(r.status.value)}</td>"
        f"<td>{r.elapsed_ms} ms</td><td>{esc(redact_text(r.fallback_used or '—'))}</td>"
        f"<td>{esc(redact_text(r.reason or '—'))}</td></tr>"
        for r in report.engine_runs
    )

    content_rows = "\n".join(
        f"<tr><td>{esc(dom)}</td><td>{esc(info['status'])}</td>"
        f"<td>{info['confirmed_count']}</td><td>{info['inferred_count']}</td>"
        f"<td>{esc(redact_text(', '.join(info['sample_symbols']) or '—'))}</td></tr>"
        for dom, info in report.content_summary.items()
    )

    incomplete_html = "".join(f"<li>{esc(redact_text(item))}</li>" for item in report.incomplete_items) or "<li>—</li>"
    findings_rows = "\n".join(
        f"<tr><td>{esc(f.domain.value)}</td><td>{esc(f.confidence.value)}</td>"
        f"<td>{esc(f.engine)}</td><td>{esc(redact_text(f.title))}</td>"
        f"<td>{esc(redact_text(f.evidence[0].file_path if f.evidence else '—'))}</td></tr>"
        for f in report.findings[:200]
    )

    return f"""<!doctype html>
<html lang="ar" dir="rtl">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>HAMA CS3 Smart Generator — تقرير تحليل APK</title>
  <style>
    body {{ background:#09090b; color:#f4f4f5; font-family:system-ui,-apple-system,sans-serif; margin:0; padding:24px; }}
    .wrap {{ max-width:1100px; margin:auto; }}
    .card {{ background:rgba(24,24,27,0.88); border:1px solid rgba(212,175,55,0.28); border-radius:14px; padding:18px; margin-bottom:16px; }}
    h1,h2 {{ color:#f5d061; margin-top:0; }}
    table {{ width:100%; border-collapse:collapse; font-size:14px; }}
    th,td {{ border-bottom:1px solid rgba(255,255,255,0.08); padding:8px 10px; text-align:right; vertical-align:top; }}
    th {{ color:#d4af37; }}
    .st-pass {{ color:#22c55e; font-weight:600; }}
    .st-fail {{ color:#ef4444; font-weight:600; }}
    .st-unavailable,.st-skipped {{ color:#f59e0b; font-weight:600; }}
    .kpi {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:12px; }}
    .kpi div {{ background:#111114; border:1px solid rgba(212,175,55,0.18); border-radius:10px; padding:12px; }}
    .muted {{ color:#a1a1aa; font-size:13px; }}
  </style>
</head>
<body>
  <div class="wrap">
    <div class="card">
      <h1>HAMA CS3 Smart Generator — تقرير المرحلة C</h1>
      <p class="muted">Job: {esc(report.job_id)} | Time: {esc(report.created_at_utc)} | Mode: {esc(report.mode)}</p>
      <div class="kpi">
        <div><div class="muted">الحزمة</div><strong>{esc(apk.package_name or 'غير متاح')}</strong></div>
        <div><div class="muted">الحجم</div><strong>{apk.size_bytes} bytes</strong></div>
        <div><div class="muted">ملفات DEX</div><strong>{apk.dex_count}</strong></div>
        <div><div class="muted">تغطية التحليل</div><strong>{report.coverage.coverage_pct}%</strong></div>
      </div>
      <p class="muted">صيغة التغطية: {esc(report.coverage.formula)}</p>
    </div>
    <div class="card">
      <h2>حالة المحركات الخمسة</h2>
      <table>
        <thead><tr><th>المحرك</th><th>الإصدار</th><th>الحالة</th><th>الوقت</th><th>البديل</th><th>ملاحظة</th></tr></thead>
        <tbody>{engine_rows}</tbody>
      </table>
    </div>
    <div class="card">
      <h2>ملخص المحتوى (بدون نتائج مفترضة)</h2>
      <table>
        <thead><tr><th>القسم</th><th>الحالة</th><th>مؤكد</th><th>مستنتج</th><th>أدلة مرجعية</th></tr></thead>
        <tbody>{content_rows}</tbody>
      </table>
    </div>
    <div class="card">
      <h2>تحليل المشغّل (Playback)</h2>
      <p>المشغّلات المكتشفة: {esc(redact_text(', '.join(report.playback_summary.get('players_detected', [])) or 'لم يُكتشف'))}</p>
      <p>الصيغ المشار إليها: {esc(redact_text(', '.join(report.playback_summary.get('formats_referenced', [])) or 'لم تُكتشف'))}</p>
      <p class="muted">{esc(redact_text(report.playback_summary.get('stream_validity_note', '')))}</p>
    </div>
    <div class="card">
      <h2>الأدلة والاكتشافات (أول 200 عنصر)</h2>
      <table>
        <thead><tr><th>المجال</th><th>الثقة</th><th>المحرك</th><th>العنوان</th><th>المرجع</th></tr></thead>
        <tbody>{findings_rows or '<tr><td colspan="5">لا توجد اكتشافات بعد.</td></tr>'}</tbody>
      </table>
    </div>
    <div class="card">
      <h2>العناصر غير المكتملة</h2>
      <ul>{incomplete_html}</ul>
      <p class="muted">{esc(report.deletion_note)}</p>
    </div>
  </div>
</body>
</html>
"""


def write_html_report(report: AnalysisReport, output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(render_html_report(report), encoding="utf-8")
