"""Bilingual Markdown report renderer."""
def markdown_report(data,language="fa"):
 fa=language!="en"
 labels=({"title":"گزارش بررسی امنیتی","severity":"شدت","confidence":"اطمینان","evidence":"شواهد","impact":"خطر احتمالی","path":"مسیر سوءاستفاده (مفهومی)","fix":"راهکار اصلاح","validation":"اعتبارسنجی","limits":"محدودیت‌ها"} if fa else
 {"title":"Security Review Report","severity":"Severity","confidence":"Confidence","evidence":"Evidence","impact":"Potential impact","path":"Conceptual abuse path","fix":"Remediation","validation":"Validation","limits":"Limitations"})
 lines=["# "+labels["title"],"", "- Target: "+str(data.get("target")), "- Scanned: "+str(data.get("scanned_at")), "- Findings: "+str(data.get("summary",{}).get("total",0)),""]
 for i,f in enumerate(data.get("findings",[]),1):
  lines += [f"## {i}. {f['title']}",f"- {labels['severity']}: {f['severity']}",f"- {labels['confidence']}: {f['confidence']}",f"- {labels['evidence']}: {f['evidence']}",f"- {labels['impact']}: {f['impact']}",f"- {labels['path']}: {f['attack_path']}",f"- {labels['fix']}: {f['remediation']}",f"- {labels['validation']}: {f['validation']}",""]
 lines += ["## "+labels["limits"]]+["- "+x for x in data.get("limitations",[])]
 lines += ["","این گزارش بر پایه مشاهدات عمومی است و بهره‌برداری‌پذیری را اثبات نمی‌کند." if fa else "This report contains passive observations only; it does not prove exploitability."]
 return "\n".join(lines)
