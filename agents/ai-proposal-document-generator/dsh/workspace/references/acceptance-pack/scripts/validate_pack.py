#!/usr/bin/env python3
from pathlib import Path
import csv, hashlib, json, re, sys

ROOT = Path(__file__).resolve().parents[2]
required = [
    "acceptance-pack/README.md",
    "acceptance-pack/00-验收范围与原则.md",
    "acceptance-pack/01-产品功能与界面验收规范.md",
    "acceptance-pack/02-可验证需求规格模板.md",
    "acceptance-pack/03-验收指标与质量门禁.md",
    "acceptance-pack/04-端到端验收场景.md",
    "acceptance-pack/05-验收Demo运行手册.md",
    "acceptance-pack/06-黄金资产与数据集规范.md",
    "acceptance-pack/07-验收证据包规范.md",
    "acceptance-pack/08-发布门禁与缺陷分级.md",
    "acceptance-pack/09-外部标准映射.md",
    "acceptance-pack/10-验收记录与结论模板.md",
    "demo-pack/02-gold/requirements.jsonl",
    "demo-pack/02-gold/evidence-links.csv",
    "demo-pack/02-gold/expected-findings.yml",
    "demo-pack/02-gold/expected-impact.json",
    "ui-baseline/方案文档生成工具-静态验收原型.html",
    "ui-baseline/HTML-验收基线.md",
    "ui-baseline/HTML-验收测试清单.md",
    "ui-baseline/HTML-页面与验收映射.md",
    "ui-baseline/验收检查.js",
    "acceptance-pack/references/open-source-reuse-principles.md",
    "acceptance-pack/PACKAGE-MANIFEST.yml",
    "acceptance-pack/SHA256SUMS.txt",
]
for rel in required:
    p = ROOT / rel
    if not p.exists() or p.stat().st_size == 0:
        print("[FAIL] missing or empty:", rel)
        sys.exit(1)

for line in (ROOT / "acceptance-pack/SHA256SUMS.txt").read_text(encoding="utf-8").splitlines():
    if not line.strip():
        continue
    expected, rel = line.split("  ", 1)
    path = ROOT / rel
    if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != expected:
        print("[FAIL] checksum mismatch:", rel)
        sys.exit(1)

reqs = []
with (ROOT / "demo-pack/02-gold/requirements.jsonl").open(encoding="utf-8") as f:
    for line_no, line in enumerate(f, 1):
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            print("[FAIL] invalid JSONL line", line_no, exc)
            sys.exit(1)
        for key in ("id", "type", "text", "source", "expected_status"):
            if not obj.get(key):
                print("[FAIL] missing field", key, "on line", line_no)
                sys.exit(1)
        reqs.append(obj)

with (ROOT / "demo-pack/02-gold/evidence-links.csv").open(encoding="utf-8", newline="") as f:
    evidence = list(csv.DictReader(f))
    if not evidence:
        print("[FAIL] evidence-links.csv is empty")
        sys.exit(1)

requirement_ids = {row["id"] for row in reqs}
if len(requirement_ids) != len(reqs) or requirement_ids != {f"REQ-{index:03d}" for index in range(1, 11)}:
    print("[FAIL] golden requirements must be the ten canonical RFP requirements REQ-001..REQ-010")
    sys.exit(1)
rfp = (ROOT / "demo-pack/01-input/rfp/rfp-main.md").read_text(encoding="utf-8")
rfp_ids = {f"REQ-{index:03d}" for index, _ in enumerate(re.findall(r"^\d+\.\s+.+$", rfp, re.MULTILINE), 1)}
if rfp_ids != requirement_ids:
    print("[FAIL] RFP technical requirements and golden requirements are not a one-to-one set")
    sys.exit(1)
impact = json.loads((ROOT / "demo-pack/02-gold/expected-impact.json").read_text(encoding="utf-8"))
unknown_impact = sorted(set(impact.get("affected_requirements", [])) - requirement_ids)
if unknown_impact:
    print("[FAIL] expected-impact references unknown requirements:", ", ".join(unknown_impact))
    sys.exit(1)
evidence_ids = {match for row in evidence for match in re.findall(r"E-\d{3}", row.get("allowed_evidence", ""))}
if len(evidence_ids) != len(evidence):
    print("[FAIL] evidence links must expose one unique registered E-* id per row")
    sys.exit(1)
expected_findings = (ROOT / "demo-pack/02-gold/expected-findings.yml").read_text(encoding="utf-8")
finding_ids = re.findall(r"^\s+- id:\s*(FIND-\d{3})\s*$", expected_findings, re.MULTILINE)
if finding_ids != [f"FIND-{index:03d}" for index in range(1, 6)]:
    print("[FAIL] expected findings must contain FIND-001..FIND-005 in order")
    sys.exit(1)

print("[OK] package structure valid")
print("[OK] golden requirements:", len(reqs))
print("[OK] evidence links:", len(evidence))

html = (ROOT / "ui-baseline/方案文档生成工具-静态验收原型.html").read_text(encoding="utf-8")
html_markers = [
    'id="ui-acceptance-contract"',
    'data-testid="document-indexes"',
    'data-testid="document-table"',
    'function renderMermaidBlocks',
    'className="mermaid-shell no-border"',
    '下载 Markdown',
    '下载 DOCX',
    'bodyFontSize=15',
    'hostWidth',
]
for marker in html_markers:
    if marker not in html:
        print("[FAIL] HTML marker missing:", marker)
        sys.exit(1)
if "release-manifest-demo" in html or "导出提交包" in html:
    print("[FAIL] stale export entry remains in HTML")
    sys.exit(1)
image_files = [p for p in ROOT.rglob("*") if p.is_file() and p.suffix.lower() in {".png", ".jpg", ".jpeg", ".webp", ".gif"}]
if image_files:
    print("[FAIL] image files are not allowed in the HTML acceptance pack:", image_files)
    sys.exit(1)
principles = (ROOT / "acceptance-pack/references/open-source-reuse-principles.md").read_text(encoding="utf-8")
if "成熟开源成果" not in principles or "许可证" not in principles:
    print("[FAIL] open-source reuse principle is incomplete")
    sys.exit(1)
print("[OK] HTML baseline markers, open-source reuse principle and no-image package rule")
