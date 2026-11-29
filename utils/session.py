"""Investigation session tracking and multi-format dossier export."""
from __future__ import annotations

import html
import json
import os
import re
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _safe_slug(text: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", text.strip())
    return cleaned.strip("._-")[:48] or "session"


@dataclass
class Finding:
    timestamp: str
    module: str
    command: str
    target: str
    summary: str
    data: Any


@dataclass
class SessionManager:
    session_id: str = field(default_factory=lambda: uuid.uuid4().hex[:8])
    started_at: str = field(default_factory=_utc_now)
    active_target: str | None = None
    findings: list[Finding] = field(default_factory=list)

    def set_target(self, target: str | None) -> None:
        self.active_target = target.strip() if target else None

    def record(
        self,
        module: str,
        command: str,
        target: str,
        data: Any,
        summary: str = "",
    ) -> Finding:
        finding = Finding(
            timestamp=_utc_now(),
            module=module,
            command=command,
            target=target,
            summary=summary,
            data=data,
        )
        self.findings.append(finding)
        if not self.active_target and target:
            self.active_target = target
        return finding

    def clear(self) -> None:
        self.findings.clear()
        self.active_target = None
        self.session_id = uuid.uuid4().hex[:8]
        self.started_at = _utc_now()

    def stats(self) -> dict[str, Any]:
        by_module: dict[str, int] = {}
        targets: list[str] = []
        for f in self.findings:
            by_module[f.module] = by_module.get(f.module, 0) + 1
            if f.target and f.target not in targets:
                targets.append(f.target)
        return {
            "session_id": self.session_id,
            "started_at": self.started_at,
            "active_target": self.active_target,
            "finding_count": len(self.findings),
            "targets": targets,
            "by_module": by_module,
        }

    def default_report_path(self, ext: str, directory: str | Path = "reports") -> Path:
        base_dir = Path(directory)
        base_dir.mkdir(parents=True, exist_ok=True)
        slug = _safe_slug(self.active_target or "dossier")
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        return base_dir / f"c0rps3_{slug}_{stamp}.{ext.lstrip('.')}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": "C0rps3 — The Intelligence Tool",
            "session_id": self.session_id,
            "started_at": self.started_at,
            "exported_at": _utc_now(),
            "active_target": self.active_target,
            "total_findings": len(self.findings),
            "findings": [asdict(f) for f in self.findings],
        }

    def export_json(self, path: str | Path | None = None) -> Path:
        out = Path(path) if path else self.default_report_path("json")
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(self.to_dict(), indent=2, default=str), encoding="utf-8")
        return out

    def export_markdown(self, path: str | Path | None = None) -> Path:
        out = Path(path) if path else self.default_report_path("md")
        out.parent.mkdir(parents=True, exist_ok=True)
        lines = [
            f"# C0rps3 Intelligence Dossier ({self.session_id})",
            "",
            f"- **Active Target:** `{self.active_target or 'N/A'}`",
            f"- **Started (UTC):** `{self.started_at}`",
            f"- **Exported (UTC):** `{_utc_now()}`",
            f"- **Total Findings:** `{len(self.findings)}`",
            "",
        ]
        if not self.findings:
            lines.append("_No findings recorded in this session yet._")
        else:
            for idx, f in enumerate(self.findings, 1):
                lines.extend([
                    f"## {idx}. [{f.module}] `{f.command}` — `{f.target}`",
                    f"- **Timestamp:** `{f.timestamp}`",
                ])
                if f.summary:
                    lines.append(f"- **Summary:** {f.summary}")
                lines.extend([
                    "",
                    "```json",
                    json.dumps(f.data, indent=2, default=str),
                    "```",
                    "",
                ])
        out.write_text("\n".join(lines), encoding="utf-8")
        return out

    def export_html(self, path: str | Path | None = None) -> Path:
        out = Path(path) if path else self.default_report_path("html")
        out.parent.mkdir(parents=True, exist_ok=True)

        cards = []
        for idx, f in enumerate(self.findings, 1):
            pretty_json = html.escape(json.dumps(f.data, indent=2, default=str))
            summary_html = (
                f"<p class='summary'>{html.escape(f.summary)}</p>" if f.summary else ""
            )
            cards.append(
                f"""
                <section class="card">
                  <div class="card-head">
                    <span class="badge">{html.escape(f.module)}</span>
                    <strong>{idx}. {html.escape(f.command)}</strong>
                    <code>{html.escape(f.target)}</code>
                    <span class="ts">{html.escape(f.timestamp)}</span>
                  </div>
                  {summary_html}
                  <details open>
                    <summary>Structured Data</summary>
                    <pre>{pretty_json}</pre>
                  </details>
                </section>
                """
            )

        body_cards = "\n".join(cards) if cards else "<p class='muted'>No findings recorded.</p>"
        html_doc = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>C0rps3 Dossier — {html.escape(self.active_target or self.session_id)}</title>
<style>
  :root {{
    --bg: #0b0e14; --card: #131822; --border: #263042;
    --text: #e6edf3; --muted: #8b949e; --red: #ff4d5a; --cyan: #39d0d8;
  }}
  body {{
    margin: 0; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    background: var(--bg); color: var(--text); padding: 2rem; line-height: 1.5;
  }}
  header {{
    border-bottom: 1px solid var(--border); padding-bottom: 1rem; margin-bottom: 1.5rem;
  }}
  h1 {{ margin: 0 0 .5rem 0; color: var(--red); letter-spacing: 1px; }}
  .meta {{ color: var(--muted); font-size: .9rem; display: flex; gap: 1.5rem; flex-wrap: wrap; }}
  .card {{
    background: var(--card); border: 1px solid var(--border); border-radius: 8px;
    padding: 1rem 1.25rem; margin-bottom: 1rem;
  }}
  .card-head {{ display: flex; align-items: center; gap: .75rem; flex-wrap: wrap; }}
  .badge {{
    background: rgba(255,77,90,.15); color: var(--red); border: 1px solid var(--red);
    padding: .1rem .5rem; border-radius: 4px; font-size: .8rem; text-transform: uppercase;
  }}
  code {{ color: var(--cyan); }}
  .ts {{ margin-left: auto; color: var(--muted); font-size: .8rem; }}
  .summary {{ color: #c9d1d9; margin: .6rem 0; }}
  pre {{
    background: #090c10; border: 1px solid var(--border); border-radius: 6px;
    padding: .85rem; overflow-x: auto; font-size: .82rem; color: #a5d6ff;
  }}
  summary {{ cursor: pointer; color: var(--cyan); font-size: .85rem; }}
</style>
</head>
<body>
  <header>
    <h1>C0rps3 // Intelligence Dossier</h1>
    <div class="meta">
      <span>Session: <code>{html.escape(self.session_id)}</code></span>
      <span>Active Target: <code>{html.escape(self.active_target or "N/A")}</code></span>
      <span>Started: <code>{html.escape(self.started_at)}</code></span>
      <span>Findings: <code>{len(self.findings)}</code></span>
    </div>
  </header>
  {body_cards}
</body>
</html>
"""
        out.write_text(html_doc, encoding="utf-8")
        return out


# Global session singleton used across REPL commands.
session = SessionManager()
