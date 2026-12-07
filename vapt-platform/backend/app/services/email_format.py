"""Human-readable e-mail rendering.

Scanner output (ZAP, OpenVAS, ...) often carries raw HTML, entities and long single-line
blobs. Everything that goes into an e-mail passes through `readable()` first, and every
e-mail is described once as an `EmailDoc` and rendered twice: a plain-text part and an
HTML part with inline styles (what mail clients such as Gmail and Outlook support).
"""
from __future__ import annotations

import html
import re
from dataclasses import dataclass, field

_SCRIPT_STYLE = re.compile(r"(?is)<\s*(script|style)\b.*?<\s*/\s*\1\s*>")
_COMMENT = re.compile(r"(?s)<!--.*?-->")
_BLOCK_TAG = re.compile(r"(?i)<\s*/?\s*(br|p|div|li|ul|ol|tr|table|h[1-6]|pre|noscript|section|article|header|footer)\b[^>]*>")
_PARA_END = re.compile(r"(?i)<\s*/\s*p\s*>")
_ANY_TAG = re.compile(r"<\s*/?\s*[a-zA-Z!][^<>]{0,2000}>")
_SPACES = re.compile(r"[ \t\r\f\v ]+")

SEVERITY_COLORS = {
    "critical": "#b42318",
    "high": "#c4320a",
    "medium": "#b54708",
    "low": "#175cd3",
    "info": "#475467",
}


def readable(text: object, limit: int | None = None, max_lines: int | None = None) -> str:
    """Turn scanner text (possibly HTML with entities) into clean, readable plain text."""
    if text is None:
        return ""
    s = str(text)
    s = _SCRIPT_STYLE.sub(" ", s)
    s = _COMMENT.sub(" ", s)
    # Paragraph ends become a blank line; any run of other block tags (and the source
    # indentation between them) becomes a single line break.
    s = _PARA_END.sub("\x01", s)
    s = _BLOCK_TAG.sub("\x00", s)
    s = re.sub(r"\s*\x01[\x00\x01\s]*", "\n\n", s)
    s = re.sub(r"\s*\x00[\x00\s]*", "\n", s)
    s = _ANY_TAG.sub(" ", s)
    s = html.unescape(s)
    lines: list[str] = []
    for raw in s.split("\n"):
        line = _SPACES.sub(" ", raw).strip()
        if line or (lines and lines[-1]):
            lines.append(line)
    while lines and not lines[-1]:
        lines.pop()
    if max_lines is not None and len(lines) > max_lines:
        lines = lines[:max_lines] + ["..."]
    out = "\n".join(lines).strip()
    if limit is not None and len(out) > limit:
        out = out[: limit - 3].rstrip() + "..."
    return out


def split_finding_text(details: str | None, description: str | None = None) -> tuple[str, str, list[str]]:
    """Split a finding's combined text into (description, evidence, extra notes).

    Findings store text like "<description> | Evidence: <matched content> | Found on <url>".
    """
    description = readable(description)
    evidence = ""
    notes: list[str] = []
    parts = [p.strip() for p in str(details or "").split(" | ") if p.strip()]
    for part in parts:
        clean = readable(part)
        if not clean:
            continue
        if part.lower().startswith("evidence:"):
            evidence = readable(part.split(":", 1)[1])
        elif description and (clean == description or description.startswith(clean[:80]) or clean.startswith(description[:80])):
            continue
        elif not description:
            description = clean
        else:
            notes.append(clean)
    return description, evidence, notes


@dataclass
class Section:
    heading: str
    text: str = ""
    items: list[str] = field(default_factory=list)
    numbered: bool = False
    mono: bool = False  # evidence/code excerpt


@dataclass
class EmailDoc:
    title: str
    greeting: str = ""
    intro: str = ""
    badge: tuple[str, str] | None = None  # (label, severity key for colour)
    fields: list[tuple[str, str]] = field(default_factory=list)
    sections: list[Section] = field(default_factory=list)
    action: tuple[str, str] | None = None  # (button label, url)
    footer: str = ""


def render_text(doc: EmailDoc) -> str:
    lines: list[str] = [doc.title, "=" * min(len(doc.title), 70), ""]
    if doc.greeting:
        lines += [doc.greeting, ""]
    if doc.intro:
        lines += [doc.intro, ""]
    if doc.fields:
        width = max(len(label) for label, _ in doc.fields) + 2
        for label, value in doc.fields:
            value_lines = str(value).split("\n")
            lines.append(f"{(label + ':').ljust(width)}{value_lines[0]}")
            lines += [" " * width + extra for extra in value_lines[1:]]
        lines.append("")
    for section in doc.sections:
        lines.append(section.heading.upper())
        if section.text:
            lines += [("    " + l) if section.mono else l for l in section.text.split("\n")]
        for i, item in enumerate(section.items, 1):
            lines.append(f"{i}. {item}" if section.numbered else f"- {item}")
        lines.append("")
    if doc.action:
        lines += [f"{doc.action[0]}: {doc.action[1]}", ""]
    if doc.footer:
        lines.append(doc.footer)
    return "\n".join(lines).rstrip() + "\n"


def _e(value: object) -> str:
    return html.escape(str(value), quote=True)


def _multiline(value: str) -> str:
    return "<br>".join(_e(line) for line in str(value).split("\n"))


def render_html(doc: EmailDoc, platform_name: str) -> str:
    font = "-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif"
    parts: list[str] = [
        "<!DOCTYPE html><html><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"></head>",
        f"<body style=\"margin:0;padding:0;background:#f2f4f7;font-family:{font};color:#101828;\">",
        "<table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" style=\"background:#f2f4f7;\"><tr><td align=\"center\" style=\"padding:24px 12px;\">",
        "<table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" style=\"max-width:640px;background:#ffffff;border:1px solid #eaecf0;border-radius:10px;\">",
        f"<tr><td style=\"padding:16px 24px;background:#101828;border-radius:10px 10px 0 0;color:#ffffff;font-size:14px;font-weight:600;letter-spacing:.3px;\">{_e(platform_name)}</td></tr>",
        "<tr><td style=\"padding:24px;\">",
    ]
    if doc.badge:
        color = SEVERITY_COLORS.get(doc.badge[1], SEVERITY_COLORS["info"])
        parts.append(
            f"<div style=\"display:inline-block;padding:3px 10px;border-radius:999px;background:{color};color:#ffffff;"
            f"font-size:12px;font-weight:700;margin-bottom:12px;\">{_e(doc.badge[0])}</div>"
        )
    parts.append(f"<h1 style=\"margin:0 0 12px;font-size:20px;line-height:1.35;color:#101828;\">{_e(doc.title)}</h1>")
    if doc.greeting:
        parts.append(f"<p style=\"margin:0 0 8px;font-size:15px;\">{_e(doc.greeting)}</p>")
    if doc.intro:
        parts.append(f"<p style=\"margin:0 0 16px;font-size:15px;line-height:1.5;\">{_multiline(doc.intro)}</p>")
    if doc.fields:
        parts.append("<table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" style=\"border-collapse:collapse;margin:0 0 20px;font-size:14px;\">")
        for label, value in doc.fields:
            parts.append(
                "<tr>"
                f"<td style=\"padding:7px 12px 7px 0;color:#667085;white-space:nowrap;vertical-align:top;border-bottom:1px solid #f2f4f7;width:110px;\">{_e(label)}</td>"
                f"<td style=\"padding:7px 0;vertical-align:top;border-bottom:1px solid #f2f4f7;word-break:break-word;\">{_multiline(value)}</td>"
                "</tr>"
            )
        parts.append("</table>")
    for section in doc.sections:
        parts.append(
            f"<h2 style=\"margin:20px 0 8px;font-size:13px;letter-spacing:.6px;text-transform:uppercase;color:#475467;\">{_e(section.heading)}</h2>"
        )
        if section.text:
            if section.mono:
                parts.append(
                    "<div style=\"background:#f9fafb;border:1px solid #eaecf0;border-radius:6px;padding:10px 12px;"
                    "font-family:Consolas,Menlo,monospace;font-size:12.5px;line-height:1.5;color:#344054;word-break:break-word;\">"
                    f"{_multiline(section.text)}</div>"
                )
            else:
                parts.append(f"<p style=\"margin:0 0 8px;font-size:14px;line-height:1.6;\">{_multiline(section.text)}</p>")
        if section.items:
            tag = "ol" if section.numbered else "ul"
            parts.append(f"<{tag} style=\"margin:0 0 8px;padding-left:20px;font-size:14px;line-height:1.6;\">")
            parts += [f"<li style=\"margin:0 0 4px;word-break:break-word;\">{_e(item)}</li>" for item in section.items]
            parts.append(f"</{tag}>")
    if doc.action:
        label, url = doc.action
        parts.append(
            f"<p style=\"margin:24px 0 4px;\"><a href=\"{_e(url)}\" style=\"display:inline-block;background:#1d4ed8;color:#ffffff;"
            f"text-decoration:none;padding:10px 18px;border-radius:6px;font-size:14px;font-weight:600;\">{_e(label)}</a></p>"
        )
    parts.append("</td></tr>")
    if doc.footer:
        parts.append(
            f"<tr><td style=\"padding:14px 24px;border-top:1px solid #eaecf0;color:#667085;font-size:12px;line-height:1.5;\">{_multiline(doc.footer)}</td></tr>"
        )
    parts.append("</table></td></tr></table></body></html>")
    return "".join(parts)
