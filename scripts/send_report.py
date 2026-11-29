#!/usr/bin/env python3
"""Send the change report by e-mail over SMTP.

The body is taken from the files written by scripts/change_email.py
(<base>.html and <base>.txt). If those are missing, the Markdown summary from
update_detections.py is sent as plain text instead, so a report always goes out.

SMTP settings come from environment variables (GitHub secrets in the workflow):
    SMTP_HOST, SMTP_PORT (default 587), SMTP_USERNAME, SMTP_PASSWORD,
    MAIL_FROM (default SMTP_USERNAME), MAIL_TO (comma separated)

Port 465 uses implicit TLS, any other port uses STARTTLS.

Example:
    python scripts/send_report.py --report utskick/2026-11-30 \
        --attach "MITRE ATT&CK Detection Rules - Command and Control.csv"
"""

from __future__ import annotations

import argparse
import mimetypes
import os
import smtplib
import ssl
import sys
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from pathlib import Path


def env(name: str, default: str | None = None) -> str:
    value = os.environ.get(name, "").strip() or default
    if not value:
        sys.exit(f"Missing required setting {name} (add it as a repository secret).")
    return value


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--report", type=Path, help="base path of change_email.py output (no extension)")
    ap.add_argument("--fallback", type=Path, help="plain-text/Markdown file used if --report files are missing")
    ap.add_argument("--subject", help="subject (default: first line of the text body)")
    ap.add_argument("--attach", type=Path, action="append", default=[], help="file to attach (repeatable)")
    ap.add_argument("--dry-run", action="store_true", help="build the message and print it, do not send")
    args = ap.parse_args()

    html = text = None
    if args.report:
        h, t = args.report.with_suffix(".html"), args.report.with_suffix(".txt")
        if h.exists() and t.exists():
            html, text = h.read_text(encoding="utf-8"), t.read_text(encoding="utf-8")
    if text is None:
        if not args.fallback or not args.fallback.exists():
            sys.exit("No report to send: neither --report files nor --fallback exist.")
        text = args.fallback.read_text(encoding="utf-8")

    first = next((line.strip("#= ").strip() for line in text.splitlines() if line.strip("#= ").strip()), "")
    subject = args.subject or first or "Detektionsregler: uppdatering"

    to = [a.strip() for a in env("MAIL_TO").split(",") if a.strip()]
    sender = os.environ.get("MAIL_FROM", "").strip() or env("SMTP_USERNAME")

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = sender
    msg["To"] = ", ".join(to)
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid()
    msg.set_content(text)
    if html:
        msg.add_alternative(html, subtype="html")
    for path in args.attach:
        ctype, _ = mimetypes.guess_type(path.name)
        maintype, subtype = (ctype or "application/octet-stream").split("/", 1)
        msg.add_attachment(path.read_bytes(), maintype=maintype, subtype=subtype, filename=path.name)

    if args.dry_run:
        print(f"Subject: {msg['Subject']}\nFrom: {msg['From']}\nTo: {msg['To']}")
        for part in msg.walk():
            if not part.is_multipart():
                print(f"  part: {part.get_content_type()} {part.get_filename() or ''}".rstrip())
        return 0

    host, port = env("SMTP_HOST"), int(os.environ.get("SMTP_PORT", "").strip() or 587)
    user, password = env("SMTP_USERNAME"), env("SMTP_PASSWORD")
    context = ssl.create_default_context()
    if port == 465:
        server = smtplib.SMTP_SSL(host, port, context=context, timeout=60)
    else:
        server = smtplib.SMTP(host, port, timeout=60)
        server.starttls(context=context)
    with server:
        server.login(user, password)
        server.send_message(msg)
    print(f"Sent '{subject}' to {len(to)} recipient(s).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
