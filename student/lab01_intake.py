#!/usr/bin/env python3
from pathlib import Path
import osint as o

mail = o.parse_eml("case/report.eml")
print("Subject :", mail["subject"])
print("From    :", mail["from"])
print("Attach  :", [a["filename"] for a in mail["attachments"]])
print("\nURLs found in the message (defanged):")
for u in mail["urls"]:
    print("  ", o.defang(u), "-> registered domain:", o.registered_domain(u))

Path("case/requirements.md").write_text("""# Intelligence requirements (Direction)
PIR-1  Is this URL malicious?
IR-1   Who operates it, and what else do they run?
IR-2   Which of our users have visited it?
IR-3   Where do submitted credentials go?
""")
print("\nWrote case/requirements.md")
