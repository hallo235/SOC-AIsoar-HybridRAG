import os

with open("soc_dashboard/web/soc1.html", "r", encoding="utf-8") as f:
    lines = f.readlines()

print(f"Total lines: {len(lines)}")
for i, line in enumerate(lines, 1):
    s = line.strip()
    if any(k in s for k in ['data-view', 'id="view-', 'class="nav', 'class="view', 'section id=']):
        print(f"{i:4d}: {s[:120]}")
