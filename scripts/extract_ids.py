import re

with open("soc_dashboard/web/soc1.html", "r", encoding="utf-8") as f:
    content = f.read()

ids = set(re.findall(r'\$\(["\']([^"\']+)["\']\)', content))
ids.update(re.findall(r'querySelector\(["\']#([a-zA-Z0-9_\-]+)["\']\)', content))
ids.update(re.findall(r'getElementById\(["\']([^"\']+)["\']\)', content))

print(f"Total IDs used in JS: {len(ids)}")
for i in sorted(ids):
    print(f"  - {i}")
