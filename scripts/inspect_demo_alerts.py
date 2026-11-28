import json
from pathlib import Path

jsonl_path = Path("data/replay/wazuh_demo_20261111/alerts.jsonl")
scenarios_seen = set()

with open(jsonl_path, "r", encoding="utf-8") as f:
    for line in f:
        rec = json.loads(line)
        gt = rec.get("ground_truth", {})
        sc = gt.get("scenario")
        if sc not in scenarios_seen:
            scenarios_seen.add(sc)
            print(f"=== SAMPLE SCENARIO: {sc} (Label: {gt.get('label')}) ===")
            print("ID:", rec.get("id"))
            print("Timestamp:", rec.get("timestamp"))
            print("Rule:", rec.get("rule", {}).get("id"), "| Level:", rec.get("rule", {}).get("level"), "| Desc:", rec.get("rule", {}).get("description"))
            print("Rule Groups:", rec.get("rule", {}).get("groups"))
            print("Rule MITRE:", rec.get("rule", {}).get("mitre"))
            print("Agent:", rec.get("agent"))
            data = rec.get("data", {})
            print("Data keys:", list(data.keys()))
            if "win" in data:
                print("Win keys:", list(data["win"].keys()))
                if "system" in data["win"]:
                    print("Win system eventID:", data["win"]["system"].get("eventID"))
                if "eventdata" in data["win"]:
                    evdata = data["win"]["eventdata"]
                    print("Win eventdata keys:", list(evdata.keys()))
            print("Ground Truth:", gt)
            print()
