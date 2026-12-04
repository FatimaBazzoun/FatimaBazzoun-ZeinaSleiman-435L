"""Export the Git-native Sprint II Users checks for Postman Desktop."""

import json
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[2]
COLLECTION = ROOT / "postman" / "collections" / "sprint2-users"
DESTINATION = ROOT / "postman" / "imports" / "Sprint-II-Users.postman_collection.json"


def load(path):
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def main():
    definition = load(COLLECTION / ".resources" / "definition.yaml")
    requests = sorted((load(path) for path in COLLECTION.glob("*.request.yaml")), key=lambda item: item["order"])
    items = []
    for item in requests:
        request = {"method": item["method"], "header": item["headers"], "url": item["url"]}
        if "body" in item:
            request["body"] = {"mode": "raw", "raw": item["body"]["content"],
                               "options": {"raw": {"language": "json"}}}
        events = [{"listen": "test", "script": {"type": script["language"], "exec": script["code"].splitlines()}}
                  for script in item["scripts"] if script["type"] == "afterResponse"]
        items.append({"name": item["name"], "request": request, "event": events})

    collection = {"info": {"name": definition["name"], "description": definition["description"],
                           "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
                  "variable": definition["variables"], "item": items}
    DESTINATION.parent.mkdir(parents=True, exist_ok=True)
    DESTINATION.write_text(json.dumps(collection, indent=2) + "\n", encoding="utf-8")
    print(DESTINATION)


if __name__ == "__main__":
    main()
