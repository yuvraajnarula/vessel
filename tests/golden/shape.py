#!/usr/bin/env python3
"""Prints the canonical shape of a JSON document.

Shapes capture keys, nesting and JSON types, not volatile values (IDs, times,
byte counters). Golden files in this directory are the public output contract
for `vessel ... --json`.
"""

import json
import sys


def shape(value):
    if isinstance(value, dict):
        fields = {}
        for key in sorted(value):
            # Label keys are user data, not part of the public shape.
            if key == "labels":
                fields[key] = {
                    "type": "map",
                    "values": {"type": "string"},
                }
            else:
                fields[key] = shape(value[key])
        return {"type": "object", "fields": fields}
    if isinstance(value, list):
        items = sorted(
            {json.dumps(shape(item), sort_keys=True) for item in value}
        )
        return {"type": "array", "items": [json.loads(item) for item in items]}
    if value is None:
        return {"type": "null"}
    if isinstance(value, bool):
        return {"type": "boolean"}
    if isinstance(value, (int, float)):
        return {"type": "number"}
    return {"type": "string"}


def main():
    try:
        value = json.load(sys.stdin)
    except json.JSONDecodeError as error:
        print(f"shape: invalid JSON: {error}", file=sys.stderr)
        return 2
    json.dump(shape(value), sys.stdout, indent=2, sort_keys=True)
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
