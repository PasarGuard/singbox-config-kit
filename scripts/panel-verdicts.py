"""
Compares tests/fixtures/node.ts with what the code of the panel accepts. Run it in a checkout of panel-pro:

    bun -e 'import { nodeCases } from "../singbox-config-kit/tests/fixtures/node.ts"; console.log(JSON.stringify(nodeCases))' \
        | .venv/bin/python ../singbox-config-kit/scripts/panel-verdicts.py
"""
import json
import sys

sys.path.insert(0, ".")
from app.pro.singbox.core import SingBoxConfig  # noqa: E402

different = 0
for case in json.load(sys.stdin):
    complaint = None
    try:
        SingBoxConfig(case["config"], exclude_inbound_tags=set(case.get("excluded", [])))
    except ValueError as error:
        complaint = str(error)
    if (complaint is None) != (not case["errors"]):
        different += 1
        print(f"{case['name']}: the panel says {complaint or 'ok'}, the kit {case['errors'] or 'ok'}")
sys.exit(1 if different else 0)
