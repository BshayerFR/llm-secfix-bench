import argparse
import json
import random
import sys
import urllib.request
from collections import defaultdict

import evaluate

PROMPT = """Fix this security issue found by {scanner}.
Rule: {rule_id} - {rule_name}
Description: {rule_description}
File: {file}, line {line}

Code:
{code}

Edit only the affected lines and keep every other line exactly as it is. Return the complete file from the first line to the last line, never a snippet and never "...", no explanation."""

evaluate.OPTIONS = {"temperature": 0.2, "num_ctx": 32768, "num_predict": 16384}
TIMEOUT = 3600

SEED = 42
original_load_cases = evaluate.load_cases
per_scanner = 0
min_lines = 0


def ask_model(model, prompt, seed):
    body = json.dumps(
        {
            "model": model,
            "prompt": prompt,
            "stream": False,
            "options": dict(evaluate.OPTIONS, seed=seed),
        }
    ).encode()
    req = urllib.request.Request(
        evaluate.OLLAMA_URL, data=body, headers={"Content-Type": "application/json"}
    )
    with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
        return json.loads(r.read())["response"]


def build_prompt(case):
    return PROMPT.format(
        scanner=case["scanner"],
        rule_id=case["rule_id"],
        rule_name=case["rule_name"],
        rule_description=case["rule_description"],
        file=case["file"],
        line=case.get("line", "?"),
        code=case["vulnerable_code"],
    )


def load_sample(folder):
    cases = [
        c
        for c in original_load_cases(folder)
        if len(c["vulnerable_code"].splitlines()) > min_lines
    ]
    if per_scanner <= 0:
        return cases
    groups = defaultdict(list)
    for case in cases:
        groups[case["scanner"]].append(case)
    picked = []
    for scanner in sorted(groups):
        items = sorted(groups[scanner], key=lambda c: c["case_id"])
        k = min(per_scanner, len(items))
        picked += random.Random(SEED).sample(items, k)
    return sorted(picked, key=lambda c: c["case_id"])


def main():
    global per_scanner, min_lines
    ap = argparse.ArgumentParser()
    ap.add_argument("--per-scanner", type=int, default=0)
    ap.add_argument("--min-lines", type=int, default=0)
    known, rest = ap.parse_known_args()
    per_scanner = known.per_scanner
    min_lines = known.min_lines
    sys.argv = [sys.argv[0]] + rest
    evaluate.ask_model = ask_model
    evaluate.build_prompt = build_prompt
    evaluate.load_cases = load_sample
    evaluate.main()


if __name__ == "__main__":
    main()
