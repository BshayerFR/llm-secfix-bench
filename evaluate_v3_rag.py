import argparse
import json
import sys

import evaluate_v3

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--kb", default="kb/kb_v8.json")
    known, rest = ap.parse_known_args()
    with open(known.kb) as f:
        kb = json.load(f)
    base = evaluate_v3.build_prompt

    def build_prompt(case):
        prompt = base(case)
        text = kb.get(case["scanner"], {}).get(case["rule_id"])
        if not text:
            return prompt
        return prompt.replace("\nFile: ", "\nHow to fix this rule: " + text + "\nFile: ", 1)

    evaluate_v3.build_prompt = build_prompt
    sys.argv = [sys.argv[0]] + rest
    evaluate_v3.main()

if __name__ == "__main__":
    main()
