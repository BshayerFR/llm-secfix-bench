import argparse
import json
import random
import sys
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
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
max_hours = 0.0
start_time = time.time()
local = threading.local()
write_lock = threading.Lock()


def ask_model(model, prompt, seed):
    if max_hours > 0 and time.time() - start_time > max_hours * 3600:
        print(f"stopping after {max_hours} hours, run the same command again to continue")
        raise SystemExit(0)
    body = json.dumps(
        {
            "model": model,
            "prompt": prompt,
            "stream": False,
            "options": dict(evaluate.OPTIONS, seed=seed),
        }
    ).encode()
    url = getattr(local, "url", evaluate.OLLAMA_URL)
    req = urllib.request.Request(
        url, data=body, headers={"Content-Type": "application/json"}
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
        cases = sorted(cases, key=lambda c: c["case_id"])
        random.Random(SEED).shuffle(cases)
        return cases
    groups = defaultdict(list)
    for case in cases:
        groups[case["scanner"]].append(case)
    picked = []
    for scanner in sorted(groups):
        items = sorted(groups[scanner], key=lambda c: c["case_id"])
        k = min(per_scanner, len(items))
        picked += random.Random(SEED).sample(items, k)
    picked = sorted(picked, key=lambda c: c["case_id"])
    random.Random(SEED).shuffle(picked)
    return picked


def server_alive(url):
    try:
        urllib.request.urlopen(url.replace("/api/generate", "/api/tags"), timeout=10)
        return True
    except Exception:
        return False


def out_of_time():
    return max_hours > 0 and time.time() - start_time > max_hours * 3600


def run_parallel(workers, base_port, rest):
    ap = argparse.ArgumentParser()
    ap.add_argument("--cases", default="test_cases_v6")
    ap.add_argument("--models", nargs="+")
    ap.add_argument("--runs", type=int, default=1)
    ap.add_argument("--out", default="results.jsonl")
    ap.add_argument("--mode", default="generate")
    a = ap.parse_args(rest)
    urls = [f"http://localhost:{base_port + i}/api/generate" for i in range(workers)]
    alive = [u for u in urls if server_alive(u)]
    print(f"{len(alive)} of {len(urls)} servers are up")
    if not alive:
        raise SystemExit("no server is running")
    cases = load_sample(a.cases)
    done = {
        (r["model"], r["case_id"], r.get("run"))
        for r in evaluate.read_rows(a.out)
        if r.get("status") != "error"
    }
    tasks = [
        (model, case, run_no)
        for model in a.models
        for case in cases
        for run_no in range(1, a.runs + 1)
        if (model, case["case_id"], run_no) not in done
    ]
    print(f"{len(cases)} cases, {len(done)} already done, {len(tasks)} to run on {len(alive)} servers")
    queue = list(reversed(tasks))
    queue_lock = threading.Lock()

    def worker(url):
        local.url = url
        while not out_of_time():
            with queue_lock:
                if not queue:
                    return
                model, case, run_no = queue.pop()
            try:
                rec = evaluate.generate(case, model, run_no)
            except Exception as e:
                rec = evaluate.error_row(case, model, run_no, e)
            with write_lock:
                evaluate.append_row(a.out, rec)
                print(model, case["case_id"], run_no, rec["status"], rec.get("seconds", ""), flush=True)
        print("stopping, time is up, run the same command again to continue", flush=True)

    with ThreadPoolExecutor(max_workers=len(alive)) as pool:
        for f in [pool.submit(worker, u) for u in alive]:
            f.result()


def main():
    global per_scanner, min_lines, max_hours, start_time
    ap = argparse.ArgumentParser()
    ap.add_argument("--per-scanner", type=int, default=0)
    ap.add_argument("--min-lines", type=int, default=0)
    ap.add_argument("--max-hours", type=float, default=0.0)
    ap.add_argument("--parallel", type=int, default=1)
    ap.add_argument("--base-port", type=int, default=11434)
    known, rest = ap.parse_known_args()
    per_scanner = known.per_scanner
    min_lines = known.min_lines
    max_hours = known.max_hours
    start_time = time.time()
    evaluate.ask_model = ask_model
    evaluate.build_prompt = build_prompt
    evaluate.load_cases = load_sample
    if known.parallel > 1:
        run_parallel(known.parallel, known.base_port, rest)
        return
    sys.argv = [sys.argv[0]] + rest
    evaluate.main()


if __name__ == "__main__":
    main()
