"""Unit tests for the Sigma rules.

Runs every case in tests/test_events.json against the matching rule file
and checks the result. A small evaluator covers the part of Sigma these rules
use: field modifiers contains, endswith, startswith and re; lists (OR);
and/or/not conditions; and event_count correlation rules.

    pip install pyyaml
    python test_rules.py
"""
import json, pathlib, re, sys
from datetime import datetime, timedelta
import yaml

HERE = pathlib.Path(__file__).parent


def load_docs(name):
    return [d for d in yaml.safe_load_all((HERE / "rules" / name).read_text()) if d]


def field_match(event, key, expected):
    field, *mods = key.split("|")
    value = event.get(field)
    if value is None:
        return False
    value = str(value)
    options = expected if isinstance(expected, list) else [expected]
    for opt in options:
        opt = str(opt)
        if "re" in mods:
            ok = re.search(opt, value) is not None
        else:
            v, o = value.lower(), opt.lower()
            if "contains" in mods:
                ok = o in v
            elif "endswith" in mods:
                ok = v.endswith(o)
            elif "startswith" in mods:
                ok = v.startswith(o)
            else:
                ok = v == o
        if ok:
            return True
    return False


def selection_match(event, sel):
    return all(field_match(event, k, v) for k, v in sel.items())


def eval_condition(cond, results):
    tokens = re.findall(r"\(|\)|[A-Za-z_][A-Za-z0-9_]*", cond)
    pos = 0

    def peek():
        return tokens[pos] if pos < len(tokens) else None

    def take():
        nonlocal pos
        pos += 1
        return tokens[pos - 1]

    def p_or():
        v = p_and()
        while peek() == "or":
            take()
            v = p_and() or v
        return v

    def p_and():
        v = p_not()
        while peek() == "and":
            take()
            v = p_not() and v
        return v

    def p_not():
        if peek() == "not":
            take()
            return not p_not()
        if peek() == "(":
            take()
            v = p_or()
            take()
            return v
        return results[take()]

    return p_or()


def rule_matches_event(rule, event):
    det = rule["detection"]
    results = {k: selection_match(event, v) for k, v in det.items() if k != "condition"}
    return eval_condition(det["condition"], results)


def parse_time(s):
    return datetime.fromisoformat(s)


def run_case(case):
    docs = load_docs(case["rule"])
    events = case["events"]
    base = docs[0]
    hits = [e for e in events if rule_matches_event(base, e)]
    if len(docs) == 1:
        return len(hits) > 0
    corr = docs[1]["correlation"]
    window = timedelta(minutes=int(corr["timespan"].rstrip("m")))
    need = corr["condition"]["gte"]
    groups = {}
    for e in hits:
        key = tuple(e.get(g) for g in corr["group-by"])
        groups.setdefault(key, []).append(parse_time(e["time"]))
    for times in groups.values():
        times.sort()
        for i, start in enumerate(times):
            if sum(1 for t in times[i:] if t - start <= window) >= need:
                return True
    return False


def main():
    cases = json.loads((HERE / "tests" / "test_events.json").read_text())
    failed = 0
    for c in cases:
        got = run_case(c)
        ok = got == c["expect"]
        failed += not ok
        print(("PASS" if ok else "FAIL"), "-", c["name"])
    print(f"\n{len(cases) - failed}/{len(cases)} passed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
