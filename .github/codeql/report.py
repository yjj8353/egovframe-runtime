#!/usr/bin/env python3
"""CodeQL SARIF 결과를 행안부 보안약점 49종 기준의 Markdown으로 출력한다.

사용법: python3 .github/codeql/report.py <SARIF 파일 또는 폴더>
"""
import glob
import html
import json
import os
import re
import sys
from collections import Counter, defaultdict
from urllib.parse import quote

MAX_LOCATIONS = 50  # GitHub Summary 용량 제한(1MiB)을 넘지 않도록 약점별 위치 수를 제한
SEVERITIES = ["치명적", "높음", "중간", "낮음", "미분류"]


def esc(text):
    text = html.escape(" ".join(str(text).split()), quote=False)
    return re.sub(r"([\\|`*_\[\]])", r"\\\1", text)


def cwe_link(number):
    return f"[CWE-{number}](https://cwe.mitre.org/data/definitions/{number}.html)"


def main_cwe(item):
    return cwe_link(item["cwe"][0]) if item.get("cwe") else "-"


def cwes_of(rule):
    tags = rule.get("properties", {}).get("tags", [])
    return {int(m[1]) for t in tags if (m := re.fullmatch(r"external/cwe/cwe-(\d+)", t))}


def severity_of(rule, result):
    try:
        score = float(rule.get("properties", {}).get("security-severity"))
    except (TypeError, ValueError):
        level = result.get("level") or rule.get("defaultConfiguration", {}).get("level")
        return {"error": "높음", "warning": "중간", "note": "낮음"}.get(level, "미분류")
    return "치명적" if score >= 9 else "높음" if score >= 7 else "중간" if score >= 4 else "낮음"


def all_cwes(item):
    """행안부 지정 CWE(cwe)와 보조 CWE(sub_cwe)를 합친 목록."""
    return item.get("cwe", []) + item.get("sub_cwe", [])


def classify(rule_id, cwes, items):
    """규칙을 49종 중 한 항목에 배정한다.

    우선순위: 명시한 규칙(rules) > 행안부 지정 CWE(cwe, 앞쪽일수록 우선) > 보조 CWE(sub_cwe).
    """
    for item in items:
        if any(rule_id.startswith(prefix) for prefix in item.get("rules", [])):
            return item

    def rank(i):
        for tier, key in enumerate(("cwe", "sub_cwe")):
            listed = i.get(key, [])
            if cwes & set(listed):
                return (tier, min(listed.index(c) for c in cwes if c in listed),
                        -len(cwes & set(all_cwes(i))), i["no"])
        return None

    ranked = [(r, i) for i in items if (r := rank(i))]
    return min(ranked, key=lambda x: x[0])[1] if ranked else None


def load(target):
    """규칙과 결과를 읽는다. 규칙은 tool.driver 또는 tool.extensions에 들어 있다."""
    files = sorted(glob.glob(os.path.join(target, "*.sarif"))) if os.path.isdir(target) else [target]
    rules, results = {}, []
    for path in files:
        if not os.path.isfile(path):
            continue
        with open(path, encoding="utf-8") as f:
            runs = json.load(f).get("runs", [])
        for run in runs:
            tool = run.get("tool", {})
            for component in [tool.get("driver", {}), *tool.get("extensions", [])]:
                rules.update((r["id"], r) for r in component.get("rules", []))
            results += run.get("results", [])
    return (rules, results) if any(map(os.path.isfile, files)) else None


def location_of(result):
    physical = (result.get("locations") or [{}])[0].get("physicalLocation", {})
    uri = physical.get("artifactLocation", {}).get("uri", "")
    line = physical.get("region", {}).get("startLine", 1)
    if not uri:
        return "위치 정보 없음"
    label = f"{esc(uri.rsplit('/', 1)[-1])}:{line}"
    server, repo, sha = (os.environ.get(k) for k in ("GITHUB_SERVER_URL", "GITHUB_REPOSITORY", "GITHUB_SHA"))
    if server and repo and sha:
        return f"[{label}]({server}/{repo}/blob/{sha}/{quote(uri)}#L{line})"
    return f"{esc(uri)}:{line}"


def details(title, rows, rules):
    out = ["<details>", f"<summary>{title}</summary>", ""]
    return out, [
        "| 심각도 | 위치 | CodeQL 규칙 | 메시지 |", "|:---:|---|---|---|",
        *(f"| {severity_of(rules.get(r['ruleId'], {}), r)} | {location_of(r)} | `{r['ruleId']}` | "
          # CodeQL 메시지의 [텍스트](1) 형식 내부 참조는 텍스트만 남긴다.
          + esc(re.sub(r"\[([^\]]*)\]\(\d+\)", r"\1", r.get("message", {}).get("text", ""))) + " |"
          for r in rows[:MAX_LOCATIONS]),
        *([f"\n외 {len(rows) - MAX_LOCATIONS}건은 Security 탭에서 확인하세요."] if len(rows) > MAX_LOCATIONS else []),
        "", "</details>", "",
    ]


def report(items, rules, results):
    found, other = defaultdict(list), []
    for r in results:
        r["ruleId"] = r.get("ruleId") or r.get("rule", {}).get("id", "unknown")
        item = classify(r["ruleId"], cwes_of(rules.get(r["ruleId"], {})), items)
        (found[item["no"]] if item else other).append(r)

    # 서버 프로젝트이므로 Android 전용 규칙은 점검한 것으로 세지 않는다.
    checked = Counter()
    for rule_id, rule in rules.items():
        if not rule_id.startswith("java/android/"):
            for item in items:
                explicit = any(rule_id.startswith(p) for p in item.get("rules", []))
                checked[item["no"]] += bool(explicit or cwes_of(rule) & set(all_cwes(item)))

    def status(item):
        if found[item["no"]]:
            return f"🔴 탐지 {len(found[item['no']])}건"
        return "⚪ 미탐지" if checked[item["no"]] else "➖ 자동 점검 불가"

    hit = [i for i in items if found[i["no"]]]
    covered = sum(1 for i in items if checked[i["no"]] or found[i["no"]])
    severity = Counter(severity_of(rules.get(r["ruleId"], {}), r) for r in results)

    out = ["## 🛡️ 행안부 보안약점 49종 기준 CodeQL 분석 결과", "",
           f"**총 {len(results)}건**이 탐지되었습니다. 49종 중 {len(hit)}종이 해당합니다.", "",
           f"> 현재 설정의 CodeQL 규칙으로 점검한 항목은 49종 중 **{covered}종**입니다. 나머지 {len(items) - covered}종은 "
           "수동 점검이나 다른 도구가 필요합니다. 미탐지도 약점이 없다는 보장은 아닙니다.", "",
           "### 1. 요약", ""]
    if results:
        out += ["| 심각도 | 건수 |", "|:---:|:---:|",
                *(f"| {s} | {severity[s]} |" for s in SEVERITIES if severity[s]), ""]
    out += ["| 분류 | 전체 항목 | 점검 항목 | 탐지 항목 | 탐지 건수 |", "|---|:---:|:---:|:---:|:---:|"]
    for category in dict.fromkeys(i["category"] for i in items):
        group = [i for i in items if i["category"] == category]
        out.append(f"| {category} | {len(group)} | "
                   f"{sum(1 for i in group if checked[i['no']] or found[i['no']])} | "
                   f"{sum(1 for i in group if found[i['no']])} | {sum(len(found[i['no']]) for i in group)} |")

    out += ["", "### 2. 탐지된 보안약점", ""]
    if hit:
        out += ["| 분류 | 보안약점 | 탐지 CWE | 설명 | 건수 |", "|---|---|---|---|:---:|"]
        for i in hit:
            tagged = set().union(*(cwes_of(rules.get(r["ruleId"], {})) for r in found[i["no"]]))
            links = ", ".join([*(cwe_link(c) for c in i.get("cwe", []) if c in tagged),
                               *(f"{cwe_link(c)}(보조)" for c in i.get("sub_cwe", []) if c in tagged)]) \
                or main_cwe(i)
            out.append(f"| {i['category']} | **{i['name']}** | {links} | {i['description']} | {len(found[i['no']])} |")
        out += ["", "### 3. 약점별 상세", ""]
        for i in hit:
            head, body = details(f"<b>{i['name']}</b> ({len(found[i['no']])}건)", found[i["no"]], rules)
            out += [*head, f"- **설명:** {i['description']}", f"- **대응 방법:** {i['remedy']}", "", *body]
    else:
        out += ["점검한 항목에서 탐지된 보안약점이 없습니다.", ""]
    if other:
        head, body = details(f"<b>49종에 연결되지 않은 결과</b> ({len(other)}건)", other, rules)
        out += [*head, *body]

    out += [f"### {4 if hit else 3}. 49종 점검표", "", "<details>", "<summary>전체 항목 보기</summary>", "",
            "| 번호 | 분류 | 보안약점 | 대표 CWE | 점검 규칙 수 | 결과 |", "|:---:|---|---|---|:---:|---|",
            *(f"| {i['no']} | {i['category']} | {i['name']} | {main_cwe(i)} | {checked[i['no']]} | {status(i)} |"
              for i in items), "", "</details>", ""]
    return "\n".join(out)


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    sys.stdout.reconfigure(encoding="utf-8")
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "mois-49.json"), encoding="utf-8") as f:
        items = json.load(f)["items"]
    loaded = load(sys.argv[1])
    if loaded is None:
        print("## 🛡️ 행안부 보안약점 49종 기준 CodeQL 분석 결과\n\n"
              "⚠️ 분석 결과(SARIF) 파일이 없습니다. 이전 단계의 실패 여부를 확인하세요.")
        return
    print(report(items, *loaded))


if __name__ == "__main__":
    main()
