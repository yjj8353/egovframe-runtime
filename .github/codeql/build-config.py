#!/usr/bin/env python3
"""mois-49.json의 CWE(cwe + sub_cwe)로 CodeQL 설정 파일을 만든다.

codeql-config.yml(쿼리 스위트, 제외 경로)에 CWE 태그 필터를 덧붙여 출력한다.
사용법: python3 .github/codeql/build-config.py <출력 파일>
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    with open(os.path.join(HERE, "mois-49.json"), encoding="utf-8") as f:
        items = json.load(f)["items"]
    with open(os.path.join(HERE, "codeql-config.yml"), encoding="utf-8") as f:
        base = f.read().rstrip() + "\n"

    lines, seen = [], {}
    for item in items:
        for kind, key in (("", "cwe"), (" (보조)", "sub_cwe")):
            for cwe in item.get(key, []):
                if cwe in seen:
                    # 한 CWE가 여러 항목에 있으면 분류가 모호해지므로 알린다(필터에는 한 번만 넣는다).
                    print(f"경고: CWE-{cwe}가 {seen[cwe]}번과 {item['no']}번 항목에 중복되어 있습니다.", file=sys.stderr)
                    continue
                seen[cwe] = item["no"]
                lines.append(f'        - "external/cwe/cwe-{cwe:03d}" # {item["no"]}. {item["name"]}{kind}')

    filters = [
        "",
        "# 행안부 49종에 연결된 CWE(mois-49.json의 cwe, sub_cwe)만 남기고 나머지 룰은 제외한다.",
        "# build-config.py가 생성한 부분이다.",
        "query-filters:",
        "  - exclude: {}",
        "  - include:",
        "      tags contain:",
        *lines,
    ]
    with open(sys.argv[1], "w", encoding="utf-8") as f:
        f.write(base + "\n".join(filters) + "\n")
    print(f"CWE {len(seen)}개로 CodeQL 설정을 만들었습니다: {sys.argv[1]}")


if __name__ == "__main__":
    main()
