#!/usr/bin/env python3
import json
import os
import sys

MAX_ROWS = 20


def redact(raw):
    raw = (raw or "").strip()
    return raw if len(raw) <= 8 else f"{raw[:4]}…{raw[-2:]}"


def status(item):
    if item.get("Verified"):
        return "verified"
    return "unknown" if item.get("VerificationError") else "unverified"


def load(path):
    findings = []
    if os.path.exists(path):
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                try:
                    item = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if "DetectorName" in item:
                    git = item.get("SourceMetadata", {}).get("Data", {}).get("Git", {})
                    findings.append({
                        "detector": item["DetectorName"],
                        "status": status(item),
                        "file": git.get("file", "?"),
                        "line": git.get("line", "?"),
                        "commit": (git.get("commit") or "")[:8],
                        "secret": redact(item.get("Raw")),
                    })
    return findings


def comment(findings):
    shown = findings[:MAX_ROWS]
    lines = [
        "## ⚠️ WARNING",
        "",
        "TruffleHog detected hardcoded secrets in your application's source code. "
        "Please review the scan results and mitigate the detected issue:",
        "",
        "| # | Detector | Status | Location | Commit | Secret (redacted) |",
        "|---|----------|--------|----------|--------|-------------------|",
    ]
    for i, f in enumerate(shown, 1):
        lines.append(f"| {i} | {f['detector']} | {f['status']} | `{f['file']}:{f['line']}` | "
                     f"`{f['commit']}` | `{f['secret']}` |")
    if len(findings) > len(shown):
        lines.append(f"\n_…and {len(findings) - len(shown)} more. See the workflow log for the full list._")
    lines += [
        "",
        "### How to fix",
        "1. Treat each secret as compromised: **revoke/rotate it** at the provider first.",
        "2. Remove it from the code and load it from environment variables or a secret manager.",
        "3. Remove it from the PR commits listed above (amend, squash or rewrite, then force-push). "
        "Deleting it in a new commit is not enough.",
        "4. Push again: the scan re-runs and this comment is updated.",
        "",
        "<details><summary>Machine-readable findings (for coding agents)</summary>",
        "",
        "```json",
        json.dumps([{k: f[k] for k in ("detector", "status", "file", "line", "commit")} for f in shown], indent=2),
        "```",
        "</details>",
    ]
    return "\n".join(lines) + "\n"


def main():
    results, out = sys.argv[1], sys.argv[2]
    findings = load(results)

    if findings:
        print(f"TruffleHog detected {len(findings)} secret(s):\n")
        for i, f in enumerate(findings, 1):
            print(f"{i}. [{f['status']}] {f['detector']}  {f['file']}:{f['line']}  commit {f['commit']}  {f['secret']}")
        with open(out, "w", encoding="utf-8") as fh:
            fh.write(comment(findings))
    else:
        print("TruffleHog: no secrets detected")

    gh_output = os.environ.get("GITHUB_OUTPUT")
    if gh_output:
        with open(gh_output, "a", encoding="utf-8") as fh:
            fh.write(f"found={'true' if findings else 'false'}\n")


if __name__ == "__main__":
    main()
