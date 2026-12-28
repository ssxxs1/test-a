"""Weekly read-only source audit. Never publish or rewrite frozen snapshots."""
from __future__ import annotations

import json
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

import requests

from rules.config import load_config
from rules.fetch import AccessStopped, FetchError, fetch_source
from rules.parse import parse_source

ROOT = Path(__file__).resolve().parents[1]


def changed_at(source, data):
    stamp = re.search(rb"(?im)^#\s*(?:UPDATED|LAST_MODIFIED|DATE):\s*(\d{4}[-/]\d\d[-/]\d\d)", data[:4096])
    if stamp:
        return datetime.fromisoformat(stamp[1].decode().replace("/", "-")).replace(tzinfo=timezone.utc)
    url = urlparse(source.url)
    parts = url.path.strip("/").split("/")
    if url.hostname == "github.com" and parts[2] == "raw":
        parts.pop(2)
    owner, repo, branch, *path = parts
    response = requests.get(f"https://api.github.com/repos/{owner}/{repo}/commits",
                            params={"path": "/".join(path), "sha": branch, "per_page": 1},
                            timeout=(5, 10), allow_redirects=False)
    if response.status_code in (403, 429):
        raise AccessStopped(f"GitHub API HTTP {response.status_code}")
    response.raise_for_status()
    items = response.json()
    if not items:
        raise ValueError("no commit date available")
    return datetime.fromisoformat(items[0]["commit"]["committer"]["date"].replace("Z", "+00:00"))


def unchanged_since(name, digest):
    # Compare semantic content, including sources whose upstream bot commits daily.
    history = subprocess.check_output(
        ["git", "log", "--format=%H %ct", "--", "dist/rule_baseline.json"], cwd=ROOT, text=True)
    since = None
    for entry in history.splitlines():
        revision, stamp = entry.split()
        data = subprocess.check_output(["git", "show", revision + ":dist/rule_baseline.json"], cwd=ROOT)
        if json.loads(data).get("identity", {}).get("source_canonical_hashes", {}).get(name) != digest:
            break
        since = datetime.fromtimestamp(int(stamp), timezone.utc)
        if (datetime.now(timezone.utc) - since).days > 180:
            break
    return since


def main():
    config = load_config(ROOT)
    now = datetime.now(timezone.utc)
    failed = False
    print("## 上游规则巡检（180 天）")
    for source in config.sources:
        name = source.source_id
        try:
            data = fetch_source(source)
            result = parse_source(source, data, config.policy)
            if not 0 < result.parsed_rules <= source.max_rules:
                raise ValueError("invalid parsed count")
            if source.local_file:
                if result.rejection_counts or len({r.rule for r in result.records}) != result.parsed_rules:
                    raise ValueError("invalid or duplicate local entries")
                print(f"- {name} · 本地维护 · {result.parsed_rules} 条")
                continue
            if source.frozen_sha256:
                print(f"- {name} · 已冻结，哈希通过 · {result.parsed_rules} 条")
                continue
            since = unchanged_since(name, result.canonical_events_hash)
            status = "相对发布基线有变化或首次接入" if since is None else f"已发布内容至少 {(now - since).days} 天未变"
            stamp = changed_at(source, data)
            stale = (now - min(stamp, since or stamp)).days > 180
            failed |= stale
            print(f"- {name} · {result.parsed_rules} 条 · 文件日期 {stamp.date()} · {status} · {'超期' if stale else '未超期'}")
        except AccessStopped as exc:
            print(f"- {name} · 停止巡检 · {exc}")
            return 2
        except (OSError, ValueError, KeyError, TypeError, IndexError, FetchError, subprocess.SubprocessError) as exc:
            failed = True
            print(f"- {name} · 巡检失败 · {exc}")
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
