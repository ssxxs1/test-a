"""Public, reproducible ranking snapshots. No local usage or account inputs."""
from __future__ import annotations

import hashlib
import io
import json
import re
import zipfile
from datetime import date, datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from .fetch import AccessStopped, FetchError, fetch_source
from .models import SourceConfig
from .normalize import normalize_domain

TRANCO = "https://tranco-list.eu/top-1m.csv.zip"
CHINA = "https://top.chinaz.com"
SIZES = {"tranco": 2000, "chinaz": 500}
ROW = re.compile(r'class="w90[^"]*">(\d+)</div>\s*<div class="w320 PCop"><a href="[^"]*?/site_([^"]+)\.html"')
ALT = re.compile(r'id="obj_(\d+)" href="[^"]*?/site_([^"]+)\.html"')


def _download(url):
    source = SourceConfig("rankings", url, "ranking", "public", False,
                          (urlparse(url).hostname,), 16_000_000 if url == TRANCO else 512_000, 0)
    return fetch_source(source, attempts=2)


def tranco_rows(data):
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            if archive.getinfo("top-1m.csv").file_size > 64_000_000:
                raise ValueError("Oversized Tranco CSV")
            with archive.open("top-1m.csv") as stream:
                rows = [stream.readline(512).decode("ascii").strip().split(",") for _ in range(2000)]
    except (KeyError, zipfile.BadZipFile, EOFError) as exc:
        raise ValueError("Invalid Tranco archive") from exc
    if any(len(row) != 2 or row[0] != str(i) for i, row in enumerate(rows, 1)):
        raise ValueError("Missing Tranco rank")
    return [row[1].lower() for row in rows]


def china_rows(data, page):
    text = data.decode("utf-8")
    rows = ROW.findall(text) or ALT.findall(text)
    if not rows and re.search("captcha|验证码|安全验证", text, re.I):
        raise AccessStopped("ChinaZ verification required")
    if [int(n) for n, _ in rows] != list(range(30 * page - 29, 30 * page + 1)):
        raise ValueError(f"ChinaZ incomplete page {page}")
    return [host.lower() for _, host in rows]


def validate(snapshot):
    if not isinstance(snapshot, dict) or set(snapshot) != {"date", "tranco", "chinaz"}:
        raise ValueError("Invalid ranking snapshot")
    if not isinstance(snapshot["date"], str) or date.fromisoformat(snapshot["date"]) > datetime.now(timezone.utc).date():
        raise ValueError("Invalid ranking date")
    for key, size in SIZES.items():
        rows = snapshot[key]
        if (not isinstance(rows, list) or len(rows) != size or
                not all(isinstance(d, str) and len(d) <= 253 and
                        re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", d) for d in rows)
                or len(set(rows)) < size * .98):
            raise ValueError(f"Invalid {key} ranking rows")
    return snapshot


def download_snapshot():
    global_rows = tranco_rows(_download(TRANCO))
    chinese = []
    for page in range(1, 18):
        path = "/" if page == 1 else f"/index_{page}.html"
        try:
            rows = china_rows(_download(CHINA + "/alltop" + path), page)
        except AccessStopped:
            raise
        except (FetchError, ValueError):
            rows = china_rows(_download(CHINA + "/all" + path), page)
        chinese.extend(rows)
    return validate({"date": datetime.now(timezone.utc).date().isoformat(),
                     "tranco": global_rows, "chinaz": chinese[:500]})


def encode(snapshot):
    return json.dumps(validate(snapshot), indent=2, sort_keys=True) + "\n"


def load_snapshot(path: Path):
    return validate(json.loads(path.read_text(encoding="utf-8")))


def snapshot_hash(snapshot):
    return hashlib.sha256(encode(snapshot).encode()).hexdigest()


def rank_map(snapshot, aliases):
    # A repeated site gets only its highest public position. Never expand a PSL root.
    ranks = {}
    for key in SIZES:
        for position, domain in enumerate(snapshot[key], 1):
            root = normalize_domain(domain)[1]
            if root:
                ranks[root] = min(position, ranks.get(root, position))
    direct = ranks.copy()
    for main, domains in aliases.items():
        if main in direct:
            for domain in domains:
                ranks[domain] = min(direct[main], ranks.get(domain, direct[main]))
    return ranks
