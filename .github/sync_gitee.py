"""Mirror only the latest GitHub firmware release to Gitee."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import threading
import time

import requests

OWNER = "sskyswitch"
REPO = "Nintendo-FW-UPDATE"
PROJECT = f"/repos/{OWNER}/{REPO}"
RELEASES = PROJECT + "/releases"
PART_SIZE = 10_000_000
UPLOAD_WORKERS = 4
ZIP = Path("Firmware.zip")


def gitee(method, route, **kwargs):
    for attempt in range(4):
        try:
            return request_once(method, route, **kwargs)
        except RateLimited as exc:
            if method != "GET" or attempt == 3:
                raise SystemExit(f"Gitee {method} {route}: rate limited; resume later") from None
            delay = max(60 * 2**attempt, exc.args[0])
            if delay > 900:
                raise SystemExit("Gitee requested a longer cooldown; resume later") from None
            print(f"::warning::Gitee read rate limited, waiting {delay}s", flush=True)
            time.sleep(delay)


class RateLimited(Exception):
    pass


def request_once(method, route, *, optional=False, files=None, **fields):
    data = {"access_token": os.environ["GITEE_TOKEN"], **fields}
    args = {"params": data} if method in ("GET", "DELETE") else {"data": data}
    try:
        request = requests.Request(method, "https://gitee.com/api/v5" + route, files=files, **args)
        with requests.Session() as session:
            prepared = session.prepare_request(request)
            if files:
                # Send multipart data in blocks instead of one timed socket write.
                prepared.body = io.BytesIO(prepared.body)
            response = session.send(prepared, timeout=(45 if files else 15, 120),
                                    allow_redirects=False)
    except requests.RequestException as exc:
        reason = type(exc.__context__).__name__ if exc.__context__ else type(exc).__name__
        raise ConnectionError(f"Gitee {method} {route}: {reason}") from None
    if response.status_code == 429 or (response.status_code == 403 and
            "rate limit" in response.text.lower() and "风险" not in response.text):
        retry = response.headers.get("Retry-After", "")
        raise RateLimited(int(retry) if retry.isdigit() else 0)
    if response.status_code == 403:
        reason = "security restriction" if "风险" in response.text else "access denied"
        raise SystemExit(f"Gitee {method} {route}: HTTP 403 {reason}; check repository access before resuming")
    if response.status_code in (408, 500, 502, 503, 504):
        raise ConnectionError(f"Gitee {method} {route}: HTTP {response.status_code}")
    if optional and response.status_code == 404:
        return None
    if not 200 <= response.status_code < 300:
        raise SystemExit(f"Gitee {method} {route} failed (HTTP {response.status_code})")
    if method != "DELETE":
        return response.json()


def sync(source):
    asset = next(a for a in source["assets"] if a["name"] == ZIP.name and a["state"] == "uploaded")
    digest = re.search(r"Zip SHA256.*?`([a-fA-F0-9]{64})`", source["body"])[1].lower()
    size = asset["size"]
    parts = {}
    for offset in range(0, size, PART_SIZE):
        name = ZIP.name if size <= PART_SIZE else f"{ZIP.name}.{len(parts)+1:03d}"
        parts[name] = min(size - offset, PART_SIZE)

    repo = gitee("GET", PROJECT, optional=True)
    if repo is None:
        if gitee("GET", "/user")["login"].lower() != OWNER:
            raise SystemExit("GITEE_TOKEN must belong to " + OWNER)
        gitee("POST", "/user/repos", name=REPO, path=REPO, auto_init="true", private="true")
        repo = gitee("GET", PROJECT)
    if repo.get("private"):
        print(f"::warning::https://gitee.com/{OWNER}/{REPO} is private. Enable public access for public downloads.")

    release = gitee("GET", RELEASES + "/tags/latest", optional=True)
    marker = f"<!-- firmware-sync:{digest} -->"
    pending = f"<!-- firmware-pending:{digest} -->"
    body = source["body"].strip()
    if len(parts) > 1:
        body += f"\n\n共 {len(parts)} 个分卷，请下载全部分卷到同一目录，用 7-Zip 打开 Firmware.zip.001 解压。"
    body += "\n\n" + marker
    title = source["name"]
    if release and "firmware-sync:" not in release["body"] and "firmware-pending:" not in release["body"]:
        raise SystemExit("Gitee latest is unmanaged, refusing to replace its attachments")

    def attachments():
        for attempt in range(1, 5):
            try:
                return {a["name"]: a for a in gitee("GET", upload, per_page=100)
                        if re.fullmatch(r"Firmware\.zip(?:\.\d{3})?", a["name"])}
            except ConnectionError:
                if attempt == 4:
                    raise
                time.sleep(5 * attempt)

    if release:
        endpoint = f"{RELEASES}/{release['id']}"
        upload = endpoint + "/attach_files"
        existing = attachments()
        if (release["body"].strip() == body and release["name"] == title
                and {n: a["size"] for n, a in existing.items()} == parts):
            print("Gitee is up to date")
            return

    if not ZIP.exists():
        subprocess.run(["gh", "release", "download", "latest", "--pattern", ZIP.name], check=True)
    with ZIP.open("rb") as stream:
        if ZIP.stat().st_size != size or hashlib.file_digest(stream, "sha256").hexdigest() != digest:
            raise SystemExit("Firmware.zip does not match GitHub release")

    fields = dict(tag_name="latest", name=title + " (同步中)", body="附件同步中，请稍后下载。\n\n" + pending,
                  prerelease="true")
    if not release:
        release = gitee("POST", RELEASES, target_commitish=repo["default_branch"], **fields)
        endpoint = f"{RELEASES}/{release['id']}"
        upload = endpoint + "/attach_files"
        existing = {}
    elif pending not in release["body"]:
        if marker not in release["body"]:
            # Clear old versions before marking same-sized parts resumable.
            gitee("PATCH", endpoint, **{**fields, "body": "同步中，暂勿下载。<!-- firmware-pending:reset -->"})
            for old in existing.values():
                gitee("DELETE", f"{upload}/{old['id']}")
            existing = {}
        gitee("PATCH", endpoint, **fields)

    stopped = threading.Event()

    def upload_part(index, name):
        if stopped.is_set():
            return
        # Independent file handles keep seeks local to each worker.
        with ZIP.open("rb") as stream:
            stream.seek(index * PART_SIZE)
            payload = stream.read(parts[name])
        try:
            gitee("POST", upload, files={"file": (name, payload)})
            print(f"Uploaded {name}", flush=True)
        except ConnectionError as exc:
            print(f"::warning::{name}: {exc}", flush=True)
        except SystemExit:
            stopped.set()
            raise

    for attempt in range(1, 5):
        for name, old in list(existing.items()):
            if parts.get(name) != old["size"]:
                gitee("DELETE", f"{upload}/{old['id']}")
                del existing[name]
        missing = [(i, name) for i, name in enumerate(parts) if name not in existing]
        if not missing:
            break
        workers = min(UPLOAD_WORKERS, len(missing))
        print(f"Round {attempt}: {len(missing)}/{len(parts)} parts pending, {workers} workers", flush=True)
        with ThreadPoolExecutor(max_workers=workers) as pool:
            jobs = [pool.submit(upload_part, i, name) for i, name in missing]
            for job in jobs:
                job.result()
        # A disconnected request may have succeeded. Reconcile once per round.
        time.sleep(5 * attempt)
        existing = attachments()
    if {n: a["size"] for n, a in existing.items()} != parts:
        raise SystemExit("Gitee attachment verification failed")
    gitee("PATCH", endpoint, tag_name="latest", name=title, body=body, prerelease="false")
    print(f"Published https://gitee.com/{OWNER}/{REPO}/releases/tag/latest")


if __name__ == "__main__":
    sync(json.loads(subprocess.check_output(["gh", "api", "repos/{owner}/{repo}/releases/tags/latest"])))
