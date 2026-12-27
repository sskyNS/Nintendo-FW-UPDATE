"""Mirror only the latest GitHub firmware release to Gitee."""
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import time

import requests

OWNER = "sskyswitch"
REPO = "Nintendo-FW-UPDATE"
PROJECT = f"/repos/{OWNER}/{REPO}"
RELEASES = PROJECT + "/releases"
PART_SIZE = 10_000_000
ZIP = Path("Firmware.zip")


def gitee(method, route, *, optional=False, files=None, **fields):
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
    if response.status_code in (408, 429, 500, 502, 503, 504):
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
        return {a["name"]: a for a in gitee("GET", upload, per_page=100)
                if re.fullmatch(r"Firmware\.zip(?:\.\d{3})?", a["name"])}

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
        # Clear all old parts before allowing retries to reuse same-sized uploads.
        gitee("PATCH", endpoint, **{**fields, "body": "同步中，暂勿下载。<!-- firmware-pending:reset -->"})
        for old in existing.values():
            gitee("DELETE", f"{upload}/{old['id']}")
        existing = {}
        gitee("PATCH", endpoint, **fields)

    with ZIP.open("rb") as stream:
        for index, (name, length) in enumerate(parts.items()):
            old = existing.get(name)
            if old and old["size"] == length and pending in release["body"]:
                continue
            if old:
                gitee("DELETE", f"{upload}/{old['id']}")
            stream.seek(index * PART_SIZE)
            payload = stream.read(length)
            for attempt in range(1, 5):
                print(f"Uploading {name} ({length} bytes), attempt {attempt}", flush=True)
                try:
                    gitee("POST", upload, files={"file": (name, payload)})
                    break
                except ConnectionError as exc:
                    print(f"::warning::{exc}", flush=True)
                    time.sleep(5 * attempt)
                    # The server may have stored the part before the connection broke.
                    saved = attachments().get(name)
                    if saved and saved["size"] == length:
                        break
                    if saved or attempt == 4:
                        raise
    for name in existing.keys() - parts.keys():
        gitee("DELETE", f"{upload}/{existing[name]['id']}")
    if {n: a["size"] for n, a in attachments().items()} != parts:
        raise SystemExit("Gitee attachment verification failed")
    gitee("PATCH", endpoint, tag_name="latest", name=title, body=body, prerelease="false")
    print(f"Published https://gitee.com/{OWNER}/{REPO}/releases/tag/latest")


if __name__ == "__main__":
    sync(json.loads(subprocess.check_output(["gh", "api", "repos/{owner}/{repo}/releases/tags/latest"])))
