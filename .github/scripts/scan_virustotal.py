#!/usr/bin/env python3
"""
Automated VirusTotal v3 scanner for Neodym release packages (*.apk, *.ipa).
Reads VIRUSTOTAL_API_KEY from the environment (never stored in the repository)
and writes public-safe scan summaries to virustotal.json.
"""

from __future__ import annotations

import hashlib
import json
import mimetypes
import os
import sys
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path

VT_BASE = "https://www.virustotal.com/api/v3"
DIRECT_UPLOAD_LIMIT = 32 * 1024 * 1024  # 32 MB
POLL_INTERVAL_SEC = 15
POLL_TIMEOUT_SEC = 300


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def vt_request(
    url: str,
    api_key: str,
    method: str = "GET",
    data: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict]:
    req_headers = {"x-apikey": api_key, "accept": "application/json"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            body = resp.read().decode("utf-8")
            return resp.status, json.loads(body) if body else {}
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(body) if body else {}
        except json.JSONDecodeError:
            parsed = {"raw": body}
        return e.code, parsed


def build_multipart_file(field_name: str, path: Path) -> tuple[bytes, str]:
    boundary = f"----NeodymVT{uuid.uuid4().hex}"
    content_type = mimetypes.guess_type(path.name)[0] or "application/octet-stream"
    file_bytes = path.read_bytes()
    parts = [
        f"--{boundary}\r\n".encode("utf-8"),
        f'Content-Disposition: form-data; name="{field_name}"; filename="{path.name}"\r\n'.encode("utf-8"),
        f"Content-Type: {content_type}\r\n\r\n".encode("utf-8"),
        file_bytes,
        f"\r\n--{boundary}--\r\n".encode("utf-8"),
    ]
    return b"".join(parts), f"multipart/form-data; boundary={boundary}"


def upload_and_wait(path: Path, api_key: str) -> bool:
    size = path.stat().st_size
    if size > DIRECT_UPLOAD_LIMIT:
        status, resp = vt_request(f"{VT_BASE}/files/upload_url", api_key)
        if status != 200 or "data" not in resp:
            print(f"  [!] Failed to get large upload URL for {path.name}: HTTP {status}", file=sys.stderr)
            return False
        upload_url = resp["data"]
    else:
        upload_url = f"{VT_BASE}/files"

    print(f"  [*] Uploading {path.name} ({size:,} bytes) to VirusTotal...")
    body, content_type = build_multipart_file("file", path)
    status, resp = vt_request(
        upload_url,
        api_key,
        method="POST",
        data=body,
        headers={"Content-Type": content_type},
    )
    if status not in (200, 201) or "data" not in resp:
        print(f"  [!] Upload failed for {path.name}: HTTP {status}", file=sys.stderr)
        return False

    analysis_id = resp["data"].get("id")
    if not analysis_id:
        return False

    print(f"  [*] Analysis queued ({analysis_id}), waiting for completion...")
    deadline = time.time() + POLL_TIMEOUT_SEC
    while time.time() < deadline:
        time.sleep(POLL_INTERVAL_SEC)
        a_status, a_resp = vt_request(f"{VT_BASE}/analyses/{analysis_id}", api_key)
        if a_status != 200:
            continue
        state = a_resp.get("data", {}).get("attributes", {}).get("status")
        print(f"  [*] Analysis status for {path.name}: {state}")
        if state == "completed":
            return True
    print(f"  [!] Timed out waiting for analysis of {path.name}; result will be available on next run.")
    return False


def parse_file_report(path: Path, digest: str, resp: dict) -> dict:
    attrs = resp.get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})
    malicious = int(stats.get("malicious", 0))
    suspicious = int(stats.get("suspicious", 0))
    undetected = int(stats.get("undetected", 0))
    harmless = int(stats.get("harmless", 0))
    # Count only engines that returned a verdict (matches VirusTotal UI denominator)
    total = malicious + suspicious + undetected + harmless

    ts = attrs.get("last_analysis_date")
    last_date = (
        datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        if isinstance(ts, (int, float))
        else None
    )

    if total == 0:
        verdict = "pending"
    elif malicious == 0 and suspicious == 0:
        verdict = "clean"
    else:
        verdict = "flagged"

    return {
        "filename": path.name,
        "sha256": digest,
        "size": path.stat().st_size,
        "status": verdict,
        "malicious": malicious,
        "suspicious": suspicious,
        "undetected": undetected,
        "harmless": harmless,
        "total": total,
        "lastAnalysisDate": last_date,
        "reportUrl": f"https://www.virustotal.com/gui/file/{digest}",
    }


def scan_artifact(path: Path, api_key: str) -> dict:
    digest = sha256_file(path)
    print(f"[*] Checking {path.name} (SHA-256: {digest[:16]}...)")
    status, resp = vt_request(f"{VT_BASE}/files/{digest}", api_key)

    if status == 404:
        print(f"  [*] Not found in VirusTotal database yet; submitting file...")
        uploaded = upload_and_wait(path, api_key)
        if uploaded:
            status, resp = vt_request(f"{VT_BASE}/files/{digest}", api_key)

    if status == 200 and "data" in resp:
        result = parse_file_report(path, digest, resp)
        print(
            f"  [+] Result: {result['malicious']}/{result['total']} malicious, "
            f"{result['suspicious']} suspicious ({result['status']})"
        )
        return result

    print(f"  [!] Could not retrieve completed report for {path.name} (HTTP {status}).")
    return {
        "filename": path.name,
        "sha256": digest,
        "size": path.stat().st_size,
        "status": "pending",
        "malicious": 0,
        "suspicious": 0,
        "undetected": 0,
        "harmless": 0,
        "total": 0,
        "lastAnalysisDate": None,
        "reportUrl": f"https://www.virustotal.com/gui/file/{digest}",
    }


def find_latest_file(root: Path, ext: str) -> Path | None:
    matches = sorted(
        root.glob(f"*{ext}"),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    return matches[0] if matches else None


def main() -> int:
    api_key = os.environ.get("VIRUSTOTAL_API_KEY", "").strip()
    if not api_key:
        print("Error: VIRUSTOTAL_API_KEY environment variable is not set.", file=sys.stderr)
        return 1

    root = Path(__file__).resolve().parents[2]
    files_data: dict[str, dict] = {}

    apk = find_latest_file(root, ".apk")
    if apk:
        files_data["android"] = scan_artifact(apk, api_key)

    ipa = find_latest_file(root, ".ipa")
    if ipa:
        if apk:
            time.sleep(2)  # Respect free-tier rate limit (4 req/min)
        files_data["ios"] = scan_artifact(ipa, api_key)

    output = {
        "updatedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "files": files_data,
    }

    out_path = root / "virustotal.json"
    out_path.write_text(json.dumps(output, indent=2) + "\n", encoding="utf-8")
    print(f"[+] Wrote {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
