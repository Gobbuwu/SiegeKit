#!/usr/bin/env python3
"""Offline single-shot MobSF static analyzer driver for SiegeKit (ADR 0116)."""

import glob
import http.client
import json
import os
import re
import secrets
import shutil
import subprocess  # nosec B404 -- fixed offline driver inside sandboxed container
import sys
import time
import urllib.parse
import uuid


MOBSF_HOME = "/home/mobsf/Mobile-Security-Framework-MobSF"
CONTAINER_TMP = "/tmp"  # nosec B108 -- isolated per-run container private tmpfs (ADR 0039)
JAVA_TMP = os.path.join(CONTAINER_TMP, "java-tmp")
HOST = "127.0.0.1"
PORT = 8000
CHUNK_SIZE = 65536


def _symlink_tools():
    src_tools = "/home/mobsf/.MobSF/tools"
    dst_tools = os.path.join(CONTAINER_TMP, ".MobSF", "tools")
    os.makedirs(dst_tools, exist_ok=True)
    if not os.path.isdir(src_tools):
        return
    for name in os.listdir(src_tools):
        src = os.path.join(src_tools, name)
        dst = os.path.join(dst_tools, name)
        if not os.path.lexists(dst):
            os.symlink(src, dst)


def _read_log_tail(log_path, max_bytes=2000):
    try:
        with open(log_path, "r", encoding="utf-8", errors="replace") as f:
            return f.read()[-max_bytes:]
    except OSError:
        return ""


def _api_request(path, api_key, log_path, data=None, headers=None, timeout=240):
    req_headers = {"Authorization": api_key}
    if headers:
        req_headers.update(headers)
    method = "POST" if data is not None else "GET"
    conn = http.client.HTTPConnection(HOST, PORT, timeout=timeout)
    try:
        conn.request(method, path, body=data, headers=req_headers)
        resp = conn.getresponse()
        raw = resp.read()
        if resp.status >= 400:
            tail = _read_log_tail(log_path)
            if tail:
                sys.stderr.write(f"MobSF gunicorn log tail:\n{tail}\n")
            raise RuntimeError(
                f"MobSF API {path} returned HTTP {resp.status}: {raw.decode('utf-8', errors='replace')[:400]}"
            )
        return resp.status, raw
    except RuntimeError:
        raise
    except Exception:
        tail = _read_log_tail(log_path)
        if tail:
            sys.stderr.write(f"MobSF gunicorn log tail:\n{tail}\n")
        raise
    finally:
        conn.close()


def _wait_ready(proc, api_key, log_path):
    deadline = time.monotonic() + 60.0
    last_err = None
    while time.monotonic() < deadline:
        rc = proc.poll()
        if rc is not None:
            raise RuntimeError(f"MobSF server exited early with code {rc}: {_read_log_tail(log_path, 1000)}")
        conn = http.client.HTTPConnection(HOST, PORT, timeout=5)
        try:
            conn.request("GET", "/api/v1/scans", headers={"Authorization": api_key})
            resp = conn.getresponse()
            resp.read()
            if resp.status == 200:
                return
            last_err = f"HTTP {resp.status}"
        except Exception as exc:  # noqa: BLE001
            last_err = exc
        finally:
            conn.close()
        time.sleep(0.25)
    raise RuntimeError(f"MobSF server did not become ready within 60s: {last_err}")


def _multipart_upload(input_path, api_key, log_path):
    boundary = "----SiegeKitBoundary" + uuid.uuid4().hex
    filename = os.path.basename(input_path)
    file_size = os.path.getsize(input_path)
    head = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="file"; filename="{filename}"\r\n'
        "Content-Type: application/octet-stream\r\n\r\n"
    ).encode("utf-8")
    tail = f"\r\n--{boundary}--\r\n".encode("utf-8")
    total_len = len(head) + file_size + len(tail)

    conn = http.client.HTTPConnection(HOST, PORT, timeout=180)
    try:
        conn.putrequest("POST", "/api/v1/upload")
        conn.putheader("Authorization", api_key)
        conn.putheader("Content-Type", f"multipart/form-data; boundary={boundary}")
        conn.putheader("Content-Length", str(total_len))
        conn.endheaders()
        conn.send(head)
        with open(input_path, "rb") as f:
            while True:
                chunk = f.read(CHUNK_SIZE)
                if not chunk:
                    break
                conn.send(chunk)
        conn.send(tail)
        resp = conn.getresponse()
        raw = resp.read()
        if resp.status != 200:
            tail_log = _read_log_tail(log_path)
            if tail_log:
                sys.stderr.write(f"MobSF gunicorn log tail:\n{tail_log}\n")
            raise RuntimeError(f"MobSF upload returned HTTP {resp.status}: {raw.decode('utf-8', errors='replace')[:400]}")
    except RuntimeError:
        raise
    except Exception:
        tail_log = _read_log_tail(log_path)
        if tail_log:
            sys.stderr.write(f"MobSF gunicorn log tail:\n{tail_log}\n")
        raise
    finally:
        conn.close()

    info = json.loads(raw.decode("utf-8"))
    if "hash" not in info or not info["hash"]:
        raise RuntimeError(f"MobSF upload response missing hash: {info}")
    return info["hash"]


def _resolve_aapt2():
    for candidate in (
        shutil.which("aapt2"),
        "/usr/bin/aapt2",
        "/usr/lib/android-sdk/build-tools/debian/aapt2",
    ):
        if candidate and os.path.isfile(candidate):
            return candidate
    raise RuntimeError("aapt2 binary not found inside MobSF image")


def _resolve_bundletool():
    pinned = f"{MOBSF_HOME}/mobsf/StaticAnalyzer/tools/bundletool-all-1.17.2.jar"
    if os.path.isfile(pinned):
        return pinned
    candidates = sorted(glob.glob(f"{MOBSF_HOME}/mobsf/StaticAnalyzer/tools/bundletool-all-*.jar"))
    if candidates:
        return candidates[-1]
    raise RuntimeError("bundletool jar not found inside MobSF image")


def _preconvert_aab(app_hash, env):
    if not re.fullmatch(r"[0-9a-fA-F]{32,64}", app_hash):
        raise RuntimeError(f"unexpected MobSF upload hash: {app_hash!r}")
    upload_dir = os.path.join(CONTAINER_TMP, ".MobSF", "uploads", app_hash)
    aab_path = os.path.join(upload_dir, f"{app_hash}.aab")
    apks_path = os.path.join(upload_dir, f"{app_hash}.apks")
    if not os.path.isfile(aab_path):
        raise RuntimeError(f"uploaded AAB not found at {aab_path}")
    java_bin = shutil.which("java") or "/jdk-27.0.1.1/bin/java"
    aapt2 = _resolve_aapt2()
    bundletool = _resolve_bundletool()
    res = subprocess.run(  # nosec B603 -- fixed argv without shell inside sandboxed container
        [
            java_bin,
            "-XX:+IgnoreUnrecognizedVMOptions",
            "-XX:-UseBASE64Intrinsics",
            "-jar",
            bundletool,
            "build-apks",
            f"--bundle={aab_path}",
            f"--output={apks_path}",
            "--mode=universal",
            f"--aapt2={aapt2}",
        ],
        cwd=MOBSF_HOME,
        env=env,
        capture_output=True,
        text=True,
        timeout=300,
    )
    if res.returncode != 0 or not os.path.isfile(apks_path):
        detail = ((res.stderr or "") + "\n" + (res.stdout or "")).strip()[-1000:]
        sys.stderr.write(f"bundletool build-apks failed (rc={res.returncode}):\n{detail}\n")
        raise RuntimeError(f"bundletool build-apks failed with code {res.returncode}: {detail[-300:]}")


def main():
    if len(sys.argv) != 3:
        raise SystemExit(f"usage: {sys.argv[0]} INPUT_APP OUTPUT_JSON")
    input_path = sys.argv[1]
    output_path = sys.argv[2]

    os.makedirs(JAVA_TMP, exist_ok=True)
    os.environ["HOME"] = CONTAINER_TMP
    os.environ["TMPDIR"] = JAVA_TMP
    os.environ["JAVA_TOOL_OPTIONS"] = f"-XX:-UseBASE64Intrinsics -Djava.io.tmpdir={JAVA_TMP}"
    os.environ["MOBSF_DISABLE_AUTHENTICATION"] = "0"
    api_key = secrets.token_hex(32)
    os.environ["MOBSF_API_KEY"] = api_key

    _symlink_tools()

    env = os.environ.copy()
    subprocess.run(  # nosec B603 -- fixed argv without shell inside sandboxed container
        [sys.executable, "-c", "import mobsf.MobSF.settings"],
        cwd=MOBSF_HOME,
        env=env,
        check=True,
    )
    cfg_path = os.path.join(CONTAINER_TMP, ".MobSF", "config.py")
    with open(cfg_path, "a", encoding="utf-8") as cfg:
        cfg.write("\nMIGRATION_MODULES = {'StaticAnalyzer': None}\n")

    for step in (
        ["manage.py", "migrate", "--run-syncdb", "--noinput"],
        ["manage.py", "createsuperuser", "--noinput", "--email", ""],
        ["manage.py", "create_roles"],
    ):
        subprocess.run([sys.executable, *step], cwd=MOBSF_HOME, env=env, check=True)  # nosec B603 -- fixed argv without shell inside sandboxed container

    log_path = os.path.join(CONTAINER_TMP, "mobsf-gunicorn.log")
    with open(log_path, "wb") as log_file:
        proc = subprocess.Popen(  # nosec B603 -- fixed argv without shell inside sandboxed container
            [
                shutil.which("gunicorn") or "gunicorn",
                "--config",
                "scripts/gunicorn_config.py",
                "-b",
                f"{HOST}:{PORT}",
                "mobsf.MobSF.wsgi:application",
                "--workers=1",
                "--threads=4",
                "--timeout=540",
                "--worker-tmp-dir=/dev/shm",
            ],
            cwd=MOBSF_HOME,
            env=env,
            stdout=log_file,
            stderr=subprocess.STDOUT,
        )
        try:
            _wait_ready(proc, api_key, log_path)
            app_hash = _multipart_upload(input_path, api_key, log_path)
            if input_path.lower().endswith(".aab"):
                _preconvert_aab(app_hash, env)
            form = urllib.parse.urlencode({"hash": app_hash}).encode("utf-8")
            form_hdr = {"Content-Type": "application/x-www-form-urlencoded"}
            _api_request("/api/v1/scan", api_key, log_path, data=form, headers=form_hdr, timeout=540)
            _, report_bytes = _api_request("/api/v1/report_json", api_key, log_path, data=form, headers=form_hdr, timeout=120)
            tmp_out = output_path + ".tmp"
            with open(tmp_out, "wb") as out:
                out.write(report_bytes)
            os.replace(tmp_out, output_path)
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)


if __name__ == "__main__":
    main()
