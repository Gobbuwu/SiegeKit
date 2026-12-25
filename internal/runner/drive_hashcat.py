#!/usr/bin/env python3
"""Offline single-shot hashcat CPU driver for SiegeKit (ADR 0117)."""

import json
import os
import shutil
import subprocess  # nosec B404 -- fixed offline driver inside sandboxed container
import sys
import tempfile


HASHCAT_BIN = "/siegekit/files/hashcat/bin/hashcat"


def _tail_line(text, limit=500):
    lines = [line.strip() for line in (text or "").splitlines() if line.strip()]
    if not lines:
        return ""
    return lines[-1][-limit:]


def _clear_pocl_cache():
    cache_dir = os.environ.get("POCL_CACHE_DIR", "")
    if not cache_dir.startswith("/siegekit/scratch/") or not os.path.isdir(cache_dir):
        return
    for name in os.listdir(cache_dir):
        target = os.path.join(cache_dir, name)
        if os.path.isdir(target) and not os.path.islink(target):
            shutil.rmtree(target, ignore_errors=True)
        else:
            try:
                os.unlink(target)
            except OSError:
                pass


def main():
    if len(sys.argv) != 3:
        sys.stderr.write("usage: drive_hashcat.py INPUT_DIR OUTPUT_JSON\n")
        sys.exit(2)

    input_dir = sys.argv[1]
    output_path = sys.argv[2]

    with open(os.path.join(input_dir, "jobs.json"), "r", encoding="utf-8") as jf:
        jobs = json.load(jf)

    modes = jobs.get("modes", [])
    wordlist_path = jobs["wordlist"]
    tmp_dir = tempfile.mkdtemp(prefix="hc-")
    results = []
    try:
        for raw_mode in modes:
            mode = int(raw_mode)
            hashes_path = os.path.join(input_dir, f"{mode}.hashes")
            mode_out = os.path.join(tmp_dir, f"cracked-{mode}.txt")
            cmd = [
                HASHCAT_BIN,
                "-a",
                "0",
                "-m",
                str(mode),
                "-D",
                "1",
                "--potfile-disable",
                "--logfile-disable",
                "--hwmon-disable",
                "--restore-disable",
                "--quiet",
                f"--outfile={mode_out}",
                "--outfile-format=1",
                hashes_path,
                wordlist_path,
            ]
            proc = subprocess.run(cmd, capture_output=True, text=True, check=False)  # nosec B603 -- fixed argv without shell inside sandboxed container
            cracked = []
            if os.path.isfile(mode_out):
                with open(mode_out, "r", encoding="utf-8", errors="replace") as cf:
                    for line in cf:
                        val = line.strip()
                        if val:
                            cracked.append(val)
            err_msg = ""
            if proc.returncode not in (0, 1):
                err_msg = _tail_line(proc.stderr) or _tail_line(proc.stdout)
            results.append(
                {
                    "mode": mode,
                    "exit_code": proc.returncode,
                    "cracked_hashes": cracked,
                    "error": err_msg,
                }
            )
        tmp_out = output_path + ".tmp"
        with open(tmp_out, "w", encoding="utf-8") as out:
            json.dump({"results": results}, out)
        os.chmod(tmp_out, 0o644)
        os.replace(tmp_out, output_path)
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        _clear_pocl_cache()


if __name__ == "__main__":
    main()
