"""Mihomo helpers: config validation and real tunnel delay rounds via its API."""

from __future__ import annotations

import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode
from urllib.request import ProxyHandler, Request, build_opener

from .models import Proxy
from .render import TEST_URL, TEST_URLS, dump_yaml, test_config, to_mihomo


def _opener():
    return build_opener(ProxyHandler({}))


def mihomo_version(binary: str) -> str:
    try:
        out = subprocess.run([binary, "-v"], capture_output=True, text=True, timeout=10)
        text = (out.stdout + "\n" + out.stderr).strip().splitlines()
        return text[0] if text else "unknown"
    except Exception:
        return "unknown"


def _test_config_file(binary: str, proxies: list[Proxy], workdir: str) -> bool:
    conf = os.path.join(workdir, "validate.yaml")
    with open(conf, "w", encoding="utf-8") as fh:
        fh.write(dump_yaml({"proxies": [to_mihomo(p) for p in proxies], "rules": ["MATCH,DIRECT"]}))
    try:
        res = subprocess.run([binary, "-t", "-d", workdir, "-f", conf], capture_output=True, text=True, timeout=45)
        return res.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def filter_valid(binary: str, proxies: list[Proxy], workdir: str) -> list[Proxy]:
    """Drop proxies that Mihomo refuses to parse, using recursive bisection."""
    if not proxies:
        return []
    if _test_config_file(binary, proxies, workdir):
        return proxies
    if len(proxies) == 1:
        return []
    mid = len(proxies) // 2
    return filter_valid(binary, proxies[:mid], workdir) + filter_valid(binary, proxies[mid:], workdir)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_ready(port: int, process: subprocess.Popen, log_path: str, secret: str = "", timeout: float = 20.0) -> None:
    opener = _opener()
    deadline = time.monotonic() + timeout
    last_err = ""
    headers = {"Authorization": f"Bearer {secret}"} if secret else {}
    while time.monotonic() < deadline:
        if process.poll() is not None:
            tail = Path(log_path).read_text(errors="ignore")[-1200:] if Path(log_path).exists() else ""
            raise RuntimeError(f"mihomo exited early ({process.returncode}): {tail}")
        try:
            req = Request(f"http://127.0.0.1:{port}/version", headers=headers)
            with opener.open(req, timeout=1) as resp:
                if resp.status == 200:
                    return
        except Exception as exc:  # noqa: BLE001 - controller is still booting
            last_err = str(exc)
        time.sleep(0.2)
    raise RuntimeError(f"mihomo controller did not start: {last_err}")


def _delay_request(port: int, secret: str, name: str, timeout_ms: int, url: str) -> int | None:
    query = urlencode({"timeout": timeout_ms, "url": url})
    endpoint = f"http://127.0.0.1:{port}/proxies/{quote(name, safe='')}/delay?{query}"
    req = Request(endpoint, headers={"Authorization": f"Bearer {secret}"})
    try:
        with _opener().open(req, timeout=timeout_ms / 1000 + 4) as resp:
            if resp.status != 200:
                return None
            data = json.loads(resp.read().decode("utf-8", "ignore"))
            delay = int(data.get("delay", 0))
            return delay if delay > 0 else None
    except (HTTPError, URLError, TimeoutError, OSError, ValueError, socket.timeout):
        return None


def measure_delays(
    binary: str,
    proxies: list[Proxy],
    *,
    rounds: int = 3,
    timeout_ms: int = 4000,
    workers: int = 24,
    urls: tuple[str, ...] = TEST_URLS,
    round_pause: float = 1.5,
) -> dict[str, list[int]]:
    """Start one Mihomo with all proxies and test every proxy through real tunnel rounds."""
    results: dict[str, list[int]] = {p.name: [] for p in proxies}
    if not proxies:
        return results
    port = _free_port()
    secret = secrets.token_urlsafe(24)
    with tempfile.TemporaryDirectory(prefix="freeworld-mihomo-") as tmp:
        config_path = os.path.join(tmp, "config.yaml")
        log_path = os.path.join(tmp, "mihomo.log")
        with open(config_path, "w", encoding="utf-8") as fh:
            fh.write(dump_yaml(test_config(proxies, port, secret)))
        log_fh = open(log_path, "wb")
        process = subprocess.Popen([binary, "-d", tmp, "-f", config_path], stdout=log_fh, stderr=subprocess.STDOUT)
        try:
            _wait_ready(port, process, log_path, secret)
            for round_index in range(rounds):
                round_url = urls[round_index % len(urls)] if urls else TEST_URL
                with ThreadPoolExecutor(max_workers=workers) as pool:
                    futures = {
                        pool.submit(_delay_request, port, secret, p.name, timeout_ms, round_url): p.name
                        for p in proxies
                    }
                    for fut in as_completed(futures):
                        name = futures[fut]
                        try:
                            delay = fut.result()
                        except Exception:  # noqa: BLE001
                            delay = None
                        if delay is not None:
                            results[name].append(delay)
                if round_index + 1 < rounds and round_pause > 0:
                    time.sleep(round_pause)
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
            log_fh.close()
    return results


def validate_client_config(binary: str, yaml_text: str, workdir: str | None = None) -> bool:
    with tempfile.TemporaryDirectory(prefix="freeworld-test-") as tmp:
        work = workdir or tmp
        conf = os.path.join(tmp, "client.yaml")
        Path(conf).write_text(yaml_text, encoding="utf-8")
        try:
            res = subprocess.run([binary, "-t", "-d", work, "-f", conf], capture_output=True, text=True, timeout=60)
            return res.returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            return False
