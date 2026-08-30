#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Thin Windows launcher wrapper for ATLAS-Gen."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import socket
import time
import urllib.request
import urllib.error
import webbrowser
import re
from datetime import datetime


EXIT_OK = 0
EXIT_FAILURE = 1
EXIT_CONFIG = 2
EXIT_UNREACHABLE = 3
EXIT_INTERRUPTED = 130

FRONTEND_URL = "http://127.0.0.1:8501"
BACKEND_HEALTH_URL = "http://127.0.0.1:8000/health"
OLLAMA_TAGS_URL = "http://127.0.0.1:11434/api/tags"
OLLAMA_MODEL = "t-tech/T-lite-it-2.1:q5_0"

REQUIRED_ROOT_FILES = (
    "scripts/windows/setup_atlas_env.ps1",
    "scripts/windows/start_atlas_all.ps1",
    "scripts/windows/stop_atlas_all.ps1",
    "backend/main.py",
    "frontend/app.py",
    "requirements-deploy.txt",
)

POWERSHELL_SCRIPTS = {
    "setup": "scripts/windows/setup_atlas_env.ps1",
    "start": "scripts/windows/start_atlas_all.ps1",
    "stop": "scripts/windows/stop_atlas_all.ps1",
}

PID_METADATA = {
    "backend": "runtime_data/launcher_state/backend.pid.json",
    "frontend": "runtime_data/launcher_state/frontend.pid.json",
    "ollama": "runtime_data/launcher_state/ollama.pid.json",
}

KNOWN_LOGS = (
    "runtime_data/setup_logs/setup_env.log",
    "runtime_data/launcher_logs/launcher_start.log",
    "runtime_data/launcher_logs/launcher_stop.log",
    "runtime_data/launcher_logs/backend.log",
    "runtime_data/launcher_logs/backend.stderr.log",
    "runtime_data/launcher_logs/frontend.log",
    "runtime_data/launcher_logs/frontend.stderr.log",
    "runtime_data/launcher_logs/ollama.log",
    "runtime_data/launcher_logs/ollama.stderr.log",
    "runtime_data/launcher_logs/neo4j_seed.log",
)

CLI_COMMAND_LOG_DIR = Path("runtime_data") / "launcher_logs" / "cli_commands"
COMMAND_TAIL_INTERVAL_SECONDS = 0.2


class LauncherError(Exception):
    def __init__(self, message, exit_code=EXIT_CONFIG):
        super().__init__(message)
        self.exit_code = exit_code


def redact_text(text):
    if text is None:
        return text
    safe = str(text)
    replacements = (
        (r"(?i)(NEO4J_AUTH\s*[:=]\s*)([^\s,;]+)", r"\1<redacted>"),
        (r"(?i)((?:password|passwd|pwd|token|bot_token|chat_id|api_key|secret)\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;]+)", r"\1<redacted>"),
        (r"(?i)(Authorization\s*[:=]\s*)(Bearer\s+)?[A-Za-z0-9._~+/=-]+", r"\1<redacted>"),
        (r"(?i)(\"(?:password|passwd|pwd|token|bot_token|chat_id|api_key|secret)\"\s*:\s*)\"[^\"]*\"", r"\1\"<redacted>\""),
        (r"://([^:/@\s]+):([^/@\s]+)@", r"://<redacted>@"),
    )
    for pattern, repl in replacements:
        safe = re.sub(pattern, repl, safe)
    return safe


def normalize_path(path_value):
    return Path(path_value).expanduser().resolve(strict=False)


def validate_install_root(root):
    missing = []
    for rel_path in REQUIRED_ROOT_FILES:
        if not (root / rel_path).exists():
            missing.append(rel_path)
    return missing


def find_project_root():
    candidates = []

    if getattr(sys, "frozen", False):
        exe_dir = normalize_path(sys.executable).parent
        candidates.append(exe_dir)
        candidates.append(exe_dir.parent)
    else:
        try:
            candidates.append(normalize_path(__file__).parent.parent)
        except NameError:
            pass

    candidates.append(normalize_path(Path.cwd()))
    candidates.append(normalize_path(Path.cwd()).parent)

    seen = set()
    for candidate in candidates:
        key = str(candidate).lower()
        if key in seen:
            continue
        seen.add(key)
        if not validate_install_root(candidate):
            return candidate
    return None


def resolve_install_root(args):
    diagnostics = []

    explicit = getattr(args, "install_root", None)
    if explicit:
        root = normalize_path(explicit)
        missing = validate_install_root(root)
        if missing:
            raise LauncherError(
                "InstallRoot некорректен: отсутствуют файлы проекта: " + ", ".join(missing),
                EXIT_CONFIG,
            )
        return root

    env_root = os.environ.get("ATLAS_GEN_HOME")
    if env_root:
        candidate = normalize_path(env_root)
        missing = validate_install_root(candidate)
        if not missing:
            return candidate
        diagnostics.append("ATLAS_GEN_HOME задан, но не похож на корень ATLAS-Gen.")

    discovered = find_project_root()
    if discovered is not None:
        return discovered

    detail = " ".join(diagnostics)
    if detail:
        detail = " " + detail
    raise LauncherError(
        "Не удалось определить InstallRoot. Укажите --install-root PATH." + detail,
        EXIT_CONFIG,
    )


def ensure_log_dir(root):
    log_dir = root / "runtime_data" / "launcher_logs"
    if os.environ.get("ATLAS_LAUNCHER_WRITE_LOGS") == "1":
        log_dir.mkdir(parents=True, exist_ok=True)
    return log_dir


def write_launcher_log(root, message, enabled):
    if not enabled:
        return
    log_dir = ensure_log_dir(root)
    if not log_dir.exists():
        return
    log_path = log_dir / "atlas_launcher.log"
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with log_path.open("a", encoding="utf-8") as handle:
        handle.write("[%s] %s\n" % (stamp, redact_text(message)))


def powershell_output_encoding():
    if os.name == "nt":
        return "cp866"
    return "utf-8"


def decode_powershell_output(raw):
    if isinstance(raw, str):
        return raw
    preferred = ("utf-8-sig", "utf-8", powershell_output_encoding(), "cp1251")
    errors = []
    for encoding in preferred:
        try:
            return raw.decode(encoding)
        except UnicodeError as exc:
            errors.append("%s: %s" % (encoding, exc))
    return raw.decode(powershell_output_encoding(), errors="replace")


def command_log_path(root, key):
    safe_key = re.sub(r"[^A-Za-z0-9_-]+", "_", str(key)).strip("_") or "command"
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    log_dir = root / CLI_COMMAND_LOG_DIR
    candidate = log_dir / ("%s_%s.log" % (safe_key, timestamp))
    if candidate.exists():
        candidate = log_dir / ("%s_%s_%s.log" % (safe_key, timestamp, os.getpid()))
    return candidate


def emit_output(raw_line, stream, root, log_enabled):
    line = decode_powershell_output(raw_line)
    safe = redact_text(line)
    print(safe, file=stream, end="", flush=True)
    write_launcher_log(root, safe.rstrip("\r\n"), log_enabled)


def tail_command_log(log_path, offset, pending_bytes, stream, root, log_enabled, flush=False):
    try:
        with log_path.open("rb") as handle:
            handle.seek(offset)
            chunk = handle.read()
    except OSError:
        return offset, pending_bytes

    offset += len(chunk)
    if not chunk and not (flush and pending_bytes):
        return offset, pending_bytes

    pending_bytes += chunk
    lines = pending_bytes.splitlines(keepends=True)
    if not flush and lines and not lines[-1].endswith((b"\n", b"\r")):
        pending_bytes = lines.pop()
    else:
        pending_bytes = b""

    for raw_line in lines:
        emit_output(raw_line, stream, root, log_enabled)
    return offset, pending_bytes


def script_path(root, key):
    rel = POWERSHELL_SCRIPTS.get(key)
    if not rel:
        raise LauncherError("Неизвестный PowerShell script key: %s" % key, EXIT_CONFIG)
    path = root / rel
    if not path.exists():
        raise LauncherError("Не найден PowerShell script: %s" % path, EXIT_CONFIG)
    return path


def run_powershell_script(root, key, extra_args, args, log_enabled=False):
    ps_script = script_path(root, key)
    command = [
        "powershell.exe",
        "-NoProfile",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        str(ps_script),
        "-InstallRoot",
        str(root),
    ]
    command.extend(extra_args)

    env = os.environ.copy()
    env["ATLAS_GEN_HOME"] = str(root)
    env["PYTHONUNBUFFERED"] = "1"

    json_mode = bool(getattr(args, "json", False))
    stream = sys.stderr if json_mode else sys.stdout

    if getattr(args, "verbose", False):
        print("PowerShell command: %s" % " ".join(command), file=stream, flush=True)

    write_launcher_log(root, "start delegated command: %s" % key, log_enabled)
    log_path = command_log_path(root, key)
    log_offset = 0
    pending_bytes = b""
    process = None
    try:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with log_path.open("wb") as output_handle:
            process = subprocess.Popen(
                command,
                cwd=str(root),
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=output_handle,
                stderr=subprocess.STDOUT,
                shell=False,
                close_fds=True,
            )
        while True:
            log_offset, pending_bytes = tail_command_log(
                log_path,
                log_offset,
                pending_bytes,
                stream,
                root,
                log_enabled,
            )
            return_code = process.poll()
            if return_code is not None:
                exit_code = int(return_code)
                for _ in range(3):
                    time.sleep(0.05)
                    log_offset, pending_bytes = tail_command_log(
                        log_path,
                        log_offset,
                        pending_bytes,
                        stream,
                        root,
                        log_enabled,
                    )
                log_offset, pending_bytes = tail_command_log(
                    log_path,
                    log_offset,
                    pending_bytes,
                    stream,
                    root,
                    log_enabled,
                    flush=True,
                )
                break
            time.sleep(COMMAND_TAIL_INTERVAL_SECONDS)
        write_launcher_log(root, "delegated command finished with exit code %s" % exit_code, log_enabled)
        if exit_code == 0:
            return EXIT_OK
        return int(exit_code)
    except FileNotFoundError:
        print("PowerShell не найден. Запустите launcher на Windows с Windows PowerShell.", file=stream, flush=True)
        return EXIT_CONFIG
    except KeyboardInterrupt:
        print("", file=stream, flush=True)
        print("Операция прервана. Launcher не останавливает процессы напрямую.", file=stream, flush=True)
        print("Для остановки выполните: python tools/atlas_launcher.py stop", file=stream, flush=True)
        write_launcher_log(root, "delegated command interrupted", log_enabled)
        return EXIT_INTERRUPTED


def check_port(host, port, timeout_seconds=0.75):
    try:
        with socket.create_connection((host, port), timeout=timeout_seconds):
            return True
    except OSError:
        return False


def get_http_json(url, timeout_seconds=2.0):
    try:
        request = urllib.request.Request(url, headers={"Accept": "application/json"})
        with urllib.request.urlopen(request, timeout=timeout_seconds) as response:
            raw = response.read(1024 * 1024)
            text = raw.decode("utf-8", errors="replace")
            try:
                payload = json.loads(text) if text else None
            except json.JSONDecodeError:
                payload = None
            return {
                "ok": True,
                "http_status": getattr(response, "status", None),
                "json": payload,
                "text_excerpt": redact_text(text[:300]) if payload is None else None,
            }
    except urllib.error.HTTPError as exc:
        return {"ok": False, "http_status": exc.code, "error": redact_text(str(exc))}
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return {"ok": False, "http_status": None, "error": redact_text(str(exc))}


def get_http_json_with_retries(url, attempts=3, timeout_seconds=5.0, delay_seconds=0.75):
    last_result = None
    for attempt in range(max(1, attempts)):
        last_result = get_http_json(url, timeout_seconds=timeout_seconds)
        if last_result.get("ok"):
            if attempt:
                last_result["attempts"] = attempt + 1
            return last_result
        if attempt < attempts - 1:
            time.sleep(delay_seconds)
    if isinstance(last_result, dict):
        last_result["attempts"] = max(1, attempts)
    return last_result


def load_pid_json(path):
    encodings = ("utf-8-sig", "utf-16", "utf-16-le", "utf-8")
    raw = path.read_bytes()
    errors = []
    for encoding in encodings:
        try:
            text = raw.decode(encoding)
            text = text.lstrip("\ufeff").strip()
            return json.loads(text), encoding
        except (UnicodeError, json.JSONDecodeError) as exc:
            errors.append("%s: %s" % (encoding, exc))
    raise ValueError("; ".join(errors))


def read_pid_metadata(root):
    result = {}
    root_norm = str(root).lower()
    for name, rel_path in PID_METADATA.items():
        path = root / rel_path
        item = {
            "path": str(path),
            "exists": path.exists(),
            "valid_json": False,
            "pid": None,
            "install_root_matches": None,
            "process_exists": None,
        }
        if path.exists():
            try:
                data, encoding_used = load_pid_json(path)
                item["valid_json"] = isinstance(data, dict)
                item["encoding"] = encoding_used
                if isinstance(data, dict):
                    pid = data.get("pid") or data.get("process_id")
                    try:
                        item["pid"] = int(pid) if pid is not None else None
                    except (TypeError, ValueError):
                        item["pid"] = None
                    meta_root = data.get("install_root") or data.get("InstallRoot") or data.get("ATLAS_GEN_HOME")
                    if meta_root:
                        item["install_root_matches"] = str(normalize_path(meta_root)).lower() == root_norm
                    if item["pid"] is not None:
                        item["process_exists"] = check_pid_exists(item["pid"])
                else:
                    item["error"] = "PID metadata JSON is not an object"
            except (OSError, ValueError) as exc:
                item["error"] = redact_text(str(exc))
        result[name] = item
    return result


def check_pid_exists(pid):
    if pid is None:
        return None
    try:
        completed = subprocess.run(
            ["tasklist", "/FI", "PID eq %s" % int(pid), "/FO", "CSV", "/NH"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=4,
            shell=False,
        )
    except (OSError, subprocess.SubprocessError, ValueError):
        return None
    output = completed.stdout.strip()
    if not output:
        return False
    return re.search(r"(?<!\d)%s(?!\d)" % re.escape(str(pid)), output) is not None


def get_docker_status():
    status = {
        "cli_available": False,
        "daemon_available": False,
        "version": None,
        "running_containers": [],
        "error": None,
    }
    try:
        version = subprocess.run(
            ["docker", "--version"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            shell=False,
        )
        if version.returncode == 0:
            status["cli_available"] = True
            status["version"] = redact_text(version.stdout.strip())
        else:
            status["error"] = redact_text((version.stderr or version.stdout).strip())
            return status
    except FileNotFoundError:
        status["error"] = "docker CLI не найден"
        return status
    except (OSError, subprocess.SubprocessError) as exc:
        status["error"] = redact_text(str(exc))
        return status

    try:
        info = subprocess.run(
            ["docker", "info"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=6,
            shell=False,
        )
        if info.returncode == 0:
            status["daemon_available"] = True
        else:
            status["error"] = redact_text((info.stderr or info.stdout).strip())
            return status
    except (OSError, subprocess.SubprocessError) as exc:
        status["error"] = redact_text(str(exc))
        return status

    try:
        ps = subprocess.run(
            ["docker", "ps", "--format", "{{json .}}"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=6,
            shell=False,
        )
        if ps.returncode == 0:
            containers = []
            for line in ps.stdout.splitlines():
                if not line.strip():
                    continue
                try:
                    item = json.loads(line)
                    containers.append(
                        {
                            "names": redact_text(item.get("Names", "")),
                            "image": redact_text(item.get("Image", "")),
                            "status": redact_text(item.get("Status", "")),
                        }
                    )
                except json.JSONDecodeError:
                    containers.append({"raw": redact_text(line)})
            status["running_containers"] = containers
    except (OSError, subprocess.SubprocessError) as exc:
        status["ps_error"] = redact_text(str(exc))

    return status


def get_ollama_status():
    reachable = check_port("127.0.0.1", 11434)
    result = {
        "port_reachable": reachable,
        "api_ok": False,
        "model_present": None,
        "model": OLLAMA_MODEL,
        "model_count": None,
        "error": None,
    }
    if not reachable:
        result["error"] = "Ollama API недоступен"
        return result
    tags = get_http_json(OLLAMA_TAGS_URL)
    result["api_ok"] = bool(tags.get("ok"))
    if not tags.get("ok"):
        result["error"] = tags.get("error")
        return result
    models = tags.get("json", {}).get("models", []) if isinstance(tags.get("json"), dict) else []
    names = []
    for item in models:
        if isinstance(item, dict) and item.get("name"):
            names.append(str(item.get("name")))
    result["model_count"] = len(names)
    result["model_present"] = OLLAMA_MODEL in names
    return result


def get_status(root):
    ports = {
        "backend": {"host": "127.0.0.1", "port": 8000, "reachable": check_port("127.0.0.1", 8000)},
        "frontend": {"host": "127.0.0.1", "port": 8501, "reachable": check_port("127.0.0.1", 8501)},
        "neo4j_browser": {"host": "127.0.0.1", "port": 7474, "reachable": check_port("127.0.0.1", 7474)},
        "neo4j_bolt": {"host": "127.0.0.1", "port": 7687, "reachable": check_port("127.0.0.1", 7687)},
        "ollama": {"host": "127.0.0.1", "port": 11434, "reachable": check_port("127.0.0.1", 11434)},
    }

    backend_health = None
    if ports["backend"]["reachable"]:
        backend_health = get_http_json_with_retries(
            BACKEND_HEALTH_URL,
            attempts=3,
            timeout_seconds=5.0,
            delay_seconds=0.75,
        )

    return {
        "install_root": str(root),
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "ports": ports,
        "backend_health": backend_health,
        "ollama": get_ollama_status(),
        "docker": get_docker_status(),
        "pid_metadata": read_pid_metadata(root),
    }


def status_word(value):
    return "OK" if value else "OFF"


def print_status(status, as_json=False):
    if as_json:
        print(json.dumps(status, ensure_ascii=False, indent=2))
        return

    print("ATLAS-Gen status")
    print("InstallRoot: %s" % status["install_root"])
    print("")
    print("Порты:")
    for key, item in status["ports"].items():
        print("  %-14s %s:%s  %s" % (key, item["host"], item["port"], status_word(item["reachable"])))

    health = status.get("backend_health")
    if health is None:
        print("Backend /health: SKIP (порт backend недоступен)")
    elif health.get("ok"):
        print("Backend /health: OK")
    else:
        print("Backend /health: WARN (%s)" % redact_text(health.get("error") or health.get("http_status")))

    docker = status["docker"]
    if docker["daemon_available"]:
        print("Docker: OK (%s)" % (docker.get("version") or "version unknown"))
        print("Docker containers: %s running" % len(docker.get("running_containers", [])))
    elif docker["cli_available"]:
        print("Docker: WARN daemon unavailable. Docker Desktop может быть закрыт; launcher его не запускает.")
    else:
        print("Docker: WARN CLI unavailable")

    ollama = status["ollama"]
    if ollama["api_ok"]:
        model_state = "OK" if ollama.get("model_present") else "WARN model missing"
        print("Ollama: OK, model %s: %s" % (ollama["model"], model_state))
    else:
        print("Ollama: WARN API недоступен")

    print("PID metadata:")
    for name, item in status["pid_metadata"].items():
        if not item["exists"]:
            print("  %-8s missing" % name)
            continue
        if not item["valid_json"]:
            print("  %-8s invalid json" % name)
            continue
        pid = item.get("pid")
        proc = item.get("process_exists")
        root_ok = item.get("install_root_matches")
        print("  %-8s pid=%s process=%s install_root_match=%s" % (name, pid, proc, root_ok))


def open_frontend(root, args):
    if not check_port("127.0.0.1", 8501):
        print("Frontend недоступен. Сначала выполните: python tools/atlas_launcher.py start")
        return EXIT_UNREACHABLE
    webbrowser.open(FRONTEND_URL)
    print("Открыт frontend: %s" % FRONTEND_URL)
    return EXIT_OK


def known_log_files(root):
    result = []
    for rel_path in KNOWN_LOGS:
        path = root / rel_path
        item = {
            "path": str(path),
            "exists": path.exists(),
            "size": None,
            "modified": None,
        }
        if path.exists():
            try:
                stat = path.stat()
                item["size"] = stat.st_size
                item["modified"] = datetime.fromtimestamp(stat.st_mtime).isoformat(timespec="seconds")
            except OSError as exc:
                item["error"] = redact_text(str(exc))
        result.append(item)
    return result


def tail_file(path, line_count):
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return ["WARN: не удалось прочитать %s: %s" % (path, redact_text(str(exc)))]
    if line_count <= 0:
        return []
    return [redact_text(line) for line in text.splitlines()[-line_count:]]


def show_logs(root, args):
    logs = known_log_files(root)
    if getattr(args, "json", False):
        print(json.dumps({"install_root": str(root), "logs": logs}, ensure_ascii=False, indent=2))
        return EXIT_OK

    tail_count = getattr(args, "tail", None)
    print("ATLAS-Gen logs")
    for item in logs:
        if item["exists"]:
            print("OK   %s  size=%s modified=%s" % (item["path"], item["size"], item["modified"]))
        else:
            print("MISS %s" % item["path"])

    if tail_count is not None:
        print("")
        print("Tail: last %s lines" % tail_count)
        for item in logs:
            if not item["exists"]:
                continue
            print("")
            print("===== %s =====" % item["path"])
            for line in tail_file(item["path"], tail_count):
                print(line)
    return EXIT_OK


def command_setup(root, args):
    extra = []
    if getattr(args, "check_only", False):
        extra.append("-CheckOnly")
    if getattr(args, "create_venv", False):
        extra.append("-CreateVenv")
    if getattr(args, "install_python_deps", False):
        extra.append("-InstallPythonDeps")
    if getattr(args, "pull_ollama_model", False):
        extra.append("-PullOllamaModel")
    if getattr(args, "non_interactive", False):
        extra.append("-NonInteractive")
    if getattr(args, "yes", False):
        extra.append("-Force")
    return run_powershell_script(root, "setup", extra, args, log_enabled=not getattr(args, "check_only", False))


def command_check(root, args):
    ignored = []
    if getattr(args, "create_venv", False):
        ignored.append("--create-venv")
    if getattr(args, "install_python_deps", False):
        ignored.append("--install-python-deps")
    if getattr(args, "pull_ollama_model", False):
        ignored.append("--pull-ollama-model")
    if ignored and not getattr(args, "json", False):
        print("WARN: check работает только в audit mode; flags ignored: %s" % ", ".join(ignored))
    extra = ["-CheckOnly", "-NonInteractive"]
    return run_powershell_script(root, "setup", extra, args, log_enabled=False)


def command_start(root, args):
    if getattr(args, "no_browser", False) and not getattr(args, "json", False):
        print("--no-browser принят: Python launcher не откроет браузер дополнительно.")
        print("Текущее открытие frontend контролирует scripts/windows/start_atlas_all.ps1.")
    return run_powershell_script(root, "start", [], args, log_enabled=True)


def command_stop(root, args):
    compose_action = "stop" if getattr(args, "stop_neo4j", False) else "none"
    stop_ollama = "yes" if getattr(args, "stop_ollama", False) else "no"
    extra = [
        "-NonInteractive",
        "-ComposeAction",
        compose_action,
        "-StopDockerDesktop",
        "no",
        "-StopOllama",
        stop_ollama,
    ]
    return run_powershell_script(root, "stop", extra, args, log_enabled=True)


def command_status(root, args):
    status = get_status(root)
    print_status(status, as_json=getattr(args, "json", False))
    return EXIT_OK


def command_open(root, args):
    return open_frontend(root, args)


def command_logs(root, args):
    return show_logs(root, args)


def command_doctor(root, args):
    json_mode = bool(getattr(args, "json", False))
    if not json_mode:
        print("Doctor: проверка окружения")
    check_args = argparse.Namespace(**vars(args))
    check_args.json = json_mode
    check_exit = command_check(root, check_args)
    status = get_status(root)

    blockers = []
    if check_exit != EXIT_OK:
        blockers.append("environment_check_failed")
    if not status["docker"].get("daemon_available"):
        blockers.append("docker_daemon_unavailable")
    if not status["ports"]["backend"]["reachable"]:
        blockers.append("backend_stopped")
    if not status["ports"]["frontend"]["reachable"]:
        blockers.append("frontend_stopped")

    if json_mode:
        payload = {
            "install_root": str(root),
            "check_exit_code": check_exit,
            "status": status,
            "blockers": blockers,
            "next_command": recommended_next_command(status, check_exit),
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print("")
        print("Doctor: статус сервисов")
        print_status(status, as_json=False)
        print("")
        print("Следующий шаг: %s" % recommended_next_command(status, check_exit))

    if check_exit != EXIT_OK:
        return EXIT_FAILURE
    return EXIT_OK


def recommended_next_command(status, check_exit):
    if check_exit != EXIT_OK:
        return "python tools/atlas_launcher.py setup --check-only"
    if not status["docker"].get("daemon_available"):
        return "Откройте Docker Desktop вручную, затем выполните: python tools/atlas_launcher.py start"
    if not status["ports"]["backend"]["reachable"] or not status["ports"]["frontend"]["reachable"]:
        return "python tools/atlas_launcher.py start"
    return "python tools/atlas_launcher.py open"


def add_common_flags(parser):
    parser.add_argument("--install-root", dest="install_root", help="Корень установки ATLAS-Gen")
    parser.add_argument("--non-interactive", action="store_true", help="Не задавать интерактивные вопросы delegated scripts")
    parser.add_argument("--yes", action="store_true", help="Передать -Force туда, где это поддерживается")
    parser.add_argument("--json", action="store_true", help="Вывести JSON там, где команда поддерживает JSON output")
    parser.add_argument("--verbose", action="store_true", help="Печатать дополнительные technical details")


def add_setup_flags(parser):
    parser.add_argument("--check-only", action="store_true", help="Запустить setup в audit-only mode")
    parser.add_argument("--create-venv", action="store_true", help="Разрешить создание venv через setup script")
    parser.add_argument("--install-python-deps", action="store_true", help="Разрешить установку Python dependencies через setup script")
    parser.add_argument("--pull-ollama-model", action="store_true", help="Разрешить pull Ollama model через setup script")


def build_arg_parser():
    common = argparse.ArgumentParser(add_help=False)
    add_common_flags(common)

    parser = argparse.ArgumentParser(
        description="ATLAS-Gen Windows launcher wrapper",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
        parents=[common],
    )
    subparsers = parser.add_subparsers(dest="command")

    setup_parser = subparsers.add_parser("setup", parents=[common], help="Подготовить или проверить окружение")
    add_setup_flags(setup_parser)
    setup_parser.set_defaults(func=command_setup)

    check_parser = subparsers.add_parser("check", parents=[common], help="Audit-only проверка окружения")
    add_setup_flags(check_parser)
    check_parser.set_defaults(func=command_check)

    start_parser = subparsers.add_parser("start", parents=[common], help="Запустить ATLAS-Gen через PowerShell script")
    start_parser.add_argument("--no-browser", action="store_true", help="Не открывать браузер из Python launcher")
    start_parser.set_defaults(func=command_start)

    stop_parser = subparsers.add_parser("stop", parents=[common], help="Остановить ATLAS-Gen через PowerShell script")
    stop_parser.add_argument("--stop-neo4j", action="store_true", help="Остановить Neo4j service через stop script")
    stop_parser.add_argument("--stop-ollama", action="store_true", help="Остановить Ollama через stop script")
    stop_parser.set_defaults(func=command_stop)

    status_parser = subparsers.add_parser("status", parents=[common], help="Показать read-only status")
    status_parser.set_defaults(func=command_status)

    open_parser = subparsers.add_parser("open", parents=[common], help="Открыть frontend в браузере")
    open_parser.set_defaults(func=command_open)

    logs_parser = subparsers.add_parser("logs", parents=[common], help="Показать пути к logs или tail")
    logs_parser.add_argument("--tail", type=int, help="Показать последние N lines существующих logs")
    logs_parser.set_defaults(func=command_logs)

    doctor_parser = subparsers.add_parser("doctor", parents=[common], help="Run check + status без запуска сервисов")
    doctor_parser.set_defaults(func=command_doctor)

    return parser


def configure_stdio():
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass


def main(argv=None):
    configure_stdio()
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        parser.print_help()
        return EXIT_CONFIG

    try:
        root = resolve_install_root(args)
        return args.func(root, args)
    except LauncherError as exc:
        target = sys.stderr if getattr(args, "json", False) else sys.stdout
        print("FAIL: %s" % redact_text(str(exc)), file=target)
        return exc.exit_code
    except KeyboardInterrupt:
        target = sys.stderr if getattr(args, "json", False) else sys.stdout
        print("Операция прервана.", file=target)
        return EXIT_INTERRUPTED


if __name__ == "__main__":
    sys.exit(main())
