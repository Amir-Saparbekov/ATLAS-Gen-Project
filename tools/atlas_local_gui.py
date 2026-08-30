#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Local-only tkinter control panel for ATLAS-Gen.

This GUI intentionally delegates every operational action to the validated
atlas_launcher.exe and does not contain service orchestration logic.
"""

from __future__ import annotations

import argparse
import locale
import os
from pathlib import Path
import queue
import re
import socket
import subprocess
import sys
import threading
import time
from datetime import datetime


def configure_tcl_tk_runtime() -> None:
    if not getattr(sys, "frozen", False):
        return
    fallback_root = Path(sys.executable).expanduser().resolve(strict=False).parent
    bundle_root = Path(getattr(sys, "_MEIPASS", fallback_root))
    bundle_text = str(bundle_root)
    if bundle_text not in sys.path:
        sys.path.insert(0, bundle_text)

    def find_runtime_dir(parent: Path, marker: str) -> Path | None:
        if not parent.is_dir():
            return None
        try:
            candidates = sorted(parent.iterdir(), key=lambda item: item.name.lower())
        except OSError:
            return None
        for candidate in candidates:
            if candidate.is_dir() and (candidate / marker).is_file():
                return candidate
        return None

    stable_parent = bundle_root / "tcl"
    stable_tcl_dir = find_runtime_dir(stable_parent, "init.tcl")
    stable_tk_dir = find_runtime_dir(stable_parent, "tk.tcl")
    tcl_dir = stable_tcl_dir or (bundle_root / "_tcl_data")
    tk_dir = stable_tk_dir or (bundle_root / "_tk_data")
    if tcl_dir.is_dir():
        os.environ["TCL_LIBRARY"] = str(tcl_dir)
    if tk_dir.is_dir():
        os.environ["TK_LIBRARY"] = str(tk_dir)


configure_tcl_tk_runtime()

import tkinter as tk
from tkinter import messagebox, ttk
from tkinter.scrolledtext import ScrolledText


WINDOW_TITLE = "ATLAS-Gen — Локальное управление"
WINDOW_SIZE = "850x600"

REQUIRED_ROOT_FILES = (
    Path("tmp") / "pyinstaller_dist" / "atlas_launcher.exe",
    Path("scripts") / "windows" / "start_atlas_all.ps1",
    Path("scripts") / "windows" / "stop_atlas_all.ps1",
    Path("backend") / "main.py",
    Path("frontend") / "app.py",
)

CLI_LAUNCHER_CANDIDATES = (
    Path("atlas_launcher.exe"),
    Path("tmp") / "pyinstaller_dist" / "atlas_launcher.exe",
)

SERVICE_PORTS = {
    "Backend": ("127.0.0.1", 8000),
    "Frontend": ("127.0.0.1", 8501),
    "Neo4j Browser": ("127.0.0.1", 7474),
    "Neo4j Bolt": ("127.0.0.1", 7687),
    "Ollama": ("127.0.0.1", 11434),
}

SERVICE_REFRESH_INTERVAL_MS = 2000
SERVICE_PORT_TIMEOUT_SECONDS = 0.25
COMMAND_TAIL_INTERVAL_SECONDS = 0.2
COMMAND_LOG_DIR = Path("runtime_data") / "launcher_logs" / "local_gui_commands"

DELEGATED_COMMANDS = {
    "start": ("Запустить ATLAS-Gen", "start", ()),
    "stop": ("Полностью остановить", "stop", ("--stop-neo4j", "--stop-ollama")),
    "status": ("Проверить состояние", "status", ()),
    "open": ("Открыть интерфейс", "open", ()),
    "check": ("Проверить окружение", "check", ()),
    "logs": ("Показать последние логи", "logs", ("--tail", "50")),
}

RUNNING_STATUS = {
    "start": "Выполняется запуск...",
    "stop": "Выполняется остановка...",
    "status": "Выполняется проверка состояния...",
    "open": "Выполняется открытие интерфейса...",
    "check": "Выполняется проверка окружения...",
    "logs": "Выполняется чтение логов...",
}

SUCCESS_STATUS = {
    "start": "Запуск завершён.",
    "stop": "Остановка завершена.",
    "status": "Проверка состояния завершена.",
    "check": "Проверка окружения завершена.",
    "open": "Открытие интерфейса завершено.",
    "logs": "Чтение логов завершено.",
}


def normalize_path(path_value: str | os.PathLike[str]) -> Path:
    return Path(path_value).expanduser().resolve(strict=False)


def redact_text(text: str | None) -> str:
    if text is None:
        return ""
    safe = str(text)
    replacements = (
        (r"(?i)(NEO4J_AUTH\s*[:=]\s*)([^\s,;]+)", r"\1<redacted>"),
        (
            r"(?i)((?:password|passwd|pwd|token|bot_token|chat_id|api_key|secret)\s*[:=]\s*)"
            r"(\"[^\"]*\"|'[^']*'|[^\s,;]+)",
            r"\1<redacted>",
        ),
        (r"(?i)(Authorization\s*[:=]\s*)(Bearer\s+)?[A-Za-z0-9._~+/=-]+", r"\1<redacted>"),
        (
            r"(?i)(\"(?:password|passwd|pwd|token|bot_token|chat_id|api_key|secret)\"\s*:\s*)\"[^\"]*\"",
            r"\1\"<redacted>\"",
        ),
        (r"://([^:/@\s]+):([^/@\s]+)@", r"://<redacted>@"),
    )
    for pattern, repl in replacements:
        safe = re.sub(pattern, repl, safe)
    return safe


def validate_install_root(root: Path) -> list[str]:
    missing: list[str] = []
    for rel_path in REQUIRED_ROOT_FILES:
        if not (root / rel_path).is_file():
            missing.append(str(rel_path))
    return missing


def find_cli_launcher(root: Path) -> Path | None:
    for rel_path in CLI_LAUNCHER_CANDIDATES:
        candidate = root / rel_path
        if candidate.is_file():
            return candidate
    return None


def _candidate_if_valid(candidate: Path | None, diagnostics: list[str], label: str) -> Path | None:
    if candidate is None:
        return None
    root = normalize_path(candidate)
    missing = validate_install_root(root)
    if not missing:
        return root
    diagnostics.append(f"{label}: не найдено {', '.join(missing)}")
    return None


def resolve_install_root(argv: list[str]) -> Path:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--install-root", dest="install_root")
    args, _unknown = parser.parse_known_args(argv)

    diagnostics: list[str] = []

    if args.install_root:
        explicit = _candidate_if_valid(Path(args.install_root), diagnostics, "--install-root")
        if explicit is None:
            detail = "; ".join(diagnostics)
            raise RuntimeError(f"Некорректный InstallRoot: {detail}")
        return explicit

    env_root = os.environ.get("ATLAS_GEN_HOME")
    if env_root:
        candidate = _candidate_if_valid(Path(env_root), diagnostics, "ATLAS_GEN_HOME")
        if candidate is not None:
            return candidate

    if getattr(sys, "frozen", False):
        exe_dir = normalize_path(sys.executable).parent
        candidate = _candidate_if_valid(exe_dir, diagnostics, "директория GUI exe")
        if candidate is not None:
            return candidate

    try:
        source_root = normalize_path(__file__).parent.parent
    except NameError:
        source_root = None
    candidate = _candidate_if_valid(source_root, diagnostics, "source-tree fallback")
    if candidate is not None:
        return candidate

    detail = "; ".join(diagnostics) if diagnostics else "нет подходящих кандидатов"
    raise RuntimeError(f"Не удалось определить InstallRoot: {detail}")


def check_port(host: str, port: int, timeout_seconds: float = 0.35) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout_seconds):
            return True
    except OSError:
        return False


def empty_service_status() -> dict[str, bool]:
    return {
        "Backend": False,
        "Frontend": False,
        "Neo4j": False,
        "Ollama": False,
    }


def service_status_snapshot(timeout_seconds: float = SERVICE_PORT_TIMEOUT_SECONDS) -> dict[str, bool]:
    backend_on = check_port(*SERVICE_PORTS["Backend"], timeout_seconds=timeout_seconds)
    frontend_on = check_port(*SERVICE_PORTS["Frontend"], timeout_seconds=timeout_seconds)
    neo4j_browser_on = check_port(*SERVICE_PORTS["Neo4j Browser"], timeout_seconds=timeout_seconds)
    neo4j_bolt_on = check_port(*SERVICE_PORTS["Neo4j Bolt"], timeout_seconds=timeout_seconds)
    ollama_on = check_port(*SERVICE_PORTS["Ollama"], timeout_seconds=timeout_seconds)
    return {
        "Backend": backend_on,
        "Frontend": frontend_on,
        "Neo4j": neo4j_browser_on or neo4j_bolt_on,
        "Ollama": ollama_on,
    }


def format_service_summary(snapshot: dict[str, bool]) -> str:
    def word(value: bool) -> str:
        return "ON" if value else "OFF"

    return "\n".join(
        (
            f"Backend:  {word(snapshot.get('Backend', False))}",
            f"Frontend: {word(snapshot.get('Frontend', False))}",
            f"Neo4j:    {word(snapshot.get('Neo4j', False))}",
            f"Ollama:   {word(snapshot.get('Ollama', False))}",
        )
    )


def service_summary_text() -> str:
    return format_service_summary(service_status_snapshot())


def decode_output_line(raw_line: bytes) -> str:
    encodings = ("utf-8", "utf-8-sig", locale.getpreferredencoding(False), "cp1251", "cp866")
    for encoding in encodings:
        if not encoding:
            continue
        try:
            return raw_line.decode(encoding)
        except UnicodeDecodeError:
            continue
    return raw_line.decode("utf-8", errors="replace")


def format_command(command: list[str]) -> str:
    quoted: list[str] = []
    for argument in command:
        text = str(argument)
        if not text:
            quoted.append('""')
        elif re.search(r'[\s"]', text):
            quoted.append('"' + text.replace('"', r'\"') + '"')
        else:
            quoted.append(text)
    return " ".join(quoted)


def gui_log_path(root: Path) -> Path:
    return root / "runtime_data" / "launcher_logs" / "local_gui_launcher.log"


def command_log_path(root: Path, action: str) -> Path:
    safe_action = re.sub(r"[^A-Za-z0-9_-]+", "_", action).strip("_") or "command"
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    log_dir = root / COMMAND_LOG_DIR
    candidate = log_dir / f"{safe_action}_{timestamp}.log"
    if candidate.exists():
        candidate = log_dir / f"{safe_action}_{timestamp}_{os.getpid()}.log"
    return candidate


def write_gui_log(root: Path, message: str) -> None:
    if os.environ.get("ATLAS_LOCAL_GUI_WRITE_LOGS") != "1":
        return
    try:
        path = gui_log_path(root)
        path.parent.mkdir(parents=True, exist_ok=True)
        line = f"{datetime.now().isoformat(timespec='seconds')} {redact_text(message)}\n"
        with path.open("a", encoding="utf-8", errors="replace") as handle:
            handle.write(line)
    except OSError:
        pass


class AtlasLocalGui(tk.Tk):
    def __init__(self, install_root: Path):
        super().__init__()
        self.install_root = install_root
        self.output_queue: queue.Queue[tuple[str, object]] = queue.Queue()
        self.running = False
        self.current_process: subprocess.Popen[bytes] | None = None
        self.action_buttons: list[ttk.Button] = []
        self._closing = False
        self._queue_after_id: str | None = None
        self._service_refresh_after_id: str | None = None
        self._service_refresh_inflight = False

        self.title(WINDOW_TITLE)
        self.geometry(WINDOW_SIZE)
        self.minsize(760, 520)
        self.protocol("WM_DELETE_WINDOW", self.close_window)

        self.install_root_var = tk.StringVar(value=str(self.install_root))
        self.cli_launcher_var = tk.StringVar(value=self._cli_launcher_label())
        self.service_summary_var = tk.StringVar(value=format_service_summary(empty_service_status()))
        self.status_var = tk.StringVar(value="Готово")

        self._build_ui()
        self._append_output(f"InstallRoot: {self.install_root}\n")
        self._append_output(f"CLI launcher: {self._cli_launcher_label()}\n")
        self._append_output("Готово.\n")
        write_gui_log(self.install_root, "GUI opened")
        self._queue_after_id = self.after(100, self._drain_output_queue)
        self._service_refresh_after_id = self.after(100, self._service_refresh_tick)

    def _build_ui(self) -> None:
        outer = ttk.Frame(self, padding=12)
        outer.grid(row=0, column=0, sticky="nsew")
        self.columnconfigure(0, weight=1)
        self.rowconfigure(0, weight=1)
        outer.columnconfigure(0, weight=1)
        outer.rowconfigure(3, weight=1)

        root_frame = ttk.LabelFrame(outer, text="InstallRoot", padding=8)
        root_frame.grid(row=0, column=0, sticky="ew")
        root_frame.columnconfigure(1, weight=1)
        ttk.Label(root_frame, text="Текущий корень:").grid(row=0, column=0, sticky="w", padx=(0, 8))
        ttk.Label(root_frame, textvariable=self.install_root_var, wraplength=640).grid(row=0, column=1, sticky="ew")
        ttk.Label(root_frame, text="CLI launcher:").grid(row=1, column=0, sticky="w", padx=(0, 8), pady=(4, 0))
        ttk.Label(root_frame, textvariable=self.cli_launcher_var, wraplength=640).grid(row=1, column=1, sticky="ew", pady=(4, 0))

        status_frame = ttk.LabelFrame(outer, text="Состояние сервисов", padding=8)
        status_frame.grid(row=1, column=0, sticky="ew", pady=(10, 0))
        ttk.Label(status_frame, textvariable=self.service_summary_var, font=("Consolas", 10)).grid(row=0, column=0, sticky="w")

        buttons_frame = ttk.Frame(outer)
        buttons_frame.grid(row=2, column=0, sticky="ew", pady=(10, 8))
        for index in range(4):
            buttons_frame.columnconfigure(index, weight=1)

        button_specs = (
            ("Запустить ATLAS-Gen", lambda: self.run_delegated_command("start")),
            ("Полностью остановить", lambda: self.run_delegated_command("stop")),
            ("Проверить состояние", lambda: self.run_delegated_command("status")),
            ("Открыть интерфейс", lambda: self.run_delegated_command("open")),
            ("Проверить окружение", lambda: self.run_delegated_command("check")),
            ("Показать последние логи", lambda: self.run_delegated_command("logs")),
            ("Очистить вывод", self.clear_output),
            ("Закрыть окно", self.close_window),
        )

        for idx, (label, callback) in enumerate(button_specs):
            button = ttk.Button(buttons_frame, text=label, command=callback)
            button.grid(row=idx // 4, column=idx % 4, sticky="ew", padx=4, pady=4)
            self.action_buttons.append(button)

        output_frame = ttk.LabelFrame(outer, text="Вывод команд", padding=6)
        output_frame.grid(row=3, column=0, sticky="nsew")
        output_frame.columnconfigure(0, weight=1)
        output_frame.rowconfigure(0, weight=1)
        self.output_text = ScrolledText(output_frame, wrap="word", height=18, font=("Consolas", 10))
        self.output_text.grid(row=0, column=0, sticky="nsew")
        self.output_text.configure(state="disabled")

        status_line = ttk.Frame(outer)
        status_line.grid(row=4, column=0, sticky="ew", pady=(8, 0))
        ttk.Label(status_line, text="Статус:").grid(row=0, column=0, sticky="w")
        ttk.Label(status_line, textvariable=self.status_var).grid(row=0, column=1, sticky="w", padx=(6, 0))

    def _cli_launcher_label(self) -> str:
        cli = find_cli_launcher(self.install_root)
        if cli is None:
            return "не найден"
        return str(cli)

    def _append_output(self, text: str) -> None:
        safe = redact_text(text)
        self.output_text.configure(state="normal")
        self.output_text.insert("end", safe)
        self.output_text.see("end")
        self.output_text.configure(state="disabled")

    def clear_output(self) -> None:
        if self.running:
            return
        self.output_text.configure(state="normal")
        self.output_text.delete("1.0", "end")
        self.output_text.configure(state="disabled")

    def close_window(self) -> None:
        if self.running:
            confirmed = messagebox.askyesno(
                "Команда выполняется",
                "Команда launcher ещё выполняется.\n\n"
                "Закрыть окно управления?\n"
                "ATLAS-Gen services не будут остановлены автоматически.",
            )
            if not confirmed:
                return
        self._closing = True
        self._cancel_after_callbacks()
        write_gui_log(self.install_root, "GUI closed")
        self.destroy()

    def _cancel_after_callbacks(self) -> None:
        for after_id in (self._queue_after_id, self._service_refresh_after_id):
            if not after_id:
                continue
            try:
                self.after_cancel(after_id)
            except tk.TclError:
                pass
        self._queue_after_id = None
        self._service_refresh_after_id = None

    def _set_running(self, running: bool, status: str | None = None) -> None:
        self.running = running
        state = "disabled" if running else "normal"
        for button in self.action_buttons:
            button.configure(state=state)
        if status:
            self.status_var.set(status)

    def _refresh_cli_label(self) -> None:
        self.cli_launcher_var.set(self._cli_launcher_label())

    def _refresh_service_summary(self) -> None:
        self._request_service_summary_refresh()

    def _request_service_summary_refresh(self) -> None:
        if self._closing or self._service_refresh_inflight:
            return
        self._service_refresh_inflight = True
        thread = threading.Thread(target=self._refresh_service_summary_thread, daemon=True)
        thread.start()

    def _refresh_service_summary_thread(self) -> None:
        try:
            summary = service_summary_text()
            self.output_queue.put(("service_summary", summary))
        finally:
            self.output_queue.put(("service_refresh_done", None))

    def _service_refresh_tick(self) -> None:
        if self._closing:
            return
        self._request_service_summary_refresh()
        if not self._closing:
            self._service_refresh_after_id = self.after(SERVICE_REFRESH_INTERVAL_MS, self._service_refresh_tick)

    def run_delegated_command(self, action: str) -> None:
        if self.running:
            return
        if action == "start":
            snapshot = service_status_snapshot()
            self.service_summary_var.set(format_service_summary(snapshot))
            if snapshot.get("Backend", False) and snapshot.get("Frontend", False):
                self.status_var.set("ATLAS-Gen уже запущен.")
                self._append_output("\nATLAS-Gen уже запущен.\n")
                self._refresh_service_summary()
                return

        if action == "stop":
            confirmed = messagebox.askyesno(
                "Подтверждение остановки",
                "Полностью остановить ATLAS-Gen?\n\n"
                "Будут остановлены backend, frontend, Neo4j и Ollama.\n"
                "Docker Desktop останется запущенным.",
            )
            if not confirmed:
                return

        cli_launcher = find_cli_launcher(self.install_root)
        self._refresh_cli_label()
        if cli_launcher is None:
            self.status_var.set("Ошибка")
            self._append_output("\nERROR: atlas_launcher.exe не найден.\n")
            self._append_output("Проверьте tmp/pyinstaller_dist/atlas_launcher.exe или корневую копию atlas_launcher.exe.\n")
            return

        if action not in DELEGATED_COMMANDS:
            self.status_var.set("Ошибка")
            self._append_output(f"\nERROR: неизвестное действие GUI: {action}\n")
            return

        _label, subcommand, delegated_args = DELEGATED_COMMANDS[action]
        command = [str(cli_launcher), subcommand, "--install-root", str(self.install_root), *delegated_args]
        log_path = command_log_path(self.install_root, action)
        self._set_running(True, RUNNING_STATUS.get(action, "Выполняется команда..."))
        self._append_output("\n")
        self._append_output(f"> {format_command(command)}\n")
        self._append_output(f"Лог команды: {log_path}\n")
        write_gui_log(self.install_root, f"start action={action} command={format_command(command)}")

        thread = threading.Thread(target=self._run_command_thread, args=(action, command, log_path), daemon=True)
        thread.start()

    def _run_command_thread(self, action: str, command: list[str], log_path: Path) -> None:
        exit_code = 1
        log_offset = 0
        pending_bytes = b""
        env = os.environ.copy()
        env["ATLAS_GEN_HOME"] = str(self.install_root)
        env["PYTHONIOENCODING"] = "utf-8"

        kwargs: dict[str, object] = {
            "cwd": str(self.install_root),
            "env": env,
            "stdin": subprocess.DEVNULL,
            "stderr": subprocess.STDOUT,
            "shell": False,
            "close_fds": True,
        }
        if os.name == "nt" and hasattr(subprocess, "CREATE_NO_WINDOW"):
            kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW

        try:
            log_path.parent.mkdir(parents=True, exist_ok=True)
            with log_path.open("wb") as output_handle:
                process = subprocess.Popen(command, stdout=output_handle, **kwargs)
            self.current_process = process
            while True:
                log_offset, pending_bytes = self._tail_command_log(log_path, log_offset, pending_bytes)
                return_code = process.poll()
                if return_code is not None:
                    exit_code = int(return_code)
                    for _ in range(3):
                        time.sleep(0.05)
                        log_offset, pending_bytes = self._tail_command_log(log_path, log_offset, pending_bytes)
                    log_offset, pending_bytes = self._tail_command_log(log_path, log_offset, pending_bytes, flush=True)
                    break
                time.sleep(COMMAND_TAIL_INTERVAL_SECONDS)
        except FileNotFoundError as exc:
            self.output_queue.put(("output", f"ERROR: не удалось запустить CLI launcher: {redact_text(str(exc))}\n"))
        except OSError as exc:
            self.output_queue.put(("output", f"ERROR: ошибка запуска команды: {redact_text(str(exc))}\n"))
        finally:
            self.current_process = None
            self.output_queue.put(("done", (action, exit_code, str(log_path))))

    def _tail_command_log(
        self,
        log_path: Path,
        offset: int,
        pending_bytes: bytes,
        flush: bool = False,
    ) -> tuple[int, bytes]:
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
            line = redact_text(decode_output_line(raw_line))
            self.output_queue.put(("output", line))
            write_gui_log(self.install_root, line.rstrip("\r\n"))
        return offset, pending_bytes

    def _drain_output_queue(self) -> None:
        if self._closing:
            return
        try:
            while True:
                item_type, payload = self.output_queue.get_nowait()
                if item_type == "output":
                    self._append_output(str(payload))
                elif item_type == "service_summary":
                    self.service_summary_var.set(str(payload))
                elif item_type == "service_refresh_done":
                    self._service_refresh_inflight = False
                elif item_type == "done":
                    action, exit_code, log_path = payload  # type: ignore[misc]
                    self._handle_command_done(str(action), int(exit_code), str(log_path))
        except queue.Empty:
            pass
        if not self._closing:
            self._queue_after_id = self.after(100, self._drain_output_queue)

    def _handle_command_done(self, action: str, exit_code: int, log_path: str) -> None:
        write_gui_log(self.install_root, f"finish action={action} exit_code={exit_code}")
        self._append_output(f"\n[exit_code={exit_code}]\n")
        self._append_output(f"[command_log={log_path}]\n")
        self._refresh_cli_label()
        if action in {"start", "stop", "status", "check", "open", "logs"}:
            self._refresh_service_summary()
        status = SUCCESS_STATUS.get(action, "Готово") if exit_code == 0 else "Команда завершилась с ошибкой."
        self._set_running(False, status)


def show_startup_error(message: str) -> int:
    root = tk.Tk()
    root.withdraw()
    messagebox.showerror(WINDOW_TITLE, message)
    root.destroy()
    return 2


def run_self_test() -> int:
    log_path = os.environ.get("ATLAS_LOCAL_GUI_SELF_TEST_LOG")

    def self_test_log(line: str) -> None:
        safe_line = redact_text(line)
        try:
            print(safe_line, file=sys.stderr)
        except Exception:
            pass
        if log_path:
            try:
                path = Path(log_path).expanduser().resolve(strict=False)
                path.parent.mkdir(parents=True, exist_ok=True)
                with path.open("a", encoding="utf-8", errors="replace") as handle:
                    handle.write(safe_line + "\n")
            except Exception:
                pass

    try:
        mei = Path(getattr(sys, "_MEIPASS", "") or "")
        self_test_log("sys._MEIPASS=%s" % mei)
        self_test_log("TCL_LIBRARY=%s" % (os.environ.get("TCL_LIBRARY") or ""))
        self_test_log("TK_LIBRARY=%s" % (os.environ.get("TK_LIBRARY") or ""))
        if mei:
            self_test_log("_tcl_data exists=%s" % ((mei / "_tcl_data").is_dir()))
            self_test_log("_tcl_data/init.tcl exists=%s" % ((mei / "_tcl_data" / "init.tcl").is_file()))
            self_test_log("_tk_data exists=%s" % ((mei / "_tk_data").is_dir()))
            self_test_log("_tk_data/tk.tcl exists=%s" % ((mei / "_tk_data" / "tk.tcl").is_file()))
        import tkinter as self_test_tk

        test_root = self_test_tk.Tk()
        test_root.withdraw()
        test_root.update_idletasks()
        test_root.destroy()
        return 0
    except Exception as exc:  # noqa: BLE001 - self-test must report Tcl/Tk startup failures.
        safe_error = "ATLAS-Gen Local GUI self-test failed: %s" % redact_text(str(exc))
        self_test_log(safe_error)
        return 3


def main(argv: list[str] | None = None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    if "--self-test" in argv:
        return run_self_test()
    try:
        install_root = resolve_install_root(argv)
    except Exception as exc:  # noqa: BLE001 - startup errors must reach a windowed exe user.
        return show_startup_error(redact_text(str(exc)))

    app = AtlasLocalGui(install_root)
    app.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
