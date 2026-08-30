from __future__ import annotations

import locale
import os
import shutil
import signal
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional


@dataclass
class LiveCaptureProcessInfo:
    session_id: str
    interface_name: str
    output_dir: str
    process: subprocess.Popen
    started_at_ts: float
    window_sec: int
    ring_count: int
    snaplen: int
    bpf_filter: str = ""
    chunk_pattern: str = "live_chunk"
    command: List[str] = field(default_factory=list)
    stdout_log_path: str = ""
    stderr_log_path: str = ""


class LiveCaptureBackend:
    """
    Низкоуровневый backend для live capture через dumpcap.

    Важно:
    - этот слой только управляет процессом capture;
    - он не анализирует окна;
    - он не вызывает ML/MITRE/LLM;
    - он должен быть максимально простым и стабильным.
    """

    _DUMPCAP_MOJIBAKE_MARKERS = (
        "Рџ",
        "Рµ",
        "Рґ",
        "РЅ",
        "Р°",
        "Рё",
        "Рѕ",
        "СЃ",
        "С‚",
        "СЊ",
        "С‹",
        "Ð",
        "Ñ",
        "Â",
        "â",
        "\ufffd",
    )

    def __init__(self, dumpcap_path: Optional[str] = None) -> None:
        self.dumpcap_path = dumpcap_path or self._resolve_dumpcap_path()
        self._processes: Dict[str, LiveCaptureProcessInfo] = {}
        self._lock = threading.Lock()

    def _dumpcap_output_encodings(self) -> List[str]:
        encodings: List[str] = []
        seen = set()

        def add(value: Optional[str]) -> None:
            if not value:
                return
            normalized = str(value).strip()
            if not normalized:
                return
            key = normalized.lower().replace("_", "-")
            if key in seen:
                return
            seen.add(key)
            encodings.append(normalized)

        add("utf-8-sig")
        add("utf-8")
        add(getattr(sys.stdout, "encoding", None))
        add(getattr(sys.stderr, "encoding", None))
        try:
            add(locale.getpreferredencoding(False))
        except Exception:
            pass
        add("cp1251")
        add("cp866")
        add("mbcs")
        return encodings

    @classmethod
    def _text_readability_score(cls, text: str) -> float:
        if not text:
            return 0.0

        marker_count = sum(text.count(marker) for marker in cls._DUMPCAP_MOJIBAKE_MARKERS)
        replacement_count = text.count("\ufffd")
        control_count = sum(1 for ch in text if ord(ch) < 32 and ch not in "\r\n\t")
        cyrillic_count = sum(1 for ch in text if "\u0400" <= ch <= "\u04ff")
        ascii_printable_count = sum(1 for ch in text if ch.isascii() and ch.isprintable())
        printable_count = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t")

        lowered = text.lower()
        russian_label_bonus = sum(
            15.0
            for fragment in (
                "подключ",
                "локаль",
                "сет",
                "беспровод",
                "адаптер",
            )
            if fragment in lowered
        )

        return (
            cyrillic_count * 2.0
            + ascii_printable_count * 0.05
            + printable_count * 0.01
            + russian_label_bonus
            - marker_count * 12.0
            - replacement_count * 30.0
            - control_count * 10.0
        )

    @classmethod
    def _repair_common_mojibake(cls, text: str) -> str:
        if not text:
            return text

        candidates = [text]
        seen = {text}

        for _ in range(2):
            for current in list(candidates):
                for source_encoding in ("cp1251", "latin1", "cp1252"):
                    try:
                        repaired = current.encode(source_encoding).decode("utf-8")
                    except (LookupError, UnicodeDecodeError, UnicodeEncodeError):
                        continue

                    if repaired and repaired not in seen:
                        seen.add(repaired)
                        candidates.append(repaired)

        original_score = cls._text_readability_score(text)
        best = max(candidates, key=cls._text_readability_score)
        best_score = cls._text_readability_score(best)

        if best != text and best_score > original_score + 2.0:
            return best
        return text

    def _decode_dumpcap_bytes(self, data: bytes) -> str:
        if not data:
            return ""

        best_text = ""
        best_score = float("-inf")

        for encoding in self._dumpcap_output_encodings():
            try:
                decoded = data.decode(encoding, errors="replace")
            except LookupError:
                continue

            repaired = self._repair_common_mojibake(decoded)
            score = self._text_readability_score(repaired)
            if score > best_score:
                best_score = score
                best_text = repaired

        if best_text:
            return best_text
        return data.decode("utf-8", errors="replace")

    def _resolve_dumpcap_path(self) -> str:
        env_path = os.getenv("ATLAS_DUMPCAP_PATH")
        if env_path and Path(env_path).exists():
            return env_path

        which_path = shutil.which("dumpcap")
        if which_path:
            return which_path

        windows_candidates = [
            r"C:\Program Files\Wireshark\dumpcap.exe",
            r"C:\Program Files (x86)\Wireshark\dumpcap.exe",
        ]
        for candidate in windows_candidates:
            if Path(candidate).exists():
                return candidate

        # Возвращаем имя как fallback — compile пройдет, а runtime уже скажет правду.
        return "dumpcap"

    def _ensure_dumpcap_available(self) -> None:
        path_obj = Path(self.dumpcap_path)
        if path_obj.exists():
            return

        if shutil.which(self.dumpcap_path):
            return

        raise RuntimeError(
            "dumpcap не найден. Установи Wireshark/dumpcap или задай ATLAS_DUMPCAP_PATH."
        )

    def list_interfaces(self) -> List[Dict[str, Any]]:
        """
        Возвращает список интерфейсов через:
        dumpcap -D
        """
        self._ensure_dumpcap_available()

        result = subprocess.run(
            [self.dumpcap_path, "-D"],
            capture_output=True,
            timeout=20,
        )

        stdout_text = self._decode_dumpcap_bytes(result.stdout or b"")
        stderr_text = self._decode_dumpcap_bytes(result.stderr or b"")

        if result.returncode != 0:
            raise RuntimeError(
                f"Не удалось получить список интерфейсов через dumpcap: {stderr_text.strip()}"
            )

        interfaces: List[Dict[str, Any]] = []

        for raw_line in stdout_text.splitlines():
            line = raw_line.strip()
            if not line:
                continue

            # Обычно формат:
            # 1. \Device\NPF_{GUID} (Ethernet)
            # или
            # 1. Ethernet
            idx = None
            name = line
            display_name = None

            if ". " in line:
                left, right = line.split(". ", 1)
                try:
                    idx = int(left.strip())
                except Exception:
                    idx = None
                name = right.strip()

            if "(" in name and name.endswith(")"):
                try:
                    base, suffix = name.rsplit("(", 1)
                    base = base.strip()
                    suffix = suffix[:-1].strip()
                    display_name = self._repair_common_mojibake(suffix).strip() or None
                    name = base or name
                except Exception:
                    pass

            if display_name is None and name and not name.startswith(r"\Device\NPF"):
                repaired_name_label = self._repair_common_mojibake(name).strip()
                if repaired_name_label and repaired_name_label != name:
                    display_name = repaired_name_label

            interfaces.append(
                {
                    "index": idx,
                    "name": name,
                    "display_name": display_name,
                    "raw": line,
                }
            )

        return interfaces

    def _build_output_file(self, output_dir: Path, chunk_pattern: str) -> str:
        output_dir.mkdir(parents=True, exist_ok=True)
        return str(output_dir / f"{chunk_pattern}.pcapng")

    def _build_capture_command(
        self,
        interface_name: str,
        output_dir: Path,
        window_sec: int,
        ring_count: int,
        snaplen: int,
        bpf_filter: str = "",
        chunk_pattern: str = "live_chunk",
    ) -> List[str]:
        """
        dumpcap ring buffer:
        -i <iface>
        -b duration:<sec>
        -b files:<N>
        -s <snaplen>
        -w <output>
        """
        output_file = self._build_output_file(output_dir, chunk_pattern)

        cmd = [
            self.dumpcap_path,
            "-i",
            interface_name,
            "-b",
            f"duration:{int(window_sec)}",  # ATLAS continuous live capture: rotate by time, stop only via /live/stop
            "-s",
            str(int(snaplen)),
            "-w",
            output_file,
        ]

        # BPF filter
        if bpf_filter and bpf_filter.strip():
            cmd.extend(["-f", bpf_filter.strip()])

        return cmd

    def start_capture(
        self,
        session_id: str,
        interface_name: str,
        output_dir: str,
        window_sec: int,
        ring_count: int,
        snaplen: int,
        bpf_filter: str = "",
        chunk_pattern: str = "live_chunk",
    ) -> Dict[str, Any]:
        self._ensure_dumpcap_available()

        with self._lock:
            existing = self._processes.get(session_id)
            if existing and existing.process.poll() is None:
                raise RuntimeError(f"Capture session already running: {session_id}")

            output_dir_path = Path(output_dir)
            output_dir_path.mkdir(parents=True, exist_ok=True)

            cmd = self._build_capture_command(
                interface_name=interface_name,
                output_dir=output_dir_path,
                window_sec=window_sec,
                ring_count=ring_count,
                snaplen=snaplen,
                bpf_filter=bpf_filter,
                chunk_pattern=chunk_pattern,
            )

            creationflags = 0
            if os.name == "nt":
                creationflags = subprocess.CREATE_NEW_PROCESS_GROUP  # type: ignore[attr-defined]

            stdout_log_path = output_dir_path / "dumpcap_stdout.log"
            stderr_log_path = output_dir_path / "dumpcap_stderr.log"

            stdout_log = open(stdout_log_path, "a", encoding="utf-8", errors="replace")
            stderr_log = open(stderr_log_path, "a", encoding="utf-8", errors="replace")

            process = subprocess.Popen(
                cmd,
                stdout=stdout_log,
                stderr=stderr_log,
                text=True,
                creationflags=creationflags,
            )

            info = LiveCaptureProcessInfo(
                session_id=session_id,
                interface_name=interface_name,
                output_dir=str(output_dir_path),
                process=process,
                started_at_ts=time.time(),
                window_sec=int(window_sec),
                ring_count=int(ring_count),
                snaplen=int(snaplen),
                bpf_filter=bpf_filter or "",
                chunk_pattern=chunk_pattern,
                command=cmd,
                stdout_log_path=str(stdout_log_path),
                stderr_log_path=str(stderr_log_path),
            )
            self._processes[session_id] = info

        return self.capture_status(session_id)

    def stop_capture(self, session_id: str, timeout_sec: int = 10) -> Dict[str, Any]:
        with self._lock:
            info = self._processes.get(session_id)
            if info is None:
                return {
                    "session_id": session_id,
                    "status": "not_found",
                }

            process = info.process

            if process.poll() is not None:
                self._processes.pop(session_id, None)
                return {
                    "session_id": session_id,
                    "status": "already_stopped",
                    "returncode": process.returncode,
                }

            try:
                if os.name == "nt":
                    process.send_signal(signal.CTRL_BREAK_EVENT)  # type: ignore[attr-defined]
                else:
                    process.terminate()

                process.wait(timeout=timeout_sec)
            except Exception:
                try:
                    process.kill()
                except Exception:
                    pass

            status = {
                "session_id": session_id,
                "status": "stopped",
                "returncode": process.poll(),
            }

            self._processes.pop(session_id, None)
            return status

    def is_running(self, session_id: str) -> bool:
        with self._lock:
            info = self._processes.get(session_id)
            if info is None:
                return False
            return info.process.poll() is None


    def _tail_text_file(self, path: str, max_chars: int = 3000) -> str:
        if not path:
            return ""

        try:
            p = Path(path)
            if not p.exists():
                return ""

            value = p.read_text(encoding="utf-8", errors="replace")
            return value[-max_chars:]
        except Exception as exc:
            return f"<failed to read log tail: {exc}>"

    def capture_status(self, session_id: str) -> Dict[str, Any]:
        with self._lock:
            info = self._processes.get(session_id)
            if info is None:
                return {
                    "session_id": session_id,
                    "status": "not_found",
                }

            process = info.process
            running = process.poll() is None

            return {
                "session_id": info.session_id,
                "status": "running" if running else "stopped",
                "interface_name": info.interface_name,
                "output_dir": info.output_dir,
                "window_sec": info.window_sec,
                "ring_count": info.ring_count,
                "snaplen": info.snaplen,
                "bpf_filter": info.bpf_filter,
                "chunk_pattern": info.chunk_pattern,
                "pid": process.pid,
                "started_at_ts": info.started_at_ts,
                "uptime_sec": max(0.0, time.time() - info.started_at_ts),
                "returncode": process.poll(),
                "command": info.command,
                "stdout_log_path": info.stdout_log_path,
                "stderr_log_path": info.stderr_log_path,
                "stdout_tail": self._tail_text_file(info.stdout_log_path),
                "stderr_tail": self._tail_text_file(info.stderr_log_path),
            }

    def list_running_sessions(self) -> List[Dict[str, Any]]:
        with self._lock:
            session_ids = list(self._processes.keys())

        return [self.capture_status(session_id) for session_id in session_ids]

    def get_chunk_files(
        self,
        session_id: str,
        suffixes: Optional[List[str]] = None,
    ) -> List[str]:
        with self._lock:
            info = self._processes.get(session_id)
            if info is None:
                return []

            output_dir = Path(info.output_dir)
            pattern = info.chunk_pattern

        if suffixes is None:
            suffixes = [".pcap", ".pcapng"]

        files: List[Path] = []
        for suffix in suffixes:
            files.extend(output_dir.glob(f"{pattern}*{suffix}"))

        files = sorted(files, key=lambda p: p.stat().st_mtime if p.exists() else 0.0)
        return [str(path) for path in files if path.exists()]
