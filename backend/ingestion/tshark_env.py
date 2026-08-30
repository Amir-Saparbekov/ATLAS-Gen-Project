from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class TsharkInfo:
    path: str
    version_line: str


def _candidate_paths() -> list[Path]:
    candidates: list[Path] = []

    # 1. explicit env var
    env_path = os.environ.get("TSHARK_PATH", "").strip()
    if env_path:
        candidates.append(Path(env_path))

    # 2. PATH lookup
    which_path = shutil.which("tshark")
    if which_path:
        candidates.append(Path(which_path))

    # 3. common Windows install locations
    candidates.extend(
        [
            Path(r"C:\Program Files\Wireshark\tshark.exe"),
            Path(r"C:\Program Files (x86)\Wireshark\tshark.exe"),
        ]
    )

    # deduplicate while preserving order
    unique: list[Path] = []
    seen: set[str] = set()
    for p in candidates:
        key = str(p).lower()
        if key not in seen:
            seen.add(key)
            unique.append(p)

    return unique


def get_tshark_info() -> TsharkInfo:
    tshark_path: Path | None = None

    for candidate in _candidate_paths():
        if candidate.exists():
            tshark_path = candidate
            break

    if tshark_path is None:
        raise RuntimeError(
            "tshark не найден. "
            "Либо добавь его в PATH, либо задай переменную окружения TSHARK_PATH, "
            "либо установи Wireshark/TShark в стандартный путь."
        )

    result = subprocess.run(
        [str(tshark_path), "--version"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
    )

    first_line = result.stdout.splitlines()[0].strip() if result.stdout else "unknown"
    return TsharkInfo(path=str(tshark_path), version_line=first_line)


if __name__ == "__main__":
    info = get_tshark_info()
    print("tshark path:", info.path)
    print("tshark version:", info.version_line)