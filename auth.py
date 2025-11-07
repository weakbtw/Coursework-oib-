from __future__ import annotations
import time
from pathlib import Path

# Журнал подій: data/us_book.txt поряд із пакетом
_LOG_FILE: Path = Path(__file__).resolve().parent / "data" / "us_book.txt"

def _append(line: str) -> None:
    """Додати рядок у журнал із часовою міткою."""
    _LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    ts = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
    with _LOG_FILE.open("a", encoding="utf-8") as f:
        f.write(f"{ts};{line}\n")

def log_event(user: str, action: str, result: str = "OK", extra: str = "") -> None:
    """Записати подію: користувач/дія/результат/деталі (деталі можуть бути порожні)."""
    entry = f"USER={user};ACTION={action};RESULT={result}"
    if extra:
        entry += f";EXTRA={extra}"
    _append(entry)
