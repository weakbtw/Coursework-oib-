import hashlib
from typing import Dict, List, Tuple

# Шляхи/ліміти беремо з config.py
from .config import DATA, N_MAX

USERS_FILE = DATA / "nameuser.txt"

RIGHT_FLAGS = "VRWAE"             # допустимі права (включно з V)
AREAS = ["A", "B", "C", "D", "E"]


def _sha256(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def ensure_files() -> None:
    """Створити файл користувачів із адміністратором за замовчуванням (якщо відсутній)."""
    DATA.mkdir(parents=True, exist_ok=True)
    if not USERS_FILE.exists():
        admin_hash = _sha256("admin123")
        areas_mask = "areas=" + ",".join(f"{a}:{RIGHT_FLAGS}" for a in AREAS)
        USERS_FILE.write_text(f"admin;{admin_hash};{RIGHT_FLAGS};{areas_mask}\n", encoding="utf-8")


def _parse_areas(segment: str) -> Dict[str, str]:
    """Розбір блоку 'areas=A:VR,B:R,...' у словник {A:'VR', ...}."""
    out = {a: "" for a in AREAS}
    if not segment:
        return out
    if segment.startswith("areas="):
        segment = segment[len("areas="):]
    for part in segment.split(","):
        part = part.strip()
        if not part or ":" not in part:
            continue
        area, rights = part.split(":", 1)
        area = area.strip().upper()
        rights = (rights or "").upper().strip()
        if area in out:
            out[area] = "".join(ch for ch in rights if ch in RIGHT_FLAGS)
    return out


def _format_areas(areas: Dict[str, str]) -> str:
    """Збірка словника прав у рядок формату areas=..."""
    return "areas=" + ",".join(f"{a}:{areas.get(a,'')}" for a in AREAS)


def _read_all() -> List[Tuple[str, str, str, Dict[str, str]]]:
    """Зчитати всіх користувачів: (name, pw_hash, global_rights, areas_dict)."""
    ensure_files()
    users = []
    for line in USERS_FILE.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        parts = line.split(";")
        name = parts[0].strip()
        pw_hash = parts[1].strip() if len(parts) > 1 else ""
        global_rights = (parts[2].strip().upper() if len(parts) > 2 else "")
        if len(parts) > 3:
            areas = _parse_areas(";".join(parts[3:]).strip())
        else:
            areas = {a: "" for a in AREAS}
        users.append((name, pw_hash, global_rights, areas))
    return users


def _write_all(users: List[Tuple[str, str, str, Dict[str, str]]]) -> None:
    """Перезаписати файл користувачів повністю."""
    lines = []
    for name, pw_hash, global_rights, areas in users:
        lines.append(f"{name};{pw_hash};{global_rights};{_format_areas(areas)}\n")
    USERS_FILE.write_text("".join(lines), encoding="utf-8")


# ===== Публічний API для GUI/CLI =====

def list_users() -> List[Tuple[str, str, str, Dict[str, str]]]:
    return _read_all()


def check_login(name: str, password: str):
    """Перевірка логіна/пароля. Повертає (ok, global_rights)."""
    h = _sha256(password)
    for n, pw_hash, rights, _areas in _read_all():
        if n == name and pw_hash == h:
            return True, rights
    return False, ""


def add_user(name: str, password: str, global_rights: str, n_limit: int = N_MAX):
    """Додати користувача без локальних прав. Обмеження на кількість N."""
    users = _read_all()
    if any(n == name for n, *_ in users):
        return False, "Користувач уже існує"
    if len(users) >= n_limit:
        return False, f"Досягнуто межі N={n_limit}"
    empty_areas = {a: "" for a in AREAS}
    users.append((name, _sha256(password), (global_rights or "").upper(), empty_areas))
    _write_all(users)
    return True, "Користувача додано"


def remove_user(name: str):
    """Видалити користувача за ім'ям."""
    users = _read_all()
    new_users = [(n, h, r, a) for (n, h, r, a) in users if n != name]
    if len(new_users) == len(users):
        return False, "Користувача не знайдено"
    _write_all(new_users)
    return True, "Користувача видалено"


def get_user_areas(name: str) -> Dict[str, str]:
    """Отримати локальні права по областях для користувача."""
    for n, _h, _r, areas in _read_all():
        if n == name:
            return dict(areas)
    return {a: "" for a in AREAS}


def set_user_area_rights(name: str, area: str, rights: str) -> bool:
    """Встановити права для конкретної області. Повертає True, якщо оновлено."""
    area = area.upper()
    users = _read_all()
    updated = False
    for idx, (n, h, r, areas) in enumerate(users):
        if n == name and area in areas:
            areas[area] = "".join(ch for ch in (rights or "").upper() if ch in RIGHT_FLAGS)
            users[idx] = (n, h, r, areas)
            updated = True
            break
    if updated:
        _write_all(users)
    return updated


def set_user_areas_all(name: str, rights: str) -> bool:
    """Задати однакові права для всіх областей. Повертає True, якщо оновлено."""
    users = _read_all()
    updated = False
    rights = "".join(ch for ch in (rights or "").upper() if ch in RIGHT_FLAGS)
    for idx, (n, h, r, areas) in enumerate(users):
        if n == name:
            for a in AREAS:
                areas[a] = rights
            users[idx] = (n, h, r, areas)
            updated = True
            break
    if updated:
        _write_all(users)
    return updated
