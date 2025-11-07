import json, os, math, random, time
import tkinter as tk
from tkinter import ttk, messagebox, simpledialog

from . import registry, auth
from .config import DATA, KEYS, N_MAX, S_ATTEMPTS, T_PERIOD, R_DEC_DIGITS, A_PARAM, ALG_NAME
from .elgamal import ElGamalKeyPair, encrypt_bytes, decrypt_blocks, sign_bytes, verify_bytes

# Налаштування підсистеми
AREAS = ["A", "B", "C", "D", "E"]
RIGHT_FLAGS = ["V", "R", "W", "A", "E"]          # порядок показу прав
BYPASS_HANDSHAKE = False                         # вимикач перевірки math/QA
BTN_W = 30
BTN_F = 25

def _normalize_rights(s: str) -> str:
    s = s or ""
    return "".join([f for f in RIGHT_FLAGS if f in s])

def has_right(rights: str, need: str) -> bool:
    return need in (rights or "")

def ensure_data_files():
    """Створює мінімальні демо-файли, якщо їх немає (нічого не перезаписує)."""
    DATA.mkdir(parents=True, exist_ok=True)
    if not (DATA / "input.txt").exists():
        (DATA / "input.txt").write_text("Hello, Artem! Це навчальний приклад.", encoding="utf-8")
    if not (DATA / "ask.txt").exists():
        (DATA / "ask.txt").write_text(
            "Столиця України?|Київ\n2+2?|4\nКолір нижньої смуги прапора України?|жовтий\n"
            "Скільки днів у тижні?|7\nФормула води?|H2O\npi приблизно?|3.14\n",
            encoding="utf-8",
        )
    for a in AREAS:
        p = DATA / a
        p.mkdir(parents=True, exist_ok=True)
        f = p / "hello.txt"
        if not f.exists():
            f.write_text(f"Demo file in {a}\n", encoding="utf-8")

class App(tk.Tk):
    """GUI-макет: автентифікація (Math/QA), розмежування прав, операції з файлами, ElGamal."""
    def __init__(self):
        super().__init__()
        ttk.Style().theme_use("clam")

        self.title("Security Demo (ElGamal) — GUI")
        self.geometry("1000x650")
        self.resizable(True, True)

        self.option_add('*TButton.takefocus', 0)
        self.option_add('*TCombobox.takefocus', 0)
        self.bind_class('TButton', '<FocusIn>', lambda e: self.after_idle(self.focus_set))
        self.bind_class('TCombobox', '<FocusIn>', lambda e: self.after_idle(self.focus_set))

        self.username: str | None = None
        self.rights: str = ""
        self.last_check: float = 0.0

        # режим періодичної перевірки: Math або QA
        self.hs_mode = tk.StringVar(value="Math")
        self.hs_fail = 0

        # змінні UI
        self.header_var = tk.StringVar(value="")
        self.status_var = tk.StringVar(value="")
        self._status_after_id = None

        def _set_status(msg: str = "", timeout_ms: int = 8000):
            if self._status_after_id is not None:
                try:
                    self.after_cancel(self._status_after_id)
                except Exception:
                    pass
                self._status_after_id = None
            self.status_var.set(msg)
            if timeout_ms and timeout_ms > 0:
                self._status_after_id = self.after(timeout_ms, lambda: self.status_var.set(""))

        self._set_status = _set_status

        (DATA).mkdir(parents=True, exist_ok=True)
        (KEYS).mkdir(parents=True, exist_ok=True)

        registry.ensure_files()
        self._build_login()

    # --- службові методи ---
    def _default_file_for_area(self, area: str) -> str:
        """Повертає ім'я найновішого файла (за mtime) у вибраній області або ''. """
        try:
            files = [p for p in (DATA / area).iterdir() if p.is_file()]
        except Exception:
            return ""
        if not files:
            return ""
        latest = max(files, key=lambda p: p.stat().st_mtime)
        return latest.name

    def _on_area_changed(self, *_):
        """На зміну області: оновити заголовок, підставити дефолтний файл, очистити редактор."""
        self._update_header_rights()
        area = (self.area_var.get() or "").strip()
        self.file_name_var.set(self._default_file_for_area(area) if area else "")
        w = getattr(self, "file_text", None)
        if w:
            try:
                if w.winfo_exists():
                    w.delete("1.0", "end")
            except tk.TclError:
                pass

    def _clear(self):
        for w in self.winfo_children():
            w.destroy()

    def _handshake_once(self) -> bool:
        """Виконати одну перевірку (Math або QA). True — успіх."""
        if BYPASS_HANDSHAKE:
            auth.log_event(self.username or "anonymous", "HANDSHAKE", "BYPASS", f"mode={self.hs_mode.get()}")
            return True

        mode = (self.hs_mode.get() or "Math").strip()

        if mode == "Math":
            # задача: по X обчислити Y = e^(a*X)
            X = random.uniform(0.1, 1.5)
            Xs = float(f"{X:.6f}")
            Y = math.exp(A_PARAM * Xs)
            val = simpledialog.askstring(
                "Періодична перевірка",
                f"Введіть Y для X={Xs:.6f}\nФормула: Y = e^({A_PARAM}·X)",
                parent=self,
            )
            if val is None:
                return False
            try:
                y_user = float(val.replace(",", "."))
                rel = abs(y_user - Y) / Y
                return rel <= 1e-6
            except Exception:
                return False

        # QA: випадкове "питання|відповідь" з data/ask.txt
        try:
            lines = (DATA / "ask.txt").read_text(encoding="utf-8").splitlines()
        except Exception:
            lines = []
        qa = [ln for ln in lines if "|" in ln]
        if not qa:
            messagebox.showwarning("Перевірка", "ask.txt порожній або без 'питання|відповідь'. Перехід у Math.")
            self.hs_mode.set("Math")
            return self._handshake_once()

        qline = random.choice(qa)
        q, a = qline.split("|", 1)
        ans = simpledialog.askstring("Періодична перевірка (QA)", q.strip(), parent=self)
        if ans is None:
            return False
        norm = lambda s: (s or "").strip().lower().replace(",", ".")
        return norm(ans) == norm(a)

    def _ensure_handshake(self) -> bool:
        """Вимагати перевірку раз на T секунд; враховувати S_ATTEMPTS та блокувати при провалі."""
        if (time.time() - self.last_check) >= T_PERIOD:
            ok = self._handshake_once()
            if not ok:
                self.hs_fail += 1
                auth.log_event(self.username or "anonymous", "HANDSHAKE",
                               f"FAIL ({self.hs_fail}/{S_ATTEMPTS})", f"mode={self.hs_mode.get()}")
                if self.hs_fail >= S_ATTEMPTS:
                    messagebox.showwarning("Перевірка", "Невдала перевірка. Доступ заборонено — повторіть вхід.")
                    self._logout()
                    return False
                messagebox.showinfo("Перевірка", f"Невдала відповідь ({self.hs_fail}/{S_ATTEMPTS}). Спробуйте ще.")
                self.last_check = 0
                return False
            self.last_check = time.time()
            self.hs_fail = 0
            auth.log_event(self.username or "anonymous", "HANDSHAKE", "OK", f"mode={self.hs_mode.get()}")
        return True

    def _with_check(self, fn):
        def wrapper():
            if not self._ensure_handshake():
                return
            try:
                fn()
            except Exception as e:
                messagebox.showerror("Помилка", str(e))
        return wrapper

    # --- ефективні права ---
    def _areas_for_user(self, username: str):
        # admin має всі права в усіх областях
        if username == "admin":
            return {a: "".join(RIGHT_FLAGS) for a in AREAS}
        return registry.get_user_areas(username)

    def _has_area(self, need: str, area: str) -> bool:
        if self.username == "admin":
            return True
        rights_str = self._areas_for_user(self.username).get(area, "")
        return need in (rights_str or "")

    # --- побудова екранів ---
    def _build_login(self):
        self._clear()
        self._set_status("")

        # верхня панель: вибір режиму перевірки
        top = ttk.Frame(self, padding=(10, 6))
        top.pack(fill="x")
        ttk.Label(top, text="").pack(side="left", expand=True, fill="x")
        right_box = ttk.Frame(top)
        right_box.pack(side="right")

        ttk.Label(right_box, text="Режим перевірки:").pack(side="left", padx=(0, 6))
        self._login_mode_var = tk.StringVar(value=self.hs_mode.get())
        ttk.Combobox(right_box, textvariable=self._login_mode_var, values=["Math", "QA"],
                     state="readonly", width=8).pack(side="left")

        # форма логіну
        form = ttk.Frame(self, padding=20)
        form.pack(expand=True)

        ttk.Label(form, text="Логін").grid(row=0, column=0, sticky="e", padx=6, pady=6)
        login_var = tk.StringVar(value="")
        ttk.Entry(form, textvariable=login_var, width=30).grid(row=0, column=1, padx=6, pady=6)

        ttk.Label(form, text="Пароль").grid(row=1, column=0, sticky="e", padx=6, pady=6)
        pass_var = tk.StringVar(value="")
        ttk.Entry(form, textvariable=pass_var, width=30, show="•").grid(row=1, column=1, padx=6, pady=6)

        # кнопки
        btns = ttk.Frame(form)
        btns.grid(row=2, column=0, columnspan=2, pady=14)

        def do_login():
            # перевірка облікових даних + одразу до S_ATTEMPTS спроб періодичної перевірки
            name = login_var.get().strip()
            pw = pass_var.get().strip()

            self.hs_mode.set(self._login_mode_var.get())

            ok, rights = registry.check_login(name, pw)
            if not ok:
                messagebox.showerror("Помилка", "Невірні облікові дані")
                auth.log_event(name, "LOGIN", "FAIL")
                return

            self.username = name

            ok_hs = False
            tries = 0
            while tries < S_ATTEMPTS:
                if self._handshake_once():
                    ok_hs = True
                    auth.log_event(name, "LOGIN_HS", "OK",
                                   f"try={tries+1}/{S_ATTEMPTS}, mode={self.hs_mode.get()}")
                    break
                tries += 1
                auth.log_event(name, "LOGIN_HS", "FAIL",
                               f"try={tries}/{S_ATTEMPTS}, mode={self.hs_mode.get()}")
                left = S_ATTEMPTS - tries
                if left > 0:
                    messagebox.showinfo("Перевірка", "Невдала відповідь 1/2. Спробуйте ще.")
            if not ok_hs:
                self.username = None
                messagebox.showwarning("Перевірка", "Перевірку не пройдено")
                return

            if name == "admin":
                rights = "".join(RIGHT_FLAGS)

            self.rights = _normalize_rights(rights)
            self.last_check = time.time()
            self.hs_fail = 0
            auth.log_event(name, "LOGIN", "OK", f"mode={self.hs_mode.get()}")
            self._build_main()

        def do_register_user():
            """Самореєстрація без прав доступу (адмін призначає пізніше)."""
            users = registry.list_users()
            if len(users) >= N_MAX:
                messagebox.showwarning("Ліміт", f"Досягнуто межі користувачів N={N_MAX}")
                return

            uname = simpledialog.askstring("Реєстрація", "Логін (новий):", parent=self)
            if not uname:
                return
            if uname.lower() == "admin":
                messagebox.showerror("Реєстрація", "Ім'я 'admin' зарезервоване.")
                return
            if any(u[0] == uname for u in users):
                messagebox.showerror("Реєстрація", "Такий користувач уже існує.")
                return

            upw = simpledialog.askstring("Реєстрація", "Пароль:", show="•", parent=self)
            if upw is None:
                return

            try:
                ok, msg = registry.add_user(uname, upw, "", n_limit=N_MAX)
            except TypeError:
                ok, msg = registry.add_user(uname, upw, "")

            auth.log_event("anonymous", "SELF_REGISTER", "OK" if ok else "FAIL", uname)

            if ok:
                messagebox.showinfo("Реєстрація", "Обліковий запис створено. Адміністратор надасть права.")
                self._set_status("Створено обліковий запис.", timeout_ms=8000)
            else:
                messagebox.showerror("Реєстрація", msg)
                self._set_status("", timeout_ms=0)

        ttk.Button(btns, text="Увійти", command=do_login).pack(side="left", padx=6)
        ttk.Button(btns, text="Зареєструватися", command=do_register_user).pack(side="left", padx=6)

        sb = ttk.Frame(self)
        sb.pack(fill="x", side="bottom")
        ttk.Label(sb, textvariable=self.status_var, anchor="w").pack(fill="x", padx=10, pady=4)

    def _build_main(self):
        self._clear()
        self._set_status("")

        top = ttk.Frame(self, padding=(10, 6))
        top.pack(fill="x")
        ttk.Label(top, textvariable=self.header_var).pack(side="left")
        ttk.Button(top, text="Вийти", command=self._logout).pack(side="right", padx=(8, 0))

        mode_box = ttk.Frame(top)
        mode_box.pack(side="right")
        ttk.Label(mode_box, text="Режим перевірки:").pack(side="left", padx=(0, 6))
        ttk.Combobox(mode_box, textvariable=self.hs_mode, values=["Math", "QA"], state="readonly", width=8)\
            .pack(side="left")

        nb = ttk.Notebook(self, takefocus=0)
        nb.pack(fill="both", expand=True, padx=10, pady=10)
        nb.bind("<<NotebookTabChanged>>", lambda e: self._set_status(""))

        crypto = ttk.Frame(nb, padding=10)
        nb.add(crypto, text="Криптографія")
        self._build_crypto_tab(crypto)

        files = ttk.Frame(nb, padding=10)
        nb.add(files, text="Файли (A..E)")
        self._build_files_tab(files)

        if self.username == "admin":
            users_tab = ttk.Frame(nb, padding=10)
            nb.add(users_tab, text="Користувачі (адміністратор)")
            self._build_users_tab(users_tab)

        sb = ttk.Frame(self)
        sb.pack(fill="x", side="bottom")
        ttk.Label(sb, textvariable=self.status_var, anchor="w").pack(fill="x", padx=10, pady=4)

        self._update_header_rights()
        self.after(1000, self._periodic_hint)

    # --- вкладка Криптографія ---
    def _build_crypto_tab(self, parent):
        left = ttk.Frame(parent)
        left.pack(side="left", fill="y", padx=(0, 14))

        ttk.Button(left, text="Згенерувати ключі",
                   width=BTN_W, command=self._with_check(self._gen_keys)).pack(anchor="w", pady=6)

        ttk.Button(left, text="Шифрувати input.txt → close.txt",
                   width=BTN_W, command=self._with_check(self._encrypt)).pack(anchor="w", pady=6)

        ttk.Button(left, text="Дешифрувати close.txt → out.txt",
                   width=BTN_W, command=self._with_check(self._decrypt)).pack(anchor="w", pady=6)

        ttk.Button(left, text="Підписати input.txt → sign.txt",
                   width=BTN_W, command=self._with_check(self._sign)).pack(anchor="w", pady=6)

        ttk.Button(left, text="Перевірити підпис",
                   width=BTN_W, command=self._with_check(self._verify)).pack(anchor="w", pady=6)

        right = ttk.Frame(parent)
        right.pack(side="right", fill="both", expand=True)

        self.crypto_out = tk.Text(right)
        self.crypto_out.pack(fill="both", expand=True, padx=4, pady=2)

    def _gen_keys(self):
        kp = ElGamalKeyPair.generate(decimal_digits=R_DEC_DIGITS)
        kp.save(KEYS)
        self._log_crypto("Ключі збережено у " + str(KEYS))
        self._set_status("Згенеровано ключі ElGamal.", timeout_ms=8000)

    def _encrypt(self):
        pub = json.load(open(KEYS / "public.json", "r", encoding="utf-8"))
        data = (DATA / "input.txt").read_bytes()
        blocks, k = encrypt_bytes(data, pub)
        with open(DATA / "close.txt", "w", encoding="utf-8") as f:
            for c1, c2, blen in blocks:
                f.write(f"{c1}:{c2}:{blen}\n")
        self._log_crypto(f"Encrypted {len(data)} bytes in {len(blocks)} block(s), k={k}")
        self._set_status("Зашифровано → data/close.txt.", timeout_ms=8000)

    def _decrypt(self):
        sec = json.load(open(KEYS / "secret.json", "r", encoding="utf-8"))
        blocks = []
        for line in (DATA / "close.txt").read_text(encoding="utf-8").splitlines():
            c1, c2, blen = line.strip().split(":")
            blocks.append((int(c1), int(c2), int(blen)))
        out = decrypt_blocks(blocks, sec)
        (DATA / "out.txt").write_bytes(out)
        self._log_crypto("Decrypted → out.txt")
        self._set_status("Розшифровано → data/out.txt.", timeout_ms=8000)

    def _sign(self):
        sec = json.load(open(KEYS / "secret.json", "r", encoding="utf-8"))
        data = (DATA / "input.txt").read_bytes()
        r, s = sign_bytes(data, sec)
        (DATA / "sign.txt").write_text(f"{r}:{s}\n", encoding="utf-8")
        self._log_crypto("Sign saved → sign.txt")
        self._set_status("Підпис створено → data/sign.txt.", timeout_ms=8000)

    def _verify(self):
        pub = json.load(open(KEYS / "public.json", "r", encoding="utf-8"))
        line = (DATA / "sign.txt").read_text(encoding="utf-8").strip()
        r_str, s_str = line.split(":")
        sig = (int(r_str), int(s_str))
        data = (DATA / "input.txt").read_bytes()
        ok = verify_bytes(data, sig, pub)
        self._log_crypto("Signature: " + ("VALID" if ok else "INVALID"))
        self._set_status("Підпис коректний." if ok else "Підпис некоректний.", timeout_ms=8000)

    def _log_crypto(self, text):
        self.crypto_out.insert("end", text + "\n")
        self.crypto_out.see("end")

    # --- вкладка Файли ---
    def _build_files_tab(self, parent):
        left = ttk.Frame(parent)
        left.pack(side="left", fill="y", padx=(0, 14))
        right = ttk.Frame(parent)
        right.pack(side="right", fill="both", expand=True)

        ttk.Label(left, text="Область").pack(anchor="w")
        self.area_var = tk.StringVar(value="")
        self.area_combo = ttk.Combobox(left, textvariable=self.area_var, values=[], width=6, state="readonly")
        self.area_combo.pack(anchor="w", pady=(0, 6))

        def _refresh_area_list():
            # формує список областей, до яких користувач має якісь права
            areas = []
            eff = self._areas_for_user(self.username)
            for a in AREAS:
                if eff.get(a, ""):
                    areas.append(a)
            if self.username == "admin" and not areas:
                areas = AREAS[:]
            self.area_combo["values"] = areas
            if areas and self.area_var.get() not in areas:
                self.area_var.set(areas[0])
            self._update_header_rights()

        _refresh_area_list()
        self.area_var.trace_add("write", self._on_area_changed)

        ttk.Button(left, text="Показати (V)",
                   width=BTN_F, command=self._with_check(self._list_files)).pack(anchor="w", pady=6)
        ttk.Button(left, text="Читати (R)",
                   width=BTN_F, command=self._with_check(self._read_file)).pack(anchor="w", pady=6)
        ttk.Button(left, text="Записати (W)",
                   width=BTN_F, command=self._with_check(self._write_file)).pack(anchor="w", pady=6)
        ttk.Button(left, text="Доповнити (A)",
                   width=BTN_F, command=self._with_check(self._append_file)).pack(anchor="w", pady=6)
        ttk.Button(left, text="Виконати (E)",
                   width=BTN_F, command=self._with_check(self._exec_file)).pack(anchor="w", pady=6)

        self.file_name_var = tk.StringVar(value="")
        ttk.Entry(left, textvariable=self.file_name_var, width=BTN_F).pack(anchor="center", pady=6)

        self.file_text = tk.Text(right)
        self.file_text.pack(fill="both", expand=True)

        self._on_area_changed()

    def _list_files(self):
        area = self.area_var.get() or "A"
        if not self._has_area("V", area):
            auth.log_event(self.username, "LIST", "DENY", f"area={area}")
            messagebox.showwarning("Доступ", "Немає права V для цієї області")
            return
        items = os.listdir(DATA / area)
        self.file_text.delete("1.0", "end")
        self.file_text.insert("end", "\n".join(items) or "(порожньо)")
        auth.log_event(self.username, "LIST", "OK", f"area={area}")
        self._set_status(f"Показано список файлів області {area}.", timeout_ms=8000)

    def _read_file(self):
        area = self.area_var.get() or "A"
        name = self.file_name_var.get().strip()
        if not self._has_area("R", area):
            auth.log_event(self.username, "READ", "DENY", f"area={area}")
            messagebox.showwarning("Доступ", "Немає права R для цієї області")
            return
        path = DATA / area / name
        try:
            text = path.read_text(encoding="utf-8")
        except Exception:
            auth.log_event(self.username, "READ", "FAIL", f"{area}/{name}")
            raise
        self.file_text.delete("1.0", "end")
        self.file_text.insert("end", text)
        auth.log_event(self.username, "READ", "OK", f"{area}/{name}")
        self._set_status(f"Прочитано {area}/{name}.", timeout_ms=8000)

    def _write_file(self):
        area = self.area_var.get() or "A"
        name = self.file_name_var.get().strip()
        if not self._has_area("W", area):
            auth.log_event(self.username, "WRITE", "DENY", f"area={area}")
            messagebox.showwarning("Доступ", "Немає права W для цієї області")
            return
        path = DATA / area / name
        text = self.file_text.get("1.0", "end")
        path.write_text(text, encoding="utf-8")
        auth.log_event(self.username, "WRITE", "OK", f"{area}/{name}")
        self._set_status(f"Записано {area}/{name}.", timeout_ms=8000)
        messagebox.showinfo("OK", "Записано")

    def _append_file(self):
        area = self.area_var.get() or "A"
        name = self.file_name_var.get().strip()
        if not self._has_area("A", area):
            auth.log_event(self.username, "APPEND", "DENY", f"area={area}")
            messagebox.showwarning("Доступ", "Немає права A для цієї області")
            return
        path = DATA / area / name
        text = self.file_text.get("1.0", "end")
        with open(path, "a", encoding="utf-8") as f:
            f.write(text)
        auth.log_event(self.username, "APPEND", "OK", f"{area}/{name}")
        self._set_status(f"Додано в кінець {area}/{name}.", timeout_ms=8000)
        messagebox.showinfo("OK", "Додано в кінець")

    def _exec_file(self):
        area = self.area_var.get() or "A"
        name = self.file_name_var.get().strip()
        if not self._has_area("E", area):
            auth.log_event(self.username, "EXEC", "DENY", f"area={area}")
            messagebox.showwarning("Доступ", "Немає права E для цієї області")
            return
        path = DATA / area / name
        try:
            text = path.read_text(encoding="utf-8")
        except Exception:
            auth.log_event(self.username, "EXEC", "FAIL", f"{area}/{name}")
            raise
        messagebox.showinfo("EXEC (demo)", text)
        auth.log_event(self.username, "EXEC", "OK", f"{area}/{name}")
        self._set_status(f"EXEC демонстрація для {area}/{name}.", timeout_ms=8000)

    # --- вкладка Користувачі (адміністратор) ---
    def _build_users_tab(self, parent):
        top = ttk.Frame(parent)
        top.grid(row=0, column=0, columnspan=2, sticky="we", padx=6, pady=(0, 6))
        top.columnconfigure(0, weight=1)

        ttk.Button(top, text="Оновити", command=self._users_refresh).pack(side="left", padx=4, pady=4)
        ttk.Button(top, text="Створити", command=self._user_create).pack(side="left", padx=4, pady=4)
        ttk.Button(top, text="Видалити", command=self._user_delete).pack(side="left", padx=4, pady=4)
        ttk.Label(top, text="Самореєстрація: без прав; доступ до областей відсутній.").pack(side="right", padx=6)

        table_frame = ttk.Frame(parent)
        table_frame.grid(row=1, column=0, sticky="nsew", padx=(6, 3), pady=6)
        parent.grid_columnconfigure(0, weight=1)
        parent.grid_rowconfigure(1, weight=1)

        cols = ("username", "global", "areas")
        self.users_tree = ttk.Treeview(table_frame, columns=cols, show="headings", height=18)
        self.users_tree.heading("username", text="Користувач")
        self.users_tree.heading("global",   text="Загальні права")
        self.users_tree.heading("areas",    text="Області")
        self.users_tree.column("username", width=180, anchor="w")
        self.users_tree.column("global",   width=80,  anchor="center")
        self.users_tree.column("areas",    width=520, anchor="w")
        self.users_tree.grid(row=0, column=0, sticky="nsew")

        vsb = ttk.Scrollbar(table_frame, orient="vertical", command=self.users_tree.yview)
        self.users_tree.configure(yscrollcommand=vsb.set)
        vsb.grid(row=0, column=1, sticky="ns")
        table_frame.grid_columnconfigure(0, weight=1)
        table_frame.grid_rowconfigure(0, weight=1)

        self.users_tree.bind("<<TreeviewSelect>>", self._on_user_select)

        rights_frame = ttk.LabelFrame(parent, text="Права вибраного користувача")
        rights_frame.grid(row=1, column=1, sticky="ns", padx=(3, 6), pady=6)

        ttk.Label(rights_frame, text="Область:").grid(row=0, column=0, padx=(12, 4), pady=6, sticky="e")
        self._area_sel = tk.StringVar(value="A")
        area_cb = ttk.Combobox(rights_frame, textvariable=self._area_sel, values=AREAS, state="readonly", width=4)
        area_cb.grid(row=0, column=1, padx=(0, 12), pady=6, sticky="w")
        self._area_sel.trace_add("write", self._on_area_change)

        self._right_vars = {flag: tk.BooleanVar(value=False) for flag in RIGHT_FLAGS}
        for i, flag in enumerate(RIGHT_FLAGS, start=1):
            ttk.Checkbutton(rights_frame, text=flag, variable=self._right_vars[flag])\
                .grid(row=i, column=0, columnspan=2, sticky="w", padx=12, pady=4)

        ttk.Button(rights_frame, text="Зберегти для області", command=self._user_save_area_rights)\
            .grid(row=1 + len(RIGHT_FLAGS), column=0, columnspan=2, padx=12, pady=(10, 4), sticky="we")
        ttk.Button(rights_frame, text="Застосувати до всіх областей", command=self._user_apply_all)\
            .grid(row=2 + len(RIGHT_FLAGS), column=0, columnspan=2, padx=12, pady=(0, 10), sticky="we")

        self._users_refresh()

    def _users_refresh(self):
        for i in self.users_tree.get_children():
            self.users_tree.delete(i)
        try:
            users = registry.list_users()
        except Exception:
            users = []
        for item in users:
            name = item[0]
            global_rights = _normalize_rights(item[2] if len(item) > 2 else "")
            areas = item[3] if len(item) > 3 else {}
            if name == "admin":
                global_rights = "VRWAE"
                areas = {a: "VRWAE" for a in AREAS}
            areas_str = " | ".join(f"{a}:{_normalize_rights(areas.get(a,''))}" for a in AREAS)
            self.users_tree.insert("", "end", iid=name, values=(name, global_rights, areas_str))

    def _on_user_select(self, _evt=None):
        sel = self.users_tree.selection()
        if not sel:
            for v in self._right_vars.values():
                v.set(False)
            return
        uname = sel[0]
        area = self._area_sel.get() or "A"
        rights = "".join(RIGHT_FLAGS) if uname == "admin" else registry.get_user_areas(uname).get(area, "")
        rights = _normalize_rights(rights)
        for flag in RIGHT_FLAGS:
            self._right_vars[flag].set(flag in rights)

    def _on_area_change(self, *_):
        self._on_user_select()

    def _user_save_area_rights(self):
        sel = self.users_tree.selection()
        if not sel:
            messagebox.showinfo("Права", "Оберіть користувача у списку.")
            return
        uname = sel[0]
        if uname == "admin":
            messagebox.showwarning("Права", "Права адміністратора змінювати заборонено.")
            return
        area = self._area_sel.get() or "A"
        new_rights = "".join([f for f in RIGHT_FLAGS if self._right_vars[f].get()])
        ok = registry.set_user_area_rights(uname, area, new_rights)
        auth.log_event(self.username, "RIGHTS_SET", "OK" if ok else "FAIL", f"{uname} {area}={new_rights or '-'}")
        if ok:
            messagebox.showinfo("OK", f"Права для {uname} в області {area} оновлено: {new_rights or '(без прав)'}")
            self._users_refresh()
        else:
            messagebox.showerror("Права", "Не вдалося оновити права")

    def _user_apply_all(self):
        sel = self.users_tree.selection()
        if not sel:
            messagebox.showinfo("Права", "Оберіть користувача у списку.")
            return
        uname = sel[0]
        if uname == "admin":
            messagebox.showwarning("Права", "Права адміністратора змінювати заборонено.")
            return
        rights_all = "".join([f for f in RIGHT_FLAGS if self._right_vars[f].get()])
        ok = registry.set_user_areas_all(uname, rights_all)
        auth.log_event(self.username, "RIGHTS_SET_ALL", "OK" if ok else "FAIL", f"{uname} -> {rights_all or '-'}")
        if ok:
            messagebox.showinfo("OK", f"Права для {uname} застосовано до всіх областей: {rights_all or '(без прав)'}")
            self._users_refresh()
        else:
            messagebox.showerror("Права", "Не вдалося оновити права")

    def _user_create(self):
        users = registry.list_users()
        if len(users) >= N_MAX:
            messagebox.showwarning("Ліміт", f"Досягнуто межі користувачів N={N_MAX}")
            return
        uname = simpledialog.askstring("Новий користувач", "Логін:", parent=self)
        if not uname:
            return
        if uname.lower() == "admin":
            messagebox.showerror("Створення", "Ім'я 'admin' зарезервоване.")
            return
        if any(u[0] == uname for u in users):
            messagebox.showerror("Створення", "Такий користувач уже існує.")
            return
        upw = simpledialog.askstring("Новий користувач", "Пароль:", show="•", parent=self)
        if upw is None:
            return
        try:
            ok, msg = registry.add_user(uname, upw, "", n_limit=N_MAX)
        except TypeError:
            ok, msg = registry.add_user(uname, upw, "")
        auth.log_event(self.username, "USER_CREATE", "OK" if ok else "FAIL", uname)
        messagebox.showinfo("Результат", msg)
        self._users_refresh()

    def _user_delete(self):
        sel = self.users_tree.selection()
        if not sel:
            messagebox.showinfo("Видалення", "Оберіть користувача в таблиці.")
            return
        uname = sel[0]
        if uname == "admin":
            messagebox.showwarning("Видалення", "Неможливо видалити адміністратора.")
            return
        if not messagebox.askyesno("Підтвердження", f"Видалити користувача '{uname}'?"):
            return
        ok, msg = registry.remove_user(uname)
        auth.log_event(self.username, "USER_DELETE", "OK" if ok else "FAIL", uname)
        messagebox.showinfo("Результат", msg)
        self._users_refresh()

    # --- загальні події ---
    def _periodic_hint(self):
        if self.username and (time.time() - self.last_check) >= T_PERIOD and not BYPASS_HANDSHAKE:
            self.title("Security Demo — Потрібна перевірка")
        else:
            self.title("Security Demo (ElGamal) — GUI")
        self.after(1000, self._periodic_hint)

    def _logout(self):
        if self.username:
            auth.log_event(self.username, "LOGOUT", "OK")
        self.username = None
        self.rights = ""
        self.hs_fail = 0
        self.hs_mode.set("Math")
        self._set_status("")
        self._build_login()

    # --- оновлення шапки ---
    def _update_header_rights(self):
        # формує рядок про користувача, область і параметри перевірки/алгоритму
        def _fmt_T():
            return f"{T_PERIOD // 60}m" if T_PERIOD >= 60 else f"{T_PERIOD}s"
        area = ""
        area_rights = ""
        if hasattr(self, "area_var"):
            area = (self.area_var.get() or "").strip()
            if area:
                ar = self._areas_for_user(self.username).get(area, "")
                area_rights = _normalize_rights(ar)
        g = _normalize_rights(self.rights)
        tail = f" | T={_fmt_T()} | S={S_ATTEMPTS} | ALG={ALG_NAME} R*={R_DEC_DIGITS} a={A_PARAM}"
        if area:
            self.header_var.set(f"Користувач: {self.username} | Права для області = {area}: {area_rights}{tail}")
        else:
            self.header_var.set(f"Користувач: {self.username} | Права: {g}{tail}")

if __name__ == "__main__":
    app = App()
    app.mainloop()
