"""Hidden Super Admin login and lightweight management dashboard.

Credentials are never stored in this file. They are read from Streamlit secrets
(primary + recovery) and from a gitignored local .env / .streamlit/secrets.toml.
When no credential is configured, the Super Admin login simply fails closed.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import tomllib
import zlib
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

import streamlit as st

BASE_DIR = Path(__file__).resolve().parent
SUPERADMIN_TYPE_LABEL = "Super Admin"
SECRET_SECTIONS = (
    ("superadmin", "SUPERADMIN"),
    ("superadmin_recovery", "SUPERADMIN_RECOVERY"),
)
PBKDF2_ROUNDS = 200_000

PROTECTED_JSON_FILES = {
    "google_config.json",
    "service_account.json",
    "service_account_old.json",
}

SHEET_DEFAULTS: dict[str, list[str]] = {
    "RegistrationRequests": [
        "request_id", "name", "user_type", "username", "email", "contact_info",
        "cnic_id", "status", "patient_id", "created_at", "notes",
    ],
    "DoctorClinicRequests": ["request_id", "doctor_id", "doctor_name", "clinic_id", "clinic_name", "status", "created_at"],
    "PatientClinicRequests": ["request_id", "patient_id", "patient_name", "clinic_id", "clinic_name", "status", "created_at"],
    "ClinicCheckIns": ["checkin_id", "patient_id", "clinic_id", "checked_in_at", "notes"],
    "Patients": ["user_id", "full_name", "age", "gender", "symptoms", "disease", "notes", "updated_at"],
    "Payments": ["payment_id", "patient_id", "patient_name", "service", "amount", "status", "payment_reference", "verified_by", "updated_at", "receipt_file"],
    "Commissions": ["commission_id", "doctor_id", "doctor_name", "clinic_id", "clinic_name", "amount", "status", "created_at"],
    "doctors": ["patient_id", "name", "specialty", "working_hours_start", "working_hours_end", "slot_minutes"],
    "staff": ["patient_id", "name", "department"],
    "otc_medications": ["medication_name", "targets", "interacts_with", "contraindications", "usage_note"],
    "appointments": ["appointment_id", "patient_id", "doctor_id", "doctor_name", "specialist", "date", "duration_minutes", "status", "reason", "consultation_mode", "contact_phone", "created_at"],
}

USER_EDITABLE_EXCLUDE = {"password_hash", "password_salt"}


# ---------------------------------------------------------------------------
# Credentials (secrets + local gitignored env file, primary + recovery)
# ---------------------------------------------------------------------------

def _clean(value: object) -> str:
    return str(value or "").strip()


def _read_env_file(path: Path) -> dict[str, str]:
    if not path.is_file():
        return {}
    try:
        from dotenv import dotenv_values
        return {str(k): str(v) for k, v in dotenv_values(str(path)).items() if v is not None}
    except Exception:
        values: dict[str, str] = {}
        try:
            for raw in path.read_text(encoding="utf-8-sig").splitlines():
                line = raw.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                value = value.strip().strip('"').strip("'")
                values[key.strip()] = value
        except Exception:
            return {}
        return values


def _read_secrets_toml(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        return tomllib.loads(path.read_text(encoding="utf-8-sig"))
    except Exception:
        return {}


def _secret_section(section: str) -> dict[str, Any]:
    try:
        value = st.secrets.get(section)
    except Exception:
        value = None
    if isinstance(value, dict):
        return {str(k): v for k, v in value.items()}
    return {}


def _credential_from(mapping: dict[str, Any], env_prefix: str, source: str) -> dict[str, str] | None:
    username = _clean(mapping.get("username") or mapping.get(f"{env_prefix}_USERNAME"))
    password_hash = _clean(mapping.get("password_hash") or mapping.get(f"{env_prefix}_PASSWORD_HASH"))
    password_salt = _clean(mapping.get("password_salt") or mapping.get(f"{env_prefix}_PASSWORD_SALT"))
    password = _clean(mapping.get("password") or mapping.get(f"{env_prefix}_PASSWORD"))
    if not username or (not password_hash and not password):
        return None
    return {
        "username": username,
        "password_hash": password_hash,
        "password_salt": password_salt,
        "password": password,
        "source": source,
    }


def configured_superadmin_credentials() -> list[dict[str, str]]:
    """Return every configured primary/recovery credential pair, without logging values."""
    secrets_toml = _read_secrets_toml(BASE_DIR / ".streamlit" / "secrets.toml")
    dotenv = _read_env_file(BASE_DIR / ".env")
    combined_env = {**dotenv, **{k: str(v) for k, v in os.environ.items()}}
    sections = [
        ("Primary", "superadmin", "SUPERADMIN"),
        ("Recovery", "superadmin_recovery", "SUPERADMIN_RECOVERY"),
    ]
    found: list[dict[str, str]] = []
    seen: set[tuple[str, str, str]] = set()
    for label, section, env_prefix in sections:
        sources = [
            ("Streamlit secrets", _secret_section(section)),
            ("Local secrets.toml", secrets_toml.get(section) if isinstance(secrets_toml.get(section), dict) else {}),
            ("Env / .env", combined_env),
        ]
        for source_name, mapping in sources:
            if not isinstance(mapping, dict):
                continue
            cred = _credential_from(mapping, env_prefix, source_name)
            if not cred:
                continue
            fingerprint = (cred["username"].casefold(), cred["password_hash"], cred["password"])
            if fingerprint in seen:
                continue
            seen.add(fingerprint)
            cred["label"] = label
            found.append(cred)
    return found


def _verify_credential(cred: dict[str, str], password: str) -> bool:
    if cred.get("password_hash") and cred.get("password_salt"):
        try:
            salt = bytes.fromhex(cred["password_salt"])
            digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ROUNDS).hex()
            return hmac.compare_digest(digest, cred["password_hash"].casefold())
        except (TypeError, ValueError):
            return False
    if cred.get("password"):
        return hmac.compare_digest(password, cred["password"])
    return False


def authenticate_superadmin(identifier: str, password: str) -> tuple[bool, str]:
    """Check a Super Admin login against configured secrets. Fails closed."""
    ident = _clean(identifier).casefold()
    if not ident or not password:
        return False, ""
    for cred in configured_superadmin_credentials():
        if cred["username"].casefold() == ident and _verify_credential(cred, password):
            return True, f"{cred['label']} ({cred['source']})"
    return False, ""


# ---------------------------------------------------------------------------
# Small, fast sheet helpers (no extra CSS, no startup intro, no heavy widgets)
# ---------------------------------------------------------------------------

def _col_letters(count: int) -> str:
    letters = ""
    while count > 0:
        count, remainder = divmod(count - 1, 26)
        letters = chr(65 + remainder) + letters
    return letters


def _sa_spreadsheet(ctx: dict[str, Any]):
    return ctx["get_users_worksheet"]().spreadsheet


def _sa_read_tab(spreadsheet, tab_name: str, default_headers: list[str] | None = None) -> tuple[list[str], list[dict[str, Any]]]:
    try:
        worksheet = spreadsheet.worksheet(tab_name)
    except Exception:
        return list(default_headers or []), []
    try:
        values = worksheet.get_all_values()
    except Exception as error:
        st.error(f"Could not read '{tab_name}': {error}")
        return list(default_headers or []), []
    if not values:
        return list(default_headers or []), []
    headers = [str(v).strip() for v in values[0]]
    while headers and not headers[-1]:
        headers.pop()
    if default_headers and headers == default_headers[: len(headers)]:
        headers = list(default_headers)
    rows: list[dict[str, Any]] = []
    for row_number, raw in enumerate(values[1:], start=2):
        padded = list(raw) + [""] * max(0, len(headers) - len(raw))
        record: dict[str, Any] = {"_row": row_number}
        for index, header in enumerate(headers):
            record[header] = str(padded[index]).strip()
        if any(record.get(header) for header in headers):
            rows.append(record)
    return headers, rows


def _sa_update_row(spreadsheet, tab_name: str, row_number: int, values: list[str]) -> None:
    worksheet = spreadsheet.worksheet(tab_name)
    worksheet.update(
        range_name=f"A{row_number}:{_col_letters(max(1, len(values)))}{row_number}",
        values=[values],
        value_input_option="RAW",
    )


def _sa_append_row(spreadsheet, tab_name: str, values: list[str]) -> None:
    worksheet = spreadsheet.worksheet(tab_name)
    worksheet.append_row(values, value_input_option="RAW")


def _sa_delete_row(spreadsheet, tab_name: str, row_number: int) -> None:
    worksheet = spreadsheet.worksheet(tab_name)
    worksheet.delete_rows(int(row_number))


def _sa_clear_caches(ctx: dict[str, Any]) -> None:
    invalidator = ctx.get("_invalidate_sheet_cache")
    if callable(invalidator):
        invalidator(ctx.get("get_all_users"), ctx.get("get_all_patients"), ctx.get("list_service_subscriptions"))
    for cache_key in list(st.session_state.keys()):
        if str(cache_key).startswith("sa_cache_"):
            st.session_state.pop(cache_key, None)


def _sa_audit(action: str) -> None:
    log = st.session_state.get("sa_audit") or []
    log.insert(0, {"time": datetime.now().strftime("%H:%M:%S"), "action": action})
    del log[:40]
    st.session_state.sa_audit = log


def _sa_tab_data(ctx: dict[str, Any], spreadsheet, tab_name: str, default_headers: list[str], refresh: bool = False):
    key = f"sa_cache_{tab_name}"
    if refresh or key not in st.session_state:
        headers, rows = _sa_read_tab(spreadsheet, tab_name, default_headers)
        st.session_state[key] = (headers, rows)
    return st.session_state[key]


def _filtered_rows(rows: list[dict[str, Any]], query: str) -> list[dict[str, Any]]:
    q = query.strip().casefold()
    if not q:
        return rows
    return [
        row for row in rows
        if q in " ".join(str(v) for k, v in row.items() if k != "_row").casefold()
    ]


def _row_label(row: dict[str, Any], headers: list[str]) -> str:
    parts = []
    for key in headers:
        if key in ("user_id", "patient_id", "request_id", "appointment_id", "payment_id", "commission_id", "checkin_id", "full_name", "name", "username", "service", "status"):
            value = _clean(row.get(key))
            if value:
                parts.append(value)
            if len(parts) >= 3:
                break
    if not parts:
        parts = [_clean(row.get(headers[0])) or "Row"] if headers else ["Row"]
    return f"#{row['_row']}  |  " + "  ·  ".join(parts)


def _render_sheet_manager(
    ctx: dict[str, Any],
    spreadsheet,
    tab_name: str,
    title: str,
    default_headers: list[str] | None = None,
    is_users: bool = False,
) -> None:
    default_headers = list(default_headers or SHEET_DEFAULTS.get(tab_name, []))
    st.subheader(title)
    top = st.columns([1, 0.3, 0.3])
    top[0].caption(f"Worksheet: `{tab_name}`")
    if top[1].button("Refresh", key=f"sa_refresh_{tab_name}", use_container_width=True):
        headers, rows = _sa_tab_data(ctx, spreadsheet, tab_name, default_headers, refresh=True)
    else:
        headers, rows = _sa_tab_data(ctx, spreadsheet, tab_name, default_headers)
    if not headers:
        st.info(f"No `{tab_name}` worksheet and no default columns defined.")
        return

    query = st.text_input("Search rows", key=f"sa_search_{tab_name}", placeholder="Type an ID, name, status, or any value")
    matches = _filtered_rows(rows, query)
    st.caption(f"{len(matches)} of {len(rows)} rows")
    if not matches:
        st.info("No matching rows.")
    else:
        options = matches[:300]
        choice = st.selectbox(
            "Select row",
            options=[row["_row"] for row in options],
            format_func=lambda r, o=options, h=headers: _row_label(next(x for x in o if x["_row"] == r), h),
            key=f"sa_row_{tab_name}",
        )
        selected = next(row for row in options if row["_row"] == choice)
        editable = [h for h in headers if not (is_users and h in USER_EDITABLE_EXCLUDE)]
        with st.form(f"sa_edit_{tab_name}_{choice}"):
            st.caption(f"Editing worksheet row {choice}")
            cols = st.columns(2)
            updated: dict[str, str] = {}
            for idx, header in enumerate(editable):
                updated[header] = cols[idx % 2].text_input(header, value=selected.get(header, ""), key=f"sa_field_{tab_name}_{choice}_{header}")
            save = st.form_submit_button("Save row", use_container_width=True)
        if save:
            try:
                final_values = []
                for header in headers:
                    if is_users and header in USER_EDITABLE_EXCLUDE:
                        final_values.append(selected.get(header, ""))
                    else:
                        final_values.append(updated.get(header, selected.get(header, "")))
                _sa_update_row(spreadsheet, tab_name, choice, final_values)
                _sa_clear_caches(ctx)
                _sa_audit(f"Edited {tab_name} row {choice}")
                st.success("Row saved.")
                st.rerun()
            except Exception as error:
                st.error(f"Could not save row: {error}")

        if is_users:
            with st.expander("Reset password for this user"):
                with st.form(f"sa_pw_{tab_name}_{choice}"):
                    new_pw = st.text_input("New password", type="password", key=f"sa_newpw_{tab_name}_{choice}")
                    confirm_pw = st.text_input("Confirm new password", type="password", key=f"sa_confirmpw_{tab_name}_{choice}")
                    if st.form_submit_button("Set password", use_container_width=True):
                        if len(new_pw) < 6 or new_pw != confirm_pw:
                            st.error("Use at least 6 characters and make both entries match.")
                        else:
                            pw_hash, pw_salt = ctx["hash_password"](new_pw)
                            values = [
                                pw_hash if h == "password_hash" else pw_salt if h == "password_salt" else selected.get(h, "")
                                for h in headers
                            ]
                            _sa_update_row(spreadsheet, tab_name, choice, values)
                            _sa_clear_caches(ctx)
                            _sa_audit(f"Reset password for {tab_name} row {choice}")
                            st.success("Password updated.")
                            st.rerun()

        with st.expander("Danger zone — delete this row"):
            confirm = st.checkbox("Yes, permanently delete this row", key=f"sa_del_confirm_{tab_name}_{choice}")
            if st.button("Delete row", disabled=not confirm, key=f"sa_del_{tab_name}_{choice}", use_container_width=True):
                try:
                    _sa_delete_row(spreadsheet, tab_name, choice)
                    _sa_clear_caches(ctx)
                    _sa_audit(f"Deleted {tab_name} row {choice}")
                    st.success("Row deleted.")
                    st.rerun()
                except Exception as error:
                    st.error(f"Could not delete row: {error}")

    with st.expander(f"Add a new row to {tab_name}"):
        with st.form(f"sa_add_{tab_name}"):
            cols = st.columns(2)
            new_values = {
                header: cols[idx % 2].text_input(header, key=f"sa_new_{tab_name}_{header}")
                for idx, header in enumerate(headers)
            }
            if st.form_submit_button("Add row", use_container_width=True):
                try:
                    _sa_append_row(spreadsheet, tab_name, [new_values[h] for h in headers])
                    _sa_clear_caches(ctx)
                    _sa_audit(f"Added row to {tab_name}")
                    st.success("Row added.")
                    st.rerun()
                except Exception as error:
                    st.error(f"Could not add row: {error}")


def _render_create_user(ctx: dict[str, Any], spreadsheet) -> None:
    st.subheader("Create any user")
    users_headers, users_rows = _sa_tab_data(ctx, spreadsheet, "Users", ctx["USER_HEADERS"])
    user_types = list(ctx["USER_TYPE_OPTIONS"]) + ["Others"]
    with st.form("sa_create_user"):
        col1, col2 = st.columns(2)
        user_type = col1.selectbox("User type", user_types, key="sa_cu_type")
        other_type = col1.text_input("Specify user type", key="sa_cu_other") if user_type == "Others" else ""
        suggested_id = ctx["generate_unique_user_id"](users_rows, user_type)
        user_id = col2.text_input("User ID", value=suggested_id, key="sa_cu_id")
        full_name = col1.text_input("Full name *", key="sa_cu_name")
        username = col2.text_input("Username *", key="sa_cu_username")
        email = col1.text_input("Email", key="sa_cu_email")
        password = col2.text_input("Password *", type="password", key="sa_cu_password")
        contact_info = col1.text_input("Phone / contact", key="sa_cu_contact")
        specialty = col2.text_input("Specialty (doctors)", key="sa_cu_specialty")
        clinic_id = col1.text_input("Clinic ID", key="sa_cu_clinic")
        clinic_type = col2.selectbox("Clinic type", [""] + list(ctx["CLINIC_TYPE_OPTIONS"]), key="sa_cu_clinic_type")
        submit = st.form_submit_button("Create account", use_container_width=True)
    if submit:
        if not full_name.strip() or not username.strip() or len(password) < 6:
            st.error("Full name, username, and a password of at least 6 characters are required.")
            return
        try:
            existing = [r for r in users_rows if _clean(r.get("user_id")).casefold() == user_id.strip().casefold()]
            if existing:
                st.error(f"User ID `{user_id.strip()}` already exists.")
                return
            pw_hash, pw_salt = ctx["hash_password"](password)
            record = {header: "" for header in (users_headers or ctx["USER_HEADERS"])}
            record.update({
                "user_id": user_id.strip(),
                "full_name": full_name.strip(),
                "username": ctx["normalize_username"](username),
                "email": ctx["normalize_email"](email),
                "password_hash": pw_hash,
                "password_salt": pw_salt,
                "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "user_type": user_type,
                "other_user_type": other_type.strip(),
                "contact_info": contact_info.strip(),
                "specialty": specialty.strip(),
                "clinic_id": clinic_id.strip(),
                "clinic_type": clinic_type.strip(),
            })
            headers = users_headers or ctx["USER_HEADERS"]
            _sa_append_row(spreadsheet, "Users", [record.get(h, "") for h in headers])
            _sa_clear_caches(ctx)
            _sa_audit(f"Created user {user_id.strip()} ({user_type})")
            st.success(f"Created `{user_id.strip()}` — username `{record['username']}`.")
            st.rerun()
        except Exception as error:
            st.error(f"Could not create user: {error}")


def _render_overview(ctx: dict[str, Any], spreadsheet) -> None:
    st.subheader("Overview")
    tabs = ["Users", "RegistrationRequests", "Patients", "Payments", "Commissions", "DoctorClinicRequests", "PatientClinicRequests", "appointments"]
    counts: dict[str, int] = {}
    for tab in tabs:
        try:
            _, rows = _sa_tab_data(ctx, spreadsheet, tab, SHEET_DEFAULTS.get(tab, []))
            counts[tab] = len(rows)
        except Exception:
            counts[tab] = 0
    cards = st.columns(4)
    for idx, tab in enumerate(tabs[:8]):
        with cards[idx % 4]:
            st.metric(tab, counts[tab])
    st.divider()
    c1, c2 = st.columns(2)
    with c1:
        st.caption("Active credential")
        st.info(st.session_state.get("superadmin_identity") or "Not configured")
    with c2:
        st.caption("Local data files")
        st.info(str(len(_local_data_files())))
    st.caption("Recent actions")
    audit = st.session_state.get("sa_audit") or []
    if audit:
        for entry in audit[:8]:
            st.write(f"`{entry['time']}` — {entry['action']}")
    else:
        st.caption("No changes in this session yet.")


def _local_data_files() -> list[Path]:
    files = []
    for path in sorted(BASE_DIR.glob("*.json")):
        if path.name in PROTECTED_JSON_FILES or "secret" in path.name.casefold() or "key" in path.name.casefold():
            continue
        files.append(path)
    return files


def _render_local_data(ctx: dict[str, Any]) -> None:
    st.subheader("Local data files")
    files = _local_data_files()
    if not files:
        st.info("No editable local data files found.")
        return
    selected = st.selectbox("Data file", options=[p.name for p in files], key="sa_json_file")
    path = BASE_DIR / selected
    try:
        raw = path.read_text(encoding="utf-8")
        parsed = json.loads(raw)
    except Exception as error:
        st.error(f"Could not parse {selected}: {error}")
        return
    kind = "list" if isinstance(parsed, list) else "dict" if isinstance(parsed, dict) else type(parsed).__name__
    count = len(parsed) if isinstance(parsed, (list, dict)) else 1
    st.caption(f"{kind} · {count} entries · {path.stat().st_size:,} bytes")
    with st.expander("Preview"):
        st.json(parsed, expanded=False)
    with st.form("sa_json_edit"):
        edited = st.text_area("Raw JSON (edit directly)", value=raw, height=260, key="sa_json_text")
        if st.form_submit_button("Save file", use_container_width=True):
            try:
                new_data = json.loads(edited)
                path.write_text(json.dumps(new_data, indent=2, ensure_ascii=False), encoding="utf-8")
                _sa_audit(f"Edited local file {selected}")
                st.success("File saved.")
                st.rerun()
            except Exception as error:
                st.error(f"Invalid JSON: {error}")
    if isinstance(parsed, dict) and parsed:
        with st.expander("Delete one top-level key"):
            key = st.selectbox("Key", options=list(parsed.keys()), key="sa_json_key")
            if st.checkbox("Yes, delete this key", key="sa_json_key_confirm"):
                if st.button("Delete key", key="sa_json_del_key", use_container_width=True):
                    parsed.pop(key, None)
                    path.write_text(json.dumps(parsed, indent=2, ensure_ascii=False), encoding="utf-8")
                    _sa_audit(f"Deleted key '{key}' from {selected}")
                    st.success("Key deleted.")
                    st.rerun()
    with st.expander("Danger zone — delete this file"):
        if st.checkbox("Yes, permanently delete this file", key="sa_json_file_confirm"):
            if st.button("Delete file", key="sa_json_del_file", use_container_width=True):
                path.unlink()
                _sa_audit(f"Deleted local file {selected}")
                st.success("File deleted.")
                st.rerun()


# ---------------------------------------------------------------------------
# Danger Zone: password gate, confirmations, hidden backups, restore
# ---------------------------------------------------------------------------

VAULT_TAB = "sa_recovery_vault"
APP_STATE_TAB = "sa_app_state"
BACKUP_CHUNK_SIZE = 40_000
DANGER_ACTIONS = {
    "users": {
        "title": "Delete all users",
        "phrase": "DELETE ALL USERS",
        "description": "Removes every account from the Users worksheet — admins, doctors, clinics, and patients.",
    },
    "data": {
        "title": "Delete all data",
        "phrase": "DELETE ALL DATA",
        "description": "Clears every data worksheet (users, patients, payments, requests, appointments, etc.) and deletes local JSON data files. The app stays open.",
    },
    "app": {
        "title": "Delete the whole app",
        "phrase": "DELETE THE APP",
        "description": "Wipes all data and locks the app down to a blank login page. Only Super Admin can sign in and restore from the automatic backup.",
    },
}


def _hidden_tab(spreadsheet, tab_name: str, headers: list[str]):
    try:
        worksheet = spreadsheet.worksheet(tab_name)
    except Exception:
        worksheet = spreadsheet.add_worksheet(title=tab_name, rows=1000, cols=max(5, len(headers)))
        try:
            worksheet.update("A1", [headers])
            worksheet.hide()
        except Exception:
            pass
    return worksheet


def _app_state_value(spreadsheet, key: str, default: str = "") -> str:
    try:
        worksheet = spreadsheet.worksheet(APP_STATE_TAB)
        rows = worksheet.get_all_values()
        for row in rows[1:]:
            if len(row) >= 2 and _clean(row[0]).casefold() == key.casefold():
                return _clean(row[1])
    except Exception:
        pass
    return default


def _set_app_state_value(spreadsheet, key: str, value: str) -> None:
    worksheet = _hidden_tab(spreadsheet, APP_STATE_TAB, ["key", "value"])
    rows = worksheet.get_all_values()
    for index, row in enumerate(rows[1:], start=2):
        if row and _clean(row[0]).casefold() == key.casefold():
            worksheet.update_cell(index, 2, value)
            return
    worksheet.append_row([key, value], value_input_option="RAW")


def is_app_wiped(ctx: dict[str, Any]) -> bool:
    """Return True when the whole-app wipe flag is set (fails safe to False)."""
    now = datetime.now().timestamp()
    cached = st.session_state.get("sa_wiped_check") or {}
    if cached.get("value") is not None and now - float(cached.get("at", 0)) < 6:
        return bool(cached["value"])
    try:
        spreadsheet = _sa_spreadsheet(ctx)
        wiped = _app_state_value(spreadsheet, "mode", "active").casefold() == "wiped"
    except Exception:
        wiped = False
    st.session_state.sa_wiped_check = {"value": wiped, "at": now}
    return wiped


def _visible_worksheets(spreadsheet) -> list:
    hidden = {VAULT_TAB.casefold(), APP_STATE_TAB.casefold()}
    return [
        ws for ws in spreadsheet.worksheets()
        if _clean(ws.title).casefold() not in hidden
    ]


def _create_backup(ctx: dict[str, Any], spreadsheet) -> tuple[str, int]:
    """Save a compressed snapshot to a hidden worksheet so Super Admin can restore."""
    sheets: dict[str, list[list[str]]] = {}
    for worksheet in _visible_worksheets(spreadsheet):
        try:
            sheets[worksheet.title] = worksheet.get_all_values()
        except Exception:
            continue
    files: dict[str, str] = {}
    for path in _local_data_files():
        try:
            files[path.name] = path.read_text(encoding="utf-8")
        except Exception:
            continue
    payload = {
        "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "sheets": sheets,
        "files": files,
    }
    packed = base64.b64encode(
        zlib.compress(json.dumps(payload, ensure_ascii=False).encode("utf-8"), 9)
    ).decode("ascii")
    chunks = [packed[i:i + BACKUP_CHUNK_SIZE] for i in range(0, len(packed), BACKUP_CHUNK_SIZE)] or [""]
    backup_id = "bak_" + datetime.now().strftime("%Y%m%d_%H%M%S")
    worksheet = _hidden_tab(
        spreadsheet, VAULT_TAB, ["backup_id", "created_at", "part_index", "part_count", "chunk"]
    )
    rows = [
        [backup_id, payload["created_at"], str(idx + 1), str(len(chunks)), chunk]
        for idx, chunk in enumerate(chunks)
    ]
    worksheet.append_rows(rows, value_input_option="RAW")
    return backup_id, len(sheets)


def _list_backups(spreadsheet) -> list[dict[str, str]]:
    try:
        rows = _hidden_tab(spreadsheet, VAULT_TAB, ["backup_id", "created_at", "part_index", "part_count", "chunk"]).get_all_values()
    except Exception:
        return []
    grouped: dict[str, dict[str, Any]] = {}
    for row in rows[1:]:
        if len(row) < 5:
            continue
        bid, created, part_index, part_count, chunk = row[:5]
        if not bid.startswith("bak_"):
            continue
        entry = grouped.setdefault(bid, {"backup_id": bid, "created_at": created, "part_count": int(part_count or 1), "parts": {}})
        try:
            entry["parts"][int(part_index or 1)] = chunk
        except ValueError:
            continue
    backups = []
    for bid in sorted(grouped.keys(), reverse=True):
        entry = grouped[bid]
        if len(entry["parts"]) >= entry["part_count"]:
            backups.append({
                "backup_id": bid,
                "created_at": entry["created_at"],
                "size": sum(len(c) for c in entry["parts"].values()),
            })
    return backups


def _read_backup(spreadsheet, backup_id: str) -> dict[str, Any] | None:
    for item in _list_backups(spreadsheet):
        if item["backup_id"] == backup_id:
            break
    else:
        return None
    rows = spreadsheet.worksheet(VAULT_TAB).get_all_values()
    parts: dict[int, str] = {}
    for row in rows[1:]:
        if len(row) >= 5 and row[0] == backup_id:
            try:
                parts[int(row[2] or 1)] = row[4]
            except ValueError:
                continue
    packed = "".join(parts[idx] for idx in sorted(parts))
    try:
        return json.loads(zlib.decompress(base64.b64decode(packed)).decode("utf-8"))
    except Exception:
        return None


def _restore_backup(ctx: dict[str, Any], spreadsheet, backup_id: str) -> tuple[bool, str]:
    snapshot = _read_backup(spreadsheet, backup_id)
    if not snapshot:
        return False, "Backup could not be read."
    try:
        sheets = snapshot.get("sheets") or {}
        existing = {_clean(ws.title): ws for ws in spreadsheet.worksheets()}
        for title, values in sheets.items():
            if title.casefold() in {VAULT_TAB.casefold(), APP_STATE_TAB.casefold()}:
                continue
            ws = existing.get(title)
            if ws is None:
                ws = spreadsheet.add_worksheet(title=title, rows=max(100, len(values) + 20), cols=max(10, max((len(r) for r in values), default=10)))
            else:
                ws.clear()
            if values:
                ws.update("A1", values, value_input_option="RAW")
        # Remove tabs created after the backup so the restored state matches exactly.
        for title, ws in existing.items():
            if title.casefold() in {VAULT_TAB.casefold(), APP_STATE_TAB.casefold()}:
                continue
            if title not in sheets:
                try:
                    spreadsheet.del_worksheet(ws)
                except Exception:
                    pass
        for name, content in (snapshot.get("files") or {}).items():
            path = BASE_DIR / name
            if path.name in PROTECTED_JSON_FILES or "/" in name or "\\" in name:
                continue
            path.write_text(content, encoding="utf-8")
        _set_app_state_value(spreadsheet, "mode", "active")
        _sa_clear_caches(ctx)
        st.session_state.sa_wiped_check = {"value": False, "at": datetime.now().timestamp()}
        _sa_audit(f"Restored backup {backup_id}")
        return True, "All data restored successfully."
    except Exception as error:
        return False, f"Restore failed: {error}"


def _execute_danger_action(ctx: dict[str, Any], spreadsheet, action: str) -> str:
    backup_id, tab_count = _create_backup(ctx, spreadsheet)
    if action == "users":
        for ws in _visible_worksheets(spreadsheet):
            if _clean(ws.title).casefold() == "users":
                header = ws.row_values(1)
                ws.clear()
                if header:
                    ws.update("A1", [header], value_input_option="RAW")
                break
        _sa_clear_caches(ctx)
        _sa_audit("DANGER: deleted all users")
        return f"All users deleted. Backup `{backup_id}` saved ({tab_count} tabs)."

    # "data" and "app" clear every visible tab and local data file.
    for ws in _visible_worksheets(spreadsheet):
        try:
            header = ws.row_values(1)
            ws.clear()
            if header:
                ws.update("A1", [header], value_input_option="RAW")
        except Exception:
            continue
    for path in _local_data_files():
        try:
            path.unlink()
        except Exception:
            pass
    if action == "app":
        for key in list(st.session_state.keys()):
            if str(key).startswith("sa_cache_"):
                st.session_state.pop(key, None)
        _set_app_state_value(spreadsheet, "mode", "wiped")
        st.session_state.sa_wiped_check = {"value": True, "at": datetime.now().timestamp()}
    _sa_clear_caches(ctx)
    if action == "app":
        st.session_state.sa_wiped_check = {"value": True, "at": datetime.now().timestamp()}
        _sa_audit("DANGER: deleted the whole app")
        return f"App wiped. Only Super Admin can sign in now. Backup `{backup_id}` is ready to restore."
    _sa_audit("DANGER: deleted all data")
    return f"All data deleted. Backup `{backup_id}` saved ({tab_count} tabs)."


@st.dialog("Confirm destructive action")
def _danger_confirm_dialog(ctx: dict[str, Any], spreadsheet, action: str) -> None:
    info = DANGER_ACTIONS[action]
    st.markdown(
        f"<div style='background:#fef2f2;border:1px solid #fecaca;color:#b91c1c;"
        f"border-radius:8px;padding:10px 14px;font-weight:700;font-size:1.05rem;'>{info['title']}</div>",
        unsafe_allow_html=True,
    )
    st.write(info["description"])
    st.warning("An automatic backup is saved before anything is deleted.")
    phrase = st.text_input(f"Type `{info['phrase']}` to confirm", key="sa_danger_phrase")
    col1, col2 = st.columns(2)
    with col1:
        if st.button("Cancel", use_container_width=True):
            st.session_state.sa_pending_danger = ""
            st.rerun()
    with col2:
        if st.button("Yes, permanently delete", disabled=phrase.strip() != info["phrase"], use_container_width=True, type="primary"):
            message = _execute_danger_action(ctx, spreadsheet, action)
            st.session_state.sa_pending_danger = ""
            st.session_state.sa_danger_notice = message
            st.session_state.sa_danger_unlocked = False
            st.rerun()


def _render_danger_zone(ctx: dict[str, Any], spreadsheet) -> None:
    st.subheader("Danger Zone")
    st.caption("These actions are permanent unless restored from an automatic backup.")

    if not st.session_state.get("sa_danger_unlocked"):
        with st.container(border=True):
            st.warning("Enter your Super Admin password to unlock this section.")
            with st.form("sa_danger_gate"):
                username = st.text_input("Super Admin username", key="sa_danger_user")
                password = st.text_input("Super Admin password", type="password", key="sa_danger_pass")
                if st.form_submit_button("Unlock Danger Zone", use_container_width=True):
                    ok, _ = authenticate_superadmin(username, password)
                    if ok:
                        st.session_state.sa_danger_unlocked = True
                        _sa_audit("Unlocked Danger Zone")
                        st.rerun()
                    else:
                        st.error("Incorrect Super Admin credentials.")
        return

    notice = st.session_state.pop("sa_danger_notice", "")
    if notice:
        st.success(notice)
    with st.container(border=True):
        st.success("Danger Zone unlocked")
        if st.button("Lock again", key="sa_danger_lock", use_container_width=True):
            st.session_state.sa_danger_unlocked = False
            st.rerun()

    for action in ("users", "data", "app"):
        info = DANGER_ACTIONS[action]
        with st.container(border=True):
            left, right = st.columns([3, 1])
            left.markdown(f"**{info['title']}**")
            left.caption(info["description"])
            if right.button("Choose", key=f"sa_danger_choose_{action}", use_container_width=True):
                st.session_state.sa_pending_danger = action
                st.rerun()

    backups = _list_backups(spreadsheet)
    with st.expander(f"Automatic backups ({len(backups)})"):
        if not backups:
            st.caption("No backups yet.")
        else:
            for item in backups[:10]:
                st.write(f"`{item['backup_id']}` — {item['created_at']}")

    if st.session_state.get("sa_pending_danger"):
        _danger_confirm_dialog(ctx, spreadsheet, st.session_state["sa_pending_danger"])


def render_wiped_login_page(ctx: dict[str, Any]) -> None:
    """Blank login-only screen shown after a whole-app wipe."""
    st.markdown(_SA_CSS, unsafe_allow_html=True)
    st.markdown("<div style='height:12vh'></div>", unsafe_allow_html=True)
    _, center, _ = st.columns([1, 1.2, 1])
    with center:
        st.markdown("<div style='background:#ffffff;border:1px solid #e5e7eb;border-radius:14px;padding:28px 26px;'>", unsafe_allow_html=True)
        st.write("Sign in")
        with st.form("sa_wiped_login"):
            user_type = st.selectbox("User type", ["Patient", "Doctor", "Smart Clinic", "Admin", "Others"], key="sa_wiped_type")
            other_type = st.text_input("Specify user type", key="sa_wiped_other") if user_type == "Others" else ""
            identifier = st.text_input("Username", key="sa_wiped_user")
            password = st.text_input("Password", type="password", key="sa_wiped_pass")
            submitted = st.form_submit_button("Log in", use_container_width=True)
        if submitted:
            if (
                user_type == "Others"
                and _clean(other_type).casefold().replace(" ", "").replace("-", "").replace("_", "") == "superadmin"
            ):
                ok, identity = authenticate_superadmin(identifier, password)
                if ok:
                    st.session_state.superadmin_logged_in = True
                    st.session_state.superadmin_identity = identity
                    st.session_state.logged_in = False
                    st.session_state.current_user = {}
                    st.rerun()
                st.error("Incorrect username or password.")
            else:
                st.info("The application is currently unavailable.")
        st.markdown("</div>", unsafe_allow_html=True)


def render_restore_screen(ctx: dict[str, Any]) -> None:
    """Minimal restore screen shown to Super Admin while the app is wiped."""
    st.markdown(_SA_CSS, unsafe_allow_html=True)
    try:
        spreadsheet = _sa_spreadsheet(ctx)
    except Exception as error:
        st.error("Google Sheets is unavailable.")
        with st.expander("Technical details"):
            st.code(str(error))
        return
    st.markdown("<div style='height:8vh'></div>", unsafe_allow_html=True)
    _, center, _ = st.columns([1, 1.6, 1])
    with center:
        st.markdown("<div style='background:#ffffff;border:1px solid #e5e7eb;border-radius:14px;padding:26px;'>", unsafe_allow_html=True)
        st.subheader("Super Admin — Restore data")
        st.caption("The app is locked. Choose a backup to restore everything.")
        backups = _list_backups(spreadsheet)
        if not backups:
            st.warning("No backups found in the hidden vault.")
        else:
            options = [f"{b['backup_id']} — {b['created_at']}" for b in backups]
            chosen = st.selectbox("Available backups", options=options, key="sa_restore_choice")
            backup_id = chosen.split(" — ")[0]
            confirm = st.checkbox("Yes, restore all data from this backup", key="sa_restore_confirm")
            if st.button("Restore data", disabled=not confirm, use_container_width=True, type="primary"):
                ok, message = _restore_backup(ctx, spreadsheet, backup_id)
                if ok:
                    st.success(message)
                    st.rerun()
                st.error(message)
        if st.button("Sign out", key="sa_wiped_logout", use_container_width=True):
            st.session_state.superadmin_logged_in = False
            st.session_state.superadmin_identity = ""
            st.rerun()
        st.markdown("</div>", unsafe_allow_html=True)


_SA_CSS = """
<style>
html, body, .stApp, [data-testid="stAppViewContainer"] {
    overflow: auto !important; height: auto !important; min-height: 100vh !important;
    background: #f6f8fb !important;
}
.block-container { max-width: 1280px !important; padding-top: 1.2rem !important; padding-bottom: 2rem !important; }

/* Sidebar: clean web panel (light, readable) */
[data-testid="stSidebar"] {
    background: #ffffff !important;
    border-right: 1px solid #e5e7eb !important;
}
[data-testid="stSidebar"] > div:first-child { padding-top: 1rem !important; }
[data-testid="stSidebar"] .stMarkdown p,
[data-testid="stSidebar"] .stMarkdown span,
[data-testid="stSidebar"] label,
[data-testid="stSidebar"] [data-testid="stWidgetLabel"] p,
[data-testid="stSidebar"] [data-testid="stCaptionContainer"] p,
[data-testid="stSidebar"] small {
    color: #374151 !important;
}
[data-testid="stSidebar"] .stButton > button {
    background: #f9fafb !important;
    color: #374151 !important;
    border: 1px solid #d1d5db !important;
}
[data-testid="stSidebar"] .stButton > button:hover {
    background: #f3f4f6 !important;
    border-color: #9ca3af !important;
}
[data-testid="stSidebar"] [data-testid="stRadio"] label {
    background: transparent !important;
    border-radius: 8px !important;
    padding: 9px 12px !important;
    margin-bottom: 2px !important;
    border: 1px solid transparent !important;
}
[data-testid="stSidebar"] [data-testid="stRadio"] label:hover {
    background: #f3f4f6 !important;
}
[data-testid="stSidebar"] [data-testid="stRadio"] label:has(input:checked) {
    background: #eff6ff !important;
    border-color: #bfdbfe !important;
}
[data-testid="stSidebar"] [data-testid="stRadio"] label div[data-testid="stMarkdownContainer"] p {
    color: #334155 !important;
    font-size: 0.92rem !important;
    font-weight: 500 !important;
}
[data-testid="stSidebar"] [data-testid="stRadio"] label:has(input:checked) div[data-testid="stMarkdownContainer"] p {
    color: #1d4ed8 !important;
    font-weight: 700 !important;
}
/* hide radio dot for nav look */
[data-testid="stSidebar"] [data-testid="stRadio"] label > div:first-child { display: none !important; }
[data-testid="stSidebar"] [data-testid="stRadio"] div[role="radiogroup"] { gap: 2px !important; }

/* Main content */
.sa-topbar {
    background: #ffffff; border: 1px solid #e5e7eb; border-radius: 12px;
    padding: 16px 20px; margin-bottom: 18px;
    display: flex; align-items: center; justify-content: space-between;
}
.sa-topbar h2 { margin: 0; font-size: 1.35rem; color: #111827; font-weight: 700; }
.sa-topbar p { margin: 4px 0 0 0; font-size: 0.84rem; color: #6b7280; }
.sa-pill {
    display: inline-block; padding: 5px 12px; border-radius: 999px;
    background: #ecfdf5; color: #166534; font-size: 0.76rem; font-weight: 600;
    border: 1px solid #bbf7d0;
}
div[data-testid="stVerticalBlockBorderWrapper"] {
    background: #ffffff !important;
    border: 1px solid #e5e7eb !important; border-radius: 10px !important;
    box-shadow: 0 1px 2px rgba(0,0,0,0.03) !important; padding: 12px 16px !important;
}
[data-testid="stMetric"] {
    background: #ffffff; border: 1px solid #e5e7eb; border-radius: 10px;
    padding: 12px 16px !important;
}
[data-testid="stMetricLabel"] p { color: #6b7280 !important; font-size: 0.82rem !important; }
[data-testid="stMetricValue"] { color: #111827 !important; font-size: 1.6rem !important; }
.stButton > button {
    border-radius: 8px !important; font-weight: 600 !important;
}
h1, h2, h3 { color: #111827 !important; letter-spacing: -0.01em !important; }
.sa-danger-pill {
    display: inline-block; padding: 5px 12px; border-radius: 999px;
    background: #fef2f2; color: #b91c1c; font-size: 0.76rem; font-weight: 600;
    border: 1px solid #fecaca;
}
</style>
"""

SECTIONS = [
    "Overview",
    "Users",
    "Create User",
    "Registration Requests",
    "Clinic & Doctor Requests",
    "Records & Payments",
    "Chatbot & Clinic Tables",
    "Local Data",
    "Danger Zone",
]


def render_superadmin_panel(ctx: dict[str, Any]) -> None:
    st.markdown(_SA_CSS, unsafe_allow_html=True)
    with st.sidebar:
        st.markdown(
            "<div style='padding:6px 6px 18px 6px; border-bottom:1px solid #e5e7eb; margin-bottom:14px;'>"
            "<div style='font-size:1.1rem; font-weight:800; color:#111827;'>Control Panel</div>"
            "<div style='font-size:0.75rem; color:#6b7280; margin-top:4px;'>Super Admin</div>"
            "</div>",
            unsafe_allow_html=True,
        )
        st.markdown("<div style='font-size:0.72rem; font-weight:700; color:#6b7280; letter-spacing:0.04em; margin:0 0 8px 6px;'>NAVIGATION</div>", unsafe_allow_html=True)
        section = st.radio("Section", SECTIONS, label_visibility="collapsed", key="sa_section")
        st.markdown("<div style='height:18px'></div>", unsafe_allow_html=True)
        st.markdown("<div style='border-top:1px solid #e5e7eb; margin:0 0 12px 0;'></div>", unsafe_allow_html=True)
        st.caption(st.session_state.get("superadmin_identity") or "Signed in")
        if st.button("Sign out", key="sa_logout", use_container_width=True):
            st.session_state.superadmin_logged_in = False
            st.session_state.superadmin_identity = ""
            st.session_state.sa_audit = []
            st.rerun()

    st.markdown(
        f"""
        <div class="sa-topbar">
          <div>
            <h2>{section}</h2>
            <p>Manage users, requests, records, and data from one place.</p>
          </div>
          <div class="{'sa-danger-pill' if section == 'Danger Zone' else 'sa-pill'}">
            {'Danger Zone' if section == 'Danger Zone' else 'Super Admin'}
          </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    try:
        spreadsheet = _sa_spreadsheet(ctx)
    except Exception as error:
        st.error("Google Sheets is unavailable, so Super Admin data cannot be loaded.")
        with st.expander("Technical details"):
            st.code(str(error))
        return

    if section == "Overview":
        _render_overview(ctx, spreadsheet)
    elif section == "Users":
        _render_sheet_manager(ctx, spreadsheet, "Users", "All users (edit, reset password, delete)", ctx["USER_HEADERS"], is_users=True)
    elif section == "Create User":
        _render_create_user(ctx, spreadsheet)
    elif section == "Registration Requests":
        _render_sheet_manager(ctx, spreadsheet, "RegistrationRequests", "Registration requests", SHEET_DEFAULTS["RegistrationRequests"])
    elif section == "Clinic & Doctor Requests":
        subtab = st.radio("Request table", ["DoctorClinicRequests", "PatientClinicRequests", "ClinicCheckIns"], horizontal=True, key="sa_clinic_subtab")
        _render_sheet_manager(ctx, spreadsheet, subtab, f"Requests — {subtab}", SHEET_DEFAULTS[subtab])
    elif section == "Records & Payments":
        subtab = st.radio("Table", ["Patients", "Payments", "Commissions"], horizontal=True, key="sa_records_subtab")
        _render_sheet_manager(ctx, spreadsheet, subtab, f"Records — {subtab}", SHEET_DEFAULTS[subtab])
    elif section == "Chatbot & Clinic Tables":
        subtab = st.radio("Table", ["doctors", "staff", "otc_medications", "appointments"], horizontal=True, key="sa_chatbot_subtab")
        _render_sheet_manager(ctx, spreadsheet, subtab, f"Chatbot / clinic — {subtab}", SHEET_DEFAULTS[subtab])
    elif section == "Local Data":
        _render_local_data(ctx)
    elif section == "Danger Zone":
        _render_danger_zone(ctx, spreadsheet)
