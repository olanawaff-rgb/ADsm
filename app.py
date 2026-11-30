import streamlit as st
import random
import string
import re
import io
import os
import csv
import sqlite3
import sys
import asyncio
import pandas as pd
from datetime import datetime
import urllib.parse
import ssl
import json
import base64
from ldap3 import Server, Connection, ALL, SIMPLE, SUBTREE, MODIFY_REPLACE, Tls
from ldap3.core.exceptions import LDAPException

# ── Fix WinError 10054 / ProactorBasePipeTransport on Windows ──────────────
# WindowsSelectorEventLoopPolicy is deprecated in Python 3.14 but still
# works (removed in 3.16). Suppress the DeprecationWarning so the terminal
# stays clean on all supported Python versions.
if sys.platform == "win32":
    import warnings
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        try:
            asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
        except AttributeError:
            pass

st.set_page_config(
    page_title="إدارة Active Directory",
    page_icon="🖥️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# ─────────────────────────────────────────────
# Config persistence (save / load)
# ─────────────────────────────────────────────
_CONFIG_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.json")

def _obfuscate(text: str) -> str:
    """Base-64 encode so the password isn't stored as plain text."""
    return base64.b64encode(text.encode()).decode() if text else ""

def _deobfuscate(text: str) -> str:
    try:
        return base64.b64decode(text.encode()).decode() if text else ""
    except Exception:
        return text  # already plain (old config)

def save_config() -> None:
    """Persist ad_config, notif_config, and ou_list to config.json next to app.py."""
    try:
        ad  = dict(st.session_state.get("ad_config", {}))
        nc  = dict(st.session_state.get("notif_config", {}))
        ad["password"]      = _obfuscate(ad.get("password", ""))
        nc["taqnyat_token"] = _obfuscate(nc.get("taqnyat_token", ""))
        nc["baha_api_key"]  = _obfuscate(nc.get("baha_api_key",  ""))
        data = {
            "ad_config":  ad,
            "notif_config": nc,
            "ou_list":    st.session_state.get("ou_list", []),
        }
        with open(_CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
    except Exception:
        pass

def load_config() -> dict:
    """Load saved config.json and return decoded dicts, or empty dict if missing."""
    if not os.path.exists(_CONFIG_FILE):
        return {}
    try:
        with open(_CONFIG_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        ad = data.get("ad_config", {})
        nc = data.get("notif_config", {})
        ad["password"]      = _deobfuscate(ad.get("password", ""))
        nc["taqnyat_token"] = _deobfuscate(nc.get("taqnyat_token", ""))
        nc["baha_api_key"]  = _deobfuscate(nc.get("baha_api_key",  ""))
        return {"ad_config": ad, "notif_config": nc, "ou_list": data.get("ou_list", [])}
    except Exception:
        return {}

# ─────────────────────────────────────────────
# Arabic → English transliteration
# ─────────────────────────────────────────────
ARABIC_TO_ENGLISH = {
    'ا': 'a', 'أ': 'a', 'إ': 'e', 'آ': 'a', 'ء': '',
    'ب': 'b', 'ت': 't', 'ث': 'th', 'ج': 'j', 'ح': 'h',
    'خ': 'kh', 'د': 'd', 'ذ': 'th', 'ر': 'r', 'ز': 'z',
    'س': 's', 'ش': 'sh', 'ص': 's', 'ض': 'd', 'ط': 't',
    'ظ': 'z', 'ع': 'a', 'غ': 'gh', 'ف': 'f', 'ق': 'q',
    'ك': 'k', 'ل': 'l', 'م': 'm', 'ن': 'n', 'ه': 'h',
    'و': 'w', 'ي': 'y', 'ى': 'a', 'ة': 'h', 'ئ': 'y',
    'ؤ': 'w', 'لا': 'la', 'لأ': 'la', 'لإ': 'li', 'لآ': 'la',
    'ّ': '', 'َ': '', 'ُ': '', 'ِ': '', 'ً': '', 'ٌ': '', 'ٍ': '',
    'ْ': '', 'ـ': '', ' ': ' ',
}

def transliterate_arabic(text: str) -> str:
    result = ""
    i = 0
    text = text.strip()
    while i < len(text):
        two_char = text[i:i+2]
        if two_char in ARABIC_TO_ENGLISH:
            result += ARABIC_TO_ENGLISH[two_char]
            i += 2
        elif text[i] in ARABIC_TO_ENGLISH:
            result += ARABIC_TO_ENGLISH[text[i]]
            i += 1
        else:
            i += 1
    return re.sub(r'\s+', ' ', result).strip()

def clean_en(name: str) -> str:
    return re.sub(r'[^a-zA-Z]', '', name).lower()

def get_suggestions(parts_en: list) -> list:
    p1 = clean_en(parts_en[0])
    p2 = clean_en(parts_en[1])
    last = clean_en(parts_en[3])
    suggestions = []
    for a, b in [(p1[:2], p2[:2]), (p1[:1], p2[:1]), (p1[:3], p2[:2]), (p1[:3], p2[:3])]:
        u = re.sub(r'[^a-z]', '', (a + b + last).lower())
        if u:
            suggestions.append(u)
    return suggestions

def generate_password(length: int = 12) -> str:
    chars = string.ascii_uppercase + string.ascii_lowercase + string.digits + "!@#$%^&*"
    while True:
        pwd = ''.join(random.choice(chars) for _ in range(length))
        if (any(c.isupper() for c in pwd) and any(c.islower() for c in pwd) and
                any(c.isdigit() for c in pwd) and any(c in "!@#$%^&*" for c in pwd)):
            return pwd

# ─────────────────────────────────────────────
# SQLite Audit Log
# ─────────────────────────────────────────────
DB_PATH = os.path.join(os.path.dirname(__file__), "audit.db")

def init_db():
    with sqlite3.connect(DB_PATH) as con:
        con.execute("""
            CREATE TABLE IF NOT EXISTS audit_log (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp    TEXT    NOT NULL,
                operation    TEXT    NOT NULL,
                username     TEXT,
                display_name TEXT,
                details      TEXT,
                status       TEXT,
                message      TEXT,
                operator     TEXT,
                ad_mode      TEXT
            )
        """)
        con.commit()

def log_audit(operation: str, username: str = "", display_name: str = "",
              details: str = "", status: str = "success", message: str = ""):
    ad_mode = "متصل" if st.session_state.get("ad_connected") else "محاكاة"
    operator = st.session_state.get("ad_config", {}).get("username", "")
    with sqlite3.connect(DB_PATH) as con:
        con.execute("""
            INSERT INTO audit_log (timestamp, operation, username, display_name,
                                   details, status, message, operator, ad_mode)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), operation, username,
              display_name, details, status, message, operator, ad_mode))
        con.commit()

def get_audit_logs(operation_filter: str = "الكل", status_filter: str = "الكل",
                   username_filter: str = "", date_from: str = "",
                   date_to: str = "", limit: int = 500) -> pd.DataFrame:
    query = "SELECT * FROM audit_log WHERE 1=1"
    params = []
    if operation_filter != "الكل":
        query += " AND operation = ?"
        params.append(operation_filter)
    if status_filter != "الكل":
        query += " AND status = ?"
        params.append(status_filter)
    if username_filter:
        query += " AND username LIKE ?"
        params.append(f"%{username_filter}%")
    if date_from:
        query += " AND timestamp >= ?"
        params.append(date_from + " 00:00:00")
    if date_to:
        query += " AND timestamp <= ?"
        params.append(date_to + " 23:59:59")
    query += " ORDER BY id DESC LIMIT ?"
    params.append(limit)
    with sqlite3.connect(DB_PATH) as con:
        df = pd.read_sql_query(query, con, params=params)
    return df

def get_audit_stats() -> dict:
    with sqlite3.connect(DB_PATH) as con:
        total    = con.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]
        success  = con.execute("SELECT COUNT(*) FROM audit_log WHERE status='success'").fetchone()[0]
        errors   = con.execute("SELECT COUNT(*) FROM audit_log WHERE status='error'").fetchone()[0]
        today    = con.execute(
            "SELECT COUNT(*) FROM audit_log WHERE DATE(timestamp)=DATE('now')"
        ).fetchone()[0]
        by_op    = con.execute(
            "SELECT operation, COUNT(*) as cnt FROM audit_log GROUP BY operation ORDER BY cnt DESC"
        ).fetchall()
    return {"total": total, "success": success, "errors": errors,
            "today": today, "by_op": by_op}

def clear_audit_logs(days_older_than: int = 0):
    with sqlite3.connect(DB_PATH) as con:
        if days_older_than > 0:
            con.execute(
                "DELETE FROM audit_log WHERE timestamp < DATETIME('now', ?)",
                (f"-{days_older_than} days",)
            )
        else:
            con.execute("DELETE FROM audit_log")
        con.commit()

init_db()

# ─────────────────────────────────────────────
# AD helpers
# ─────────────────────────────────────────────
def get_ad_connection(force_ssl: bool = False):
    cfg = st.session_state.get("ad_config", {})
    if not cfg.get("server"):
        return None, "لم يتم إدخال بيانات الاتصال بـ AD"
    try:
        ad_port  = int(cfg.get("port", 389))
        use_ssl  = force_ssl or (ad_port == 636) or cfg.get("use_ssl", False)
        auth     = SIMPLE

        # When SSL is enabled, skip certificate verification so self-signed
        # certificates on internal DCs are accepted without error.
        tls_cfg = None
        if use_ssl:
            tls_cfg = Tls(validate=ssl.CERT_NONE, version=ssl.PROTOCOL_TLS_CLIENT)

        srv  = Server(cfg["server"].strip(), port=ad_port, use_ssl=use_ssl,
                      tls=tls_cfg, get_info=ALL, connect_timeout=10)
        conn = Connection(srv, user=cfg["username"].strip(), password=cfg["password"],
                          authentication=auth, auto_bind=True, receive_timeout=10)
        return conn, None
    except LDAPException as e:
        return None, str(e)
    except Exception as e:
        return None, str(e)

def check_username_in_ad(username: str, search_base: str = "") -> tuple:
    conn, err = get_ad_connection()
    if err:
        return None, err
    base_dn = search_base.strip() or st.session_state["ad_config"].get("base_dn", "")
    conn.search(base_dn, f"(sAMAccountName={username})", SUBTREE, attributes=["sAMAccountName"])
    found = len(conn.entries) > 0
    conn.unbind()
    return found, None

def search_ad_users(query: str, search_by: str, search_base: str = "") -> tuple:
    conn, err = get_ad_connection()
    if err:
        return None, err
    base_dn = search_base.strip() or st.session_state["ad_config"].get("base_dn", "")
    field_map = {
        "اسم المستخدم (sAMAccountName)": "sAMAccountName",
        "الاسم الكامل (displayName)":    "displayName",
        "البريد الإلكتروني":              "mail",
        "رقم الهوية (employeeID)":        "employeeID",
        "رقم الموظف (employeeNumber)":    "employeeNumber",
        "رقم الهاتف":                     "telephoneNumber",
    }
    attr = field_map.get(search_by, "sAMAccountName")
    ldap_filter = f"(&(objectClass=user)({attr}=*{query}*))"
    attrs = ["sAMAccountName", "displayName", "mail", "employeeID", "employeeNumber",
             "mobile", "telephoneNumber", "department", "company", "physicalDeliveryOfficeName",
             "userAccountControl", "lockoutTime", "distinguishedName", "whenCreated"]
    conn.search(base_dn, ldap_filter, SUBTREE, attributes=attrs)
    results = []
    for entry in conn.entries:
        uac = entry.userAccountControl.value if entry.userAccountControl else 0
        enabled = not bool(uac & 2) if uac else True
        lockout_raw = entry.lockoutTime.value if entry.lockoutTime else None
        try:
            locked = int(lockout_raw) > 0 if lockout_raw is not None else False
        except Exception:
            locked = False
        results.append({
            "username":    str(entry.sAMAccountName or ""),
            "displayName": str(entry.displayName or ""),
            "mail":        str(entry.mail or ""),
            "employeeID":  str(entry.employeeID or ""),
            "employeeNumber": str(entry.employeeNumber or ""),
            "mobile":      str(entry.mobile or ""),
            "phone":       str(entry.telephoneNumber or ""),
            "department":  str(entry.department or ""),
            "company":     str(entry.company or ""),
            "office":      str(entry.physicalDeliveryOfficeName or ""),
            "enabled":     enabled,
            "locked":      locked,
            "dn":          str(entry.distinguishedName or ""),
        })
    conn.unbind()
    return results, None

def set_ad_account_state(username: str, action: str) -> tuple:
    """Enable, disable, or unlock an AD user account.
    action: 'enable' | 'disable' | 'unlock'
    """
    conn, err = get_ad_connection()
    if err:
        return False, err
    base_dn = st.session_state["ad_config"].get("base_dn", "")
    conn.search(base_dn, f"(sAMAccountName={username})", SUBTREE,
                attributes=["distinguishedName", "userAccountControl"])
    if not conn.entries:
        conn.unbind()
        return False, f"المستخدم '{username}' غير موجود"
    dn  = str(conn.entries[0].distinguishedName)
    uac = int(conn.entries[0].userAccountControl.value or 512)

    if action == "enable":
        new_uac = uac & ~2          # clear ACCOUNTDISABLE bit
        conn.modify(dn, {"userAccountControl": [(MODIFY_REPLACE, [new_uac])]})
    elif action == "disable":
        new_uac = uac | 2           # set ACCOUNTDISABLE bit
        conn.modify(dn, {"userAccountControl": [(MODIFY_REPLACE, [new_uac])]})
    elif action == "unlock":
        # Reset lockoutTime to 0 to unlock
        conn.modify(dn, {"lockoutTime": [(MODIFY_REPLACE, [0])]})
    else:
        conn.unbind()
        return False, "إجراء غير معروف"

    ok  = conn.result["result"] == 0
    msg = conn.result.get("description", "") if not ok else None

    # PowerShell fallback for unlock on Windows — run with AD credentials
    if not ok and action == "unlock":
        import platform, subprocess
        if platform.system() == "Windows":
            _cfg  = st.session_state.get("ad_config", {})
            _srv  = _cfg.get("server", "")
            _u    = _cfg.get("username", "")
            _p    = _cfg.get("password", "")
            _srv_flag  = f" -Server '{_srv}'" if _srv else ""
            _cred_flag = " -Credential $cred" if _u and _p else ""
            _cred_lines = "; ".join(_build_ps_credential_lines(_u, _p)) + "; " if _u and _p else ""
            res = subprocess.run(
                ["powershell", "-NonInteractive", "-NoProfile", "-Command",
                 f"{_cred_lines}Unlock-ADAccount -Identity '{username}' -ErrorAction SilentlyContinue{_srv_flag}{_cred_flag}"],
                capture_output=True, timeout=15
            )
            ok  = res.returncode == 0
            msg = None if ok else (res.stderr or res.stdout or "").strip()[:200]

    conn.unbind()
    return ok, msg

def update_ad_user_attributes(username: str, attributes: dict, search_base: str = "") -> tuple:
    conn, err = get_ad_connection()
    if err:
        return False, err
    base_dn = search_base or st.session_state["ad_config"].get("base_dn", "")
    conn.search(base_dn, f"(sAMAccountName={username})", SUBTREE,
                attributes=["distinguishedName"])
    if not conn.entries:
        conn.unbind()
        return False, f"المستخدم '{username}' غير موجود في OU المحدد"
    dn = str(conn.entries[0].distinguishedName)
    changes = {k: [(MODIFY_REPLACE, [v])] for k, v in attributes.items() if v}
    if not changes:
        conn.unbind()
        return False, "لا توجد بيانات للتحديث"
    conn.modify(dn, changes)
    ok = conn.result["result"] == 0
    msg = conn.result.get("description", "") if not ok else None
    conn.unbind()
    return ok, msg

def get_expired_accounts(scope: str = "", include_expiring_soon: int = 0) -> tuple:
    """Return list of AD accounts that are expired or expiring within `include_expiring_soon` days."""
    from datetime import datetime as _dt, timezone, timedelta
    conn, err = get_ad_connection()
    if err:
        return None, err
    base_dn = scope or st.session_state["ad_config"].get("base_dn", "")
    epoch   = _dt(1601, 1, 1)
    now_ft  = int((_dt.utcnow() - epoch).total_seconds() * 10_000_000)
    # 9223372036854775807 = never expires (max int64), 0 = never expires
    if include_expiring_soon > 0:
        future_ft = int(((_dt.utcnow() + timedelta(days=include_expiring_soon)) - epoch).total_seconds() * 10_000_000)
        ldap_filter = (
            f"(&(objectClass=user)(!(objectClass=computer))"
            f"(!(accountExpires=0))(!(accountExpires=9223372036854775807))"
            f"(accountExpires>={1})(accountExpires<={future_ft}))"
        )
    else:
        ldap_filter = (
            f"(&(objectClass=user)(!(objectClass=computer))"
            f"(!(accountExpires=0))(!(accountExpires=9223372036854775807))"
            f"(accountExpires>={1})(accountExpires<={now_ft}))"
        )
    attrs = ["sAMAccountName", "displayName", "department", "company",
             "accountExpires", "userAccountControl", "mail", "mobile", "telephoneNumber"]
    conn.search(base_dn, ldap_filter, SUBTREE, attributes=attrs)
    results = []
    for entry in conn.entries:
        try:
            ae_raw = entry.accountExpires.value
            ae_int = int(ae_raw) if ae_raw is not None else 0
            if ae_int <= 0 or ae_int == 9223372036854775807:
                continue
            exp_dt = epoch + __import__("datetime").timedelta(seconds=ae_int / 10_000_000)
            expired = exp_dt <= _dt.utcnow()
        except Exception:
            continue
        uac     = entry.userAccountControl.value if entry.userAccountControl else 0
        enabled = not bool(uac & 2) if uac else True
        results.append({
            "username":    str(entry.sAMAccountName or ""),
            "displayName": str(entry.displayName   or ""),
            "department":  str(entry.department    or ""),
            "company":     str(entry.company       or ""),
            "mail":        str(entry.mail          or ""),
            "mobile":      str(entry.mobile        or ""),
            "expires":     exp_dt.strftime("%Y-%m-%d"),
            "expired":     expired,
            "enabled":     enabled,
        })
    conn.unbind()
    results.sort(key=lambda x: x["expires"])
    return results, None

def set_account_expires(username: str, new_date) -> tuple:
    """Set or clear accountExpires for a user."""
    conn, err = get_ad_connection()
    if err:
        return False, err
    base_dn = st.session_state["ad_config"].get("base_dn", "")
    conn.search(base_dn, f"(sAMAccountName={username})", SUBTREE,
                attributes=["distinguishedName"])
    if not conn.entries:
        conn.unbind()
        return False, f"المستخدم '{username}' غير موجود"
    dn = str(conn.entries[0].distinguishedName)
    ft = date_to_filetime(new_date)   # 0 = never expires
    conn.modify(dn, {"accountExpires": [(MODIFY_REPLACE, [ft])]})
    ok  = conn.result["result"] == 0
    msg = conn.result.get("description", "") if not ok else None
    conn.unbind()
    return ok, msg

def get_ou_tree() -> tuple:
    """Fetch all OUs from AD and return sorted list of {name, dn, depth}."""
    conn, err = get_ad_connection()
    if err:
        return None, err
    base_dn = st.session_state["ad_config"].get("base_dn", "")
    conn.search(base_dn,
                "(&(objectClass=organizationalUnit))",
                SUBTREE,
                attributes=["name", "distinguishedName"])
    results = []
    for entry in conn.entries:
        dn   = str(entry.distinguishedName or "")
        name = str(entry.name or "")
        if not dn or not name:
            continue
        # depth = number of OU= components above base
        depth = dn.upper().count("OU=") - 1
        results.append({"name": name, "dn": dn, "depth": max(depth, 0)})
    conn.unbind()
    # sort by DN so parent OUs appear before children
    results.sort(key=lambda x: x["dn"])
    return results, None

def date_to_filetime(d) -> int:
    """Convert a Python date/datetime to Windows FILETIME (0 = never expires)."""
    if d is None:
        return 0
    from datetime import datetime as _dt
    dt = _dt(d.year, d.month, d.day, 23, 59, 59) if not isinstance(d, _dt) else d
    epoch = _dt(1601, 1, 1)
    return int((dt - epoch).total_seconds() * 10_000_000)

def _build_ps_credential_lines(ad_user: str, ad_pass: str) -> list:
    """Return PowerShell lines that create $cred from AD credentials."""
    u = ad_user.replace("'", "''")
    p = ad_pass.replace("'", "''").replace('"', '`"')
    return [
        f"$cred_pw = ConvertTo-SecureString '{p}' -AsPlainText -Force",
        f"$cred = New-Object System.Management.Automation.PSCredential('{u}', $cred_pw)",
    ]

def _set_pwd_via_powershell(sam: str, password: str, enable: bool = False,
                            server: str = "") -> tuple:
    """Set AD password using PowerShell Set-ADAccountPassword (Windows + RSAT).
    Runs with the AD credentials from the sidebar — NOT the local Windows user."""
    import platform, subprocess
    if platform.system() != "Windows":
        return False, "PowerShell متاح على Windows فقط"

    cfg      = st.session_state.get("ad_config", {})
    ad_user  = cfg.get("username", "")
    ad_pass  = cfg.get("password", "")
    srv_flag = f" -Server '{server}'" if server else ""
    cred_flag = " -Credential $cred" if ad_user and ad_pass else ""

    pwd_escaped = password.replace("'", "''").replace('"', '`"')

    lines = []
    if ad_user and ad_pass:
        lines += _build_ps_credential_lines(ad_user, ad_pass)

    lines += [
        f"$pw = ConvertTo-SecureString '{pwd_escaped}' -AsPlainText -Force",
        f"Set-ADAccountPassword -Identity '{sam}' -NewPassword $pw -Reset -ErrorAction Stop{srv_flag}{cred_flag}",
    ]
    if enable:
        lines.append(f"Enable-ADAccount -Identity '{sam}' -ErrorAction Stop{srv_flag}{cred_flag}")

    ps_script = "; ".join(lines)
    try:
        res = subprocess.run(
            ["powershell", "-NonInteractive", "-NoProfile", "-Command", ps_script],
            capture_output=True, text=True, timeout=30
        )
        if res.returncode == 0:
            return True, None
        err_msg = (res.stderr or res.stdout).strip()
        # Remove verbose credential lines from error for readability
        err_short = "\n".join(
            l for l in err_msg.splitlines()
            if "$cred" not in l and "$cred_pw" not in l
        ).strip()
        return False, err_short or "خطأ غير معروف في PowerShell"
    except FileNotFoundError:
        return False, "PowerShell غير موجود في النظام"
    except subprocess.TimeoutExpired:
        return False, "انتهت مهلة PowerShell (30 ثانية)"
    except Exception as e:
        return False, str(e)

def reset_ad_password(username: str, new_password: str) -> tuple:
    conn, err = get_ad_connection()
    if err:
        return False, err
    base_dn = st.session_state["ad_config"].get("base_dn", "")
    conn.search(base_dn, f"(sAMAccountName={username})", SUBTREE,
                attributes=["distinguishedName"])
    if not conn.entries:
        conn.unbind()
        return False, f"المستخدم '{username}' غير موجود"
    dn = str(conn.entries[0].distinguishedName)

    # ── Method 1: ldap3 extended operation (works with SSL / some configs)
    try:
        if conn.extend.microsoft.modify_password(dn, new_password):
            conn.unbind()
            return True, None
    except Exception:
        pass

    # ── Method 2: unicodePwd direct (requires port 636 / SSL)
    encoded_pwd = ('"{}"'.format(new_password)).encode("utf-16-le")
    conn.modify(dn, {"unicodePwd": [(MODIFY_REPLACE, [encoded_pwd])]})
    if conn.result["result"] == 0:
        conn.unbind()
        return True, None
    conn.unbind()

    # ── Method 3: PowerShell fallback (Windows + RSAT, no SSL needed)
    ad_server = st.session_state.get("ad_config", {}).get("server", "")
    ok_ps, err_ps = _set_pwd_via_powershell(username, new_password, enable=False, server=ad_server)
    if ok_ps:
        return True, None

    return False, (
        "فشلت جميع طرق تعيين كلمة المرور:\n"
        "• LDAP: unwillingToPerform (يتطلب بورت 636)\n"
        f"• PowerShell: {err_ps}\n\n"
        "الحل: غيّر البورت إلى 636 في إعدادات AD، أو تأكد من تثبيت RSAT على الجهاز."
    )

def create_ad_user(data: dict) -> tuple:
    conn, err = get_ad_connection()
    if err:
        return False, err
    base_dn  = st.session_state["ad_config"].get("base_dn", "")
    users_ou = st.session_state["ad_config"].get("users_ou", f"CN=Users,{base_dn}")
    # Build the three name fields per requirements:
    #   CN / full name  → English only
    #   description     → Arabic only  (falls back to English if empty)
    #   displayName     → English + Arabic combined
    en_full  = data["displayname"].strip()          # English full name from form
    ar_full  = (data.get("arabic_name") or data.get("description") or en_full).strip()
    display  = f"{en_full} {ar_full}".strip() if ar_full and ar_full != en_full else en_full

    dn = f"CN={en_full},{users_ou}"
    # Step 1: create account in DISABLED state (no password yet)
    attrs = {
        "objectClass": ["top", "person", "organizationalPerson", "user"],
        "sAMAccountName": data["username"],
        "userPrincipalName": f"{data['username']}@{st.session_state['ad_config'].get('domain','')}",
        "givenName":    data["first_name"],
        "sn":           data["last_name"],
        "displayName":  display,
        "description":  ar_full,
        "mobile":          data.get("mobile", ""),
        "telephoneNumber": data.get("telephone", ""),
        "company":      data.get("company", ""),
        "department":   data.get("department", ""),
        "physicalDeliveryOfficeName": data.get("office", ""),
        "employeeID":   data.get("employee_id", ""),
        "userAccountControl": 514,   # disabled
        "accountExpires": date_to_filetime(data.get("account_expires")),
    }
    try:
        conn.add(dn, attributes=attrs)
        if conn.result["result"] != 0:
            msg = conn.result.get("description", "خطأ غير معروف")
            conn.unbind()
            return False, msg

        # Step 2: set password — 3 methods in order
        conn.unbind()   # release LDAP connection before trying methods
        pwd_ok = False
        pwd_err = ""

        # Method A: fresh connection + ldap3 extend
        conn2, _ = get_ad_connection()
        if conn2:
            try:
                pwd_ok = bool(conn2.extend.microsoft.modify_password(dn, data["password"]))
            except Exception:
                pass
            if not pwd_ok:
                # Method B: unicodePwd (SSL / port 636)
                enc = ('"{}"'.format(data["password"])).encode("utf-16-le")
                conn2.modify(dn, {"unicodePwd": [(MODIFY_REPLACE, [enc])]})
                pwd_ok = conn2.result["result"] == 0
                if not pwd_ok:
                    pwd_err = conn2.result.get("description", "")
            conn2.unbind()

        if not pwd_ok:
            # Method C: PowerShell (Windows + RSAT, no SSL needed)
            ad_server = st.session_state.get("ad_config", {}).get("server", "")
            ps_ok, ps_err = _set_pwd_via_powershell(data["username"], data["password"], enable=False, server=ad_server)
            if ps_ok:
                pwd_ok = True
            else:
                return False, (
                    "تم إنشاء الحساب (معطّل) لكن فشل تعيين كلمة المرور:\n"
                    f"• LDAP: {pwd_err or 'unwillingToPerform'}\n"
                    f"• PowerShell: {ps_err}\n\n"
                    "الحل: استخدم بورت 636 (LDAPS) أو ثبّت RSAT على الجهاز.\n"
                    f"اسم المستخدم أُنشئ بنجاح: {data['username']} (معطّل — يحتاج تعيين كلمة مرور يدوياً)"
                )

        # Step 3: enable account via LDAP
        conn3, _ = get_ad_connection()
        if conn3:
            conn3.search(
                st.session_state["ad_config"].get("base_dn",""),
                f"(sAMAccountName={data['username']})", SUBTREE,
                attributes=["distinguishedName"]
            )
            if conn3.entries:
                dn3 = str(conn3.entries[0].distinguishedName)
                conn3.modify(dn3, {"userAccountControl": [(MODIFY_REPLACE, [512])]})
                if conn3.result["result"] != 0:
                    conn3.unbind()
                    # Try enable via PowerShell with AD credentials
                    import platform, subprocess
                    if platform.system() == "Windows":
                        _cfg  = st.session_state.get("ad_config", {})
                        _srv  = _cfg.get("server", "")
                        _u    = _cfg.get("username", "")
                        _p    = _cfg.get("password", "")
                        _srv_flag  = f" -Server '{_srv}'" if _srv else ""
                        _cred_flag = " -Credential $cred" if _u and _p else ""
                        _cred_lines = "; ".join(_build_ps_credential_lines(_u, _p)) + "; " if _u and _p else ""
                        subprocess.run(
                            ["powershell", "-NonInteractive", "-NoProfile", "-Command",
                             f"{_cred_lines}Enable-ADAccount -Identity '{data['username']}' -ErrorAction SilentlyContinue{_srv_flag}{_cred_flag}"],
                            capture_output=True, timeout=15
                        )
            conn3.unbind()

        return True, None
    except Exception as e:
        try: conn.unbind()
        except Exception: pass
        return False, str(e)

# ─────────────────────────────────────────────
# Notification helpers
# ─────────────────────────────────────────────
def normalize_phone(phone: str, country_code: str = "966") -> str:
    """Strip spaces/dashes, convert local 05x → international."""
    p = re.sub(r'[^\d+]', '', phone.strip())
    if p.startswith('00'):
        p = '+' + p[2:]
    if p.startswith('0') and not p.startswith('+'):
        p = '+' + country_code + p[1:]
    if not p.startswith('+'):
        p = '+' + country_code + p
    return p

def make_wa_link(phone: str, message: str) -> str:
    """Return a wa.me deep-link that opens WhatsApp with pre-filled message."""
    p = normalize_phone(phone).lstrip('+')
    return f"https://wa.me/{p}?text={urllib.parse.quote(message)}"

def send_taqnyat_sms(phone: str, message: str) -> tuple:
    """Send SMS via Taqnyat API (taqnyat.sa)."""
    cfg = st.session_state.get("notif_config", {})
    try:
        import requests
        bearer = cfg.get("taqnyat_token", "").strip()
        sender = cfg.get("taqnyat_sender", "").strip()
        if not bearer:
            return False, "لم يتم إدخال Bearer Token لـ Taqnyat"
        recipient = normalize_phone(phone).lstrip("+")
        payload = {
            "recipients": [recipient],
            "body":        message,
            "sender":      sender,
        }
        headers = {
            "Authorization": f"Bearer {bearer}",
            "Content-Type":  "application/json",
        }
        resp = requests.post(
            "https://api.taqnyat.sa/v1/messages",
            json=payload, headers=headers, timeout=15
        )
        data = resp.json()
        if resp.status_code in (200, 201) and data.get("statusCode", 0) in (200, 201):
            msg_id = data.get("data", {}).get("id", "") or data.get("messageId", "")
            return True, f"تم الإرسال ✅ | ID: {msg_id}"
        return False, data.get("message", data.get("error", f"HTTP {resp.status_code}"))
    except Exception as e:
        return False, str(e)

def send_custom_api_sms(phone: str, message: str) -> tuple:
    """Send SMS via a custom internal API with user-defined fields."""
    cfg = st.session_state.get("notif_config", {})
    try:
        import requests, json as _json
        url    = cfg.get("custom_api_url", "").strip()
        method = cfg.get("custom_api_method", "POST").upper()
        if not url:
            return False, "لم يتم إدخال رابط الـ API الداخلي"

        # Build headers
        headers = {"Content-Type": "application/json"}
        extra_headers_raw = cfg.get("custom_api_headers", "").strip()
        if extra_headers_raw:
            try:
                headers.update(_json.loads(extra_headers_raw))
            except Exception:
                pass

        # Build body — replace placeholders {mobile} and {message}
        body_template = cfg.get("custom_api_body", "").strip()
        recipient = normalize_phone(phone)
        if body_template:
            body_str  = body_template.replace("{mobile}", recipient).replace("{message}", message)
            try:
                body = _json.loads(body_str)
            except Exception:
                body = body_str
        else:
            # fallback default body
            body = {"mobile": recipient, "message": message}

        if method == "GET":
            params = body if isinstance(body, dict) else {}
            resp = requests.get(url, params=params, headers=headers, timeout=15)
        else:
            if isinstance(body, dict):
                resp = requests.post(url, json=body, headers=headers, timeout=15)
            else:
                resp = requests.post(url, data=body, headers=headers, timeout=15)

        if resp.status_code in (200, 201, 202, 204):
            try:
                rd = resp.json()
                return True, f"تم الإرسال ✅ | {rd}"
            except Exception:
                return True, f"تم الإرسال ✅ | HTTP {resp.status_code}"
        return False, f"HTTP {resp.status_code}: {resp.text[:200]}"
    except Exception as e:
        return False, str(e)

def send_baha_sms(phone: str, message: str) -> tuple:
    """Send SMS via Baha Municipality Services API."""
    cfg = st.session_state.get("notif_config", {})
    try:
        import requests
        api_key = cfg.get("baha_api_key", "").strip()
        if not api_key:
            return False, "لم يتم إدخال ApiKey لـ Baha SMS"
        recipient = normalize_phone(phone)
        # API expects international format without leading +
        mobile_num = recipient.lstrip("+")
        payload = {"mobileNumber": mobile_num, "MessageText": message}
        headers = {"ApiKey": api_key, "Content-Type": "application/json"}
        resp = requests.post(
            "https://bahaservices.baha.gov.sa/api/sms",
            json=payload, headers=headers, timeout=15
        )
        if resp.status_code in (200, 201, 202, 204):
            try:
                rd = resp.json()
                return True, f"تم الإرسال ✅ | {rd}"
            except Exception:
                return True, f"تم الإرسال ✅ | HTTP {resp.status_code}"
        return False, f"HTTP {resp.status_code}: {resp.text[:200]}"
    except Exception as e:
        return False, str(e)

def send_notification(phone: str, message: str, channel: str) -> tuple:
    cfg      = st.session_state.get("notif_config", {})
    provider = cfg.get("provider", "رابط واتساب")
    if provider == "Taqnyat (تقنيات)":
        return send_taqnyat_sms(phone, message)
    elif provider == "Baha SMS (أمانة الباحة)":
        return send_baha_sms(phone, message)
    elif provider == "API داخلي":
        return send_custom_api_sms(phone, message)
    return False, "لم يتم تكوين مزود الإشعارات"

# ─────────────────────────────────────────────
# Session state init
# ─────────────────────────────────────────────
_saved_cfg = load_config()

defaults = {
    "step": 1,
    "arabic_name": "",
    "parts_ar": [],
    "parts_en": [],
    "suggestions": [],
    "check_results": {},
    "chosen_username": "",
    "manual_username": "",
    "first_name_en": "",
    "last_name_en": "",
    "ad_config": _saved_cfg.get("ad_config", {
        "server": "", "port": "389", "username": "", "password": "",
        "domain": "", "base_dn": "", "users_ou": "",
        "use_ssl": False,
    }),
    "notif_config": _saved_cfg.get("notif_config", {
        "provider": "رابط واتساب",
        "taqnyat_token": "", "taqnyat_sender": "",
        "custom_api_url": "", "custom_api_method": "POST",
        "custom_api_headers": "", "custom_api_body": "",
        "country_code": "966",
    }),
    "ad_connected": False,
    "employee_data": {},
    "password": "",
    "ou_list": _saved_cfg.get("ou_list", []),
}
for k, v in defaults.items():
    if k not in st.session_state:
        st.session_state[k] = v

def ou_picker_widget(label: str, key: str) -> str:
    """
    Renders a combined OU selector:
    - Dropdown of saved OUs (from ou_list)
    - 'اكتب يدوياً' option for free-text input
    Returns the resolved DN string (may be empty).
    """
    saved = st.session_state.get("ou_list", [])
    options = ["— الكل (Base DN) —"] + [f"📁 {o['name']}" for o in saved] + ["✏️ اكتب يدوياً…"]
    sel = st.selectbox(label, options, key=f"{key}_sel")
    if sel == "— الكل (Base DN) —":
        return ""
    if sel == "✏️ اكتب يدوياً…":
        return st.text_input("أدخل DN يدوياً",
                             placeholder="OU=Baha,OU=Amanats,DC=MOMRA,DC=NET",
                             key=f"{key}_manual")
    # matched saved entry
    idx = options.index(sel) - 1          # -1 for the "الكل" item
    if 0 <= idx < len(saved):
        dn = saved[idx]["dn"]
        st.caption(f"🔗 `{dn}`")
        return dn
    return ""

# ─────────────────────────────────────────────
# Sidebar
# ─────────────────────────────────────────────
with st.sidebar:
    st.title("⚙️ الإعدادات")

    with st.expander("🔌 Active Directory", expanded=not st.session_state.ad_connected):
        ad = st.session_state.ad_config
        ad["server"]   = st.text_input("السيرفر / IP",           value=ad["server"],           key="s_server")
        ad["port"]     = st.text_input("البورت (389 عادي / 636 SSL)", value=ad["port"],        key="s_port")
        st.caption("صيغة: username@domain.local")
        ad["username"] = st.text_input("المستخدم", value=ad["username"], key="s_user")
        ad["password"] = st.text_input("كلمة المرور", value=ad["password"], type="password", key="s_pass")
        ad["domain"]   = st.text_input("النطاق (company.local)",  value=ad["domain"],           key="s_domain")
        ad["base_dn"]  = st.text_input("Base DN",                 value=ad["base_dn"],          key="s_basedn")
        ad["users_ou"] = st.text_input("OU المستخدمين (اختياري)", value=ad.get("users_ou",""),  key="s_ou")
        ad["use_ssl"]  = st.checkbox("إجبار SSL (تلقائي عند بورت 636)", value=ad.get("use_ssl",False), key="s_ssl")
        if int(ad.get("port","389")) != 636 and not ad.get("use_ssl"):
            st.info("💡 لتعيين كلمة المرور يجب بورت **636** (LDAPS) أو تفعيل SSL")
        _col_test, _col_save = st.columns(2)
        with _col_test:
            if st.button("🔗 اختبار الاتصال", use_container_width=True):
                conn, err = get_ad_connection()
                if err:
                    st.error(f"❌ {err}")
                    st.session_state.ad_connected = False
                else:
                    st.success("✅ تم الاتصال!")
                    st.session_state.ad_connected = True
                    conn.unbind()
                    log_audit("اختبار اتصال", status="success", details="تم الاتصال بـ AD بنجاح")
                    save_config()
        with _col_save:
            if st.button("💾 حفظ الإعدادات", use_container_width=True):
                save_config()
                st.success("✅ تم الحفظ!")

    if st.session_state.ad_connected:
        st.success("✅ متصل بـ AD")
    else:
        st.warning("⚠️ وضع المحاكاة")

    st.divider()

    with st.expander("📱 إعدادات الإشعارات (SMS/WhatsApp)"):
        nc = st.session_state.notif_config
        providers = ["رابط واتساب", "Baha SMS (أمانة الباحة)", "Taqnyat (تقنيات)", "API داخلي"]
        cur_idx = providers.index(nc.get("provider","رابط واتساب")) if nc.get("provider","رابط واتساب") in providers else 0
        nc["provider"] = st.selectbox("طريقة الإرسال", providers, index=cur_idx, key="n_prov")
        nc["country_code"] = st.text_input("كود الدولة", value=nc.get("country_code","966"), key="n_cc",
                                            help="966 = السعودية، 971 = الإمارات …")
        if nc["provider"] == "رابط واتساب":
            st.success("✅ بدون إعداد — سيظهر رابط تفتحه من هاتفك لترسله شخصياً")
            st.caption("يعمل من أي متصفح/جوال، يفتح واتساب مع الرسالة جاهزة للإرسال")
        elif nc["provider"] == "Baha SMS (أمانة الباحة)":
            st.info("🏛️ Baha Municipality SMS API — يرسل مباشرة عبر خدمات أمانة الباحة")
            nc["baha_api_key"] = st.text_input(
                "ApiKey", value=nc.get("baha_api_key", ""),
                key="baha_key", type="password",
                help="مفتاح API من بوابة خدمات أمانة الباحة"
            )
            st.caption("🔗 Endpoint: `https://bahaservices.baha.gov.sa/api/sms`")
            st.caption("📋 Body: `{mobileNumber, MessageText}`")
            if nc.get("baha_api_key"):
                st.success("✅ ApiKey مُدخَل — جاهز للإرسال")
            else:
                st.warning("أدخل ApiKey للمتابعة")
        elif nc["provider"] == "Taqnyat (تقنيات)":
            st.info("📡 Taqnyat SMS API — يرسل مباشرة بدون تدخل")
            nc["taqnyat_token"]  = st.text_input("Bearer Token", value=nc.get("taqnyat_token",""),
                                                  key="tq_tok", type="password",
                                                  help="من لوحة تحكم Taqnyat ← API Keys")
            nc["taqnyat_sender"] = st.text_input("اسم المُرسِل (SenderID)", value=nc.get("taqnyat_sender",""),
                                                  key="tq_sndr", placeholder="YourBrand",
                                                  help="الاسم المعتمد في Taqnyat")
            if nc.get("taqnyat_token"):
                st.success("✅ جاهز للإرسال")
            else:
                st.warning("أدخل Bearer Token للمتابعة")
        elif nc["provider"] == "API داخلي":
            st.info("🔧 API داخلي مخصص — اضبط الإعدادات أدناه")
            nc["custom_api_url"] = st.text_input(
                "رابط الـ API",
                value=nc.get("custom_api_url",""),
                key="ca_url",
                placeholder="https://bahaservices.baha.gov.sa/api/SMS"
            )
            nc["custom_api_method"] = st.selectbox(
                "طريقة الطلب",
                ["POST", "GET"],
                index=0 if nc.get("custom_api_method","POST") == "POST" else 1,
                key="ca_method"
            )
            nc["custom_api_headers"] = st.text_area(
                "Headers (JSON) — اختياري",
                value=nc.get("custom_api_headers",""),
                key="ca_hdrs",
                height=80,
                placeholder='{"Authorization": "Bearer xxxxx", "x-api-key": "yyy"}',
                help="أدخل headers بصيغة JSON، أو اتركه فارغاً"
            )
            default_body = nc.get("custom_api_body","") or '{"mobile": "{mobile}", "message": "{message}"}'
            nc["custom_api_body"] = st.text_area(
                "Body / Parameters (JSON)",
                value=default_body,
                key="ca_body",
                height=100,
                help="{mobile} يُستبدل برقم الجوال الدولي\n{message} يُستبدل بنص الرسالة"
            )
            st.caption("المتغيرات المتاحة: `{mobile}` = رقم الجوال | `{message}` = نص الرسالة")
            if nc.get("custom_api_url"):
                st.success(f"✅ جاهز: {nc['custom_api_method']} {nc['custom_api_url'][:50]}…")
            else:
                st.warning("أدخل رابط الـ API للمتابعة")
        st.session_state.notif_config = nc
        if st.button("💾 حفظ إعدادات الإشعارات", use_container_width=True):
            save_config()
            st.success("✅ تم الحفظ!")

    st.divider()

    with st.expander("📁 قائمة الـ OUs المحفوظة"):

        # ── Saved list ───────────────────────────────────────────────
        ou_list = st.session_state.get("ou_list", [])
        if ou_list:
            st.markdown("**OUs المحفوظة:**")
            for _i, _ou in enumerate(ou_list):
                _c1, _c2 = st.columns([3, 1])
                with _c1:
                    st.markdown(f"**{_ou['name']}**  \n`{_ou['dn']}`")
                with _c2:
                    if st.button("🗑️", key=f"ou_del_{_i}", help="حذف"):
                        st.session_state.ou_list.pop(_i)
                        save_config()
                        st.rerun()
            st.divider()
        else:
            st.caption("لا توجد OUs محفوظة بعد.")

        # ── AD Browser ───────────────────────────────────────────────
        st.markdown("**🌐 استعراض OUs من AD:**")
        if not st.session_state.ad_connected:
            st.info("🔌 اتصل بـ AD أولاً لتتمكن من استعراض الـ OUs تلقائياً.")
        else:
            if st.button("🔍 تحميل OUs من AD", use_container_width=True, key="ou_browse_btn"):
                with st.spinner("جاري جلب OUs…"):
                    _tree, _tree_err = get_ou_tree()
                st.session_state["ou_tree_data"]  = _tree
                st.session_state["ou_tree_error"] = _tree_err

            _tree_data  = st.session_state.get("ou_tree_data")
            _tree_error = st.session_state.get("ou_tree_error")

            if _tree_error:
                st.error(f"❌ {_tree_error}")
            elif _tree_data is not None:
                if not _tree_data:
                    st.warning("لم يُعثر على أي OU.")
                else:
                    st.caption(f"تم العثور على **{len(_tree_data)} OU** — اضغط ➕ لحفظ أي منها:")
                    _saved_dns = {o["dn"] for o in st.session_state.get("ou_list", [])}
                    _filter_ou = st.text_input("🔎 تصفية بالاسم أو الـ DN", key="ou_tree_filter",
                                               placeholder="مثال: Baha أو Users")
                    _visible = [o for o in _tree_data
                                if not _filter_ou.strip()
                                or _filter_ou.strip().lower() in o["dn"].lower()
                                or _filter_ou.strip().lower() in o["name"].lower()]
                    for _o in _visible[:120]:          # cap at 120 to keep sidebar fast
                        _indent = "　" * _o["depth"]   # ideographic space for visual indent
                        _already = _o["dn"] in _saved_dns
                        _tc1, _tc2 = st.columns([4, 1])
                        with _tc1:
                            _label = "✅" if _already else "📁"
                            st.markdown(f"{_indent}{_label} **{_o['name']}**  \n"
                                        f"{_indent}<small>`{_o['dn']}`</small>",
                                        unsafe_allow_html=True)
                        with _tc2:
                            if _already:
                                st.caption("محفوظ")
                            else:
                                if st.button("➕", key=f"ou_add_{_o['dn']}", help="حفظ هذا الـ OU"):
                                    st.session_state.ou_list.append(
                                        {"name": _o["name"], "dn": _o["dn"]}
                                    )
                                    save_config()
                                    st.rerun()
                    if len(_visible) > 120:
                        st.caption(f"⚠️ يُعرض أول 120 من {len(_visible)} — استخدم التصفية للتضييق.")

        # ── Manual add ───────────────────────────────────────────────
        st.divider()
        st.markdown("**➕ إضافة OU يدوياً:**")
        _new_name = st.text_input("اسم مختصر (للعرض)", placeholder="مثال: أمانة الباحة", key="ou_new_name")
        _new_dn   = st.text_input("DN الكامل", placeholder="OU=Baha,OU=Amanats,DC=MOMRA,DC=NET", key="ou_new_dn")
        if st.button("💾 حفظ OU", use_container_width=True, key="ou_add_btn"):
            if _new_name.strip() and _new_dn.strip():
                st.session_state.ou_list.append({"name": _new_name.strip(), "dn": _new_dn.strip()})
                save_config()
                st.success(f"✅ تم حفظ: {_new_name.strip()}")
                st.rerun()
            else:
                st.warning("أدخل الاسم والـ DN")

    st.divider()
    stats = get_audit_stats()
    st.markdown("**📊 إجمالي العمليات المسجَّلة**")
    st.metric("عمليات اليوم", stats["today"])
    st.metric("إجمالي كل العمليات", stats["total"])

# ─────────────────────────────────────────────
# Tabs
# ─────────────────────────────────────────────
tab_create, tab_search, tab_bulk_check, tab_bulk_update, tab_reset, tab_expired, tab_audit = st.tabs([
    "👤 إنشاء مستخدم",
    "🔍 بحث سريع",
    "✅ التحقق من مستخدمين",
    "📂 تحديث من ملف CSV",
    "🔑 استعادة كلمة المرور",
    "⏰ الحسابات المنتهية",
    "📋 سجل العمليات",
])

# ══════════════════════════════════════════════
# TAB 1 — Create user wizard
# ══════════════════════════════════════════════
with tab_create:
    st.header("إنشاء مستخدم جديد في Active Directory")

    cols = st.columns(4)
    for i, (col, label) in enumerate(zip(cols, ["1️⃣ الاسم","2️⃣ اسم المستخدم","3️⃣ بيانات الموظف","4️⃣ الإنشاء"])):
        with col:
            if st.session_state.step == i + 1:
                st.markdown(f"**:blue[{label}]**")
            elif st.session_state.step > i + 1:
                st.markdown(f"✅ {label}")
            else:
                st.markdown(label)
    st.divider()

    # Step 1
    if st.session_state.step == 1:
        st.subheader("الخطوة الأولى: الاسم الرباعي بالعربي")
        name_input = st.text_input("الاسم الرباعي", value=st.session_state.arabic_name,
                                   placeholder="مثال: محمد عبدالله أحمد الغامدي")
        if st.button("⏩ التالي", type="primary"):
            parts = name_input.strip().split()
            if len(parts) < 4:
                st.error("❌ يرجى إدخال 4 أجزاء مفصولة بمسافات")
            else:
                st.session_state.arabic_name = name_input
                st.session_state.parts_ar    = parts[:4]
                parts_en = [transliterate_arabic(p) for p in parts[:4]]
                st.session_state.parts_en       = parts_en
                st.session_state.first_name_en  = parts_en[0].capitalize()
                st.session_state.last_name_en   = parts_en[3].capitalize()
                st.session_state.suggestions    = get_suggestions(parts_en)
                st.session_state.check_results  = {}
                st.session_state.step = 2
                st.rerun()

    # Step 2
    elif st.session_state.step == 2:
        st.subheader("الخطوة الثانية: اقتراح اسم المستخدم")
        c1, c2 = st.columns(2)
        with c1: st.markdown(f"**عربي:** {' | '.join(st.session_state.parts_ar)}")
        with c2: st.markdown(f"**إنجليزي:** {' | '.join(st.session_state.parts_en)}")
        st.divider()
        c1, c2 = st.columns(2)
        with c1: st.session_state.first_name_en = st.text_input("الاسم الأول (إنجليزي)", value=st.session_state.first_name_en, key="fn_en")
        with c2: st.session_state.last_name_en  = st.text_input("اللقب (إنجليزي)",       value=st.session_state.last_name_en,  key="ln_en")
        st.divider()
        st.markdown("### المقترحات")
        combos_labels = ["حرفان + حرفان + اللقب","حرف + حرف + اللقب","3 أحرف + حرفان + اللقب","3 أحرف + 3 أحرف + اللقب"]
        for idx, (sug, label) in enumerate(zip(st.session_state.suggestions, combos_labels)):
            c_s, c_st, c_b, c_sel = st.columns([2, 2, 1, 1])
            with c_s:  st.code(sug)
            with c_st:
                r = st.session_state.check_results.get(sug)
                if r is None:       st.markdown("⬜ لم يتم التحقق")
                elif r=="available":st.markdown("🟢 **متاح ✅**")
                elif r=="taken":    st.markdown("🔴 **مستخدم ❌**")
                else:               st.markdown("🟡 خطأ")
            with c_b:
                if st.button("تحقق", key=f"chk_{idx}"):
                    if st.session_state.ad_connected:
                        found, err = check_username_in_ad(sug)
                        st.session_state.check_results[sug] = "error" if err else ("taken" if found else "available")
                    else:
                        st.session_state.check_results[sug] = random.choice(["available","taken"])
                    st.rerun()
            with c_sel:
                if st.session_state.check_results.get(sug) == "available":
                    if st.button("اختر", key=f"sel_{idx}", type="primary"):
                        st.session_state.chosen_username = sug; st.rerun()
            st.caption(label)
        st.divider()
        st.markdown("### ✏️ إدخال يدوي")
        cm1, cm2, cm3 = st.columns([3, 1, 1])
        with cm1:
            manual = st.text_input("اسم مستخدم مخصص", value=st.session_state.manual_username, key="man_u")
            st.session_state.manual_username = manual
        with cm2:
            if st.button("تحقق", key="man_chk"):
                if manual.strip():
                    if st.session_state.ad_connected:
                        found, err = check_username_in_ad(manual.strip())
                        st.session_state.check_results[manual] = "error" if err else ("taken" if found else "available")
                    else:
                        st.session_state.check_results[manual] = random.choice(["available","taken"])
                    st.rerun()
        with cm3:
            if st.session_state.check_results.get(manual) == "available":
                if st.button("اختر", key="man_sel", type="primary"):
                    st.session_state.chosen_username = manual.strip(); st.rerun()
        if manual and manual in st.session_state.check_results:
            r = st.session_state.check_results[manual]
            if r=="available": st.success("🟢 متاح ✅")
            elif r=="taken":   st.error("🔴 مستخدم ❌")
        st.divider()
        if st.session_state.chosen_username:
            st.success(f"✅ المختار: **{st.session_state.chosen_username}**")
        cb, cn = st.columns([1,4])
        with cb:
            if st.button("⬅️ السابق", key="s2_back"): st.session_state.step=1; st.rerun()
        with cn:
            if st.session_state.chosen_username:
                if st.button("⏩ التالي", type="primary", key="s2_next"): st.session_state.step=3; st.rerun()
            else: st.warning("اختر اسم مستخدم أولاً")

    # Step 3
    elif st.session_state.step == 3:
        st.subheader("الخطوة الثالثة: بيانات الموظف")
        st.info(f"اسم المستخدم: **{st.session_state.chosen_username}**")
        ed = st.session_state.employee_data
        c1, c2 = st.columns(2)
        with c1:
            ed["first_name"]  = st.text_input("الاسم الأول (إنجليزي)*",  value=ed.get("first_name", st.session_state.first_name_en))
            ed["last_name"]   = st.text_input("اللقب (إنجليزي)*",         value=ed.get("last_name",  st.session_state.last_name_en))
            _default_en_full  = ed.get("displayname") or " ".join(st.session_state.parts_en)
            ed["displayname"] = st.text_input("الاسم الكامل (إنجليزي)*",  value=_default_en_full)
            ed["employee_id"] = st.text_input("رقم الهوية*",    value=ed.get("employee_id",""), placeholder="1xxxxxxxxx")
            ed["mobile"]      = st.text_input("رقم الجوال*",      value=ed.get("mobile",""),     placeholder="05xxxxxxxx")
            ed["telephone"]   = st.text_input("رقم التحويلة",    value=ed.get("telephone",""),  placeholder="1234")
        with c2:
            ed["company"]     = st.text_input("الشركة",    value=ed.get("company",""))
            ed["department"]  = st.text_input("القسم",     value=ed.get("department",""))
            ed["office"]      = st.text_input("المكتب",    value=ed.get("office",""))
            _default_ar_full  = ed.get("description") or " ".join(st.session_state.parts_ar)
            ed["description"] = st.text_area("الوصف (عربي)",  value=_default_ar_full, height=100)
            st.markdown("**تاريخ انتهاء الحساب:**")
            _never = st.checkbox("لا تنتهي صلاحيته", value=ed.get("account_expires") is None,
                                 key="ae_never")
            if _never:
                ed["account_expires"] = None
            else:
                from datetime import date as _date
                _default_exp = ed.get("account_expires") or _date.today().replace(year=_date.today().year + 1)
                ed["account_expires"] = st.date_input("تاريخ الانتهاء", value=_default_exp, key="ae_date")
        st.session_state.employee_data = ed
        cb, cn = st.columns([1,4])
        with cb:
            if st.button("⬅️ السابق", key="s3_back"): st.session_state.step=2; st.rerun()
        with cn:
            if all([ed.get("first_name"),ed.get("last_name"),ed.get("displayname"),ed.get("employee_id"),ed.get("mobile")]):
                if st.button("⏩ التالي", type="primary", key="s3_next"): st.session_state.step=4; st.rerun()
            else: st.warning("يرجى ملء الحقول الإلزامية (*)")

    # Step 4
    elif st.session_state.step == 4:
        st.subheader("الخطوة الرابعة: كلمة المرور وإنشاء الحساب")
        ed = st.session_state.employee_data
        with st.expander("📋 ملخص البيانات", expanded=True):
            c1, c2 = st.columns(2)
            with c1:
                st.markdown(f"**اسم المستخدم:** `{st.session_state.chosen_username}`")
                st.markdown(f"**الاسم الكامل:** {ed.get('displayname','')}")
                st.markdown(f"**رقم الهوية:** {ed.get('employee_id','')}")
                st.markdown(f"**الجوال:** {ed.get('mobile','')}")
            with c2:
                st.markdown(f"**الشركة:** {ed.get('company','')}")
                st.markdown(f"**القسم:** {ed.get('department','')}")
                _exp_val = ed.get("account_expires")
                st.markdown(f"**انتهاء الحساب:** {_exp_val.strftime('%Y-%m-%d') if _exp_val else 'لا تنتهي'}")
                st.markdown(f"**المكتب:** {ed.get('office','')}")
        st.divider()
        st.markdown("### 🔑 كلمة المرور")
        pwd_mode = st.radio("الطريقة:", ["🎲 توليد تلقائي","✏️ إدخال يدوي"], horizontal=True, key="pwd_mode_c")
        if pwd_mode == "🎲 توليد تلقائي":
            cl, cg = st.columns([3,1])
            with cl: pwd_len = st.slider("الطول", 8, 32, 12, key="pwdlen_c")
            with cg:
                st.write("")
                if st.button("🔄 توليد", key="gen_c"):
                    st.session_state.password = generate_password(pwd_len)
            if not st.session_state.password:
                st.session_state.password = generate_password(12)
            st.code(st.session_state.password)
        else:
            p1 = st.text_input("كلمة المرور",        type="password", key="p1_c")
            p2 = st.text_input("تأكيد كلمة المرور",  type="password", key="p2_c")
            if p1 and p2:
                if p1==p2 and len(p1)>=8:
                    st.session_state.password=p1; st.success("✅ متطابقة")
                elif p1!=p2: st.error("❌ غير متطابقة")
                else:        st.error("❌ أقل من 8 أحرف")
        st.divider()
        cb, cc = st.columns([1,3])
        with cb:
            if st.button("⬅️ السابق", key="s4_back"): st.session_state.step=3; st.rerun()
        with cc:
            if st.session_state.password:
                if st.button("🚀 إنشاء الحساب", type="primary", width='stretch', key="create_btn"):
                    with st.spinner("جاري الإنشاء..."):
                        final_data = {**st.session_state.employee_data,
                                      "username":     st.session_state.chosen_username,
                                      "password":     st.session_state.password,
                                      "arabic_name":  " ".join(st.session_state.parts_ar)}
                        if st.session_state.ad_connected:
                            success, err = create_ad_user(final_data)
                        else:
                            success, err = True, None
                    if success:
                        log_audit(
                            operation="إنشاء مستخدم",
                            username=final_data["username"],
                            display_name=final_data.get("displayname",""),
                            details=f"هوية: {final_data.get('employee_id','')} | قسم: {final_data.get('department','')} | شركة: {final_data.get('company','')}",
                            status="success" if st.session_state.ad_connected else "simulation",
                        )
                        st.balloons()
                        st.success(
                            f"✅ **تم إنشاء الحساب بنجاح!**"
                            + (" *(وضع محاكاة)*" if not st.session_state.ad_connected else "")
                        )
                        _r1, _r2 = st.columns(2)
                        with _r1:
                            st.markdown(f"**اسم المستخدم:** `{final_data['username']}`")
                            st.markdown(f"**الاسم الكامل:** {final_data['displayname']}")
                            st.markdown(f"**رقم الهوية:** {final_data.get('employee_id','')}")
                            st.markdown(f"**الجوال:** {final_data.get('mobile','')}")
                        with _r2:
                            st.markdown(f"**الشركة:** {final_data.get('company','')}")
                            st.markdown(f"**القسم:** {final_data.get('department','')}")
                            st.markdown(f"**المكتب:** {final_data.get('office','')}")

                        # ── Notification (WhatsApp / SMS) ──
                        mob = final_data.get("mobile","").strip()
                        if mob:
                            st.divider()
                            st.markdown("### 📲 إرسال بيانات الحساب")
                            _domain = st.session_state["ad_config"].get("domain","")
                            _upn    = f"{final_data['username']}@{_domain}" if _domain else final_data['username']
                            _create_provider = st.session_state.notif_config.get("provider","رابط واتساب")
                            default_notif_msg = (
                                f"مرحباً {final_data['displayname']}،\n"
                                f"تم إنشاء حسابك في الدومين بنجاح.\n\n"
                                f"اسم المستخدم: {_upn}\n"
                                f"كلمة المرور: {final_data['password']}\n\n"
                                f"يرجى تغيير كلمة المرور عند أول تسجيل دخول."
                            )
                            notif_msg_edit = st.text_area(
                                "نص الرسالة (يمكن تعديله):",
                                value=default_notif_msg, height=150, key="create_notif_msg"
                            )
                            _c_wa, _c_sms = st.columns(2)
                            with _c_wa:
                                wa_url = make_wa_link(mob, notif_msg_edit)
                                st.markdown(
                                    f'<a href="{wa_url}" target="_blank" style="'
                                    f'display:inline-block;background:#25D366;color:white;'
                                    f'padding:11px 18px;border-radius:8px;text-decoration:none;'
                                    f'font-size:15px;font-weight:bold;margin:4px 0;width:100%;text-align:center;">'
                                    f'📲 واتساب ({mob})</a>',
                                    unsafe_allow_html=True
                                )
                                st.caption("يفتح واتساب مع الرسالة جاهزة من هاتفك")
                            with _c_sms:
                                if _create_provider == "Taqnyat (تقنيات)":
                                    _tq_ready = bool(st.session_state.notif_config.get("taqnyat_token","").strip())
                                    if _tq_ready:
                                        if st.button("📩 إرسال SMS عبر Taqnyat", key="create_tq_btn", type="primary"):
                                            _ok, _res = send_taqnyat_sms(mob, notif_msg_edit)
                                            if _ok:
                                                st.success(f"✅ {_res}")
                                                log_audit("إرسال SMS", username=final_data['username'],
                                                          details=f"Taqnyat | {mob}", status="success")
                                            else:
                                                st.error(f"❌ {_res}")
                                    else:
                                        st.warning("⚠️ أدخل Bearer Token لـ Taqnyat في الإعدادات")
                                elif _create_provider == "API داخلي":
                                    _api_ready = bool(st.session_state.notif_config.get("custom_api_url","").strip())
                                    if _api_ready:
                                        if st.button("📩 إرسال SMS (API داخلي)", key="create_ca_btn", type="primary"):
                                            _ok, _res = send_custom_api_sms(mob, notif_msg_edit)
                                            if _ok:
                                                st.success(f"✅ {_res}")
                                                log_audit("إرسال SMS", username=final_data['username'],
                                                          details=f"API داخلي | {mob}", status="success")
                                            else:
                                                st.error(f"❌ {_res}")
                                    else:
                                        st.warning("⚠️ أدخل رابط الـ API الداخلي في الإعدادات")
                                else:
                                    st.info("🔧 اختر Taqnyat أو API داخلي من الإعدادات لإرسال SMS تلقائي")

                        st.divider()
                        if st.button("➕ إنشاء مستخدم جديد", type="primary"):
                            for k, v in defaults.items(): st.session_state[k] = v
                            st.rerun()
                    else:
                        log_audit(operation="إنشاء مستخدم", username=final_data["username"],
                                  display_name=final_data.get("displayname",""),
                                  status="error", message=str(err))
                        st.error(f"❌ فشل الإنشاء: {err}")
            else:
                st.warning("حدد كلمة المرور أولاً")

# ══════════════════════════════════════════════
# TAB 2 — Quick search
# ══════════════════════════════════════════════
with tab_search:
    st.header("🔍 البحث السريع في Active Directory")
    sc1, sc2 = st.columns([3, 2])
    with sc1:
        search_query = st.text_input("كلمة البحث", placeholder="مثال: ahmed أو 1xxxxxxxxx", key="srch_q")
    with sc2:
        search_by = st.selectbox("البحث بواسطة", [
            "اسم المستخدم (sAMAccountName)",
            "الاسم الكامل (displayName)",
            "البريد الإلكتروني",
            "رقم الهوية (employeeID)",
            "رقم الموظف (employeeNumber)",
            "رقم الهاتف",
        ], key="srch_by")

    search_ou = ou_picker_widget("📁 تحديد OU للبحث (اختياري)", "srch_ou")

    if st.button("🔍 بحث", type="primary", key="srch_btn") and search_query.strip():
        with st.spinner("جاري البحث..."):
            if st.session_state.ad_connected:
                results, err = search_ad_users(search_query.strip(), search_by, search_base=search_ou.strip())
            else:
                results = [
                    {"username":"mhalghamdi","displayName":"محمد الغامدي","mail":"mh@company.local",
                     "employeeID":"1012345678","employeeNumber":"EMP001","phone":"0501234567",
                     "department":"تقنية المعلومات","company":"الشركة","office":"مبنى أ",
                     "enabled":True,"locked":False,
                     "dn":"CN=محمد الغامدي,OU=Users,DC=company,DC=local"},
                    {"username":"abalghamdi","displayName":"عبدالله الغامدي","mail":"ab@company.local",
                     "employeeID":"1087654321","employeeNumber":"EMP002","phone":"0509876543",
                     "department":"الموارد البشرية","company":"الشركة","office":"مبنى ب",
                     "enabled":False,"locked":True,
                     "dn":"CN=عبدالله الغامدي,OU=Users,DC=company,DC=local"},
                ]
                err = None
        if st.session_state.ad_connected:
            log_audit("بحث", details=f"بحث عن: '{search_query}' بـ: {search_by}",
                      status="success" if not err else "error", message=str(err) if err else "")
        if err:
            st.error(f"❌ {err}")
        elif not results:
            st.warning("لا توجد نتائج")
        else:
            st.success(f"✅ تم العثور على **{len(results)}** مستخدم")
            for u in results:
                enabled = u.get("enabled", True)
                locked  = u.get("locked",  False)
                if locked:
                    icon = "🔒"
                    status_label = "🔒 محجوب (Locked)"
                elif enabled:
                    icon = "🟢"
                    status_label = "🟢 مفعّل"
                else:
                    icon = "🔴"
                    status_label = "🔴 معطّل"

                with st.expander(f"{icon} {u['displayName']}  —  `{u['username']}`"):
                    d1, d2 = st.columns(2)
                    with d1:
                        st.markdown(f"**اسم المستخدم:** `{u['username']}`")
                        st.markdown(f"**الاسم الكامل:** {u['displayName']}")
                        st.markdown(f"**البريد:** {u['mail'] or '—'}")
                        st.markdown(f"**رقم الهوية:** {u['employeeID'] or '—'}")
                        st.markdown(f"**رقم الموظف:** {u['employeeNumber'] or '—'}")
                    with d2:
                        st.markdown(f"**الهاتف:** {u['phone'] or '—'}")
                        st.markdown(f"**القسم:** {u['department'] or '—'}")
                        st.markdown(f"**الشركة:** {u['company'] or '—'}")
                        st.markdown(f"**المكتب:** {u['office'] or '—'}")
                        st.markdown(f"**الحالة:** {status_label}")
                    st.caption(f"DN: {u['dn']}")

                    # ── Action buttons ──────────────────────────
                    st.divider()
                    st.markdown("**⚙️ الإجراءات:**")
                    _uname = u["username"]
                    _btn_cols = st.columns(3)

                    with _btn_cols[0]:
                        if enabled:
                            if st.button("🔴 تعطيل الحساب", key=f"dis_{_uname}",
                                         use_container_width=True):
                                if st.session_state.ad_connected:
                                    _ok, _msg = set_ad_account_state(_uname, "disable")
                                else:
                                    _ok, _msg = True, None
                                if _ok:
                                    st.success(f"✅ تم تعطيل **{_uname}**")
                                    log_audit("تعطيل حساب", username=_uname,
                                              display_name=u["displayName"],
                                              status="success" if st.session_state.ad_connected else "simulation")
                                else:
                                    st.error(f"❌ {_msg}")
                        else:
                            if st.button("🟢 تفعيل الحساب", key=f"ena_{_uname}",
                                         type="primary", use_container_width=True):
                                if st.session_state.ad_connected:
                                    _ok, _msg = set_ad_account_state(_uname, "enable")
                                else:
                                    _ok, _msg = True, None
                                if _ok:
                                    st.success(f"✅ تم تفعيل **{_uname}**")
                                    log_audit("تفعيل حساب", username=_uname,
                                              display_name=u["displayName"],
                                              status="success" if st.session_state.ad_connected else "simulation")
                                else:
                                    st.error(f"❌ {_msg}")

                    with _btn_cols[1]:
                        _unlock_disabled = not locked
                        if st.button("🔓 فك القفل (Unlock)", key=f"ulk_{_uname}",
                                     use_container_width=True,
                                     disabled=_unlock_disabled):
                            if st.session_state.ad_connected:
                                _ok, _msg = set_ad_account_state(_uname, "unlock")
                            else:
                                _ok, _msg = True, None
                            if _ok:
                                st.success(f"✅ تم فك قفل **{_uname}**")
                                log_audit("فك قفل حساب", username=_uname,
                                          display_name=u["displayName"],
                                          status="success" if st.session_state.ad_connected else "simulation")
                            else:
                                st.error(f"❌ {_msg}")
                        if _unlock_disabled:
                            st.caption("الحساب غير مقفول")

                    with _btn_cols[2]:
                        if st.button("🔑 إعادة تعيين كلمة المرور", key=f"rp_{_uname}",
                                     use_container_width=True):
                            st.session_state["rp_prefill"] = _uname
                            st.info(f"انتقل لتبويب **استعادة كلمة المرور** — تم تعبئة اسم المستخدم: `{_uname}`")

# ══════════════════════════════════════════════
# TAB 3 — Bulk existence check
# ══════════════════════════════════════════════
with tab_bulk_check:
    st.header("✅ التحقق من وجود مستخدمين")
    st.info("ارفع ملف CSV/Excel يحتوي على أسماء المستخدمين، أو أدخلهم يدوياً.")

    check_ou = ou_picker_widget("📁 تحديد OU للبحث (اختياري)", "ck_ou")

    check_mode = st.radio("طريقة الإدخال:", ["📁 رفع ملف","⌨️ إدخال يدوي"], horizontal=True, key="ck_mode")
    usernames_to_check = []
    if check_mode == "📁 رفع ملف":
        ck_file = st.file_uploader("ارفع ملف CSV أو Excel", type=["csv","xlsx","xls"], key="ck_file")
        if ck_file:
            try:
                df_ck = pd.read_csv(ck_file) if ck_file.name.endswith(".csv") else pd.read_excel(ck_file)
                st.write("**معاينة:**"); st.dataframe(df_ck.head(), width='stretch')
                col_name = st.selectbox("عمود أسماء المستخدمين:", df_ck.columns.tolist(), key="ck_col")
                usernames_to_check = df_ck[col_name].dropna().astype(str).str.strip().tolist()
                st.caption(f"عدد المستخدمين: {len(usernames_to_check)}")
            except Exception as e:
                st.error(f"❌ {e}")
    else:
        manual_list = st.text_area("أسماء المستخدمين (كل اسم في سطر)", height=150, key="ck_manual")
        usernames_to_check = [u.strip() for u in manual_list.strip().splitlines() if u.strip()]

    if usernames_to_check and st.button("🔍 تحقق من الكل", type="primary", key="ck_run"):
        results_ck = []
        progress = st.progress(0)
        status_txt = st.empty()
        for i, uname in enumerate(usernames_to_check):
            status_txt.text(f"جاري التحقق: {uname} ({i+1}/{len(usernames_to_check)})")
            if st.session_state.ad_connected:
                found, err = check_username_in_ad(uname, search_base=check_ou.strip())
                status_val = "⚠️ خطأ" if err else ("🟢 موجود" if found else "🔴 غير موجود")
                note = err or ""
            else:
                found = random.choice([True, False])
                status_val = "🟢 موجود" if found else "🔴 غير موجود"
                note = "محاكاة"
            results_ck.append({"اسم المستخدم": uname, "الحالة": status_val, "ملاحظة": note})
            progress.progress((i + 1) / len(usernames_to_check))
        status_txt.empty()

        df_results = pd.DataFrame(results_ck)
        found_c = sum(1 for r in results_ck if "موجود" in r["الحالة"] and "غير" not in r["الحالة"])
        not_c   = sum(1 for r in results_ck if "غير موجود" in r["الحالة"])
        err_c   = sum(1 for r in results_ck if "خطأ" in r["الحالة"])

        m1, m2, m3 = st.columns(3)
        m1.metric("🟢 موجود", found_c)
        m2.metric("🔴 غير موجود", not_c)
        m3.metric("⚠️ أخطاء", err_c)

        st.dataframe(df_results, width='stretch', hide_index=True)

        # ── Enable / Disable for found users ──────────────────────────
        found_users = [r["اسم المستخدم"] for r in results_ck
                       if "موجود" in r["الحالة"] and "غير" not in r["الحالة"]]
        if found_users:
            st.divider()
            st.markdown("### ⚙️ إجراءات على المستخدمين الموجودين")
            for _u in found_users:
                with st.expander(f"👤 `{_u}`"):
                    _bc1, _bc2 = st.columns(2)
                    with _bc1:
                        if st.button("🟢 تفعيل", key=f"ck_ena_{_u}", use_container_width=True,
                                     type="primary"):
                            _ok, _msg = (set_ad_account_state(_u, "enable")
                                         if st.session_state.ad_connected else (True, None))
                            if _ok:
                                st.success(f"✅ تم تفعيل {_u}")
                                log_audit("تفعيل حساب", username=_u, status="success"
                                          if st.session_state.ad_connected else "simulation")
                            else:
                                st.error(f"❌ {_msg}")
                    with _bc2:
                        if st.button("🔴 تعطيل", key=f"ck_dis_{_u}", use_container_width=True):
                            _ok, _msg = (set_ad_account_state(_u, "disable")
                                         if st.session_state.ad_connected else (True, None))
                            if _ok:
                                st.success(f"✅ تم تعطيل {_u}")
                                log_audit("تعطيل حساب", username=_u, status="success"
                                          if st.session_state.ad_connected else "simulation")
                            else:
                                st.error(f"❌ {_msg}")

        # ── Quick-create for missing users ───────────────────────────
        missing_users = [r["اسم المستخدم"] for r in results_ck if "غير موجود" in r["الحالة"]]
        if missing_users:
            st.divider()
            st.markdown("### ➕ إنشاء المستخدمين غير الموجودين")
            st.info(f"وُجد **{len(missing_users)}** مستخدم غير موجود — يمكنك إنشاؤهم مباشرةً بدون مغادرة هذا التبويب.")

            _base_dn  = st.session_state["ad_config"].get("base_dn", "")
            _users_ou = st.session_state["ad_config"].get("users_ou", f"CN=Users,{_base_dn}")

            for _mu in missing_users:
                with st.expander(f"➕ إنشاء  `{_mu}`", expanded=False):
                    _f1, _f2 = st.columns(2)
                    with _f1:
                        _qc_fname = st.text_input("الاسم الأول (EN)", key=f"qc_fn_{_mu}",
                                                   placeholder="Mohammed")
                        _qc_lname = st.text_input("اسم العائلة (EN)", key=f"qc_ln_{_mu}",
                                                   placeholder="Alghamdi")
                        _qc_ar    = st.text_input("الاسم بالعربي (اختياري)", key=f"qc_ar_{_mu}",
                                                   placeholder="محمد الغامدي")
                        _qc_dept  = st.text_input("القسم", key=f"qc_dept_{_mu}")
                    with _f2:
                        _qc_company = st.text_input("الشركة",    key=f"qc_co_{_mu}")
                        _qc_mobile  = st.text_input("الجوال",    key=f"qc_mob_{_mu}")
                        _qc_ext     = st.text_input("داخلي",     key=f"qc_ext_{_mu}")
                        _qc_empid   = st.text_input("رقم الهوية", key=f"qc_eid_{_mu}")

                    _qc_ou = st.text_input("OU الإنشاء (اتركه لاستخدام الافتراضي)",
                                           value=_users_ou, key=f"qc_ou_{_mu}")

                    _qc_pwd_c1, _qc_pwd_c2 = st.columns(2)
                    with _qc_pwd_c1:
                        _qc_pwd = st.text_input("كلمة المرور", type="password", key=f"qc_pwd_{_mu}")
                    with _qc_pwd_c2:
                        if st.button("🎲 توليد تلقائي", key=f"qc_gen_{_mu}", use_container_width=True):
                            import secrets as _sec, string as _str
                            _pool = _str.ascii_letters + _str.digits + "!@#$%"
                            _gen  = (_sec.choice(_str.ascii_uppercase) +
                                     _sec.choice(_str.digits) +
                                     _sec.choice("!@#$%") +
                                     "".join(_sec.choice(_pool) for _ in range(9)))
                            st.session_state[f"qc_pwd_{_mu}"] = _gen
                            st.rerun()

                    _qc_never, _qc_exp_col = st.columns(2)
                    with _qc_never:
                        _qc_no_exp = st.checkbox("لا تنتهي صلاحيته", value=True, key=f"qc_ne_{_mu}")
                    with _qc_exp_col:
                        from datetime import date as _dc
                        _qc_exp_dt = st.date_input("تاريخ الانتهاء", key=f"qc_exp_{_mu}",
                                                    value=_dc.today().replace(year=_dc.today().year + 1),
                                                    disabled=_qc_no_exp)

                    st.divider()
                    if st.button(f"✅ إنشاء الحساب `{_mu}`", type="primary",
                                 key=f"qc_create_{_mu}", use_container_width=True):
                        _qc_fn = _qc_fname.strip()
                        _qc_ln = _qc_lname.strip()
                        _qc_p  = st.session_state.get(f"qc_pwd_{_mu}", "").strip()
                        if not _qc_fn or not _qc_ln:
                            st.warning("⚠️ أدخل الاسم الأول والعائلة (بالإنجليزية)")
                        elif not _qc_p:
                            st.warning("⚠️ أدخل كلمة مرور أو ولّدها تلقائياً")
                        else:
                            _qc_display = f"{_qc_fn} {_qc_ln}".strip()
                            _qc_data = {
                                "username":        _mu,
                                "displayname":     _qc_display,
                                "first_name":      _qc_fn,
                                "last_name":       _qc_ln,
                                "arabic_name":     _qc_ar.strip(),
                                "password":        _qc_p,
                                "mobile":          _qc_mobile.strip(),
                                "telephone":       _qc_ext.strip(),
                                "company":         _qc_company.strip(),
                                "department":      _qc_dept.strip(),
                                "office":          "",
                                "employee_id":     _qc_empid.strip(),
                                "account_expires": None if _qc_no_exp else _qc_exp_dt,
                            }
                            # Override users_ou if specified
                            _orig_ou = st.session_state["ad_config"].get("users_ou", "")
                            if _qc_ou.strip():
                                st.session_state["ad_config"]["users_ou"] = _qc_ou.strip()
                            with st.spinner(f"جاري إنشاء {_mu}…"):
                                if st.session_state.ad_connected:
                                    _qc_ok, _qc_err = create_ad_user(_qc_data)
                                else:
                                    _qc_ok, _qc_err = True, None
                            # restore original ou
                            st.session_state["ad_config"]["users_ou"] = _orig_ou
                            if _qc_ok:
                                st.success(f"✅ تم إنشاء الحساب `{_mu}` بنجاح!")
                                if not st.session_state.ad_connected:
                                    st.caption("وضع المحاكاة — لم يُنشأ فعلياً في AD")
                                log_audit("إنشاء مستخدم", username=_mu,
                                          display_name=_qc_display,
                                          details=f"قسم: {_qc_dept} | شركة: {_qc_company}",
                                          status="success" if st.session_state.ad_connected else "simulation")
                            else:
                                st.error(f"❌ فشل الإنشاء: {_qc_err}")
                                log_audit("إنشاء مستخدم", username=_mu, display_name=_qc_display,
                                          status="error", message=str(_qc_err))

        log_audit("تحقق جماعي",
                  details=f"إجمالي: {len(usernames_to_check)} | موجود: {found_c} | غير موجود: {not_c} | أخطاء: {err_c}",
                  status="success" if err_c==0 else "error")

        csv_out = df_results.to_csv(index=False, encoding="utf-8-sig")
        st.download_button("⬇️ تحميل النتائج CSV",
                           data=csv_out.encode("utf-8-sig"),
                           file_name=f"check_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
                           mime="text/csv", key="ck_dl")

# ══════════════════════════════════════════════
# TAB 4 — Bulk CSV update
# ══════════════════════════════════════════════
with tab_bulk_update:
    st.header("📂 تحديث بيانات المستخدمين من ملف CSV")
    st.markdown("""
يمكنك رفع ملف CSV/Excel لتحديث بيانات المستخدمين مباشرة في AD.

**الأعمدة المدعومة:** `username` *(إلزامي)* + أي من:
`nationalId` · `employeeNumber` · `displayName` · `telephoneNumber` · `department` · `company` · `office` · `description`
""")
    with st.expander("📥 نموذج CSV جاهز"):
        sample = "username,nationalId,employeeNumber,displayName,telephoneNumber,department,company\nmhalghamdi,1012345678,EMP001,محمد الغامدي,0501234567,IT,MyCompany\n"
        st.download_button("⬇️ تحميل النموذج", data=sample.encode("utf-8-sig"),
                           file_name="update_template.csv", mime="text/csv", key="tmpl_dl")

    search_base_upd = ou_picker_widget("📁 تحديد OU للبحث (اختياري)", "upd_ou")
    upd_file = st.file_uploader("ارفع ملف CSV أو Excel", type=["csv","xlsx","xls"], key="upd_file")

    if upd_file:
        try:
            df_upd = pd.read_csv(upd_file) if upd_file.name.endswith(".csv") else pd.read_excel(upd_file)
            df_upd.columns = [c.strip() for c in df_upd.columns]
            st.write(f"**معاينة** ({len(df_upd)} صف):")
            st.dataframe(df_upd.head(10), width='stretch')

            if "username" not in df_upd.columns:
                st.error("❌ الملف يجب أن يحتوي على عمود `username`")
            else:
                FIELD_MAP = {
                    "nationalId":      "employeeID",
                    "employeeNumber":  "employeeNumber",
                    "displayName":     "displayName",
                    "telephoneNumber": "telephoneNumber",
                    "department":      "department",
                    "company":         "company",
                    "office":          "physicalDeliveryOfficeName",
                    "description":     "description",
                }
                available_cols = [c for c in df_upd.columns if c != "username"]
                mappable = {c: FIELD_MAP[c] for c in available_cols if c in FIELD_MAP}
                unmapped = [c for c in available_cols if c not in FIELD_MAP]
                if mappable: st.success(f"✅ سيتم تحديث: {', '.join(mappable.keys())}")
                if unmapped: st.warning(f"⚠️ أعمدة ستُتجاهل: {', '.join(unmapped)}")

                if st.button("🚀 بدء التحديث", type="primary", key="upd_run"):
                    ok_rows, err_rows = [], []
                    prog_upd = st.progress(0)
                    stat_upd = st.empty()
                    total = len(df_upd)
                    for i, row in df_upd.iterrows():
                        uname = str(row.get("username","")).strip()
                        stat_upd.text(f"جاري تحديث: {uname} ({i+1}/{total})")
                        if not uname:
                            err_rows.append({**row.to_dict(),"Status":"ERROR","Message":"username فارغ"})
                            prog_upd.progress((i+1)/total); continue
                        attrs_to_update = {}
                        for csv_col, ad_attr in mappable.items():
                            val = str(row.get(csv_col,"")).strip()
                            if csv_col == "nationalId": val = re.sub(r'[^\d]','',val)
                            if val: attrs_to_update[ad_attr] = val
                        if st.session_state.ad_connected:
                            base = search_base_upd.strip() or st.session_state["ad_config"].get("base_dn","")
                            suc_upd, err_msg = update_ad_user_attributes(uname, attrs_to_update, base)
                        else:
                            suc_upd = random.choice([True,True,True,False])
                            err_msg = "خطأ محاكاة" if not suc_upd else None
                        if suc_upd:
                            ok_rows.append({**row.to_dict(),"Status":"OK","Message":""})
                            log_audit("تحديث مستخدم", username=uname,
                                      details=f"الحقول: {', '.join(attrs_to_update.keys())}",
                                      status="success" if st.session_state.ad_connected else "simulation")
                        else:
                            err_rows.append({**row.to_dict(),"Status":"ERROR","Message":err_msg or ""})
                            log_audit("تحديث مستخدم", username=uname,
                                      details=f"الحقول: {', '.join(attrs_to_update.keys())}",
                                      status="error", message=err_msg or "")
                        prog_upd.progress((i+1)/total)
                    stat_upd.empty()

                    m1, m2 = st.columns(2)
                    m1.metric("✅ تم التحديث", len(ok_rows))
                    m2.metric("❌ فشل",        len(err_rows))
                    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                    if ok_rows:
                        df_ok = pd.DataFrame(ok_rows)
                        st.success("**المحدَّثون بنجاح:**")
                        st.dataframe(df_ok, width='stretch', hide_index=True)
                        st.download_button("⬇️ سجل النجاح",
                                           data=df_ok.to_csv(index=False,encoding="utf-8-sig").encode("utf-8-sig"),
                                           file_name=f"AD_Update_OK_{stamp}.csv", mime="text/csv", key="ok_dl")
                        st.divider()
                        st.markdown("### ⚙️ إجراءات على المحدَّثين")
                        for _row in ok_rows:
                            _u = str(_row.get("username","")).strip()
                            if not _u: continue
                            with st.expander(f"👤 `{_u}`"):
                                _uc1, _uc2 = st.columns(2)
                                with _uc1:
                                    if st.button("🟢 تفعيل", key=f"upd_ena_{_u}",
                                                 use_container_width=True, type="primary"):
                                        _ok2, _m2 = (set_ad_account_state(_u, "enable")
                                                     if st.session_state.ad_connected else (True, None))
                                        if _ok2:
                                            st.success(f"✅ تم تفعيل {_u}")
                                            log_audit("تفعيل حساب", username=_u,
                                                      status="success" if st.session_state.ad_connected else "simulation")
                                        else:
                                            st.error(f"❌ {_m2}")
                                with _uc2:
                                    if st.button("🔴 تعطيل", key=f"upd_dis_{_u}",
                                                 use_container_width=True):
                                        _ok2, _m2 = (set_ad_account_state(_u, "disable")
                                                     if st.session_state.ad_connected else (True, None))
                                        if _ok2:
                                            st.success(f"✅ تم تعطيل {_u}")
                                            log_audit("تعطيل حساب", username=_u,
                                                      status="success" if st.session_state.ad_connected else "simulation")
                                        else:
                                            st.error(f"❌ {_m2}")
                    if err_rows:
                        df_err = pd.DataFrame(err_rows)
                        st.error("**التي فشل تحديثها:**")
                        st.dataframe(df_err, width='stretch', hide_index=True)
                        st.download_button("⬇️ سجل الأخطاء",
                                           data=df_err.to_csv(index=False,encoding="utf-8-sig").encode("utf-8-sig"),
                                           file_name=f"AD_Update_ERR_{stamp}.csv", mime="text/csv", key="err_dl")
        except Exception as e:
            st.error(f"❌ خطأ في قراءة الملف: {e}")

# ══════════════════════════════════════════════
# TAB 5 — Password reset
# ══════════════════════════════════════════════
with tab_reset:
    st.header("🔑 استعادة / إعادة تعيين كلمة المرور")
    # Pre-fill username if navigated from search tab
    _rp_default_user = st.session_state.pop("rp_prefill", "") or ""
    rp_c1, rp_c2 = st.columns([2,2])
    with rp_c1: reset_username = st.text_input("اسم المستخدم*", value=_rp_default_user,
                                                placeholder="sAMAccountName", key="rp_user")
    with rp_c2: reset_mobile   = st.text_input("رقم الجوال (للإشعار)", placeholder="05xxxxxxxx", key="rp_mob")

    st.divider()
    st.markdown("### 🔑 كلمة المرور الجديدة")
    rp_mode = st.radio("الطريقة:", ["🎲 توليد تلقائي","✏️ يدوي"], horizontal=True, key="rp_mode")
    new_pwd = ""
    if rp_mode == "🎲 توليد تلقائي":
        rp_l1, rp_l2 = st.columns([3,1])
        with rp_l1: rp_len = st.slider("الطول", 8, 32, 12, key="rp_len")
        with rp_l2:
            st.write("")
            if st.button("🔄 توليد", key="rp_gen"):
                st.session_state["rp_pwd"] = generate_password(rp_len)
        if "rp_pwd" not in st.session_state:
            st.session_state["rp_pwd"] = generate_password(12)
        st.code(st.session_state["rp_pwd"])
        new_pwd = st.session_state["rp_pwd"]
    else:
        rp_p1 = st.text_input("كلمة المرور الجديدة",  type="password", key="rp_p1")
        rp_p2 = st.text_input("تأكيد كلمة المرور",    type="password", key="rp_p2")
        if rp_p1 and rp_p2:
            if rp_p1==rp_p2 and len(rp_p1)>=8:
                new_pwd=rp_p1; st.success("✅ متطابقة")
            elif rp_p1!=rp_p2: st.error("❌ غير متطابقة")
            else:              st.error("❌ أقل من 8 أحرف")

    st.divider()
    st.markdown("### 📱 إرسال كلمة المرور")
    nc           = st.session_state.notif_config
    provider_now = nc.get("provider", "رابط واتساب")

    # Pre-build message template (always shown so user can edit)
    default_msg = (
        f"مرحباً،\nتم إعادة تعيين كلمة مرور حسابك في الدومين.\n"
        f"اسم المستخدم: {reset_username or '...'}\n"
        f"كلمة المرور: {new_pwd or '...'}\n"
        f"يرجى تغييرها فور الدخول."
    )
    msg_template = st.text_area("نص الرسالة", value=default_msg, height=120, key="rp_msg")

    # Determine what's available
    is_wa_link    = provider_now == "رابط واتساب"
    is_taqnyat    = provider_now == "Taqnyat (تقنيات)" and bool(nc.get("taqnyat_token","").strip())
    is_baha       = provider_now == "Baha SMS (أمانة الباحة)" and bool(nc.get("baha_api_key","").strip())
    is_custom_api = provider_now == "API داخلي" and bool(nc.get("custom_api_url","").strip())

    if is_wa_link:
        st.success("✅ رابط واتساب — بدون API")
    elif is_baha:
        st.success("✅ Baha SMS — جاهز للإرسال التلقائي عبر أمانة الباحة")
    elif is_taqnyat:
        st.success("✅ Taqnyat SMS جاهز للإرسال التلقائي")
    elif is_custom_api:
        st.success(f"✅ API داخلي جاهز: {nc.get('custom_api_url','')[:50]}…")
    elif provider_now == "Taqnyat (تقنيات)":
        st.warning("⚠️ أدخل Bearer Token لـ Taqnyat في الإعدادات")
    elif provider_now == "API داخلي":
        st.warning("⚠️ أدخل رابط الـ API الداخلي في الإعدادات")
    else:
        st.caption("⚠️ اختر طريقة الإرسال من الـ Sidebar (يسار الصفحة)")

    st.divider()
    if reset_username and new_pwd:
        if st.button("🔄 إعادة تعيين كلمة المرور", type="primary", key="rp_btn", width='stretch'):
            with st.spinner("جاري التحديث..."):
                if st.session_state.ad_connected:
                    ok_rp, err_rp = reset_ad_password(reset_username.strip(), new_pwd)
                else:
                    ok_rp, err_rp = True, None
            if ok_rp:
                log_audit("إعادة تعيين كلمة المرور", username=reset_username.strip(),
                          details=f"جوال: {reset_mobile or '—'} | قناة: {provider_now}",
                          status="success" if st.session_state.ad_connected else "simulation")
                st.success(f"✅ تم إعادة تعيين كلمة مرور **{reset_username}** بنجاح!")
                st.code(new_pwd)

                mob = reset_mobile.strip()
                if mob:
                    st.divider()
                    st.markdown("### 📤 إرسال الإشعار")
                    _rp_wa_col, _rp_sms_col = st.columns(2)
                    with _rp_wa_col:
                        # واتساب دائماً متاح
                        wa_url = make_wa_link(mob, msg_template)
                        st.markdown(
                            f'<a href="{wa_url}" target="_blank" style="'
                            f'display:inline-block;background:#25D366;color:white;'
                            f'padding:11px 18px;border-radius:8px;text-decoration:none;'
                            f'font-size:15px;font-weight:bold;width:100%;text-align:center;">'
                            f'📲 واتساب ({mob})</a>',
                            unsafe_allow_html=True
                        )
                        st.caption("يفتح واتساب مع الرسالة جاهزة من هاتفك")
                    with _rp_sms_col:
                        if is_baha:
                            if st.button("📩 إرسال SMS (Baha)", key="rp_baha_btn", type="primary",
                                         use_container_width=True):
                                bh_ok, bh_res = send_baha_sms(mob, msg_template)
                                if bh_ok:
                                    st.success(f"✅ {bh_res}")
                                    log_audit("إرسال SMS", username=reset_username.strip(),
                                              details=f"Baha SMS | {mob}", status="success")
                                else:
                                    st.error(f"❌ {bh_res}")
                        elif is_taqnyat:
                            if st.button("📩 إرسال SMS عبر Taqnyat", key="rp_tq_btn", type="primary",
                                         use_container_width=True):
                                tq_ok, tq_res = send_taqnyat_sms(mob, msg_template)
                                if tq_ok:
                                    st.success(f"✅ {tq_res}")
                                    log_audit("إرسال SMS", username=reset_username.strip(),
                                              details=f"Taqnyat | {mob}", status="success")
                                else:
                                    st.error(f"❌ {tq_res}")
                        elif is_custom_api:
                            if st.button("📩 إرسال SMS (API داخلي)", key="rp_ca_btn", type="primary",
                                         use_container_width=True):
                                ca_ok, ca_res = send_custom_api_sms(mob, msg_template)
                                if ca_ok:
                                    st.success(f"✅ {ca_res}")
                                    log_audit("إرسال SMS", username=reset_username.strip(),
                                              details=f"API داخلي | {mob}", status="success")
                                else:
                                    st.error(f"❌ {ca_res}")
                        elif api_ready:
                            notif_rows = []
                            if send_sms_opt:
                                s_ok, s_msg = send_notification(mob, msg_template, "sms")
                                notif_rows.append(("SMS", "✅" if s_ok else "❌", s_msg))
                            if send_wa_opt:
                                w_ok, w_msg = send_notification(mob, msg_template, "whatsapp")
                                notif_rows.append(("WhatsApp", "✅" if w_ok else "❌", w_msg))
                            for ch, ico, detail in notif_rows:
                                st.markdown(f"- {ico} **{ch}**: {detail}")
                        else:
                            st.info("🔧 اختر Taqnyat أو API داخلي من الإعدادات لإرسال SMS تلقائي")
                else:
                    st.info("أدخل رقم الجوال في الأعلى لظهور أزرار الإرسال")
            else:
                log_audit("إعادة تعيين كلمة المرور", username=reset_username.strip(),
                          status="error", message=str(err_rp))
                st.error(f"❌ فشل التحديث: {err_rp}")
    else:
        if not reset_username: st.info("أدخل اسم المستخدم أولاً")
        elif not new_pwd:      st.info("حدد كلمة المرور الجديدة")

# ══════════════════════════════════════════════
# TAB 6 — Audit Log
# ══════════════════════════════════════════════
# ══════════════════════════════════════════════
# TAB 6 — Expired accounts report
# ══════════════════════════════════════════════
with tab_expired:
    st.header("⏰ تقرير الحسابات المنتهية / القريبة من الانتهاء")
    st.info("يبحث في AD عن الحسابات التي انتهت صلاحيتها أو ستنتهي قريباً — مع إمكانية تفعيل/تعطيل وتمديد الصلاحية.")

    exp_c1, exp_c2, exp_c3 = st.columns(3)
    with exp_c1:
        exp_scope = ou_picker_widget("📁 تحديد OU للبحث (اختياري)", "exp_ou")
    with exp_c2:
        exp_mode = st.radio("نطاق التقرير", ["منتهية فقط", "ستنتهي خلال"], horizontal=True, key="exp_mode")
    with exp_c3:
        exp_days = st.number_input("عدد الأيام القادمة", min_value=1, max_value=365,
                                    value=30, key="exp_days",
                                    disabled=(exp_mode == "منتهية فقط"))

    if st.button("🔍 تشغيل التقرير", type="primary", key="exp_run", use_container_width=True):
        with st.spinner("جاري البحث في AD..."):
            if st.session_state.ad_connected:
                _days = 0 if exp_mode == "منتهية فقط" else int(exp_days)
                exp_list, exp_err = get_expired_accounts(scope=exp_scope.strip(), include_expiring_soon=_days)
            else:
                from datetime import date as _d, timedelta as _td
                exp_err = None
                exp_list = [
                    {"username":"user01","displayName":"أحمد محمد Ali Ahmed","department":"IT",
                     "company":"MyCompany","mail":"a@c.sa","mobile":"0501111111",
                     "expires":(_d.today() - _td(days=5)).strftime("%Y-%m-%d"),"expired":True,"enabled":True},
                    {"username":"user02","displayName":"سارة الغامدي Sara Alghamdi","department":"HR",
                     "company":"MyCompany","mail":"s@c.sa","mobile":"0502222222",
                     "expires":(_d.today() + _td(days=10)).strftime("%Y-%m-%d"),"expired":False,"enabled":True},
                    {"username":"user03","displayName":"خالد العمري Khalid Alamri","department":"Finance",
                     "company":"MyCompany","mail":"k@c.sa","mobile":"0503333333",
                     "expires":(_d.today() - _td(days=2)).strftime("%Y-%m-%d"),"expired":True,"enabled":False},
                ]
        st.session_state["exp_results"] = exp_list
        st.session_state["exp_err"]     = exp_err

    exp_list = st.session_state.get("exp_results")
    exp_err  = st.session_state.get("exp_err")

    if exp_err:
        st.error(f"❌ {exp_err}")
    elif exp_list is not None:
        if not exp_list:
            st.success("✅ لا توجد حسابات منتهية أو قريبة من الانتهاء وفق المعايير المحددة.")
        else:
            expired_count  = sum(1 for u in exp_list if u["expired"])
            expiring_count = len(exp_list) - expired_count
            enabled_count  = sum(1 for u in exp_list if u["enabled"])

            mc1, mc2, mc3, mc4 = st.columns(4)
            mc1.metric("📊 إجمالي", len(exp_list))
            mc2.metric("🔴 منتهية",  expired_count,  delta=f"-{expired_count}", delta_color="inverse")
            mc3.metric("🟡 قريبة",   expiring_count)
            mc4.metric("🟢 مفعّلة",  enabled_count)

            # ── Export ────────────────────────────────────────────────
            df_exp = pd.DataFrame([{
                "اسم المستخدم": u["username"],
                "الاسم الكامل": u["displayName"],
                "تاريخ الانتهاء": u["expires"],
                "منتهية؟": "✔" if u["expired"] else "",
                "مفعّل؟": "✔" if u["enabled"] else "",
                "القسم": u["department"],
                "الشركة": u["company"],
                "الجوال": u["mobile"],
                "البريد": u["mail"],
            } for u in exp_list])
            st.download_button(
                "⬇️ تحميل التقرير CSV",
                data=df_exp.to_csv(index=False, encoding="utf-8-sig").encode("utf-8-sig"),
                file_name=f"expired_accounts_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
                mime="text/csv", key="exp_dl"
            )

            # ── Bulk notifications ────────────────────────────────────
            st.divider()
            st.markdown("### 📤 إرسال تنبيهات للمستخدمين")

            _nc      = st.session_state.get("notif_config", {})
            _prov    = _nc.get("provider", "رابط واتساب")
            _is_auto = _prov in ("Baha SMS (أمانة الباحة)", "Taqnyat (تقنيات)", "API داخلي")

            st.caption(f"📡 قناة الإرسال الحالية: **{_prov}** — يمكن تغييرها من الإعدادات (Sidebar)")

            _default_tpl = (
                "عزيزي {name}،\n"
                "نود إعلامكم بأن حسابكم ({username}) "
                "سينتهي / انتهت صلاحيته بتاريخ {expires}.\n"
                "يرجى التواصل مع فريق تقنية المعلومات لتجديد الحساب.\n"
                "شكراً."
            )
            _notif_tpl = st.text_area(
                "نص الرسالة — متغيرات: {name} {username} {expires} {department}",
                value=st.session_state.get("exp_notif_tpl", _default_tpl),
                height=130, key="exp_tpl_area"
            )
            st.session_state["exp_notif_tpl"] = _notif_tpl

            _with_mobile = [u for u in exp_list if u.get("mobile", "").strip()]
            _no_mobile   = [u for u in exp_list if not u.get("mobile", "").strip()]

            _bk1, _bk2 = st.columns(2)
            with _bk1:
                st.info(f"📱 {len(_with_mobile)} مستخدم لديه رقم جوال  |  ⚠️ {len(_no_mobile)} بدون جوال")
            with _bk2:
                if _is_auto:
                    if st.button(f"📨 إرسال {_prov} للجميع ({len(_with_mobile)})",
                                 type="primary", key="exp_send_all", use_container_width=True,
                                 disabled=len(_with_mobile) == 0):
                        _sent, _failed = 0, 0
                        _fail_names = []
                        with st.spinner("جاري الإرسال..."):
                            for _u in _with_mobile:
                                _msg = (_notif_tpl
                                        .replace("{name}",       _u["displayName"])
                                        .replace("{username}",   _u["username"])
                                        .replace("{expires}",    _u["expires"])
                                        .replace("{department}", _u["department"]))
                                if st.session_state.ad_connected:
                                    _ok, _info = send_notification(_u["mobile"], _msg, _prov)
                                else:
                                    _ok, _info = True, "simulation"
                                if _ok:
                                    _sent += 1
                                    log_audit("إرسال تنبيه انتهاء", username=_u["username"],
                                              display_name=_u["displayName"],
                                              details=f"جوال: {_u['mobile']} | قناة: {_prov}",
                                              status="success" if st.session_state.ad_connected else "simulation")
                                else:
                                    _failed += 1
                                    _fail_names.append(f"{_u['username']} ({_info})")
                        if _sent:
                            st.success(f"✅ أُرسل بنجاح: {_sent} رسالة")
                        if _failed:
                            st.error(f"❌ فشل: {_failed} — " + " | ".join(_fail_names))
                else:
                    st.warning("واتساب: استخدم زر الإرسال داخل كل مستخدم بالأسفل")

            if _no_mobile:
                with st.expander(f"⚠️ {len(_no_mobile)} مستخدم بدون رقم جوال"):
                    for _u in _no_mobile:
                        st.markdown(f"- `{_u['username']}` — {_u['displayName']}")

            st.divider()
            st.markdown(f"### النتائج ({len(exp_list)} حساب)")

            for u in exp_list:
                _u   = u["username"]
                _tag = "🔴 منتهية" if u["expired"] else "🟡 قريبة من الانتهاء"
                _ena = "🟢 مفعّل"  if u["enabled"] else "🔴 معطّل"
                with st.expander(f"{_tag}  |  {_ena}  —  **{u['displayName']}**  (`{_u}`)  —  تنتهي: {u['expires']}"):
                    ei1, ei2 = st.columns(2)
                    with ei1:
                        st.markdown(f"**اسم المستخدم:** `{_u}`")
                        st.markdown(f"**القسم:** {u['department'] or '—'}")
                        st.markdown(f"**الشركة:** {u['company'] or '—'}")
                    with ei2:
                        st.markdown(f"**الجوال:** {u['mobile'] or '—'}")
                        st.markdown(f"**البريد:** {u['mail'] or '—'}")
                        st.markdown(f"**تاريخ الانتهاء:** `{u['expires']}`")

                    st.divider()
                    _ac1, _ac2, _ac3 = st.columns(3)

                    with _ac1:
                        if u["enabled"]:
                            if st.button("🔴 تعطيل", key=f"exp_dis_{_u}", use_container_width=True):
                                _ok, _msg = (set_ad_account_state(_u, "disable")
                                             if st.session_state.ad_connected else (True, None))
                                if _ok:
                                    st.success(f"✅ تم تعطيل {_u}")
                                    log_audit("تعطيل حساب", username=_u,
                                              display_name=u["displayName"], status="success"
                                              if st.session_state.ad_connected else "simulation")
                                else:
                                    st.error(f"❌ {_msg}")
                        else:
                            if st.button("🟢 تفعيل", key=f"exp_ena_{_u}", use_container_width=True,
                                         type="primary"):
                                _ok, _msg = (set_ad_account_state(_u, "enable")
                                             if st.session_state.ad_connected else (True, None))
                                if _ok:
                                    st.success(f"✅ تم تفعيل {_u}")
                                    log_audit("تفعيل حساب", username=_u,
                                              display_name=u["displayName"], status="success"
                                              if st.session_state.ad_connected else "simulation")
                                else:
                                    st.error(f"❌ {_msg}")

                    with _ac2:
                        from datetime import date as _today_cls
                        _new_exp = st.date_input("تمديد حتى", key=f"exp_nd_{_u}",
                                                  value=_today_cls.today().replace(
                                                      year=_today_cls.today().year + 1))
                        if st.button("📅 تمديد الصلاحية", key=f"exp_ext_{_u}", use_container_width=True):
                            _ok, _msg = (set_account_expires(_u, _new_exp)
                                         if st.session_state.ad_connected else (True, None))
                            if _ok:
                                st.success(f"✅ تم تمديد صلاحية {_u} حتى {_new_exp}")
                                log_audit("تمديد صلاحية حساب", username=_u,
                                          display_name=u["displayName"],
                                          details=f"حتى: {_new_exp}", status="success"
                                          if st.session_state.ad_connected else "simulation")
                            else:
                                st.error(f"❌ {_msg}")

                    with _ac3:
                        if st.button("♾️ إزالة تاريخ الانتهاء", key=f"exp_never_{_u}",
                                     use_container_width=True):
                            _ok, _msg = (set_account_expires(_u, None)
                                         if st.session_state.ad_connected else (True, None))
                            if _ok:
                                st.success(f"✅ الحساب {_u} أصبح لا ينتهي")
                                log_audit("إزالة انتهاء حساب", username=_u,
                                          display_name=u["displayName"], status="success"
                                          if st.session_state.ad_connected else "simulation")
                            else:
                                st.error(f"❌ {_msg}")

                    # ── Individual notification ──────────────────────
                    if u.get("mobile", "").strip():
                        st.divider()
                        _ind_nc   = st.session_state.get("notif_config", {})
                        _ind_prov = _ind_nc.get("provider", "رابط واتساب")
                        _ind_tpl  = st.session_state.get("exp_notif_tpl", "")
                        _ind_msg  = (_ind_tpl or
                                     f"عزيزي {u['displayName']}، حسابك ({_u}) انتهت / ستنتهي صلاحيته بتاريخ {u['expires']}. يرجى التواصل مع IT.")
                        _ind_msg  = (_ind_msg
                                     .replace("{name}",       u["displayName"])
                                     .replace("{username}",   _u)
                                     .replace("{expires}",    u["expires"])
                                     .replace("{department}", u["department"]))
                        _sn1, _sn2 = st.columns(2)
                        with _sn1:
                            _wa_url = make_wa_link(u["mobile"], _ind_msg)
                            st.markdown(
                                f'<a href="{_wa_url}" target="_blank" style="'
                                f'display:inline-block;background:#25D366;color:white;'
                                f'padding:9px 14px;border-radius:7px;text-decoration:none;'
                                f'font-size:14px;font-weight:bold;width:100%;text-align:center;">'
                                f'📲 واتساب ({u["mobile"]})</a>',
                                unsafe_allow_html=True
                            )
                        with _sn2:
                            if _ind_prov in ("Taqnyat (تقنيات)", "API داخلي"):
                                if st.button(f"📨 {_ind_prov}", key=f"exp_sms_{_u}",
                                             use_container_width=True):
                                    _sok, _sinfo = (send_notification(u["mobile"], _ind_msg, _ind_prov)
                                                    if st.session_state.ad_connected else (True, "simulation"))
                                    if _sok:
                                        st.success(f"✅ أُرسلت | {_sinfo}")
                                        log_audit("إرسال تنبيه انتهاء", username=_u,
                                                  display_name=u["displayName"],
                                                  details=f"جوال: {u['mobile']} | قناة: {_ind_prov}",
                                                  status="success" if st.session_state.ad_connected else "simulation")
                                    else:
                                        st.error(f"❌ {_sinfo}")
                            else:
                                st.caption("SMS: فعّل Taqnyat أو API داخلي في الإعدادات")
                    else:
                        st.warning("⚠️ لا يوجد رقم جوال — لا يمكن إرسال تنبيه")

# ══════════════════════════════════════════════
# TAB 7 — Audit log
# ══════════════════════════════════════════════
with tab_audit:
    st.header("📋 سجل العمليات (Audit Log)")

    # ── Stats cards ──
    stats = get_audit_stats()
    m1, m2, m3, m4 = st.columns(4)
    m1.metric("📊 إجمالي العمليات", stats["total"])
    m2.metric("✅ ناجحة",           stats["success"])
    m3.metric("❌ أخطاء",           stats["errors"])
    m4.metric("📅 اليوم",           stats["today"])

    if stats["by_op"]:
        with st.expander("📈 توزيع العمليات"):
            df_op = pd.DataFrame(stats["by_op"], columns=["العملية","العدد"])
            st.dataframe(df_op, width='stretch', hide_index=True)

    st.divider()

    # ── Filters ──
    st.markdown("### 🔎 تصفية السجلات")
    f1, f2, f3 = st.columns(3)
    with f1:
        op_filter = st.selectbox("العملية", [
            "الكل","إنشاء مستخدم","تحديث مستخدم","إعادة تعيين كلمة المرور",
            "تفعيل حساب","تعطيل حساب","فك قفل حساب","إرسال SMS",
            "تحقق جماعي","بحث","اختبار اتصال"
        ], key="al_op")
    with f2:
        status_filter = st.selectbox("الحالة", ["الكل","success","error","simulation"], key="al_status")
    with f3:
        uname_filter = st.text_input("اسم المستخدم (جزئي)", key="al_uname")

    fd1, fd2 = st.columns(2)
    with fd1:
        date_from = st.date_input("من تاريخ", value=None, key="al_dfrom")
    with fd2:
        date_to   = st.date_input("إلى تاريخ", value=None, key="al_dto")

    limit_rows = st.slider("عدد السجلات المعروضة", 50, 1000, 200, step=50, key="al_limit")

    if st.button("🔄 تحديث السجل", type="primary", key="al_refresh"):
        st.rerun()

    df_log = get_audit_logs(
        operation_filter=op_filter,
        status_filter=status_filter,
        username_filter=uname_filter,
        date_from=str(date_from) if date_from else "",
        date_to=str(date_to)     if date_to   else "",
        limit=limit_rows,
    )

    if df_log.empty:
        st.info("لا توجد سجلات تطابق المعايير المحددة.")
    else:
        st.markdown(f"**{len(df_log)} سجل مطابق**")

        # Rename columns for display
        display_map = {
            "id": "#", "timestamp": "الوقت", "operation": "العملية",
            "username": "اسم المستخدم", "display_name": "الاسم الكامل",
            "details": "التفاصيل", "status": "الحالة",
            "message": "رسالة الخطأ", "operator": "المشغّل", "ad_mode": "وضع AD"
        }
        df_display = df_log.rename(columns=display_map)

        # Color status
        def style_status(val):
            colors = {"success": "background-color:#d4edda;color:#155724",
                      "error":   "background-color:#f8d7da;color:#721c24",
                      "simulation":"background-color:#fff3cd;color:#856404"}
            return colors.get(val, "")

        if "الحالة" in df_display.columns:
            styler = df_display.style
            style_fn = getattr(styler, "map", None) or getattr(styler, "applymap", None)
            if style_fn:
                styler = style_fn(style_status, subset=["الحالة"])
            st.dataframe(
                styler,
                width='stretch',
                hide_index=True,
            )
        else:
            st.dataframe(df_display, width='stretch', hide_index=True)

        # Download
        csv_audit = df_log.to_csv(index=False, encoding="utf-8-sig")
        st.download_button(
            "⬇️ تحميل السجل كـ CSV",
            data=csv_audit.encode("utf-8-sig"),
            file_name=f"audit_log_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
            mime="text/csv",
            key="audit_dl"
        )

    st.divider()

    # ── Clear log ──
    st.markdown("### 🗑️ حذف السجلات")
    clear_c1, clear_c2 = st.columns([2,2])
    with clear_c1:
        clear_days = st.selectbox("احذف السجلات الأقدم من:", [
            "30 يوماً","60 يوماً","90 يوماً","180 يوماً","365 يوماً","جميع السجلات"
        ], key="al_clear_days")
    with clear_c2:
        st.write("")
        st.write("")
        if st.button("🗑️ حذف", type="secondary", key="al_clear_btn"):
            days_map = {"30 يوماً":30,"60 يوماً":60,"90 يوماً":90,
                        "180 يوماً":180,"365 يوماً":365,"جميع السجلات":0}
            days = days_map.get(clear_days, 30)
            clear_audit_logs(days)
            log_audit("حذف سجلات", details=f"تم حذف السجلات: {clear_days}", status="success")
            st.success(f"✅ تم حذف السجلات ({clear_days})")
            st.rerun()
