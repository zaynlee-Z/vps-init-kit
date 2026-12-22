"""Local credentials, mandatory second factors, sessions and broker step-up grants."""

import base64
from contextlib import contextmanager
import hashlib
import hmac
import json
from pathlib import Path
import re
import secrets
import sqlite3
import struct
from threading import RLock
import time
from urllib.parse import quote, urlencode

from shield_store import address, canonical, private_file, private_wal_files

PASSWORD_ROUNDS = 600_000
IDLE_SECONDS = 1800
SESSION_SECONDS = 43200
STEP_SECONDS = 300
MAX_CHALLENGES = 64
TOKEN_RE = re.compile(r"[A-Za-z0-9_-]{43}")
SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (name TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS recovery (digest TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS failures (
    purpose TEXT NOT NULL, ip TEXT NOT NULL, count INTEGER NOT NULL,
    locked_until INTEGER NOT NULL, updated INTEGER NOT NULL, PRIMARY KEY(purpose,ip)
);
CREATE TABLE IF NOT EXISTS challenges (
    id TEXT PRIMARY KEY, ip TEXT NOT NULL, channel TEXT NOT NULL, expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY, ip TEXT NOT NULL, channel TEXT NOT NULL, csrf TEXT NOT NULL,
    created INTEGER NOT NULL, used INTEGER NOT NULL, step_nonce TEXT, step_expires INTEGER
);
"""


class AuthError(ValueError):
    pass


class Locked(AuthError):
    pass


def hash_password(password, salt):
    if not isinstance(password, str) or not 8 <= len(password) <= 1024 or len(password.encode()) > 1024:
        raise ValueError("password must contain at least 8 characters and at most 1024 bytes")
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PASSWORD_ROUNDS).hex()


def totp(secret, now, *, step=30):
    counter = int(now) // step
    digest = hmac.digest(secret, struct.pack(">Q", counter), "sha1")
    offset = digest[-1] & 15
    value = struct.unpack_from(">I", digest, offset)[0] & 0x7fffffff
    return f"{value % 1_000_000:06d}"


def totp_counter(secret, code, now, last=-1):
    if not isinstance(code, str) or not re.fullmatch(r"[0-9]{6}", code):
        return None
    center = int(now) // 30
    matches = [
        ctr for ctr in (center - 1, center, center + 1)
        if ctr >= 0 and hmac.compare_digest(totp(secret, ctr * 30), code) and ctr > last
    ]
    return max(matches, default=None)


def new_seed():
    return secrets.token_bytes(20)


def otpauth_uri(seed, account="admin"):
    if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,16}", account):
        raise ValueError("invalid authenticator account name")
    issuer = "VPSKit Shield"
    query = urlencode({"secret": base64.b32encode(seed).decode().rstrip("="), "issuer": issuer}, quote_via=quote)
    return "otpauth://totp/" + quote(f"{issuer}:{account}", safe=":") + "?" + query


def random_token():
    return secrets.token_urlsafe(32)


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


class Auth:
    def __init__(self, path, *, clock=time.time):
        path = Path(path)
        private_file(path)
        private_wal_files(path)
        self.db = sqlite3.connect(path, check_same_thread=False, timeout=5)
        self.db.row_factory = sqlite3.Row
        try:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.executescript(SCHEMA)
            private_wal_files(path)
        except Exception:
            self.db.close()
            raise
        self.clock = clock
        self.lock = RLock()

    def close(self):
        with self.lock:
            self.db.close()

    @contextmanager
    def transaction(self):
        with self.lock, self.db:
            self.db.execute("BEGIN IMMEDIATE")
            yield

    def _get(self, name, default=None):
        row = self.db.execute("SELECT value FROM settings WHERE name=?", (name,)).fetchone()
        return row[0] if row else default

    def _set(self, name, value):
        self.db.execute("REPLACE INTO settings VALUES (?,?)", (name, value))

    def _revoke(self):
        self.db.execute("DELETE FROM sessions")
        self.db.execute("DELETE FROM challenges")

    def _install_seed(self, seed, initial_counter):
        if not isinstance(seed, bytes) or len(seed) != 20:
            raise ValueError("TOTP seed must contain 20 bytes")
        self._set("seed", seed.hex())
        self._set("last_totp", str(initial_counter))
        self._set("step_key", secrets.token_hex(32))
        self.db.execute("DELETE FROM recovery")
        codes = [secrets.token_hex(12) for _ in range(8)]
        self.db.executemany(
            "INSERT INTO recovery VALUES (?)", [(self._recovery_digest(code),) for code in codes]
        )
        self._revoke()
        return codes

    def enroll(self, password, seed, *, initial_counter=-1):
        salt = secrets.token_bytes(16)
        value = hash_password(password, salt)
        with self.transaction():
            if self._get("password"):
                raise ValueError("Shield is already enrolled")
            self._set("salt", salt.hex())
            self._set("password", value)
            return self._install_seed(seed, initial_counter)

    def ssh_reset_password(self, password):
        salt = secrets.token_bytes(16)
        value = hash_password(password, salt)
        with self.transaction():
            if not self._get("seed"):
                raise ValueError("Shield is unconfigured")
            self._set("salt", salt.hex())
            self._set("password", value)
            self._revoke()
            self.db.execute("DELETE FROM failures")

    def ssh_reset_2fa(self, seed, *, initial_counter=-1):
        with self.transaction():
            if not self._get("password"):
                raise ValueError("Shield is unconfigured")
            self.db.execute("DELETE FROM failures")
            return self._install_seed(seed, initial_counter)

    def ssh_reset_credentials(self, password, seed, *, initial_counter=-1):
        salt = secrets.token_bytes(16)
        value = hash_password(password, salt)
        with self.transaction():
            if not self._get("password") or not self._get("seed"):
                raise ValueError("Shield is unconfigured")
            self._set("salt", salt.hex())
            self._set("password", value)
            self.db.execute("DELETE FROM failures")
            return self._install_seed(seed, initial_counter)

    def ssh_revoke_sessions(self):
        with self.transaction():
            self._revoke()

    def ssh_unlock(self, ip=None):
        with self.transaction():
            if ip is None:
                self.db.execute("DELETE FROM failures")
            else:
                self.db.execute("DELETE FROM failures WHERE ip=?", (str(address(ip)),))

    def ssh_status(self):
        now = int(self.clock())
        with self.lock:
            return {
                "enrolled": bool(self._get("seed") and self._get("password")),
                "recovery_remaining": self.db.execute("SELECT count(*) FROM recovery").fetchone()[0],
                "active_sessions": self.db.execute(
                    "SELECT count(*) FROM sessions WHERE created>? AND used>?",
                    (now - SESSION_SECONDS, now - IDLE_SECONDS),
                ).fetchone()[0],
            }

    def _recovery_digest(self, code):
        return hmac.new(bytes.fromhex(self._get("step_key")), b"recovery\0" + code.encode(), hashlib.sha256).hexdigest()

    def _totp(self, code, now):
        seed = self._get("seed")
        if not seed:
            return False
        counter = totp_counter(bytes.fromhex(seed), code, now, int(self._get("last_totp", "-1")))
        if counter is None:
            return False
        self._set("last_totp", str(counter))
        return True

    def _prune(self, now):
        self.db.execute("DELETE FROM challenges WHERE expires<=?", (now,))
        self.db.execute("DELETE FROM sessions WHERE created<=? OR used<=?", (now - SESSION_SECONDS, now - IDLE_SECONDS))
        self.db.execute("DELETE FROM failures WHERE updated<? AND locked_until<=?", (now - SESSION_SECONDS, now))

    def _throttle(self, purpose, ip, now):
        rows = self.db.execute(
            "SELECT locked_until FROM failures WHERE purpose=? AND ip IN (?, '*')", (purpose, ip)
        )
        if any(row[0] > now for row in rows):
            raise Locked("temporarily locked")

    def _fail(self, purpose, ip, now):
        for peer, threshold in ((ip, 5), ("*", 25)):
            row = self.db.execute("SELECT count,updated FROM failures WHERE purpose=? AND ip=?", (purpose, peer)).fetchone()
            count = row[0] + 1 if row and row[1] > now - 900 else 1
            until = now + min(900, 30 * 2 ** min(5, count - threshold)) if count >= threshold else 0
            self.db.execute("REPLACE INTO failures VALUES (?,?,?,?,?)", (purpose, peer, count, until, now))

    def _clear_failures(self, purpose, ip):
        self.db.execute("DELETE FROM failures WHERE purpose=? AND ip=?", (purpose, ip))

    def login(self, password, ip, channel):
        now = int(self.clock())
        with self.transaction():
            self._prune(now)
            self._throttle("login", ip, now)
            salt = bytes.fromhex(self._get("salt", "00" * 16))
            stored = self._get("password", "00" * 32)
            try:
                valid = hmac.compare_digest(stored, hash_password(password, salt))
            except ValueError:
                valid = False
            if valid and self._get("seed"):
                self.db.execute("DELETE FROM challenges WHERE ip=? AND channel=?", (ip, channel))
                self.db.execute(
                    "DELETE FROM challenges WHERE id IN (SELECT id FROM challenges ORDER BY expires DESC LIMIT -1 OFFSET ?)",
                    (MAX_CHALLENGES - 1,),
                )
                challenge = random_token()
                self.db.execute("INSERT INTO challenges VALUES (?,?,?,?)", (digest(challenge), ip, channel, now + 300))
                return {"challenge": challenge, "requires_2fa": True, "expires": now + 300}
            self._fail("login", ip, now)
        raise AuthError("invalid credentials")

    def factor(self, challenge, code, ip, channel, *, recovery=False):
        now = int(self.clock())
        if not TOKEN_RE.fullmatch(challenge):
            raise AuthError("invalid challenge")
        with self.transaction():
            self._prune(now)
            self._throttle("login", ip, now)
            entry = self.db.execute(
                "SELECT id FROM challenges WHERE id=? AND ip=? AND channel=?",
                (digest(challenge), ip, channel),
            ).fetchone()
            if not entry:
                raise AuthError("invalid or expired challenge")
            if recovery:
                valid = bool(re.fullmatch(r"[0-9a-f]{24}", code) and self.db.execute(
                    "DELETE FROM recovery WHERE digest=?", (self._recovery_digest(code),)
                ).rowcount)
            else:
                valid = self._totp(code, now)
            if valid:
                if recovery:
                    self._revoke()
                else:
                    self.db.execute("DELETE FROM challenges WHERE id=?", (entry["id"],))
                self._clear_failures("login", ip)
                session, csrf = random_token(), random_token()
                identity = {"id": digest(session), "ip": ip, "channel": channel}
                self.db.execute(
                    "INSERT INTO sessions(id,ip,channel,csrf,created,used) VALUES (?,?,?,?,?,?)",
                    (identity["id"], ip, channel, digest(csrf), now, now),
                )
                result = {"session": session, "csrf": csrf, "expires": now + SESSION_SECONDS}
                if not recovery:
                    grant = self._issue_step(identity, now)
                    result.update(step_up=grant["token"], step_up_expires=grant["expires"],
                                  step_up_ttl_seconds=grant["ttl_seconds"])
                return result
            self._fail("login", ip, now)
        raise AuthError("invalid second factor")

    def _session(self, token, ip, channel, now, csrf=None, touch=False):
        if not isinstance(token, str) or not TOKEN_RE.fullmatch(token):
            raise AuthError("authentication required")
        row = self.db.execute(
            "SELECT * FROM sessions WHERE id=? AND ip=? AND channel=? AND created>? AND used>?",
            (digest(token), ip, channel, now - SESSION_SECONDS, now - IDLE_SECONDS),
        ).fetchone()
        if row is None:
            raise AuthError("invalid or expired session")
        if csrf is not None and (not TOKEN_RE.fullmatch(csrf) or not hmac.compare_digest(digest(csrf), row["csrf"])):
            raise AuthError("invalid CSRF token")
        if touch and row["used"] < now:
            self.db.execute("UPDATE sessions SET used=? WHERE id=?", (now, row["id"]))
        return row

    def session(self, token, ip, channel, *, csrf=None, touch=True):
        now = int(self.clock())
        with (self.transaction() if touch else self.lock):
            row = self._session(token, ip, channel, now, csrf=csrf, touch=touch)
            return {"authenticated": True, "expires": row["created"] + SESSION_SECONDS,
                    "step_up_expires": row["step_expires"] if (row["step_expires"] or 0) > now else None}

    def _grant(self, row, nonce, expires):
        payload = canonical([row["id"], row["ip"], row["channel"], nonce, expires]).encode()
        return hmac.new(bytes.fromhex(self._get("step_key")), b"step\0" + payload, hashlib.sha256).hexdigest()

    def _issue_step(self, row, now):
        nonce, expires = random_token(), now + STEP_SECONDS
        self.db.execute("UPDATE sessions SET step_nonce=?,step_expires=? WHERE id=?", (nonce, expires, row["id"]))
        return {"token": self._grant(row, nonce, expires), "expires": expires, "ttl_seconds": STEP_SECONDS}

    def step_up(self, token, ip, channel, csrf, code):
        now = int(self.clock())
        with self.transaction():
            row = self._session(token, ip, channel, now, csrf=csrf, touch=True)
            self._throttle("step", ip, now)
            if self._totp(code, now):
                self._clear_failures("step", ip)
                return self._issue_step(row, now)
            self._fail("step", ip, now)
        raise AuthError("invalid step-up code")

    def verify_fresh_totp(self, token, ip, channel, csrf, code):
        """Verify a new, advancing TOTP for a sensitive operation.

        This deliberately does not consult the session's five-minute step grant.
        ``_totp`` advances ``last_totp`` and therefore prevents replaying the
        code that unlocked the existing grant.
        """
        if not isinstance(code, str) or not re.fullmatch(r"[0-9]{6}", code):
            raise AuthError("fresh 2FA required")
        now = int(self.clock())
        with self.transaction():
            row = self._session(token, ip, channel, now, csrf=csrf, touch=True)
            self._throttle("step", ip, now)
            if self._totp(code, now):
                self._clear_failures("step", ip)
                return row["id"]
            self._fail("step", ip, now)
        raise AuthError("invalid step-up code")

    def require_step(self, token, ip, channel, csrf, grant):
        now = int(self.clock())
        with self.transaction():
            row = self._session(token, ip, channel, now, csrf=csrf, touch=True)
            expires = row["step_expires"]
            if not expires or expires <= now or not hmac.compare_digest(self._grant(row, row["step_nonce"], expires), grant):
                raise AuthError("step-up required")
            return row["id"]

    def lock_step(self, token, ip, channel, csrf, *, logout=False):
        now = int(self.clock())
        with self.transaction():
            row = self._session(token, ip, channel, now, csrf=csrf, touch=True)
            if logout:
                self.db.execute("DELETE FROM sessions WHERE id=?", (row["id"],))
            else:
                self.db.execute("UPDATE sessions SET step_nonce=NULL,step_expires=NULL WHERE id=?", (row["id"],))
