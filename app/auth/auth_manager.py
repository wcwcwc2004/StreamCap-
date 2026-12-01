import hashlib
import hmac
import os
import secrets
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Optional

from ..utils.logger import logger


class AuthManager:
    # Browser credentials survive reconnects and service restarts for 30 days.
    SESSION_TTL = 30 * 24 * 60 * 60

    def __init__(self, app):
        self.app = app
        self.config_manager = app.config_manager
        self.is_authenticated = False
        self.session_token = None
        self.active_sessions = {}
        self.session_path = Path(self.config_manager.config_path) / "web_sessions.sqlite3"

    @contextmanager
    def _database(self):
        self.session_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            fd = os.open(self.session_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            pass
        else:
            os.close(fd)
        db = sqlite3.connect(self.session_path, timeout=5)
        try:
            with db:
                db.execute("""
                    CREATE TABLE IF NOT EXISTS sessions (
                        token_hash TEXT PRIMARY KEY,
                        username TEXT NOT NULL,
                        credential_hash TEXT NOT NULL,
                        expires REAL NOT NULL
                    )
                """)
                yield db
        finally:
            db.close()

    async def initialize(self):
        web_auth = self.config_manager.load_web_auth_config()
        if not web_auth.get("users"):
            salt = secrets.token_hex(8)
            web_auth["users"] = [{
                "username": "admin",
                "password_hash": self._hash_password("admin", salt),
                "salt": salt,
                "is_admin": True,
            }]
            await self.config_manager.save_web_auth_config(web_auth)
            logger.info("Default account created: admin/admin")

    @staticmethod
    def _hash_password(password: str, salt: str) -> str:
        return hashlib.sha256((password + salt).encode()).hexdigest()

    @staticmethod
    def _generate_session_token() -> str:
        return secrets.token_hex(32)

    @staticmethod
    def _token_hash(token):
        return hashlib.sha256(token.encode()).hexdigest()

    @staticmethod
    def _credential_hash(user):
        return hashlib.sha256((user["salt"] + ":" + user["password_hash"]).encode()).hexdigest()

    async def authenticate(self, username: str, password: str) -> tuple[bool, Optional[str]]:
        users = self.config_manager.load_web_auth_config().get("users", [])
        for user in users:
            if user["username"] != username:
                continue
            hashed_password = self._hash_password(password, user["salt"])
            if hmac.compare_digest(hashed_password, user["password_hash"]):
                token = self._generate_session_token()
                with self._database() as db:
                    db.execute("DELETE FROM sessions WHERE expires <= ?", (time.time(),))
                    db.execute(
                        "INSERT INTO sessions VALUES (?, ?, ?, ?)",
                        (self._token_hash(token), username, self._credential_hash(user),
                         time.time() + self.SESSION_TTL),
                    )
                self.active_sessions[token] = {
                    "username": username,
                    "is_admin": user.get("is_admin", False),
                }
                return True, token
        return False, None

    def validate_session(self, session_token: str) -> bool:
        if not isinstance(session_token, str) or len(session_token) != 64:
            return False
        token_hash = self._token_hash(session_token)
        with self._database() as db:
            row = db.execute(
                "SELECT username, credential_hash, expires FROM sessions WHERE token_hash = ?",
                (token_hash,),
            ).fetchone()
            users = self.config_manager.load_web_auth_config().get("users", [])
            user = next((user for user in users if row and user["username"] == row[0]), None)
            if (row is None or row[2] <= time.time() or user is None
                    or not hmac.compare_digest(row[1], self._credential_hash(user))):
                db.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
                self.active_sessions.pop(session_token, None)
                return False
        self.active_sessions[session_token] = {
            "username": user["username"],
            "is_admin": user.get("is_admin", False),
        }
        return True

    def logout(self, session_token: str) -> bool:
        if not isinstance(session_token, str):
            return False
        with self._database() as db:
            removed = db.execute(
                "DELETE FROM sessions WHERE token_hash = ?", (self._token_hash(session_token),)
            ).rowcount
        self.active_sessions.pop(session_token, None)
        return bool(removed)

    async def change_password(self, username: str, old_password: str, new_password: str) -> bool:
        web_auth = self.config_manager.load_web_auth_config()
        for user in web_auth.get("users", []):
            if user["username"] != username:
                continue
            old_hash = self._hash_password(old_password, user["salt"])
            if not hmac.compare_digest(old_hash, user["password_hash"]):
                return False
            salt = secrets.token_hex(8)
            user["salt"] = salt
            user["password_hash"] = self._hash_password(new_password, salt)
            await self.config_manager.save_web_auth_config(web_auth)
            with self._database() as db:
                db.execute("DELETE FROM sessions WHERE username = ?", (username,))
            self.active_sessions.clear()
            return True
        return False
