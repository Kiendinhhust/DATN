"""
JWT creation/verification + password hashing utilities.
"""
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from jose import JWTError, jwt
from passlib.context import CryptContext

from app.core.config import settings

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


# ── Password helpers ───────────────────────────────────────────────────────────
def hash_password(plain: str) -> str:
    return pwd_context.hash(plain)


def verify_password(plain: str, hashed: str) -> bool:
    return pwd_context.verify(plain, hashed)


# ── Token creation ─────────────────────────────────────────────────────────────
def create_access_token(
    subject: Any,
    role: str = "admin",
    expires_delta: Optional[timedelta] = None,
) -> str:
    """Create a JWT for admin dashboard login."""
    expire = datetime.now(timezone.utc) + (
        expires_delta or timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    )
    payload = {"sub": str(subject), "role": role, "exp": expire}
    return jwt.encode(payload, settings.SECRET_KEY, algorithm=settings.ALGORITHM)


def create_agent_token(agent_id: str) -> str:
    """Create a long-lived JWT for an enrolled agent (1 year)."""
    expire = datetime.now(timezone.utc) + timedelta(
        days=settings.AGENT_TOKEN_EXPIRE_DAYS
    )
    payload = {"sub": agent_id, "role": "agent", "exp": expire}
    return jwt.encode(payload, settings.SECRET_KEY, algorithm=settings.ALGORITHM)


# ── Token verification ─────────────────────────────────────────────────────────
def decode_token(token: str) -> dict:
    """
    Decode and verify a JWT.
    Raises JWTError on invalid / expired tokens.
    """
    return jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])


def verify_agent_token(token: str) -> Optional[str]:
    """Return agent_id string if token is valid agent JWT, else None."""
    try:
        payload = decode_token(token)
        if payload.get("role") != "agent":
            return None
        return payload.get("sub")
    except JWTError:
        return None
