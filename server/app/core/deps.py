"""
FastAPI dependency functions for authentication.

Two security tiers:
  1. get_current_admin  — validates admin JWT (role='admin')
     Used by: Dashboard API routes
  2. get_current_agent_id — validates agent JWT (role='agent')
     Used by: Heartbeat, Scan submission, Remediation callback
"""
import uuid
from typing import Annotated

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import JWTError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.security import decode_token
from app.models.admin_user import AdminUser

_bearer = HTTPBearer(auto_error=True)


# ── Admin dependency ───────────────────────────────────────────────────────────
async def get_current_admin(
    creds: Annotated[HTTPAuthorizationCredentials, Depends(_bearer)],
    db: AsyncSession = Depends(get_db),
) -> AdminUser:
    """
    Validates admin JWT and returns the AdminUser ORM object.
    Raises 401 if token is invalid/expired.
    Raises 403 if role != 'admin' or account disabled.
    """
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = decode_token(creds.credentials)
    except JWTError:
        raise credentials_exception

    if payload.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Admin access required")

    user_id = payload.get("sub")
    if not user_id:
        raise credentials_exception

    result = await db.execute(
        select(AdminUser).where(AdminUser.user_id == uuid.UUID(user_id))
    )
    user = result.scalar_one_or_none()
    if not user or not user.is_active:
        raise HTTPException(status_code=403, detail="Account not found or disabled")

    return user


# ── Agent dependency ───────────────────────────────────────────────────────────
async def get_current_agent_id(
    creds: Annotated[HTTPAuthorizationCredentials, Depends(_bearer)],
) -> str:
    """
    Validates agent JWT and returns the agent_id string.
    Raises 401 if token is invalid/expired or role != 'agent'.
    """
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid agent token",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = decode_token(creds.credentials)
    except JWTError:
        raise credentials_exception

    if payload.get("role") != "agent":
        raise credentials_exception

    agent_id = payload.get("sub")
    if not agent_id:
        raise credentials_exception

    return agent_id
