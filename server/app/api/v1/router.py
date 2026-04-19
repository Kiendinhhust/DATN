"""Central v1 API router — aggregates all endpoint sub-routers."""
from fastapi import APIRouter

from app.api.v1.endpoints import agents, auth, remediation, scans

api_router = APIRouter(prefix="/api/v1")

api_router.include_router(auth.router)
api_router.include_router(agents.router)
api_router.include_router(scans.router)
api_router.include_router(remediation.router)
