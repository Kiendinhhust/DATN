"""
DATN Security Agent — main entry point.

Runs as a background service (daemon) on the target machine.
Packaged to a single binary via PyInstaller.

Lifecycle:
  1. Enroll (or re-enroll) → receive JWT token
  2. Start 3 periodic loops:
     a. Heartbeat          every HEARTBEAT_INTERVAL_SECONDS (default: 3 min)
     b. SCA + CVE Scan     every SCAN_INTERVAL_SECONDS       (default: 1 hr)
     c. Remediation poll   every REMEDIATION_POLL_SECONDS    (default: 1 min)
"""
import logging
import signal
import sys
import time

import httpx

from agent.config import config, AgentConfig
from agent.service.enrollment import enroll
from agent.service.heartbeat import send_heartbeat
from agent.service.policy import fetch_active_policies
from agent.service.remediation import poll_and_execute
from agent.service.state import get_agent_id
from agent.collector import sca_collector, software_collector

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)],
)
logger = logging.getLogger("datn-agent")

_running = True


def _signal_handler(sig, frame):
    global _running
    logger.info("Received signal %d, shutting down...", sig)
    _running = False


def _resolve_agent_id() -> str:
    """Server-authoritative id (persisted at enrollment) or hardware fallback."""
    return get_agent_id() or str(AgentConfig.get_machine_uuid())


def _submit_sca(token: str) -> None:
    # Policy-driven: the server tells the agent what to collect.
    policies = fetch_active_policies(token)
    if not policies:
        logger.info("SCA: no active policies returned by server; skipping.")
        return
    configs = sca_collector.collect_for_policies(policies)
    if not configs:
        return
    payload = {
        "agent_id": _resolve_agent_id(),
        "os_target": config.OS_TYPE,
        "configs_collected": configs,
    }
    # DEBUG: log payload summary before sending (raw_content truncated to avoid log flood)
    if logger.isEnabledFor(logging.DEBUG):
        summary = [
            {"file_path": c["file_path"], "bytes": len(c.get("raw_content", ""))}
            for c in configs
        ]
        logger.debug(
            "SCA payload — agent_id=%s  os=%s  files=%d\n  %s",
            payload["agent_id"], payload["os_target"], len(configs), summary,
        )
    with httpx.Client(base_url=config.SERVER_URL, timeout=30.0, verify=config.VERIFY_TLS) as c:
        r = c.post("/api/v1/scans/sca/results",
                   headers={"Authorization": f"Bearer {token}"},
                   json=payload)
        if r.status_code == 200:
            body = r.json()
            logger.info(
                "SCA submitted: 200 OK  received=%s  processed=%s  findings=%s",
                body.get("received", "?"),
                body.get("processed", "?"),
                body.get("findings", "?"),
            )
        else:
            logger.error(
                "SCA submit FAILED: HTTP %s\n  Response: %s",
                r.status_code, r.text[:500],
            )


def _submit_inventory(token: str) -> None:
    # Server-side CVE matching now runs off the stored inventory, so the agent
    # only ships its installed-software list to /inventory/software.
    packages = software_collector.collect()
    if not packages:
        return
    payload = {
        "agent_id": _resolve_agent_id(),
        "software": packages,
    }
    # DEBUG: log first 5 packages as a sanity check
    if logger.isEnabledFor(logging.DEBUG):
        logger.debug(
            "Inventory payload — agent_id=%s  total_packages=%d  sample=%s",
            payload["agent_id"], len(packages), packages[:5],
        )
    with httpx.Client(base_url=config.SERVER_URL, timeout=30.0, verify=config.VERIFY_TLS) as c:
        r = c.post("/api/v1/inventory/software",
                   headers={"Authorization": f"Bearer {token}"},
                   json=payload)
        if r.status_code == 200:
            body = r.json()
            logger.info(
                "Inventory submitted: 200 OK  received=%s  upserted=%s",
                body.get("received", "?"),
                body.get("upserted", "?"),
            )
        else:
            logger.error(
                "Inventory submit FAILED: HTTP %s\n  Response: %s",
                r.status_code, r.text[:500],
            )


def main() -> None:
    signal.signal(signal.SIGINT, _signal_handler)
    signal.signal(signal.SIGTERM, _signal_handler)

    logger.info("DATN Agent starting on %s (%s)", AgentConfig.get_hostname(), config.OS_TYPE)

    # ── Startup diagnostic — log actual runtime config ─────────────────────────
    from agent.config import _env_path
    logger.info("[CONFIG] agent.env path resolved to: %s", _env_path)
    logger.info("[CONFIG] agent.env exists: %s", _env_path.exists())
    logger.info("[CONFIG] SERVER_URL = %s", config.SERVER_URL)
    logger.info("[CONFIG] VERIFY_TLS = %s", config.VERIFY_TLS)
    logger.info("[CONFIG] AGENT_TOKEN = %s", "***" if config.AGENT_TOKEN else "<empty>")

    # ── Step 1: Enrollment ─────────────────────────────────────────────────────
    token = config.AGENT_TOKEN
    if not token:
        logger.info("No token found, performing enrollment...")
        token = enroll()

    # ── Step 2: Main loop ──────────────────────────────────────────────────────
    last_heartbeat = 0.0
    last_scan = 0.0
    last_remediation_poll = 0.0

    while _running:
        now = time.monotonic()

        if now - last_heartbeat >= config.HEARTBEAT_INTERVAL_SECONDS:
            send_heartbeat(token)
            last_heartbeat = now

        if now - last_scan >= config.SCAN_INTERVAL_SECONDS:
            logger.info("Starting scan cycle...")
            _submit_inventory(token)   # ship inventory → server-side CVE matching
            _submit_sca(token)         # policy-driven SCA collection
            last_scan = now

        if now - last_remediation_poll >= config.REMEDIATION_POLL_SECONDS:
            poll_and_execute(token)
            last_remediation_poll = now

        time.sleep(5)  # 5-second tick resolution

    logger.info("Agent stopped.")


if __name__ == "__main__":
    main()
