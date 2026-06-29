/**
 * Centralized API client for DATN Dashboard.
 * All calls go through Next.js rewrite proxy → FastAPI backend.
 */
import axios, { AxiosInstance } from "axios";
import Cookies from "js-cookie";

const BASE_URL = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

export const api: AxiosInstance = axios.create({
  baseURL: BASE_URL,
  headers: { "Content-Type": "application/json" },
  timeout: 15000,
});

// Inject JWT token on every request
api.interceptors.request.use((config) => {
  const token = Cookies.get("admin_token");
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

// Redirect to /login on 401
api.interceptors.response.use(
  (res) => res,
  (err) => {
    if (err.response?.status === 401 && typeof window !== "undefined") {
      Cookies.remove("admin_token");
      window.location.href = "/login";
    }
    return Promise.reject(err);
  }
);

// ── Type definitions ──────────────────────────────────────────────────────────
export interface Agent {
  agent_id: string;
  hostname: string;
  ip_address: string;
  os_type: string;
  os_version: string;
  status: "Online" | "Offline" | "Revoked";
  last_seen: string | null;
  created_at: string;
}

/** CIS Benchmark policy — drives SCA Engine matching and 1-Click Fix */
export interface Policy {
  policy_id: string;
  name: string;
  description: string | null;
  os_target: string;
  config_file_path: string | null;
  regex_pattern: string;
  remediation_cmd: string | null;
  is_active: boolean;
}

/** Per-agent aggregated statistics — used by Agent-centric overview (Level 1) */
export interface AgentScanSummary {
  agent_id: string;
  hostname: string;
  ip_address: string;
  os_type: string;
  agent_status: "Online" | "Offline" | "Revoked";
  total_results: number;
  fail_count: number;
  pass_count: number;
  last_scan: string | null;
}

/** One scan session = all results in the same 5-minute bucket — Level 2 */
export interface ScanSession {
  session_time: string;   // ISO datetime (5-minute bucket)
  total: number;
  fail_count: number;
  pass_count: number;
}

export interface ScanResult {
  result_id: string;
  agent_id: string;
  /** Hostname of the scanned machine — resolved server-side via JOIN */
  hostname: string;
  /** IP address of the scanned machine — resolved server-side via JOIN */
  ip_address: string;
  scan_type: "SCA" | "CVE";
  reference_id: string | null;
  status: "PASS" | "FAIL" | "ERROR";
  details: Record<string, unknown> | null;
  scan_date: string;
}

/** One installed package from an agent's Software Inventory */
export interface InstalledSoftware {
  software_id: string;
  agent_id: string;
  name: string;
  version: string;
  vendor: string | null;
  architecture: string | null;
  source: string;
  os_type: string;
  collected_at: string | null;
  last_seen: string;
}

/** Summary returned after triggering a scan/inventory sync */
export interface ScanSubmitResponse {
  received: number;
  processed?: number;
  upserted?: number;
  findings?: number;
  message?: string;
}

export interface RemediationJob {
  job_id: string;
  agent_id: string;
  /** Hostname of the target machine — resolved server-side via joinedload */
  hostname: string;
  /** IP address of the target machine — resolved server-side via joinedload */
  ip_address: string;
  policy_id: string;
  status: "PENDING" | "RUNNING" | "SUCCESS" | "FAILED" | "ROLLBACK";
  exit_code: number | null;
  error_message: string | null;
  backup_path: string | null;
  created_at: string;
  completed_at: string | null;
}

export interface AuditLog {
  log_id: string;
  admin_username: string;
  agent_id: string | null;
  /** Hostname of the affected machine — resolved server-side via joinedload */
  hostname: string;
  /** IP address of the affected machine — resolved server-side via joinedload */
  ip_address: string;
  action_type: string;
  target_reference: string | null;
  /** Human-readable policy/job name resolved from target_reference UUID */
  target_name: string;
  execution_status: string;
  timestamp: string;
}

// ── API helpers ───────────────────────────────────────────────────────────────
export const authApi = {
  // Axios sends Content-Type: application/json by default.
  // FastAPI's LoginRequest(BaseModel) parses JSON body — NOT form-urlencoded.
  login: (username: string, password: string) =>
    api.post<{ access_token: string; token_type: string; expires_in: number }>(
      "/api/v1/auth/login",
      { username, password }
    ),
};

export const agentsApi = {
  list: (skip = 0, limit = 50) =>
    api.get<{ total: number; items: Agent[] }>("/api/v1/agents/", { params: { skip, limit } }),
  get: (id: string) => api.get<Agent>(`/api/v1/agents/${id}`),
  revoke: (id: string) => api.delete(`/api/v1/agents/${id}/revoke`),
};

export const scansApi = {
  /** Level 1 — one row per agent with aggregated fail/pass counts */
  agentSummary: () =>
    api.get<AgentScanSummary[]>("/api/v1/scans/summary"),

  /** Level 2 — 5-minute-bucketed scan sessions for one agent */
  sessions: (agent_id: string, scan_type?: string) =>
    api.get<ScanSession[]>("/api/v1/scans/sessions", {
      params: { agent_id, ...(scan_type && { scan_type }) },
    }),

  results: (params?: Record<string, string | number>) =>
    api.get<ScanResult[]>("/api/v1/scans/results", { params }),
  policies: () => api.get<Policy[]>("/api/v1/scans/policies"),
  cveDatabase: (software?: string) =>
    api.get("/api/v1/scans/cve-database", { params: software ? { software } : {} }),
};

export const inventoryApi = {
  /** Installed-software inventory for one agent (optionally name-filtered) */
  agentSoftware: (agentId: string, q?: string) =>
    api.get<InstalledSoftware[]>(`/api/v1/agents/${agentId}/software`, {
      params: q ? { q } : {},
    }),
  /** System-wide software search across all agents */
  search: (q?: string, os_type?: string) =>
    api.get<(InstalledSoftware & { hostname: string })[]>(
      "/api/v1/software/search",
      { params: { ...(q && { q }), ...(os_type && { os_type }) } }
    ),
};

export const cveApi = {
  /** Trigger an inventory-driven CVE scan for one agent (admin) */
  trigger: (agentId: string) =>
    api.post<ScanSubmitResponse>(`/api/v1/scans/cve/${agentId}`),
  /** Detected CVE findings for one agent */
  results: (agentId: string) =>
    api.get<ScanResult[]>(`/api/v1/agents/${agentId}/cve-results`),
};

export const remediationApi = {
  trigger: (agent_id: string, policy_id: string) =>
    api.post("/api/v1/remediate", { agent_id, policy_id }),
  listJobs: (agent_id?: string) =>
    api.get<RemediationJob[]>("/api/v1/remediate/jobs", {
      params: agent_id ? { agent_id } : {},
    }),
  auditLogs: (limit = 100) =>
    api.get<AuditLog[]>("/api/v1/audit-logs", { params: { limit } }),
};
