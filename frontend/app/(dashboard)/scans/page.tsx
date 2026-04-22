"use client";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import {
  scansApi, remediationApi,
  AgentScanSummary, ScanSession, ScanResult, Policy,
} from "@/lib/api";
import {
  ScanLine, Wrench, ChevronRight, ArrowLeft,
  Monitor, Clock, CheckCircle2, XCircle, Info,
} from "lucide-react";
import { formatDistanceToNow, format } from "date-fns";
import { useState, useEffect, useMemo } from "react";

/** Non-blocking inline notification shown after a Fix attempt */
type FixToast = { type: "success" | "error"; message: string } | null;

// ── View mode: 3-level drill-down ─────────────────────────────────────────────
type ViewMode = "agents" | "sessions" | "results";

export default function ScansPage() {
  const [viewMode, setViewMode]           = useState<ViewMode>("agents");
  const [selectedAgent, setSelectedAgent] = useState<AgentScanSummary | null>(null);
  const [selectedSession, setSelectedSession] = useState<ScanSession | null>(null);
  const [typeFilter, setTypeFilter]       = useState<"ALL" | "SCA" | "CVE">("ALL");
  const [statusFilter, setStatusFilter]   = useState<"ALL" | "PASS" | "FAIL">("ALL");
  const [fixingId, setFixingId]           = useState<string | null>(null);
  const [fixToast, setFixToast]           = useState<FixToast>(null);
  const queryClient = useQueryClient();

  // Auto-dismiss toast after 4 s (success) or 6 s (error)
  useEffect(() => {
    if (!fixToast) return;
    const ms = fixToast.type === "success" ? 4000 : 6000;
    const id = setTimeout(() => setFixToast(null), ms);
    return () => clearTimeout(id);
  }, [fixToast]);

  // ── Info popover state — tracks which policy is open and its screen position
  // x/y are calculated from the clicked button's bounding rect (position:fixed)
  const [infoPopover, setInfoPopover] = useState<{
    policyId: string;
    x: number;
    y: number;
    above: boolean;   // true → popover renders above the button
  } | null>(null);

  // ── Fetch all policies once when entering Level 3 (cached 5 min)
  const { data: policies = [] } = useQuery({
    queryKey: ["policies"],
    queryFn: () => scansApi.policies().then((r) => r.data),
    enabled: viewMode === "results",
    staleTime: 5 * 60 * 1000,
  });

  // O(1) lookup: policy_id (UUID string) → Policy object
  const policyMap = useMemo(
    () => Object.fromEntries(policies.map((p: Policy) => [p.policy_id, p])),
    [policies],
  );

  // Close popover on Escape key or click outside
  useEffect(() => {
    if (!infoPopover) return;
    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape") setInfoPopover(null); };
    const onMouse = (e: MouseEvent) => {
      if (!(e.target as Element).closest("[data-info-panel]")) setInfoPopover(null);
    };
    document.addEventListener("keydown", onKey);
    document.addEventListener("mousedown", onMouse);
    return () => {
      document.removeEventListener("keydown", onKey);
      document.removeEventListener("mousedown", onMouse);
    };
  }, [infoPopover]);

  // ── Level 1: Agent summary (always loaded) ───────────────────────────────
  const { data: agents = [], isLoading: agentsLoading } = useQuery({
    queryKey: ["scan-summary"],
    queryFn: () => scansApi.agentSummary().then((r) => r.data),
  });

  // ── Level 2: Scan sessions for selected agent ─────────────────────────────
  const { data: sessions = [], isLoading: sessionsLoading } = useQuery({
    queryKey: ["scan-sessions", selectedAgent?.agent_id, typeFilter],
    queryFn: () =>
      scansApi.sessions(
        selectedAgent!.agent_id,
        typeFilter !== "ALL" ? typeFilter : undefined,
      ).then((r) => r.data),
    enabled: !!selectedAgent,
  });

  // ── Level 3: Detail results for selected session ──────────────────────────
  const { data: results = [], isLoading: resultsLoading } = useQuery({
    queryKey: ["scan-results-session", selectedAgent?.agent_id, selectedSession?.session_time, statusFilter],
    queryFn: () =>
      scansApi.results({
        agent_id: selectedAgent!.agent_id,
        ...(typeFilter !== "ALL" && { scan_type: typeFilter }),
        ...(statusFilter !== "ALL" && { status: statusFilter }),
        limit: 500,
      }).then((r) => {
        // Client-side filter to the selected 5-min session window
        const sessionMs = new Date(selectedSession!.session_time).getTime();
        return r.data.filter((row) => {
          const diff = Math.abs(new Date(row.scan_date).getTime() - sessionMs);
          return diff < 5 * 60 * 1000; // within 5 minutes of the session bucket
        });
      }),
    enabled: !!selectedSession,
  });

  // ── Navigation helpers ────────────────────────────────────────────────────
  const goToSessions = (agent: AgentScanSummary) => {
    setSelectedAgent(agent);
    setSelectedSession(null);
    setViewMode("sessions");
  };
  const goToResults = (session: ScanSession) => {
    setSelectedSession(session);
    setViewMode("results");
  };
  const goBack = () => {
    if (viewMode === "results") { setViewMode("sessions"); setSelectedSession(null); }
    else { setViewMode("agents"); setSelectedAgent(null); setSelectedSession(null); }
  };

  // ── 1-Click Fix mutation ──────────────────────────────────────────────────
  const fixMutation = useMutation({
    mutationFn: ({ agent_id, policy_id }: { agent_id: string; policy_id: string }) =>
      remediationApi.trigger(agent_id, policy_id),

    // Mark this specific row as "pending" immediately (optimistic UX)
    onMutate: (vars) => setFixingId(vars.policy_id),

    // Always clear the spinner regardless of outcome
    onSettled: () => setFixingId(null),

    onSuccess: (_data, vars) => {
      // Invalidate the remediation-jobs cache so the /remediation page
      // reflects the new PENDING job without a manual refresh
      queryClient.invalidateQueries({ queryKey: ["remediation-jobs"] });
      console.info("[Fix] Job queued for policy", vars.policy_id);
      // Show non-blocking inline toast — no browser dialog
      setFixToast({ type: "success", message: "Fix job queued — Agent will run the script on next poll." });
    },

    onError: (err: unknown, vars) => {
      const detail =
        (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail ??
        "Unknown error";
      console.error("[Fix] Failed for policy", vars.policy_id, "—", detail);
      // Show inline error toast — no browser dialog
      setFixToast({ type: "error", message: `Fix failed: ${detail}` });
    },
  });

  // ── Info popover panel (position:fixed → not clipped by table overflow) ───
  const infoPopoverPanel = infoPopover ? (() => {
    const policy = policyMap[infoPopover.policyId];
    if (!policy) return null;
    // Clamp left so the 320px panel never overflows viewport right edge
    const safeX = Math.min(infoPopover.x, (typeof window !== "undefined" ? window.innerWidth : 1200) - 340);
    return (
      <div
        data-info-panel
        style={{
          position: "fixed",
          left: safeX,
          ...(infoPopover.above ? { bottom: `calc(100vh - ${infoPopover.y}px + 8px)` } : { top: infoPopover.y }),
          zIndex: 9999,
        }}
        className="w-80 bg-slate-800 border border-slate-600/80 rounded-xl shadow-2xl shadow-black/50 p-4 animate-in fade-in slide-in-from-top-1 duration-150"
      >
        {/* Arrow indicator pointing to the button */}
        <div className={`absolute ${infoPopover.above ? "bottom-[-5px] rotate-[225deg]" : "-top-[5px] rotate-45"} left-6 w-2.5 h-2.5 bg-slate-800 border-l border-t border-slate-600/80`} />

        {/* Header — policy name */}
        <div className="flex items-start gap-2 mb-3">
          <Info className="w-3.5 h-3.5 text-blue-400 mt-0.5 shrink-0" />
          <p className="text-xs font-semibold text-slate-200 leading-snug">{policy.name}</p>
        </div>

        {/* Description */}
        {policy.description ? (
          <div className="mb-3">
            <p className="text-[10px] font-semibold text-slate-500 uppercase tracking-widest mb-1">
              Description
            </p>
            <p className="text-xs text-slate-300 leading-relaxed">{policy.description}</p>
          </div>
        ) : null}

        {/* Remediation command */}
        {policy.remediation_cmd ? (
          <div>
            <p className="text-[10px] font-semibold text-slate-500 uppercase tracking-widest mb-1">
              Remediation Command
            </p>
            <pre className="text-[11px] font-mono text-green-400 bg-slate-900/80 border border-slate-700 rounded-lg px-3 py-2 overflow-x-auto whitespace-pre-wrap break-all leading-relaxed">
              {policy.remediation_cmd}
            </pre>
          </div>
        ) : (
          <p className="text-xs text-slate-500 italic">No automated remediation available for this policy.</p>
        )}
      </div>
    );
  })() : null;

  // ── Inline toast banner (replaces browser alert()) ───────────────────────
  const toastBanner = fixToast && (
    <div className={`flex items-center gap-2 px-4 py-2.5 rounded-lg text-sm font-medium mb-4 transition
      ${fixToast.type === "success"
        ? "bg-green-500/15 border border-green-500/30 text-green-400"
        : "bg-red-500/15 border border-red-500/30 text-red-400"}`}>
      {fixToast.type === "success"
        ? <CheckCircle2 className="w-4 h-4 shrink-0" />
        : <XCircle className="w-4 h-4 shrink-0" />}
      {fixToast.message}
    </div>
  );

  // ── Shared: page header with breadcrumb ──────────────────────────────────
  const header = (
    <div className="flex items-center justify-between mb-6">
      <div className="flex items-center gap-2">
        {viewMode !== "agents" && (
          <button onClick={goBack}
            className="p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-400 hover:text-white transition mr-1">
            <ArrowLeft className="w-4 h-4" />
          </button>
        )}
        <h1 className="text-2xl font-bold text-white flex items-center gap-2">
          <ScanLine className="w-6 h-6 text-blue-400" />
          <span className="text-slate-400 font-normal">Scan Results</span>
          {selectedAgent && (
            <><ChevronRight className="w-4 h-4 text-slate-600" />
              <span className="text-white">{selectedAgent.hostname}</span>
              <span className="text-slate-500 text-base font-normal">({selectedAgent.ip_address})</span></>
          )}
          {selectedSession && (
            <><ChevronRight className="w-4 h-4 text-slate-600" />
              <span className="text-blue-400 text-base">
                {format(new Date(selectedSession.session_time), "MMM d, HH:mm")}
              </span></>
          )}
        </h1>
      </div>
      {/* Type filter — visible on sessions and results level */}
      {viewMode !== "agents" && (
        <div className="flex gap-2">
          {(["ALL", "SCA", "CVE"] as const).map((t) => (
            <button key={t} onClick={() => setTypeFilter(t)}
              className={`px-3 py-1.5 rounded-lg text-xs font-medium transition ${typeFilter === t ? "bg-blue-600 text-white" : "bg-slate-800 text-slate-400 hover:text-white"}`}>
              {t}
            </button>
          ))}
          {viewMode === "results" && (["ALL", "PASS", "FAIL"] as const).map((s) => (
            <button key={s} onClick={() => setStatusFilter(s)}
              className={`px-3 py-1.5 rounded-lg text-xs font-medium transition ${statusFilter === s ? "bg-blue-600 text-white" : "bg-slate-800 text-slate-400 hover:text-white"}`}>
              {s}
            </button>
          ))}
        </div>
      )}
    </div>
  );

  // ── Level 1: Agent summary table ──────────────────────────────────────────
  if (viewMode === "agents") {
    const totalFail = agents.reduce((s, a) => s + a.fail_count, 0);
    return (
      <div>
        {header}
        {toastBanner}
        <div className="grid grid-cols-3 gap-4 mb-6">
          {[
            { label: "Enrolled Agents", value: agents.length, color: "text-blue-400" },
            { label: "Total FAIL Findings", value: totalFail, color: "text-red-400" },
            { label: "Online Now", value: agents.filter(a => a.agent_status === "Online").length, color: "text-green-400" },
          ].map(({ label, value, color }) => (
            <div key={label} className="card flex flex-col justify-center items-center">
              <p className={`text-4xl font-bold ${color}`}>{value}</p>
              <p className="text-slate-400 text-sm mt-2">{label}</p>
            </div>
          ))}
        </div>
        <div className="card p-0 overflow-hidden">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-slate-700 text-slate-400 text-left">
                {["Machine", "OS", "Status", "Total Scans", "FAIL", "PASS", "Last Scan", ""].map(h => (
                  <th key={h} className="px-4 py-3 font-medium">{h}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {agentsLoading ? (
                <tr><td colSpan={8} className="px-4 py-8 text-center text-slate-500">Loading agents…</td></tr>
              ) : agents.map((a: AgentScanSummary) => (
                <tr key={a.agent_id}
                  onClick={() => goToSessions(a)}
                  className="border-b border-slate-700/50 hover:bg-slate-700/30 transition cursor-pointer">
                  <td className="px-4 py-3">
                    <div className="flex items-center gap-2">
                      <Monitor className="w-4 h-4 text-slate-500" />
                      <div>
                        <span className="text-slate-200 text-xs font-medium block">{a.hostname}</span>
                        <span className="text-slate-500 text-xs font-mono">{a.ip_address}</span>
                      </div>
                    </div>
                  </td>
                  <td className="px-4 py-3 text-slate-400 text-xs">{a.os_type}</td>
                  <td className="px-4 py-3">
                    <span className={`text-xs px-2 py-0.5 rounded font-medium ${a.agent_status === "Online" ? "bg-green-500/20 text-green-400" : a.agent_status === "Offline" ? "bg-slate-500/20 text-slate-400" : "bg-red-500/20 text-red-400"}`}>
                      {a.agent_status}
                    </span>
                  </td>
                  <td className="px-4 py-3 text-slate-300 text-sm font-medium">{a.total_results}</td>
                  <td className="px-4 py-3 text-red-400 text-sm font-bold">{a.fail_count}</td>
                  <td className="px-4 py-3 text-green-400 text-sm font-bold">{a.pass_count}</td>
                  <td className="px-4 py-3 text-slate-500 text-xs">
                    {a.last_scan ? formatDistanceToNow(new Date(a.last_scan), { addSuffix: true }) : "—"}
                  </td>
                  <td className="px-4 py-3 text-blue-400 text-xs flex items-center gap-1">
                    View History <ChevronRight className="w-3 h-3" />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    );
  }

  // ── Level 2: Scan session timeline ───────────────────────────────────────
  if (viewMode === "sessions") {
    return (
      <div>
        {header}
        {toastBanner}
        <div className="card p-0 overflow-hidden">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-slate-700 text-slate-400 text-left">
                {["#", "Scan Time", "Total Checks", "FAIL", "PASS", "Health", ""].map(h => (
                  <th key={h} className="px-4 py-3 font-medium">{h}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {sessionsLoading ? (
                <tr><td colSpan={7} className="px-4 py-8 text-center text-slate-500">Loading sessions…</td></tr>
              ) : sessions.length === 0 ? (
                <tr><td colSpan={7} className="px-4 py-12 text-center text-slate-500">No scan sessions found for this agent.</td></tr>
              ) : sessions.map((s: ScanSession, idx: number) => {
                const health = s.total > 0 ? Math.round((s.pass_count / s.total) * 100) : 0;
                return (
                  <tr key={s.session_time}
                    onClick={() => goToResults(s)}
                    className="border-b border-slate-700/50 hover:bg-slate-700/30 transition cursor-pointer">
                    <td className="px-4 py-3 text-slate-500 text-xs">#{sessions.length - idx}</td>
                    <td className="px-4 py-3">
                      <div className="flex items-center gap-2">
                        <Clock className="w-3.5 h-3.5 text-slate-500" />
                        <span className="text-slate-200 text-xs">{format(new Date(s.session_time), "yyyy-MM-dd HH:mm")}</span>
                        <span className="text-slate-500 text-xs">{formatDistanceToNow(new Date(s.session_time), { addSuffix: true })}</span>
                      </div>
                    </td>
                    <td className="px-4 py-3 text-slate-300 text-sm font-medium">{s.total}</td>
                    <td className="px-4 py-3 text-red-400 text-sm font-bold">{s.fail_count}</td>
                    <td className="px-4 py-3 text-green-400 text-sm font-bold">{s.pass_count}</td>
                    <td className="px-4 py-3 w-40">
                      <div className="flex items-center gap-2">
                        <div className="flex-1 h-1.5 rounded-full bg-slate-700 overflow-hidden">
                          <div className="h-full rounded-full bg-green-500 transition-all"
                            style={{ width: `${health}%` }} />
                        </div>
                        <span className={`text-xs font-medium ${health >= 80 ? "text-green-400" : health >= 50 ? "text-yellow-400" : "text-red-400"}`}>
                          {health}%
                        </span>
                      </div>
                    </td>
                    <td className="px-4 py-3 text-blue-400 text-xs flex items-center gap-1">
                      Drill-down <ChevronRight className="w-3 h-3" />
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    );
  }

  // ── Level 3: Result detail table with Fix button + Info popover ───────────
  return (
    <div>
      {header}
      {toastBanner}
      {infoPopoverPanel}
      <div className="grid grid-cols-3 gap-4 mb-6">
        {[
          { label: "Total Checks", value: results.length, color: "text-blue-400" },
          { label: "FAIL", value: results.filter(r => r.status === "FAIL").length, color: "text-red-400" },
          { label: "PASS", value: results.filter(r => r.status === "PASS").length, color: "text-green-400" },
        ].map(({ label, value, color }) => (
          <div key={label} className="card flex flex-col justify-center items-center">
            <p className={`text-4xl font-bold ${color}`}>{value}</p>
            <p className="text-slate-400 text-sm mt-2">{label}</p>
          </div>
        ))}
      </div>
      <div className="card p-0 overflow-hidden">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-slate-700 text-slate-400 text-left">
              {["Type", "Status", "Policy / Details", "File", "Date", "Action"].map(h => (
                <th key={h} className="px-4 py-3 font-medium">{h}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {resultsLoading ? (
              <tr><td colSpan={6} className="px-4 py-8 text-center text-slate-500">Loading…</td></tr>
            ) : results.map((r: ScanResult) => {
              const canFix = r.scan_type === "SCA" && r.status === "FAIL" && !!r.reference_id;
              const isFixing = fixingId === r.reference_id;
              return (
                <tr key={r.result_id} className="border-b border-slate-700/50 hover:bg-slate-700/20 transition">
                  <td className="px-4 py-3">
                    <span className={`text-xs font-bold px-2 py-0.5 rounded ${r.scan_type === "SCA" ? "bg-blue-500/20 text-blue-400" : "bg-purple-500/20 text-purple-400"}`}>
                      {r.scan_type}
                    </span>
                  </td>
                  <td className="px-4 py-3">
                    <span className={r.status === "PASS" ? "badge-pass" : "badge-fail"}>{r.status}</span>
                  </td>
                  <td className="px-4 py-3 text-slate-300 text-xs max-w-xs">
                    {r.details ? String(r.details.policy_name || r.details.software || JSON.stringify(r.details)).slice(0, 70) : "—"}
                  </td>
                  <td className="px-4 py-3 font-mono text-xs text-slate-500 truncate max-w-[160px]">
                    {String(r.details?.file_path || "—")}
                  </td>
                  <td className="px-4 py-3 text-slate-500 text-xs whitespace-nowrap">
                    {formatDistanceToNow(new Date(r.scan_date), { addSuffix: true })}
                  </td>
                  <td className="px-4 py-3">
                    <div className="flex items-center gap-1.5">
                      {/* Fix button — only for SCA FAIL with a policy */}
                      {canFix && (
                        <button
                          onClick={() => fixMutation.mutate({ agent_id: r.agent_id, policy_id: r.reference_id! })}
                          disabled={isFixing || fixMutation.isPending}
                          className="flex items-center gap-1 px-2 py-1 rounded text-xs font-medium
                                     bg-orange-500/20 text-orange-400 border border-orange-500/30
                                     hover:bg-orange-500/40 transition disabled:opacity-40 disabled:cursor-not-allowed">
                          <Wrench className="w-3 h-3" />
                          {isFixing ? "Queuing…" : "Fix"}
                        </button>
                      )}

                      {/* Info button — for all SCA results that have a policy reference */}
                      {r.scan_type === "SCA" && r.reference_id ? (
                        <button
                          data-info-panel
                          title="View policy description and remediation command"
                          onClick={(e) => {
                            const rect = e.currentTarget.getBoundingClientRect();
                            // Toggle off if same policy is already open
                            if (infoPopover?.policyId === r.reference_id) {
                              setInfoPopover(null);
                              return;
                            }
                            const vh = typeof window !== "undefined" ? window.innerHeight : 800;
                            // If button is in the lower 40% of the screen → show above
                            const above = rect.bottom > vh * 0.6;
                            setInfoPopover({
                              policyId: r.reference_id!,
                              x: rect.left,
                              y: above ? rect.top - 8 : rect.bottom + 8,
                              above,
                            });
                          }}
                          className={`p-1 rounded transition ${
                            infoPopover?.policyId === r.reference_id
                              ? "bg-blue-500/20 text-blue-400"
                              : "text-slate-500 hover:text-blue-400 hover:bg-blue-500/10"
                          }`}
                        >
                          <Info className="w-3.5 h-3.5" />
                        </button>
                      ) : (
                        !canFix && <span className="text-slate-700 text-xs">—</span>
                      )}
                    </div>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}
