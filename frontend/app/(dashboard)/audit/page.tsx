"use client";
import { useQuery } from "@tanstack/react-query";
import { remediationApi, AuditLog } from "@/lib/api";
import { FileText } from "lucide-react";
import { format } from "date-fns";

const ACTION_COLORS: Record<string, string> = {
  REMEDIATION_TRIGGER:  "bg-blue-500/20 text-blue-400",
  REMEDIATION_CALLBACK: "bg-purple-500/20 text-purple-400",
  AGENT_REVOKE:         "bg-red-500/20 text-red-400",
  POLICY_CREATE:        "bg-green-500/20 text-green-400",
  POLICY_UPDATE:        "bg-yellow-500/20 text-yellow-400",
  POLICY_DELETE:        "bg-red-500/20 text-red-400",
  CVE_IMPORT:           "bg-indigo-500/20 text-indigo-400",
};

export default function AuditPage() {
  const { data: logs = [], isLoading } = useQuery({
    queryKey: ["audit-logs"],
    queryFn: () => remediationApi.auditLogs(200).then((r) => r.data),
  });

  return (
    <div>
      <div className="flex items-center justify-between mb-6">
        <h1 className="text-2xl font-bold text-white flex items-center gap-2">
          <FileText className="w-6 h-6 text-blue-400" /> Audit Logs
        </h1>
        <p className="text-slate-400 text-sm">
          Immutable action ledger — {logs.length} records
        </p>
      </div>

      <div className="card p-0 overflow-hidden">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-slate-700 text-slate-400 text-left">
              {["Timestamp", "Admin", "Action", "Agent", "Policy / Action", "Status"].map(h => (
                <th key={h} className="px-4 py-3 font-medium">{h}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {isLoading ? (
              <tr><td colSpan={6} className="px-4 py-8 text-center text-slate-500">Loading audit logs...</td></tr>
            ) : logs.length === 0 ? (
              <tr><td colSpan={6} className="px-4 py-16 text-center text-slate-500">No audit records yet.</td></tr>
            ) : logs.map((log: AuditLog) => (
              <tr key={log.log_id} className="border-b border-slate-700/50 hover:bg-slate-700/20 transition">
                <td className="px-4 py-3 text-slate-400 text-xs whitespace-nowrap">
                  {format(new Date(log.timestamp), "yyyy-MM-dd HH:mm:ss")}
                </td>
                <td className="px-4 py-3 text-slate-300 text-xs font-medium">{log.admin_username}</td>
                <td className="px-4 py-3">
                  <span className={`text-xs font-medium px-2 py-0.5 rounded ${ACTION_COLORS[log.action_type] || "bg-slate-600/30 text-slate-400"}`}>
                    {log.action_type}
                  </span>
                </td>
                {/* ── Agent column: hostname + IP (consistent with other pages) ── */}
                <td className="px-4 py-3">
                  {log.agent_id ? (
                    <>
                      <span
                        className="font-mono text-xs text-slate-200 block truncate max-w-[130px]"
                        title={`${log.hostname} — ${log.ip_address}`}
                      >
                        {log.hostname}
                      </span>
                      <span className="font-mono text-xs text-slate-500 block">{log.ip_address}</span>
                    </>
                  ) : (
                    <span className="text-slate-600 text-xs">—</span>
                  )}
                </td>
                {/* ── Policy / Action column: human-readable name from target_name ── */}
                <td className="px-4 py-3 text-xs text-slate-300 truncate max-w-[200px]"
                    title={log.target_reference || undefined}>
                  {log.target_name}
                </td>
                <td className="px-4 py-3">
                  <span className={`text-xs px-2 py-0.5 rounded font-medium ${
                    log.execution_status === "SUCCESS" ? "text-green-400" :
                    log.execution_status === "FAILED"  ? "text-red-400"   : "text-yellow-400"
                  }`}>
                    {log.execution_status}
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
