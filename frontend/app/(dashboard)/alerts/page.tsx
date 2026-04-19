"use client";
import { useQuery } from "@tanstack/react-query";
import { scansApi, ScanResult } from "@/lib/api";
import { AlertTriangle } from "lucide-react";
import { formatDistanceToNow } from "date-fns";
import { BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid } from "recharts";

export default function AlertsPage() {
  const { data: allResults = [], isLoading } = useQuery({
    queryKey: ["alerts"],
    queryFn: () =>
      scansApi.results({ status: "FAIL", limit: 500 }).then((r) => r.data),
  });

  // Group by severity from details.severity
  const bySeverity = allResults.reduce<Record<string, number>>((acc, r) => {
    const sev = (r.details?.severity as string) || "Unknown";
    acc[sev] = (acc[sev] || 0) + 1;
    return acc;
  }, {});

  const chartData = Object.entries(bySeverity).map(([name, count]) => ({
    name,
    count,
    fill: name === "Critical" ? "#ef4444" : name === "High" ? "#f97316" : name === "Medium" ? "#f59e0b" : "#22c55e",
  }));

  // Group by scan_type
  const scaCount = allResults.filter((r) => r.scan_type === "SCA").length;
  const cveCount = allResults.filter((r) => r.scan_type === "CVE").length;

  return (
    <div>
      <div className="flex items-center justify-between mb-6">
        <h1 className="text-2xl font-bold text-white flex items-center gap-2">
          <AlertTriangle className="w-6 h-6 text-orange-400" /> Security Alerts
        </h1>
        <div className="text-slate-400 text-sm">
          {allResults.length} active findings
        </div>
      </div>

      {/* Summary cards */}
      <div className="grid grid-cols-2 gap-4 mb-6">
        <div className="card">
          <p className="text-sm text-slate-400 mb-1">SCA Violations</p>
          <p className="text-4xl font-bold text-blue-400">{scaCount}</p>
          <p className="text-xs text-slate-500 mt-1">CIS Benchmark failures</p>
        </div>
        <div className="card">
          <p className="text-sm text-slate-400 mb-1">CVE Vulnerabilities</p>
          <p className="text-4xl font-bold text-red-400">{cveCount}</p>
          <p className="text-xs text-slate-500 mt-1">NVD-matched packages</p>
        </div>
      </div>

      {/* Severity chart */}
      {chartData.length > 0 && (
        <div className="card mb-6">
          <p className="text-sm font-medium text-slate-300 mb-4">Findings by Severity</p>
          <ResponsiveContainer width="100%" height={200}>
            <BarChart data={chartData}>
              <CartesianGrid strokeDasharray="3 3" stroke="#334155" />
              <XAxis dataKey="name" tick={{ fill: "#94a3b8", fontSize: 12 }} />
              <YAxis tick={{ fill: "#94a3b8", fontSize: 12 }} />
              <Tooltip contentStyle={{ background: "#1e293b", border: "1px solid #334155", color: "#e2e8f0" }} />
              <Bar dataKey="count" radius={[4, 4, 0, 0]}>
                {chartData.map((entry) => (
                  <rect key={entry.name} fill={entry.fill} />
                ))}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>
      )}

      {/* Findings table */}
      <div className="card p-0 overflow-hidden">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-slate-700 text-slate-400 text-left">
              {["Type", "Severity", "Agent", "Policy / CVE", "Details", "Detected"].map(h => (
                <th key={h} className="px-4 py-3 font-medium">{h}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {isLoading ? (
              <tr><td colSpan={6} className="px-4 py-8 text-center text-slate-500">Loading alerts...</td></tr>
            ) : allResults.map((r: ScanResult) => {
              const sev = (r.details?.severity as string) || "Info";
              const sevClass = sev === "Critical" ? "badge-critical" : sev === "High" ? "badge-high" : "badge-medium";
              return (
                <tr key={r.result_id} className="border-b border-slate-700/50 hover:bg-slate-700/20 transition">
                  <td className="px-4 py-3">
                    <span className={`text-xs font-bold px-2 py-0.5 rounded ${r.scan_type === "SCA" ? "bg-blue-500/20 text-blue-400" : "bg-purple-500/20 text-purple-400"}`}>
                      {r.scan_type}
                    </span>
                  </td>
                  <td className="px-4 py-3"><span className={sevClass}>{sev}</span></td>
                  <td className="px-4 py-3 font-mono text-xs text-slate-400">{r.agent_id.slice(0, 8)}…</td>
                  <td className="px-4 py-3 text-xs text-slate-300 max-w-xs truncate">
                    {(r.details?.policy_name || r.details?.software || r.reference_id || "—") as string}
                  </td>
                  <td className="px-4 py-3 text-xs text-slate-400 max-w-sm truncate">
                    {r.details?.cvss_score ? `CVSS: ${r.details.cvss_score}` : r.details?.file_path as string || "—"}
                  </td>
                  <td className="px-4 py-3 text-slate-500 text-xs">
                    {formatDistanceToNow(new Date(r.scan_date), { addSuffix: true })}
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
