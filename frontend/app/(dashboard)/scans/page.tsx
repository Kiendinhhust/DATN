"use client";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { scansApi, remediationApi, ScanResult } from "@/lib/api";
import { ScanLine, Wrench } from "lucide-react";
import { PieChart, Pie, Cell, Tooltip, Legend, ResponsiveContainer } from "recharts";
import { formatDistanceToNow } from "date-fns";
import { useState } from "react";

const COLORS = { PASS: "#22c55e", FAIL: "#ef4444", ERROR: "#f59e0b" };

export default function ScansPage() {
  const [filter, setFilter] = useState<"ALL" | "SCA" | "CVE">("ALL");
  const [statusFilter, setStatusFilter] = useState<"ALL" | "PASS" | "FAIL">("ALL");
  // Tracks which result_id is currently being submitted for fix (loading state)
  const [fixingId, setFixingId] = useState<string | null>(null);
  const queryClient = useQueryClient();

  const { data: results = [], isLoading } = useQuery({
    queryKey: ["scan-results", filter, statusFilter],
    queryFn: () =>
      scansApi.results({
        ...(filter !== "ALL" && { scan_type: filter }),
        ...(statusFilter !== "ALL" && { status: statusFilter }),
        limit: 200,
      }).then((r) => r.data),
  });

  // ── 1-Click Fix mutation ──────────────────────────────────────────────────
  // Conditions checked before calling: scan_type=SCA, status=FAIL, reference_id!=null
  // Backend validates: agent Online + policy has remediation_cmd
  // On success → invalidate remediation jobs cache so /jobs page refreshes
  const fixMutation = useMutation({
    mutationFn: ({ agent_id, policy_id }: { agent_id: string; policy_id: string }) =>
      remediationApi.trigger(agent_id, policy_id),
    onMutate: (vars) => setFixingId(vars.policy_id),
    onSettled: () => setFixingId(null),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["remediation-jobs"] });
      alert("✅ Fix job queued! Agent will execute the remediation script on next poll.");
    },
    onError: (err: unknown) => {
      const detail =
        (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail ??
        "Unknown error";
      alert(`❌ Fix failed: ${detail}`);
    },
  });

  const chartData = [
    { name: "PASS", value: results.filter((r) => r.status === "PASS").length },
    { name: "FAIL", value: results.filter((r) => r.status === "FAIL").length },
    { name: "ERROR", value: results.filter((r) => r.status === "ERROR").length },
  ].filter((d) => d.value > 0);

  return (
    <div>
      <div className="flex items-center justify-between mb-6">
        <h1 className="text-2xl font-bold text-white flex items-center gap-2">
          <ScanLine className="w-6 h-6 text-blue-400" /> Scan Results
        </h1>
        <div className="flex gap-2">
          {["ALL", "SCA", "CVE"].map((t) => (
            <button key={t} onClick={() => setFilter(t as typeof filter)}
              className={`px-3 py-1.5 rounded-lg text-xs font-medium transition ${filter === t ? "bg-blue-600 text-white" : "bg-slate-800 text-slate-400 hover:text-white"}`}>
              {t}
            </button>
          ))}
          {["ALL", "PASS", "FAIL"].map((s) => (
            <button key={s} onClick={() => setStatusFilter(s as typeof statusFilter)}
              className={`px-3 py-1.5 rounded-lg text-xs font-medium transition ${statusFilter === s ? "bg-blue-600 text-white" : "bg-slate-800 text-slate-400 hover:text-white"}`}>
              {s}
            </button>
          ))}
        </div>
      </div>

      <div className="grid grid-cols-3 gap-4 mb-6">
        <div className="card col-span-1">
          <p className="text-sm text-slate-400 mb-3">Result Distribution</p>
          <ResponsiveContainer width="100%" height={200}>
            <PieChart>
              <Pie data={chartData} cx="50%" cy="50%" outerRadius={70} dataKey="value" label>
                {chartData.map((entry) => (
                  <Cell key={entry.name} fill={COLORS[entry.name as keyof typeof COLORS]} />
                ))}
              </Pie>
              <Tooltip contentStyle={{ background: "#1e293b", border: "1px solid #334155", color: "#e2e8f0" }} />
              <Legend />
            </PieChart>
          </ResponsiveContainer>
        </div>
        {[
          { label: "Total Scans", value: results.length, color: "text-blue-400" },
          { label: "Findings (FAIL)", value: results.filter(r => r.status === "FAIL").length, color: "text-red-400" },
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
              {["Type", "Status", "Agent", "Reference", "Details", "Date", "Action"].map(h => (
                <th key={h} className="px-4 py-3 font-medium">{h}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {isLoading ? (
              <tr><td colSpan={7} className="px-4 py-8 text-center text-slate-500">Loading...</td></tr>
            ) : results.map((r: ScanResult) => {
              // Nút Fix chỉ hiện khi: SCA + FAIL + có policy_id (reference_id)
              // Backend sẽ validate thêm: agent Online + policy có remediation_cmd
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
                  {/* ── Agent column: hostname + IP as subtitle ── */}
                  <td className="px-4 py-3">
                    <span
                      className="font-mono text-xs text-slate-200 block truncate max-w-[140px]"
                      title={`${r.hostname} — ${r.ip_address}`}
                    >
                      {r.hostname}
                    </span>
                    <span className="font-mono text-xs text-slate-500 block">{r.ip_address}</span>
                  </td>
                  <td className="px-4 py-3 font-mono text-xs text-slate-400 truncate max-w-xs">{r.reference_id || "—"}</td>
                  <td className="px-4 py-3 text-slate-400 text-xs truncate max-w-sm">
                    {r.details ? (r.details.policy_name || r.details.software || JSON.stringify(r.details)).toString().slice(0, 60) : "—"}
                  </td>
                  <td className="px-4 py-3 text-slate-500 text-xs">
                    {formatDistanceToNow(new Date(r.scan_date), { addSuffix: true })}
                  </td>
                  {/* ── Action column: 1-Click Fix button ── */}
                  <td className="px-4 py-3">
                    {canFix ? (
                      <button
                        onClick={() =>
                          fixMutation.mutate({
                            agent_id: r.agent_id,
                            policy_id: r.reference_id!,
                          })
                        }
                        disabled={isFixing || fixMutation.isPending}
                        title="Trigger 1-Click Fix — agent will execute remediation_cmd on next poll"
                        className="flex items-center gap-1 px-2 py-1 rounded text-xs font-medium
                                   bg-orange-500/20 text-orange-400 border border-orange-500/30
                                   hover:bg-orange-500/40 hover:text-orange-300 transition
                                   disabled:opacity-40 disabled:cursor-not-allowed"
                      >
                        <Wrench className="w-3 h-3" />
                        {isFixing ? "Queuing…" : "Fix"}
                      </button>
                    ) : (
                      <span className="text-slate-700 text-xs">—</span>
                    )}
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
