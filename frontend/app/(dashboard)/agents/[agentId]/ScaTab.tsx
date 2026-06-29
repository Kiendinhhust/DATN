"use client";
import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { scansApi, ScanResult } from "@/lib/api";
import { Info } from "lucide-react";

function statusBadge(status: ScanResult["status"]) {
  if (status === "PASS") return "badge-pass";
  if (status === "FAIL") return "badge-fail";
  return "badge-medium"; // ERROR
}

export default function ScaTab({ agentId }: { agentId: string }) {
  const [open, setOpen] = useState<string | null>(null);

  const { data, isLoading } = useQuery({
    queryKey: ["agent-sca", agentId],
    queryFn: () =>
      scansApi
        .results({ agent_id: agentId, scan_type: "SCA" })
        .then((r) => r.data),
  });

  return (
    <div>
      <p className="text-slate-400 text-sm mb-4">
        {data?.length ?? 0} compliance checks ·{" "}
        <span className="text-red-400">
          {data?.filter((r) => r.status === "FAIL").length ?? 0} failing
        </span>
      </p>

      <div className="card p-0 overflow-visible">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-slate-700 text-slate-400 text-left">
              {["Policy", "Config Target", "Status", "Detail"].map((h) => (
                <th key={h} className="px-4 py-3 font-medium">{h}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {isLoading ? (
              <tr>
                <td colSpan={4} className="px-4 py-8 text-center text-slate-500">
                  Loading SCA results...
                </td>
              </tr>
            ) : (data?.length ?? 0) === 0 ? (
              <tr>
                <td colSpan={4} className="px-4 py-8 text-center text-slate-500">
                  No SCA results yet. The agent collects config data per active policy.
                </td>
              </tr>
            ) : (
              data!.map((r) => {
                const d = (r.details ?? {}) as Record<string, unknown>;
                return (
                  <tr
                    key={r.result_id}
                    className="border-b border-slate-700/50 hover:bg-slate-700/30 transition"
                  >
                    <td className="px-4 py-2.5 text-white">
                      {String(d.policy_name ?? r.reference_id)}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-slate-400">
                      {String(d.file_path ?? "—")}
                    </td>
                    <td className="px-4 py-2.5">
                      <span className={statusBadge(r.status)}>{r.status}</span>
                    </td>
                    <td className="px-4 py-2.5 relative">
                      <button
                        onClick={() =>
                          setOpen(open === r.result_id ? null : r.result_id)
                        }
                        className="text-slate-400 hover:text-blue-400 transition"
                      >
                        <Info className="w-4 h-4" />
                      </button>
                      {open === r.result_id && (
                        <div className="absolute right-4 top-9 z-10 w-80 bg-slate-900 border border-slate-600 rounded-lg p-3 shadow-xl text-xs text-slate-300 space-y-2">
                          {d.error ? (
                            <p className="text-yellow-400">Error: {String(d.error)}</p>
                          ) : null}
                          {d.raw_snippet ? (
                            <div>
                              <p className="text-slate-500 mb-1">Matched line / snippet:</p>
                              <pre className="bg-slate-800 rounded p-2 overflow-x-auto whitespace-pre-wrap">
                                {String(d.raw_snippet)}
                              </pre>
                            </div>
                          ) : (
                            <p className="text-green-400">
                              Compliant — no violating content found.
                            </p>
                          )}
                        </div>
                      )}
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
