"use client";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { cveApi } from "@/lib/api";
import { Play, RefreshCw } from "lucide-react";

function severityBadge(sev?: string) {
  const s = (sev ?? "").toLowerCase();
  if (s === "critical") return "badge-critical";
  if (s === "high") return "badge-high";
  if (s === "medium") return "badge-medium";
  return "badge-low";
}

export default function CveTab({ agentId }: { agentId: string }) {
  const queryClient = useQueryClient();

  const { data, isLoading } = useQuery({
    queryKey: ["agent-cve", agentId],
    queryFn: () => cveApi.results(agentId).then((r) => r.data),
  });

  const scan = useMutation({
    mutationFn: () => cveApi.trigger(agentId),
    onSuccess: () =>
      queryClient.invalidateQueries({ queryKey: ["agent-cve", agentId] }),
  });

  return (
    <div>
      <div className="flex items-center justify-between mb-4">
        <p className="text-slate-400 text-sm">
          {data?.length ?? 0} vulnerabilities detected
        </p>
        <button
          onClick={() => scan.mutate()}
          disabled={scan.isPending}
          className="flex items-center gap-2 px-4 py-2 bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white rounded-lg text-sm transition"
        >
          {scan.isPending ? (
            <RefreshCw className="w-4 h-4 animate-spin" />
          ) : (
            <Play className="w-4 h-4" />
          )}
          Run CVE Scan
        </button>
      </div>

      {scan.isSuccess && (
        <p className="text-green-400 text-xs mb-3">
          Scan complete — {scan.data?.data.findings ?? 0} findings from{" "}
          {scan.data?.data.received ?? 0} packages.
        </p>
      )}

      <div className="card p-0 overflow-hidden">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-slate-700 text-slate-400 text-left">
              {["CVE", "Software", "Installed", "Fixed In", "CVSS", "Severity"].map(
                (h) => (
                  <th key={h} className="px-4 py-3 font-medium">{h}</th>
                )
              )}
            </tr>
          </thead>
          <tbody>
            {isLoading ? (
              <tr>
                <td colSpan={6} className="px-4 py-8 text-center text-slate-500">
                  Loading CVE results...
                </td>
              </tr>
            ) : (data?.length ?? 0) === 0 ? (
              <tr>
                <td colSpan={6} className="px-4 py-8 text-center text-slate-500">
                  No CVE findings. Run a scan after the agent reports its inventory.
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
                    <td className="px-4 py-2.5 font-mono text-blue-400">
                      {r.reference_id}
                    </td>
                    <td className="px-4 py-2.5 text-white">{String(d.software ?? "—")}</td>
                    <td className="px-4 py-2.5 font-mono text-slate-300">
                      {String(d.installed_version ?? "—")}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-green-400">
                      {String(d.fixed_version ?? "—")}
                    </td>
                    <td className="px-4 py-2.5 text-slate-300">
                      {String(d.cvss_score ?? "—")}
                    </td>
                    <td className="px-4 py-2.5">
                      <span className={severityBadge(d.severity as string)}>
                        {String(d.severity ?? "N/A")}
                      </span>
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
