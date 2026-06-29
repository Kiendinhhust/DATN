"use client";
import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { inventoryApi } from "@/lib/api";
import { Search } from "lucide-react";

export default function SoftwareTab({ agentId }: { agentId: string }) {
  const [q, setQ] = useState("");

  const { data, isLoading } = useQuery({
    queryKey: ["agent-software", agentId],
    queryFn: () => inventoryApi.agentSoftware(agentId).then((r) => r.data),
  });

  const filtered = (data ?? []).filter((s) =>
    q ? s.name.toLowerCase().includes(q.toLowerCase()) : true
  );

  return (
    <div>
      {/* Search bar */}
      <div className="flex items-center justify-between mb-4">
        <p className="text-slate-400 text-sm">
          {filtered.length} of {data?.length ?? 0} packages
        </p>
        <div className="relative">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="Filter by name..."
            className="bg-slate-800 border border-slate-700 rounded-lg pl-9 pr-3 py-2 text-sm text-slate-200 focus:outline-none focus:border-blue-500 w-64"
          />
        </div>
      </div>

      {/* Table */}
      <div className="card p-0 overflow-hidden">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-slate-700 text-slate-400 text-left">
              {["Name", "Version", "Vendor", "Arch", "Source"].map((h) => (
                <th key={h} className="px-4 py-3 font-medium">{h}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {isLoading ? (
              <tr>
                <td colSpan={5} className="px-4 py-8 text-center text-slate-500">
                  Loading inventory...
                </td>
              </tr>
            ) : filtered.length === 0 ? (
              <tr>
                <td colSpan={5} className="px-4 py-8 text-center text-slate-500">
                  No software collected yet for this agent.
                </td>
              </tr>
            ) : (
              filtered.map((s) => (
                <tr
                  key={s.software_id}
                  className="border-b border-slate-700/50 hover:bg-slate-700/30 transition"
                >
                  <td className="px-4 py-2.5 font-mono text-white">{s.name}</td>
                  <td className="px-4 py-2.5 text-slate-300 font-mono">{s.version}</td>
                  <td className="px-4 py-2.5 text-slate-400">{s.vendor ?? "—"}</td>
                  <td className="px-4 py-2.5 text-slate-400">{s.architecture ?? "—"}</td>
                  <td className="px-4 py-2.5">
                    <span className="bg-slate-700 text-slate-300 text-xs px-2 py-0.5 rounded">
                      {s.source}
                    </span>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
