"use client";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import Link from "next/link";
import { agentsApi, Agent } from "@/lib/api";
import { Monitor, RefreshCw, Trash2 } from "lucide-react";
import { formatDistanceToNow } from "date-fns";

function StatusBadge({ status }: { status: Agent["status"] }) {
  const cls = status === "Online"
    ? "badge-online"
    : status === "Offline"
    ? "badge-offline"
    : "badge-revoked";
  return <span className={cls}>{status}</span>;
}

export default function AgentsPage() {
  const queryClient = useQueryClient();
  const { data, isLoading, refetch } = useQuery({
    queryKey: ["agents"],
    queryFn: () => agentsApi.list().then((r) => r.data),
  });

  const revoke = useMutation({
    mutationFn: (id: string) => agentsApi.revoke(id),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["agents"] }),
  });

  return (
    <div>
      {/* Header */}
      <div className="flex items-center justify-between mb-6">
        <div>
          <h1 className="text-2xl font-bold text-white flex items-center gap-2">
            <Monitor className="w-6 h-6 text-blue-400" /> Enrolled Agents
          </h1>
          <p className="text-slate-400 text-sm mt-1">
            {data?.total ?? 0} agents registered
          </p>
        </div>
        <button
          onClick={() => refetch()}
          className="flex items-center gap-2 px-4 py-2 bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-300 rounded-lg text-sm transition"
        >
          <RefreshCw className="w-4 h-4" /> Refresh
        </button>
      </div>

      {/* Stats strip */}
      <div className="grid grid-cols-3 gap-4 mb-6">
        {[
          { label: "Online",  color: "text-green-400", filter: "Online"  },
          { label: "Offline", color: "text-red-400",   filter: "Offline" },
          { label: "Revoked", color: "text-gray-400",  filter: "Revoked" },
        ].map(({ label, color, filter }) => (
          <div key={label} className="card text-center">
            <p className={`text-3xl font-bold ${color}`}>
              {data?.items.filter((a) => a.status === filter).length ?? 0}
            </p>
            <p className="text-slate-400 text-sm mt-1">{label}</p>
          </div>
        ))}
      </div>

      {/* Table */}
      <div className="card p-0 overflow-hidden">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-slate-700 text-slate-400 text-left">
              {["Hostname", "IP Address", "OS", "Status", "Last Seen", "Action"].map((h) => (
                <th key={h} className="px-4 py-3 font-medium">{h}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {isLoading ? (
              <tr>
                <td colSpan={6} className="px-4 py-8 text-center text-slate-500">
                  Loading agents...
                </td>
              </tr>
            ) : data?.items.map((agent) => (
              <tr key={agent.agent_id} className="border-b border-slate-700/50 hover:bg-slate-700/30 transition">
                <td className="px-4 py-3 font-mono">
                  <Link
                    href={`/agents/${agent.agent_id}`}
                    className="text-blue-400 hover:text-blue-300 hover:underline"
                  >
                    {agent.hostname}
                  </Link>
                </td>
                <td className="px-4 py-3 text-slate-300">{agent.ip_address}</td>
                <td className="px-4 py-3 text-slate-300">{agent.os_type}</td>
                <td className="px-4 py-3"><StatusBadge status={agent.status} /></td>
                <td className="px-4 py-3 text-slate-400">
                  {agent.last_seen
                    ? formatDistanceToNow(new Date(agent.last_seen), { addSuffix: true })
                    : "Never"}
                </td>
                <td className="px-4 py-3">
                  <button
                    onClick={() => revoke.mutate(agent.agent_id)}
                    disabled={agent.status === "Revoked"}
                    className="flex items-center gap-1 text-red-400 hover:text-red-300 disabled:opacity-30 text-xs transition"
                  >
                    <Trash2 className="w-3.5 h-3.5" /> Revoke
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
