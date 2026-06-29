"use client";
import { useState } from "react";
import { useParams } from "next/navigation";
import Link from "next/link";
import { useQuery } from "@tanstack/react-query";
import { agentsApi } from "@/lib/api";
import { ArrowLeft, Boxes, Bug, ShieldCheck, Server } from "lucide-react";
import { formatDistanceToNow } from "date-fns";
import SoftwareTab from "./SoftwareTab";
import CveTab from "./CveTab";
import ScaTab from "./ScaTab";

type TabKey = "software" | "cve" | "sca";

const TABS: { key: TabKey; label: string; icon: typeof Boxes }[] = [
  { key: "software", label: "Software", icon: Boxes },
  { key: "cve", label: "CVE Results", icon: Bug },
  { key: "sca", label: "SCA Results", icon: ShieldCheck },
];

export default function AgentDetailPage() {
  const params = useParams();
  const agentId = String(params.agentId);
  const [tab, setTab] = useState<TabKey>("software");

  const { data: agent } = useQuery({
    queryKey: ["agent", agentId],
    queryFn: () => agentsApi.get(agentId).then((r) => r.data),
  });

  return (
    <div>
      {/* Back link */}
      <Link
        href="/agents"
        className="inline-flex items-center gap-1 text-slate-400 hover:text-slate-200 text-sm mb-4 transition"
      >
        <ArrowLeft className="w-4 h-4" /> Back to Agents
      </Link>

      {/* Agent header */}
      <div className="card mb-6">
        <div className="flex items-center gap-3">
          <Server className="w-7 h-7 text-blue-400" />
          <div>
            <h1 className="text-2xl font-bold text-white font-mono">
              {agent?.hostname ?? "Loading..."}
            </h1>
            <p className="text-slate-400 text-sm mt-0.5">
              {agent?.ip_address} · {agent?.os_type} · {agent?.os_version}
            </p>
          </div>
          <div className="ml-auto text-right text-xs text-slate-500">
            <p>Status: <span className="text-slate-300">{agent?.status}</span></p>
            <p className="mt-0.5">
              Last seen:{" "}
              {agent?.last_seen
                ? formatDistanceToNow(new Date(agent.last_seen), { addSuffix: true })
                : "Never"}
            </p>
          </div>
        </div>
      </div>

      {/* Tabs */}
      <div className="flex gap-1 border-b border-slate-700 mb-4">
        {TABS.map(({ key, label, icon: Icon }) => (
          <button
            key={key}
            onClick={() => setTab(key)}
            className={`flex items-center gap-2 px-4 py-2.5 text-sm font-medium border-b-2 -mb-px transition ${
              tab === key
                ? "border-blue-400 text-blue-400"
                : "border-transparent text-slate-400 hover:text-slate-200"
            }`}
          >
            <Icon className="w-4 h-4" /> {label}
          </button>
        ))}
      </div>

      {/* Tab content */}
      {tab === "software" && <SoftwareTab agentId={agentId} />}
      {tab === "cve" && <CveTab agentId={agentId} />}
      {tab === "sca" && <ScaTab agentId={agentId} />}
    </div>
  );
}
