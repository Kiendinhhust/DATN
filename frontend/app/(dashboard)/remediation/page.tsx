"use client";
import { useQuery } from "@tanstack/react-query";
import { remediationApi, RemediationJob } from "@/lib/api";
import { Wrench, CheckCircle, XCircle, Clock, Loader } from "lucide-react";
import { formatDistanceToNow } from "date-fns";

function JobStatusBadge({ status }: { status: RemediationJob["status"] }) {
  const map = {
    PENDING:  { icon: Clock,        cls: "bg-yellow-500/20 text-yellow-400 border-yellow-500/30" },
    RUNNING:  { icon: Loader,       cls: "bg-blue-500/20 text-blue-400 border-blue-500/30" },
    SUCCESS:  { icon: CheckCircle,  cls: "bg-green-500/20 text-green-400 border-green-500/30" },
    FAILED:   { icon: XCircle,      cls: "bg-red-500/20 text-red-400 border-red-500/30" },
    ROLLBACK: { icon: XCircle,      cls: "bg-orange-500/20 text-orange-400 border-orange-500/30" },
  };
  const { icon: Icon, cls } = map[status] ?? map.PENDING;
  return (
    <span className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-xs font-medium border ${cls}`}>
      <Icon className="w-3 h-3" />
      {status}
    </span>
  );
}

export default function RemediationPage() {
  const { data: jobs = [], isLoading } = useQuery({
    queryKey: ["remediation-jobs"],
    queryFn: () => remediationApi.listJobs().then((r) => r.data),
  });

  const stats = {
    total: jobs.length,
    pending: jobs.filter((j) => j.status === "PENDING").length,
    success: jobs.filter((j) => j.status === "SUCCESS").length,
    failed: jobs.filter((j) => j.status === "FAILED").length,
  };

  return (
    <div>
      <div className="flex items-center justify-between mb-6">
        <h1 className="text-2xl font-bold text-white flex items-center gap-2">
          <Wrench className="w-6 h-6 text-blue-400" /> Remediation Jobs
        </h1>
        <p className="text-slate-400 text-sm">
          1-Click Fix history and status tracking
        </p>
      </div>

      {/* Stats */}
      <div className="grid grid-cols-4 gap-4 mb-6">
        {[
          { label: "Total Jobs",  value: stats.total,   color: "text-blue-400" },
          { label: "Pending",     value: stats.pending,  color: "text-yellow-400" },
          { label: "Successful",  value: stats.success,  color: "text-green-400" },
          { label: "Failed",      value: stats.failed,   color: "text-red-400" },
        ].map(({ label, value, color }) => (
          <div key={label} className="card text-center">
            <p className={`text-3xl font-bold ${color}`}>{value}</p>
            <p className="text-slate-400 text-sm mt-1">{label}</p>
          </div>
        ))}
      </div>

      {/* Jobs Table */}
      <div className="card p-0 overflow-hidden">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-slate-700 text-slate-400 text-left">
              {["Job ID", "Agent", "Policy", "Status", "Exit Code", "Created"].map(h => (
                <th key={h} className="px-4 py-3 font-medium">{h}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {isLoading ? (
              <tr><td colSpan={6} className="px-4 py-8 text-center text-slate-500">Loading jobs...</td></tr>
            ) : jobs.length === 0 ? (
              <tr><td colSpan={6} className="px-4 py-16 text-center text-slate-500">
                No remediation jobs yet. Trigger a 1-Click Fix from the Scan Results page.
              </td></tr>
            ) : jobs.map((job: RemediationJob) => (
              <tr key={job.job_id} className="border-b border-slate-700/50 hover:bg-slate-700/20 transition">
                <td className="px-4 py-3 font-mono text-xs text-slate-400">{job.job_id.slice(0, 8)}…</td>
                {/* ── Agent column: hostname + IP (consistent with Scan Results page) ── */}
                <td className="px-4 py-3">
                  <span
                    className="font-mono text-xs text-slate-200 block truncate max-w-[140px]"
                    title={`${job.hostname} — ${job.ip_address}`}
                  >
                    {job.hostname}
                  </span>
                  <span className="font-mono text-xs text-slate-500 block">{job.ip_address}</span>
                </td>
                <td className="px-4 py-3 text-xs text-slate-300">{job.policy_id.slice(0, 8)}…</td>
                <td className="px-4 py-3"><JobStatusBadge status={job.status} /></td>
                <td className="px-4 py-3 text-slate-400 text-xs">
                  {job.exit_code !== null ? (
                    <span className={job.exit_code === 0 ? "text-green-400" : "text-red-400"}>
                      {job.exit_code}
                    </span>
                  ) : "—"}
                </td>
                <td className="px-4 py-3 text-slate-500 text-xs">
                  {formatDistanceToNow(new Date(job.created_at), { addSuffix: true })}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
