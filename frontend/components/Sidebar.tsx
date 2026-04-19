"use client";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import {
  Shield,
  Monitor,
  ScanLine,
  AlertTriangle,
  Wrench,
  FileText,
  LogOut,
} from "lucide-react";
import Cookies from "js-cookie";
import { clsx } from "clsx";

const navItems = [
  { href: "/agents",      label: "Agents",      icon: Monitor },
  { href: "/scans",       label: "Scan Results", icon: ScanLine },
  { href: "/alerts",      label: "Alerts",       icon: AlertTriangle },
  { href: "/remediation", label: "Remediation",  icon: Wrench },
  { href: "/audit",       label: "Audit Logs",   icon: FileText },
];

export default function Sidebar() {
  const pathname = usePathname();
  const router = useRouter();

  const handleLogout = () => {
    Cookies.remove("admin_token");
    router.push("/login");
  };

  return (
    <aside className="w-64 min-h-screen bg-slate-900 border-r border-slate-800 flex flex-col">
      {/* Brand */}
      <div className="p-6 border-b border-slate-800">
        <div className="flex items-center gap-3">
          <div className="p-2 bg-blue-600/20 rounded-lg">
            <Shield className="w-5 h-5 text-blue-400" />
          </div>
          <div>
            <p className="font-bold text-white text-sm">DATN Security</p>
            <p className="text-xs text-slate-500">Compliance Platform</p>
          </div>
        </div>
      </div>

      {/* Navigation */}
      <nav className="flex-1 p-4 space-y-1">
        {navItems.map(({ href, label, icon: Icon }) => {
          const active = pathname.startsWith(href);
          return (
            <Link
              key={href}
              href={href}
              className={clsx(
                "flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition",
                active
                  ? "bg-blue-600/20 text-blue-400 border border-blue-500/20"
                  : "text-slate-400 hover:text-white hover:bg-slate-800"
              )}
            >
              <Icon className="w-4 h-4" />
              {label}
            </Link>
          );
        })}
      </nav>

      {/* Logout */}
      <div className="p-4 border-t border-slate-800">
        <button
          onClick={handleLogout}
          className="flex items-center gap-3 px-3 py-2.5 w-full rounded-lg text-sm text-slate-400 hover:text-red-400 hover:bg-red-500/10 transition"
        >
          <LogOut className="w-4 h-4" />
          Sign Out
        </button>
      </div>
    </aside>
  );
}
