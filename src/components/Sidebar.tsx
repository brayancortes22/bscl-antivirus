import { Activity, ArchiveRestore, Search, Settings, ShieldCheck } from "lucide-react";
import type { NavSection } from "../types/antivirus";

interface SidebarProps {
  active: NavSection;
  onSelect: (section: NavSection) => void;
  quarantineCount: number;
  processAlertCount: number;
}

const NAV_ITEMS: Array<{ id: NavSection; label: string; icon: typeof ShieldCheck }> = [
  { id: "shield", label: "Escudo", icon: ShieldCheck },
  { id: "scanner", label: "Analizador", icon: Search },
  { id: "processes", label: "Procesos", icon: Activity },
  { id: "quarantine", label: "Cuarentena", icon: ArchiveRestore },
  { id: "settings", label: "Ajustes", icon: Settings },
];

export function Sidebar({
  active,
  onSelect,
  quarantineCount,
  processAlertCount,
}: SidebarProps) {
  return (
    <aside className="rail" aria-label="Navegación principal">
      <div className="brand">
        <img
          src="/logo.png"
          alt="Logo de BSCL Antivirus"
          width={32}
          height={32}
          style={{ borderRadius: "8px", flexShrink: 0, display: "block" }}
        />
        <div>
          <h1 className="brand-title">BSCL Antivirus</h1>
          <div className="brand-sub">Escudo User-Space</div>
        </div>
      </div>

      <nav className="nav-list">
        {NAV_ITEMS.map(({ id, label, icon: Icon }) => {
          const badge =
            id === "quarantine" && quarantineCount > 0
              ? quarantineCount
              : id === "processes" && processAlertCount > 0
                ? processAlertCount
                : null;
          return (
            <button
              key={id}
              type="button"
              className={`nav-btn ${active === id ? "active" : ""}`}
              onClick={() => onSelect(id)}
              aria-current={active === id ? "page" : undefined}
            >
              <Icon size={17} aria-hidden="true" />
              <span>{label}</span>
              {badge !== null && <span className="nav-badge">{badge}</span>}
            </button>
          );
        })}
      </nav>
    </aside>
  );
}
