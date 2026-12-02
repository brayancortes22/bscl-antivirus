import { AlertTriangle, ChevronDown, ChevronUp, ShieldAlert, ShieldCheck } from "lucide-react";
import { useState } from "react";
import type { FullScanOutcome } from "../types/antivirus";

interface ThreatDecisionCardProps {
  outcome: FullScanOutcome;
  remainingCount?: number;
  onQuarantine: () => void;
  onAllowOnce: () => void;
  onExclude: () => void;
}

export function ThreatDecisionCard({
  outcome,
  remainingCount = 0,
  onQuarantine,
  onAllowOnce,
  onExclude,
}: ThreatDecisionCardProps) {
  const [showTech, setShowTech] = useState(false);
  const { report, intel, auto_quarantined_id } = outcome;
  const isClean = report.verdict === "clean" && !intel.known_malicious;
  const isCritical = report.verdict === "critical" || intel.known_malicious;

  return (
    <section
      className="panel"
      aria-live="polite"
      style={{
        borderColor: isCritical ? "var(--signal-danger)" : isClean ? "var(--signal-safe)" : "var(--signal-warn)",
      }}
    >
      <div className="panel-header">
        <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
          {isClean ? (
            <ShieldCheck size={24} color="var(--signal-safe)" aria-hidden="true" />
          ) : isCritical ? (
            <ShieldAlert size={24} color="var(--signal-danger)" aria-hidden="true" />
          ) : (
            <AlertTriangle size={24} color="var(--signal-warn)" aria-hidden="true" />
          )}
          <div>
            <div style={{ fontSize: "16px", fontWeight: 650 }}>
              {isClean ? "Archivo seguro" : isCritical ? "Amenaza detectada" : "Revisión recomendada"}
              {remainingCount > 0 ? ` · ${remainingCount} más por revisar` : ""}
            </div>
            <div style={{ fontSize: "13px", color: "var(--text-secondary)" }}>
              {report.file_name}
              {report.detected_kind === "pe_executable" &&
                (report.is_signed_trusted ? " · Firma digital verificada" : " · Sin firma digital verificada")}
              {report.findings.some((f) => f.id.startsWith("defender.")) && " · Alerta Windows Defender"}
            </div>
          </div>
        </div>

        <span className={`pill ${isCritical ? "pill-danger" : isClean ? "pill-safe" : "pill-warn"}`}>
          {isCritical ? "Peligro" : isClean ? "Seguro" : "Revisar"} · {report.risk_score}/100
        </span>
      </div>

      <div className="divider-row">
        <p style={{ margin: 0, color: "var(--text-primary)", fontSize: "14px" }}>{report.summary_human}</p>
        {report.findings.length > 0 && (
          <ul style={{ margin: "10px 0 0", paddingLeft: "18px", color: "var(--text-secondary)", fontSize: "13.5px" }}>
            {report.findings.map((f, idx) => (
              <li key={`${f.id}-${idx}`} style={{ marginBottom: "5px" }}>
                <strong style={{ color: "var(--text-primary)" }}>{f.title_human}:</strong> {f.explanation_human}
              </li>
            ))}
          </ul>
        )}
      </div>

      <div className="divider-row" style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: "10px" }}>
        <button type="button" className="btn" onClick={() => setShowTech((v) => !v)}>
          {showTech ? <ChevronUp size={15} /> : <ChevronDown size={15} />}
          <span>{showTech ? "Ocultar detalle técnico" : "Ver detalle técnico"}</span>
        </button>

        <div style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
          {!isClean && !auto_quarantined_id && (
            <button type="button" className="btn btn-danger" onClick={onQuarantine}>
              Bloquear y aislar
            </button>
          )}
          {auto_quarantined_id && (
            <span className="pill pill-danger">Aislado en Cuarentena AES-256</span>
          )}
          {!isClean && (
            <button type="button" className="btn btn-warn" onClick={onExclude}>
              Confiar siempre
            </button>
          )}
          <button type="button" className="btn" onClick={onAllowOnce}>
            {isClean ? "Cerrar" : remainingCount > 0 ? "Omitir y ver siguiente" : "Permitir esta vez"}
          </button>
        </div>
      </div>

      {showTech && (
        <div className="divider-row mono" style={{ color: "var(--text-secondary)", fontSize: "12px", wordBreak: "break-all" }}>
          <div>Tipo: {report.detected_kind} · Entropía: {report.entropy.toFixed(2)}/8.00 · Internos: {report.scanned_inner_items} · Tiempo: {report.duration_ms} ms</div>
          <div>SHA-256: {report.sha256}</div>
          <div>Reputación hash: {intel.source}{intel.family ? ` (${intel.family})` : ""}</div>
          {report.yara_matches.length > 0 && <div>Reglas YARA-X: {report.yara_matches.join(", ")}</div>}
          {report.findings.map((f, idx) => (
            <div key={`tech-${idx}`}>• {f.technical_evidence}</div>
          ))}
        </div>
      )}
    </section>
  );
}
