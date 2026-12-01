import { AlertTriangle, ChevronDown, ChevronUp, ShieldAlert, ShieldCheck } from "lucide-react";
import { useState } from "react";
import type { FullScanOutcome } from "../types/antivirus";

interface ThreatDecisionCardProps {
  outcome: FullScanOutcome;
  onQuarantine: () => void;
  onAllowOnce: () => void;
  onExclude: () => void;
}

export function ThreatDecisionCard({
  outcome,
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
        borderColor: isCritical
          ? "var(--signal-danger)"
          : isClean
            ? "var(--signal-safe)"
            : "var(--signal-warn)",
      }}
    >
      <div className="panel-header">
        <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
          {isClean ? (
            <ShieldCheck size={22} color="var(--signal-safe)" aria-hidden="true" />
          ) : isCritical ? (
            <ShieldAlert size={22} color="var(--signal-danger)" aria-hidden="true" />
          ) : (
            <AlertTriangle size={22} color="var(--signal-warn)" aria-hidden="true" />
          )}
          <div>
            <div style={{ fontSize: "16px", fontWeight: 650 }}>
              {isClean ? "Archivo verificado" : "Alerta de Decisión Informada"}
            </div>
            <div style={{ fontSize: "13px", color: "var(--text-secondary)" }}>
              {report.file_name} · Tipo real: {report.detected_kind}
              {report.detected_kind === "pe_executable" &&
                (report.is_signed_trusted ? " · Firma digital verificada" : " · Sin firma digital verificada")}
              {` · ${report.duration_ms} ms`}
            </div>
          </div>
        </div>

        <span
          className={`pill ${isCritical ? "pill-danger" : isClean ? "pill-safe" : "pill-warn"}`}
        >
          {isCritical ? "Crítico" : isClean ? "Limpio" : "Sospechoso"} ({report.risk_score}/100)
        </span>
      </div>

      <div className="divider-row">
        <div style={{ fontSize: "14.5px", fontWeight: 550, marginBottom: "6px" }}>
          Qué hace este archivo:
        </div>
        <p style={{ margin: 0, color: "var(--text-primary)" }}>{report.summary_human}</p>

        {report.findings.length > 0 && (
          <ul style={{ margin: "12px 0 0", paddingLeft: "18px", color: "var(--text-secondary)" }}>
            {report.findings.map((f, idx) => (
              <li key={`${f.id}-${idx}`} style={{ marginBottom: "6px" }}>
                <strong style={{ color: "var(--text-primary)" }}>{f.title_human}:</strong>{" "}
                {f.explanation_human}
              </li>
            ))}
          </ul>
        )}
      </div>

      <div className="divider-row" style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: "10px" }}>
        <span className="pill mono">SHA-256: {report.sha256.slice(0, 14)}...{report.sha256.slice(-8)}</span>

        <div style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
          <button type="button" className="btn" onClick={() => setShowTech((v) => !v)}>
            {showTech ? <ChevronUp size={15} /> : <ChevronDown size={15} />}
            <span>Detalle técnico</span>
          </button>

          {!isClean && !auto_quarantined_id && (
            <button type="button" className="btn btn-danger" onClick={onQuarantine}>
              Enviar a Cuarentena
            </button>
          )}

          {auto_quarantined_id && (
            <span className="pill pill-danger">Aislado automáticamente en Cuarentena AES-256</span>
          )}

          <button type="button" className="btn" onClick={onAllowOnce}>
            {isClean ? "Cerrar" : "Permitir esta vez"}
          </button>

          {!isClean && (
            <button type="button" className="btn btn-warn" onClick={onExclude}>
              Confiar y Excluir
            </button>
          )}
        </div>
      </div>

      {showTech && (
        <div className="divider-row mono" style={{ color: "var(--text-secondary)", fontSize: "12px" }}>
          <div>Entropía Shannon: {report.entropy.toFixed(2)} / 8.00 | Elementos internos escaneados: {report.scanned_inner_items}</div>
          <div>Reputación hash: {intel.source}{intel.family ? ` (${intel.family})` : ""}</div>
          {report.yara_matches.length > 0 && (
            <div>Reglas YARA-X: {report.yara_matches.join(", ")}</div>
          )}
          {report.findings.map((f, idx) => (
            <div key={`tech-${idx}`}>• {f.technical_evidence}</div>
          ))}
        </div>
      )}
    </section>
  );
}
