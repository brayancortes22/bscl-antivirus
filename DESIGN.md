# DESIGN.md — BSCL Antivirus Visual System

## Dirección Estética (Refero AAA + Hallmark Floor)
- **Personalidad:** Consola de seguridad sobria, precisa y tranquilizadora (estilo Linear / 1Password / CrowdStrike).
- **Principios:** Cero gradientes púrpura-azul, cero tarjetas anidadas dentro de tarjetas, cero emojis como iconos, cero `transition: all`. Tipografía geométrica limpia y jerarquía óptica nítida.

## Tokens de Color (`:root`)
```css
:root {
  --bg-canvas: #0B0F14;
  --bg-surface: #111820;
  --bg-elevated: #17202B;
  --bg-hover: rgba(255, 255, 255, 0.04);

  --border-subtle: rgba(255, 255, 255, 0.08);
  --border-strong: rgba(255, 255, 255, 0.16);

  --text-primary: #F1F5F9;
  --text-secondary: #94A3B8;
  --text-muted: #64748B;

  --signal-safe: #10B981;
  --signal-safe-soft: rgba(16, 185, 129, 0.12);
  --signal-warn: #F59E0B;
  --signal-warn-soft: rgba(245, 158, 11, 0.14);
  --signal-danger: #EF4444;
  --signal-danger-soft: rgba(239, 68, 68, 0.14);
  --accent-primary: #38BDF8;
  --accent-on-primary: #06131F;

  --font-sans: "Inter", "Segoe UI", system-ui, sans-serif;
  --font-mono: "JetBrains Mono", "Cascadia Code", monospace;

  --radius-sm: 6px;
  --radius-md: 10px;
  --radius-lg: 14px;
  --ease-out-expo: cubic-bezier(0.16, 1, 0.3, 1);
}
```

## Reglas de Interacción y Accesibilidad
- Contraste mínimo `4.5:1` en todo texto informativo.
- `:focus-visible` instantáneo de `2px solid var(--accent-primary)` en todos los botones e ítems navegables.
- Soporte estricto para `prefers-reduced-motion: reduce`.
- Explicación de amenazas en dos niveles: **Resumen humano directo** (*Qué intenta hacer el programa*) + **Evidencia técnica colapsable** (reglas YARA, objetos PDF, imports PE, SHA-256).
