# Checklist de UX & Diseño — BSCL Antivirus

- [x] Diseño fiel al mockup de referencia (`DESIGN.md` / `tokens.css`) bajo Hallmark Floor (`sloplint: 0 FAIL, 0 REFLEX, 0 WARN`).
- [x] Cero emojis como iconos estructurales (iconografía SVG consistente vía `lucide-react`).
- [x] Cero gradientes púrpura-azul, cero tarjetas dentro de tarjetas, cero `transition: all`.
- [x] Contraste accesible sobre fondo Obsidian (`#0B0F14` / `#111820`).
- [x] Explicabilidad humana: cada alerta describe en lenguaje claro qué intenta hacer el archivo o proceso y ofrece decisiones claras (*Enviar a Cuarentena*, *Permitir*, *Confiar y Excluir*, *Detener proceso*).
- [x] Estados `:focus-visible`, `prefers-reduced-motion: reduce`, estados vacíos, de carga y error implementados.
- [x] Verificación visual en navegador integrado completada en `1440x900`, `768x900` y `390x844` con 0 errores de consola y 0 desbordamiento horizontal.
