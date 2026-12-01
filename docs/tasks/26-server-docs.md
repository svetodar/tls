# task 26 — server docs and API surface (stage S6)

Status: done (2026-12-01). Documentation. Dependencies: 21–25. Milestone H,
stage S6 of `docs/plan-server.md`.

## Goal

Make the documentation describe the server that was actually shipped: units,
layers, data flow, scope and the milestone record.

## What to update

- `docs/architecture.md` — the new units (`tls.privkey`, `tls.tls12server`,
  `tls.tls13server`, `tls.tlsserversocket`), the layer diagram, and a data-flow
  section for an accepted connection (accept → handshake → application data →
  `close_notify`).
- `docs/progress.md` — milestone H notes: what was implemented, which vectors
  and references were used, the `openssl s_client` results, and any limitations
  carried forward (HelloRetryRequest, resumption, mutual TLS, ALPN).
- `README.md` — the unit table, the milestone table (H → done), and the scope
  paragraph.
- `docs/tasks/21…26.md` — status lines and acceptance criteria checked off.
- `docs/plan.md` and `docs/plan-server.md` — stage statuses.
- `AGENTS.md` — only if the scope or the rules changed while implementing.

## Acceptance criteria

- [x] Every new public unit appears in the README unit table and in
      `docs/architecture.md` with its dependencies.
- [x] The layer diagram in `AGENTS.md`, `docs/plan.md` and
      `docs/architecture.md` agrees with the actual `uses` clauses.
- [x] `docs/progress.md` records the milestone H test counts and the
      independent references used.
- [x] No doc claims a capability that is not implemented (resumption, HRR,
      mutual TLS, ALPN enforcement, threading).
