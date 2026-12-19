# logging/ — Package Invariants

Package invariants for `github.com/dustedcodes/go-pkg/logging/...` (see root `AGENTS.md` for global engineering standards).

| Directory | Purpose | Key Invariants (Do Not Regress) |
|---|---|---|
| `logging/handler/logfmt` | Kubernetes/OTel logfmt `slog.Handler` | Default writer to `os.Stdout`; UTC `RFC3339Nano` timestamps; automatic top-level OTel `trace_id`/`span_id` extraction (including across `WithGroup`, ignoring empty groups) with deduplication; `Color` off by default, synchronized under mutex, escaping C0/C1 controls and preserving user `time`/`level`/`msg` attrs; pass `testing/slogtest.TestHandler`; a nil/zero-value `Handler` is a no-op (`Enabled` false, `Handle` returns `ErrUninitialized`, `WithAttrs`/`WithGroup` return the receiver). |
| `logging/slogctx` | Context logger helpers | Guard `nil` context in `WithLogger`/`With`/`WithAttrs`/`WithGroup`/log helpers; return `slog.Default()` when context is `nil`, missing, or stores a `nil` `*slog.Logger`. |
