# config/ — Package Invariants

Package invariants for `github.com/dustedcodes/go-pkg/config/...` (see root `AGENTS.md` for global engineering standards).

| Directory | Purpose | Key Invariants (Do Not Regress) |
|---|---|---|
| `config/dotenv` | `.env` loader | Ignores `#` comment lines and blank lines, strips ` #` inline comments after unquoted values or closing quotes (`#` inside quotes and without preceding whitespace is literal), handles CRLF, BOM and `export`, strips matching quotes and rejects unterminated quotes or text after a closing quote, validates keys against `[-._a-zA-Z][-._a-zA-Z0-9]*`, rejects NUL bytes, parses the whole file before setting anything, does not overwrite pre-existing env vars, never echoes raw lines in parse errors; `Load` requires the file while `LoadOptional` ignores only `os.ErrNotExist`. |
| `config/env` | Typed env getters | Every getter trims whitespace and treats unset/empty/blank as absent (raw access is `os.LookupEnv`); typed getters share one generic `parse` helper; clean fallbacks (copied slices), reject `NaN`/`Inf` in float parsers, wrap `ErrNotSet`/`ErrInvalidValue` without echoing raw values, keep zero external dependencies. |
