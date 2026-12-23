# peelr

[![Go](https://img.shields.io/badge/Go-1.21%2B-00ADD8?style=flat&logo=go)](https://go.dev/)
[![Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen?style=flat)](go.mod)
[![License](https://img.shields.io/badge/license-MIT-blue?style=flat)](LICENSE)
[![Release](https://img.shields.io/badge/release-v1.0.0-orange?style=flat)](https://github.com/ibfavas/peelr/releases)

Zero-dependency Go JavaScript security scanner with a CLI and an embedded local Web UI. Peelr fetches or reads JavaScript, reports exposed secrets, dangerous DOM sinks, endpoints, parameters, paths, and source maps, and tracks findings across scans with history and diffs.

![peelr terminal scan output](assets/peelr-cli.png)

## Web UI

The local Web UI is embedded in the binary and works offline with no CDN or external assets. Paste URLs, upload a URL list, or analyze local `.js` files; filter by category, source, severity, diff state, or search text; inspect trimmed match context; copy values; dismiss noise; export JSON or CSV; and review history snapshots.

![peelr Web UI scan launcher](assets/peelr-web-input.png)

![peelr Web UI showing scan results and filters](assets/peelr-web-console.png)

![peelr Web UI filtered to source map findings](assets/peelr-web-filtered.png)

## Install

### Go install

```bash
go install github.com/ibfavas/peelr/cmd/peelr@latest
```

Installs `peelr` into `$GOPATH/bin` (or `$GOBIN` when set).

### Install script (Linux/macOS, no sudo)

```bash
curl -fsSL https://raw.githubusercontent.com/ibfavas/peelr/main/install.sh | sh
```

The script detects `linux/amd64`, `linux/arm64`, `darwin/amd64`, or `darwin/arm64`, downloads the matching release archive, verifies its SHA-256 against the release `sha256sums.txt`, and installs the binary to `~/.local/bin/peelr`. If `~/.local/bin` is not on your `PATH`, it prints:

```bash
export PATH="$HOME/.local/bin:$PATH"
```

It also works from a checkout (`./install.sh`) and accepts `VERSION=1.0.0` to pin a release or `INSTALL_DIR` to choose another destination. Release archives are static (`CGO_ENABLED=0`) builds published by the `v*` tag workflow.

### Build from source

```bash
git clone https://github.com/ibfavas/peelr.git
cd peelr
go build -o peelr ./cmd/peelr
mkdir -p ~/.local/bin
install -m 0755 peelr ~/.local/bin/peelr
export PATH="$HOME/.local/bin:$PATH"
peelr --version
```

Peelr uses only the Go standard library (`go 1.21+`).

## Usage

### Scan JavaScript

```bash
peelr --url https://target.com/static/app.js
peelr --file js_urls.txt
peelr --js-file ./bundle.js
peelr --js-file ./dist
peelr --js-file ./a.js,./b.js
```

`--file` expects one JavaScript URL per line. `--js-file` accepts a JavaScript file, a directory of `.js` files, or comma-separated paths. Any `http(s)` URL can be scanned, even if it does not end in `.js`.

### Pipelines and stdin

```bash
cat js_urls.txt | peelr
katana | grep '\.js$' | peelr
katana -u https://target.com | grep '\.js$' | peelr
```

Piped input is consumed to EOF, non-`http(s)` lines are ignored, and duplicates are removed. `--url`, `--file`, positional URL arguments, and stdin can be combined.

### Output formats and filters

```bash
peelr --url https://target.com/app.js --format table
peelr --url https://target.com/app.js --format json
peelr --url https://target.com/app.js --format plain
peelr --url https://target.com/app.js --min-severity high
peelr --url https://target.com/app.js --diff
```

The table format groups findings by severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`) with per-file severity counts and aligned columns. `json` includes the API contract used by the Web UI and history store, including trimmed `snippet` and `context` windows for minified single-line matches. `plain` is tab-separated for scripting. `--no-color` is accepted for pipelines; Peelr emits plain text without ANSI escapes.

### Web UI

```bash
peelr
# http://127.0.0.1:8080
```

```bash
peelr --listen 0.0.0.0 --port 9000
```

The Web UI supports pasted URLs, URL list uploads, local `.js` uploads, async job progress, source/category/severity/diff/search filters, one-click value copy, JSON/CSV export, and `~/.peelr/history` snapshots. When a saved snapshot matches the loaded live scan, the UI compares them and marks new and resolved findings.

### History and diffs

Scan history is stored in `~/.peelr/history/`.

```bash
peelr --history
peelr --url https://target.com/app.js --diff
peelr --clear-history
```

`--diff` compares the current scan against the previous snapshot for the same source and reports new, gone, and unchanged findings.

## Flags

| Flag | Description |
|---|---|
| `--url <url>` | Scan a single JavaScript URL |
| `--file <path>` | Read JavaScript URLs from a file, one per line |
| `--js-file <path>` | Scan a local `.js` file, directory, or comma-separated paths |
| `--format <format>` | Output format: `table` (default), `json`, or `plain` |
| `--min-severity <level>` | Show findings at or above `critical`, `high`, `medium`, `low`, or `info` |
| `--diff` | Compare results with the previous scan |
| `--history` | List saved scans |
| `--clear-history` | Delete saved history |
| `--workers <n>` | Concurrent fetch workers for URL mode (default `4`) |
| `--silent` | Suppress the banner and progress output |
| `--no-color` | Disable color output (output is already plain; accepted for scripts) |
| `--listen <addr>` | Web UI listen address (default `127.0.0.1`) |
| `--port <n>` | Web UI port (default `8080`) |
| `--version` | Print version and exit |

## Detections

| Category | What Peelr reports |
|---|---|
| `api_keys` | AWS keys, Google API keys, GitHub/GitLab tokens, OpenAI and Stripe keys, Slack tokens/webhooks, Firebase refs, JWTs, SendGrid keys, generic API keys/access tokens |
| `credentials` | Hardcoded passwords/usernames/secrets, bearer and basic auth headers, database connection strings, private key blocks |
| `xss` | `innerHTML`/`outerHTML`, `document.write`, `eval`, `new Function`, `dangerouslySetInnerHTML`, jQuery HTML sinks, `insertAdjacentHTML`, `srcdoc`, `postMessage` handlers, `document.domain`, location redirect sinks |
| `endpoints` | `fetch`, `axios`, XHR `open()`, jQuery AJAX calls, endpoint literals, WebSocket endpoints |
| `source_maps` | `sourceMappingURL=` comments and `.js.map` paths |
| `parameters` | URL query parameters and sensitive-named function parameters |
| `paths` | Unix and Windows paths, S3 references, sensitive filenames |
| `emails` | Email addresses, excluding example/test domains |
| `comments` | `TODO`, `FIXME`, `HACK`, and security-related comments |

Findings carry severity and confidence. Placeholder and sample values, low-entropy filler, oversized base64 blobs, code fragments, vendor namespace URLs, MIME types, and unrelated query-like strings are filtered or downgraded to cut noise in minified bundles.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Scan completed with no high or critical findings |
| `1` | At least one high or critical finding was reported |
| `2` | Bad flags, invalid format/min-severity, or unreadable input file/missing `--js-file` path |
| `3` | A source could not be fetched or read, or the Web UI server failed to start |

## Limits and tradeoffs

Peelr is intentionally a fast, zero-dependency triage tool, not a full JavaScript security engine.

- Detection is regex and literal-scoped heuristics, not an AST parser or data-flow analysis. Peelr does not execute JavaScript, so findings are leads to verify manually.
- Generic patterns can still produce false positives; entropy checks, placeholder filtering, and whole-token identifier matching reduce noise but do not eliminate it.
- Minified single-line bundles are scanned in overlapping chunks with quote-safe literal extraction. Match snippets and context are trimmed to roughly 110-character windows around the match; line numbers point to the bundle line, not original source.
- Findings are capped at 400 per category and 3,000 per source; dropped counts are reported in `summary.truncated`.
- Source map findings only report references (`sourceMappingURL=` and `.js.map` paths); Peelr does not fetch or parse source maps.
- There is no crawler, domain discovery, archive expansion, or browser automation. You supply JavaScript URLs, URL lists, or local files.
- The Web UI binds to `127.0.0.1` by default and has no authentication. Do not expose it to untrusted networks.
- Prebuilt release targets are `linux/amd64`, `linux/arm64`, `darwin/amd64`, and `darwin/arm64`.

## License

MIT. See [LICENSE](LICENSE).
