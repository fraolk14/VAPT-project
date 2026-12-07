# Plugins

Two kinds of plugins extend the scanners.

## HTTP checks (no code)

An administrator adds them in the console (Integrations > Plugins > Add HTTP check) or through
`POST /api/v1/platform/plugins`. A check sends up to five requests to paths of the scanned site
and reports one finding when its matchers hit:

```json
{
  "name": "Exposed .git directory",
  "plugin_type": "http_check",
  "config": {
    "severity": "high",
    "requests": [{"method": "GET", "path": "/.git/config"}],
    "matchers": [
      {"type": "status", "status": [200]},
      {"type": "word", "part": "body", "words": ["[core]"]}
    ],
    "matchers_condition": "and",
    "remediation": "Block access to /.git on the web server."
  }
}
```

Matchers: `status` (codes), `word` (words, `condition` and/or, `case_insensitive`), `regex`
(patterns); `part` is body, header or all; `negative: true` inverts a matcher. Requests stay on the
scanned origin, never follow redirects, and cannot set Host, Authorization or Cookie (the scan's own
sign-in is added for authenticated scans). Test a check against an in-scope URL with
`POST /api/v1/platform/plugins/{id}/test {"url": "https://..."}`.

## Python plugins

A Python plugin is a folder here with a `plugin.py` that defines one subclass of
`app.plugin_sdk.VaptPlugin` (see `_examples/security_txt/plugin.py` and `backend/app/plugin_sdk.py`).

- `check_web(url, ctx)` runs on web scans, `check_host(host, ports, ctx)` on network scans,
  `on_findings(findings, ctx)` can enrich or filter every scan's findings before they are stored.
- `ctx.http_get(...)` only reaches the scanned origin.
- Each hook has a time limit (`PLUGIN_TIMEOUT_SECONDS`, default 60). Errors are shown on the plugin
  and never stop the scan.

This folder is mounted read-only into the API and scanner containers at `/app/plugins`. Plugins run
with the platform's privileges, so they are code you must review:

1. Put the folder here (for example `plugins/security_txt/`).
2. In the console click **Rescan plugins folder** (or restart the API). The plugin appears disabled.
3. Review the code, then enable it. The enablement is bound to the file's SHA-256: if the file
   changes, the plugin is disabled again until it is re-approved, and dedicated scanner nodes only run
   code whose hash was approved.

Folders whose name starts with `_` (like `_examples`) are not loaded.
