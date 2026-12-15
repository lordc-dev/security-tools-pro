# ROOTS CONTRACT — Security Tools Pro

> Security Tools Pro implements this contract identically to Filesystem Pro (the
> reference implementation). Known nuance: client roots are refreshed on the
> first tools/list request and on roots/list_changed notifications (FastMCP),
> instead of a fixed post-connect probe.

# Roots Contract — canonical spec (reference: filesystem-pro)

All MCP servers in ~/Documents/bigotitech/others/mcp implement this contract
identically. filesystem-pro (TypeScript) is the reference implementation;
backup-pro (TypeScript) and security-tools-pro (Python) port it.

## 1. Master switch (bool)
`MCP_ROOTS_RESTRICTION` (default: `true`).
- `true`  → sandbox active (sections 2-6).
- `false` → unrestricted mode: every path allowed; destructive tools require
  the ack (section 5).

## 2. Sources & UNION policy
Effective roots = client-declared roots (MCP roots protocol; dynamic, per
session) UNION operator-configured roots (`MCP_ALLOWED_ROOTS`, colon-separated;
equivalently `roots.allowedRoots` in the config file).
The two sources answer different questions ("where am I now?" vs "what do I
grant on top?"), so they merge — client precedence would make the operator
grant unreachable whenever the client sends roots (clients always do).

## 3. Fail-closed
Restriction enabled + zero effective roots (no client roots, no configured
roots) = DENY ALL. Absence of configuration never means unrestricted.

## 4. Symlink resolution
Every target path is realpath-resolved before containment checks (small-TTL
LRU cache). Non-existent paths: resolve the deepest existing ancestor, then
re-append the missing tail — a symlinked parent outside the roots must not
slip through the textual fallback.

## 5. Destructive guard in unrestricted mode
With the sandbox off, destructive operations are REFUSED unless
`MCP_UNRESTRICTED_ACK=true`. A deny-list alone does not satisfy the guard.

## 6. Deny-list (inside the sandbox)
`security.denyPaths` (globs) is always denied regardless of roots containment.

## 7. Visibility
A `list_allowed_directories` tool reports the EFFECTIVE root set (each entry
with its resolved path, marking which came from the client vs config); in
unrestricted mode it says so explicitly.

## 8. Config file (SSOT)
`MCP_CONFIG_FILE` points to a per-server JSON file with the SAME schema shape:
`roots: { enabled, allowedRoots }`, `security: { denyPaths, unrestrictedAck,
logOutsideCwd }` (+ server-specific sections). Read once at startup, validated
(Zod in TS / pydantic in Python). Precedence: env > file > defaults.

## 9. Env var names (unified)
`MCP_ROOTS_RESTRICTION`, `MCP_ALLOWED_ROOTS`, `MCP_UNRESTRICTED_ACK`,
`MCP_CONFIG_FILE`. Legacy per-server prefixes (e.g. `BACKUP_ALLOWED_ROOTS`)
remain as deprecated aliases mapping 1:1.
