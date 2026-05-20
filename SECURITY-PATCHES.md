# Security audit — `@colbymchenry/codegraph`

Date: 2026-05-19
Branch: `security-hardening` (off `main` @ `3cf3f21` — v0.7.12)
Scope: full audit pass per `AUDIT.md`, static-only on the installer (sandbox skipped at user's request).

This file is the source of truth for security findings produced during the audit. Each finding entry follows the template in `AUDIT.md` §4.4 and lines up 1:1 with a reproducible test in `__tests__/security-audit.test.ts`.

---

## Findings shipped on this branch

### SEC-001 [HIGH] Symlink-based path traversal in code-read paths

- **Files**:
  - `src/context/index.ts` (`extractNodeCode`, ~line 933)
  - `src/mcp/tools.ts` (`handleExplore`, ~line 965)
- **Trigger**: a node in the DB whose `filePath` points to an in-project path that resolves to a symlink escaping the project root. Concretely, a repo with
  ```
  src/leak.ts -> /etc/passwd            (or ~/.ssh/id_rsa, .aws/credentials, …)
  .codegraph/codegraph.db               (pre-populated, node.filePath = src/leak.ts)
  ```
  Once the user opens the repo, any call to `codegraph_node` / `codegraph_explore` / `cg.getCode(nodeId)` reads the symlink target and returns its content in the MCP response.
- **Impact**: arbitrary user-readable-file exfiltration from inside the MCP transcript. Activatable by a malicious cloned repo OR by a prompt-injection-driven tool call once such a repo is opened. Auto-allow on Claude Code makes this silent.
- **Why the existing check was insufficient**: `validatePathWithinRoot(projectRoot, filePath)` only checks `path.resolve()` containment. `path.resolve('proj', 'src/leak.ts')` stays under `proj/`; the symlink-follow happens inside `fs.readFileSync` afterwards, completely transparent to the check.
- **Fix**: added `validatePathWithinRootReal` to `src/utils.ts`. It runs the original logical check, then `fs.realpathSync` on both the resolved path and the project root, and refuses when the realpath escapes the realroot. Falls back to the logical path for not-yet-existing files (no read possible anyway). Migrated `extractNodeCode` and `handleExplore` to the new helper.
- **Test**: `__tests__/security-audit.test.ts` — `SEC-001 [HIGH] Symlink-based path traversal via codegraph_node` (two cases: direct `cg.getCode` and via the `codegraph_node` MCP tool).
- **Status**: ✅ fixed. Both tests fail on `main` (token exfiltrated through the response) and pass on `security-hardening`.

### SEC-002 [MEDIUM] Symlink-following write in `markSessionConsulted`

- **File**: `src/mcp/tools.ts` (`markSessionConsulted`, ~line 196)
- **Trigger**: on every `codegraph_context` call the server writes a marker to `/tmp/codegraph-consulted-<md5(session_id):16>` with the default `'w'` flag, which follows symlinks. On a shared `/tmp` (multi-user dev hosts, shared CI runners, lab machines) an attacker who can predict or observe `CLAUDE_SESSION_ID` can pre-create that path as a symlink to any file the codegraph process can write, and the next context call clobbers it with a timestamp string.
- **Impact**: arbitrary file overwrite. Limited to files the current user can write. On a single-user dev machine the attacker would already need the same privilege level, so impact is low; on a multi-tenant box it's a real escalation primitive (e.g. clobber another user's authorized_keys via a colluding session).
- **Fix**: write the marker with `{ encoding: 'utf8', flag: 'wx', mode: 0o600 }`. `wx` (exclusive create) refuses to open if the path already exists — symlink or otherwise — and the function's existing `try/catch` swallows the EEXIST silently. A pre-existing real marker also means the session was already consulted, so the no-op is semantically correct.
- **Test**: `__tests__/security-audit.test.ts` — `SEC-002 [MEDIUM] markSessionConsulted symlink clobber`.
- **Status**: ✅ fixed. Test fails on `main` (victim file overwritten with timestamp) and passes on `security-hardening`.

---

## Findings observed but not patched in this session

These came out of the audit but were judged not worth shipping today. Documented so a future pass can pick them up or close them out.

### SEC-003 [LOW] `globToRegex` lacks anchors in `codegraph_files`

- **File**: `src/mcp/tools.ts` `globToRegex` (~line 1354).
- **Issue**: the regex produced from a glob has no `^…$` anchors, so pattern `*.tsx` matches `path/to/foo.tsx.bak`, `*.test.ts` matches files that merely contain that suffix mid-name, etc.
- **Impact**: correctness, not security boundary. All file paths come from the FTS index, so this can't list files outside the project — it just returns false positives an agent then has to filter through. Not exploitable.
- **Suggested fix**: wrap the produced regex in `^` / `$` and convert to full-glob matching with `picomatch` (already a dep — `src/config.ts` uses it).

### SEC-004 [LOW] `saveConfig` uses non-pid-suffixed `.tmp` filename

- **File**: `src/config.ts` (`saveConfig`, ~line 188).
- **Issue**: temp filename is `<path>.tmp` (no pid). Two processes writing the config concurrently race over the same temp.
- **Impact**: zero on a single user workflow (config writes happen once at `init` time). On a CI/script that triggers `codegraph init` in parallel against the same project, last writer wins and one of the writes can leak a `.tmp` file behind.
- **Suggested fix**: use the `<path>.tmp.<pid>` pattern that `src/installer/targets/shared.ts:atomicWriteFileSync` already uses; better still, just call `atomicWriteFileSync` directly (it lives in `shared.ts` but is generic).

### Note — symlink-followed file reads during scan

- **File**: `src/extraction/index.ts` `scanDirectoryWalk` (~line 311).
- **Issue**: the scanner already uses `realpathSync` for cycle detection but does NOT compare the realpath against the project root. A `src/leak.ts -> /etc/somewhere` is happily indexed and its content is read into `files`/`nodes_fts.docstring` (if the content happens to parse as the language of the symlink's file extension).
- **Impact**: with SEC-001 fixed, the actual *on-demand* read of node code via `extractNodeCode` is now safe — but any data the indexer pulled INTO the DB at scan time (docstrings, signatures, FTS-searchable name strings) can already leak through `codegraph_search` / `codegraph_context`. This is a real defense-in-depth gap, but the practical exploit relies on the symlink target parsing as a valid source file in the target language, which is uncommon for credential files. Calling it out for a follow-up patch that adds a realroot containment check inside `scanDirectoryWalk`.
- **Suggested fix**: inside `scanDirectoryWalk`, after `fs.realpathSync(fullPath)` on a symlink entry, check `realPath.startsWith(realRoot + sep)` (or the realpath equivalent of the project root). Skip otherwise. Existing cycle-detection logic stays.

---

## Out-of-scope items the audit confirmed are already hardened

These came up while reading code and turned out to be already covered — listing them so a future audit doesn't waste cycles re-checking.

- **FTS5 query construction**: `src/db/queries.ts:searchNodesFTS` (~line 705) strips `'"*():^`, the `::` qualifier, and case-insensitive boolean operators (`AND`/`OR`/`NOT`/`NEAR`) before wrapping each term in `"…"*`. Joined with `OR`. No injection vectors found.
- **MCP input validation**: `ToolHandler.validateString` + `clamp` cover every tool. Confirmed by the existing `__tests__/security.test.ts` (the `MCP Input Validation` block — null, '', wrong types, NaN, negative, oversize).
- **Atomic writes in the installer**: `src/installer/targets/shared.ts:atomicWriteFileSync` writes to `<path>.tmp.<pid>` then `renameSync`. Cleanup on rename failure. Used everywhere in `targets/`.
- **FileLock**: `src/utils.ts:FileLock` uses PID + mtime staleness + `wx` exclusive create. Tested in `__tests__/security.test.ts`.
- **Glob matching**: extraction uses `picomatch` (no hand-rolled regex). REDoS regression test in `__tests__/security.test.ts:Glob Matching (picomatch)`.
- **JSON.parse resilience**: `safeJsonParse` everywhere; tested for `decorators`, `metadata`, `errors` columns in `__tests__/security.test.ts:JSON.parse Error Boundaries in DB`.
- **Path traversal at indexer write paths**: every `readFile`/`fileExists` in `src/extraction/index.ts` already goes through `validatePathWithinRoot`. Logical check is fine on these — they're write paths the caller controls (not symlink-attacker-controlled like the read paths fixed above).
- **`maxFileSize` is applied BEFORE the read**: `src/extraction/index.ts:784` / `:1083` do `stats.size > maxFileSize` against `fs.statSync` first. No 1 GB read-to-memory just to discard.
- **Tree-sitter parse timeout**: scaled with file size, worker killed on timeout (`src/extraction/index.ts:687–699`).

---

## Reproduction & verification

Build + run the audit tests in isolation:

```bash
cd codegraph
npm install --ignore-scripts
npm rebuild better-sqlite3    # WASM fallback works too if native is unavailable
npx vitest run __tests__/security-audit.test.ts --reporter=verbose
```

Expected on `security-hardening`:

```
✓ SEC-001 [HIGH] … does NOT return the symlink target content via cg.getCode
✓ SEC-001 [HIGH] … does NOT return the symlink target content via codegraph_node tool
✓ SEC-002 [MEDIUM] … does not overwrite a pre-existing file via the predictable marker path
```

Sanity check that nothing else regressed:

```bash
npx vitest run __tests__/security.test.ts __tests__/context.test.ts __tests__/extraction.test.ts
# Should report 0 failures from the security-hardening changes.
```

Pre-existing failures in this sandbox: `foundation.test.ts:optimize`, `mcp-initialize.test.ts` (both initialize tests), `resolution.test.ts` (kind-bias tests), `watcher.test.ts:stop watching on close`. All six fail identically on `main` and trace into the `node-sqlite3-wasm` adapter's double-close path when `better-sqlite3` native isn't loadable. Not caused by anything in this branch; not in scope for this audit.

---

## Suggested upstream report

Once you decide to disclose:

- **Severity**: HIGH (SEC-001) / MEDIUM (SEC-002).
- **Affected versions**: at least up through 0.7.12 (verified on commit `3cf3f21`).
- **Vector**: SEC-001 — local; a repo the user clones can poison the read path via `.codegraph/codegraph.db` + a symlink. SEC-002 — local privilege escalation only on shared-`/tmp` hosts.
- **Repro**: `__tests__/security-audit.test.ts` runs as-is on a fresh clone.
- **Fix**: cherry-pick the `security-hardening` branch (small, contained — one new helper in `src/utils.ts`, two callsite swaps, one flag change in `src/mcp/tools.ts`).
- Recommend a GitHub Security Advisory for SEC-001 before public disclosure, given the auto-allow default in Claude Code.
