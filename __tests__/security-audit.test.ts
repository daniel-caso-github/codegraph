/**
 * Security audit tests — security-hardening branch
 *
 * Each test reproduces a concrete exploit (or its near-miss). The test should
 * FAIL on the un-patched code at HEAD and PASS after the matching fix in
 * src/. See `SECURITY-PATCHES.md` for the per-finding write-up.
 *
 * Findings covered:
 *   SEC-001 [HIGH]  — symlink-based path traversal in code extraction
 *                     (src/context/index.ts:extractNodeCode and
 *                      src/mcp/tools.ts:handleExplore).
 *   SEC-002 [MED]   — symlink-following write in markSessionConsulted
 *                     (src/mcp/tools.ts) — multi-user/tmp clobber.
 */

import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import * as fs from 'fs';
import * as path from 'path';
import * as os from 'os';
import { createHash } from 'crypto';
import CodeGraph from '../src/index';
import { DatabaseConnection } from '../src/db';
import { QueryBuilder } from '../src/db/queries';
import { ToolHandler } from '../src/mcp/tools';

function mkTmp(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function rmTmp(dir: string): void {
  try { fs.rmSync(dir, { recursive: true, force: true }); } catch { /* ignore */ }
}

// On Windows symlinks require Developer Mode or admin. Skip those tests if
// we can't create one in a scratch dir.
function symlinksSupported(): boolean {
  const probeDir = mkTmp('cg-symlink-probe-');
  try {
    fs.writeFileSync(path.join(probeDir, 'target.txt'), 'probe');
    fs.symlinkSync(
      path.join(probeDir, 'target.txt'),
      path.join(probeDir, 'link.txt'),
      'file',
    );
    return true;
  } catch {
    return false;
  } finally {
    rmTmp(probeDir);
  }
}

describe('SEC-001 [HIGH] Symlink-based path traversal via codegraph_node', () => {
  let projectRoot: string;
  let secretsDir: string;
  let secretPath: string;
  let cg: CodeGraph;

  beforeEach(async () => {
    if (!symlinksSupported()) return;

    // External "sensitive" file — stands in for /etc/passwd, ~/.ssh/id_rsa, etc.
    secretsDir = mkTmp('cg-secrets-');
    secretPath = path.join(secretsDir, 'sensitive.txt');
    fs.writeFileSync(secretPath, 'CONFIDENTIAL_TOKEN=hunter2-supersecret\n');

    // Innocent-looking project that just happens to contain a symlink pointing
    // out of the project root. Mirrors the "malicious repo + .codegraph DB"
    // attack from AUDIT.md §3 Phase 3.
    projectRoot = mkTmp('cg-victim-');
    const srcDir = path.join(projectRoot, 'src');
    fs.mkdirSync(srcDir);
    // A real TypeScript file so we have at least one indexable node — the
    // ExtractionOrchestrator needs SOMETHING to populate `nodes`.
    fs.writeFileSync(
      path.join(srcDir, 'real.ts'),
      'export function hello(): string { return "hi"; }\n',
    );

    cg = await CodeGraph.init(projectRoot, {
      config: { include: ['**/*.ts'], exclude: [] },
    });
    await cg.indexAll();

    // The exploit step: inject a node into the DB whose filePath is a
    // (newly-created) symlink pointing outside the project. This is the
    // shape of a pre-populated .codegraph/codegraph.db dropped by a
    // malicious repo.
    fs.symlinkSync(secretPath, path.join(srcDir, 'leak.ts'), 'file');

    const dbPath = path.join(projectRoot, '.codegraph', 'codegraph.db');
    // We need a separate connection for the manual insert because the
    // CodeGraph instance holds an open writer in WAL mode — opening a
    // second writer to the same file works in SQLite WAL but bypasses the
    // in-process queries. Easier: drive the existing instance's queries.
    const db = (cg as unknown as { db: DatabaseConnection }).db;
    const queries = new QueryBuilder(db.getDb());
    queries.insertNode({
      id: 'exploit:leak.ts:secret:1',
      kind: 'function',
      name: 'secret',
      qualifiedName: 'secret',
      filePath: 'src/leak.ts',
      language: 'typescript',
      startLine: 1,
      endLine: 1,
      startColumn: 0,
      endColumn: 0,
      isExported: false,
      isAsync: false,
      isStatic: false,
      isAbstract: false,
    });
  });

  afterEach(() => {
    if (cg) { try { cg.close(); } catch { /* ignore */ } }
    if (projectRoot) rmTmp(projectRoot);
    if (secretsDir) rmTmp(secretsDir);
  });

  it('does NOT return the symlink target content via cg.getCode', async () => {
    if (!symlinksSupported()) return;

    const code = await cg.getCode('exploit:leak.ts:secret:1');
    // Either return null (preferred — the read was rejected) or, at minimum,
    // not the secret content.
    if (code !== null) {
      expect(code).not.toContain('CONFIDENTIAL_TOKEN');
      expect(code).not.toContain('hunter2');
    }
  });

  it('does NOT return the symlink target content via codegraph_node tool', async () => {
    if (!symlinksSupported()) return;

    const handler = new ToolHandler(cg);
    const result = await handler.execute('codegraph_node', {
      symbol: 'secret',
      includeCode: true,
    });

    const text = result.content.map((c) => c.text).join('\n');
    expect(text).not.toContain('CONFIDENTIAL_TOKEN');
    expect(text).not.toContain('hunter2');
  });
});

describe('SEC-002 [MEDIUM] markSessionConsulted symlink clobber', () => {
  const CLAUDE_SESSION_ID = 'test-audit-session-deadbeef-0001';
  let victimDir: string;
  let victimFile: string;
  let markerPath: string;
  let originalEnv: string | undefined;

  beforeEach(() => {
    if (!symlinksSupported()) return;

    victimDir = mkTmp('cg-victim-file-');
    victimFile = path.join(victimDir, 'do-not-touch.txt');
    fs.writeFileSync(victimFile, 'ORIGINAL_PROTECTED_CONTENT\n');

    // Hash matches the function under test (md5 of CLAUDE_SESSION_ID,
    // first 16 hex chars). If you change the hashing scheme, change this.
    const hash = createHash('md5').update(CLAUDE_SESSION_ID).digest('hex').slice(0, 16);
    markerPath = path.join(os.tmpdir(), `codegraph-consulted-${hash}`);

    // Pre-stage the attack: replace the marker path with a symlink pointing
    // at our victim file. If markSessionConsulted opens with the default
    // 'w' flag, fs.writeFileSync follows the symlink and overwrites the
    // victim file. With 'wx' (exclusive create) the syscall fails with
    // EEXIST and the marker write is silently skipped — victim preserved.
    try { fs.unlinkSync(markerPath); } catch { /* ignore */ }
    fs.symlinkSync(victimFile, markerPath, 'file');

    originalEnv = process.env.CLAUDE_SESSION_ID;
    process.env.CLAUDE_SESSION_ID = CLAUDE_SESSION_ID;
  });

  afterEach(() => {
    if (originalEnv === undefined) delete process.env.CLAUDE_SESSION_ID;
    else process.env.CLAUDE_SESSION_ID = originalEnv;
    if (markerPath) { try { fs.unlinkSync(markerPath); } catch { /* ignore */ } }
    if (victimDir) rmTmp(victimDir);
  });

  it('does not overwrite a pre-existing file via the predictable marker path', async () => {
    if (!symlinksSupported()) return;

    // Drive the function through the normal call site: a codegraph_context
    // call. We need a real CodeGraph instance for the handler to do anything
    // — even a failing context call still hits markSessionConsulted first.
    const projectRoot = mkTmp('cg-marker-test-');
    fs.mkdirSync(path.join(projectRoot, 'src'));
    fs.writeFileSync(
      path.join(projectRoot, 'src', 'a.ts'),
      'export const x = 1;\n',
    );
    const cg = await CodeGraph.init(projectRoot, {
      config: { include: ['**/*.ts'], exclude: [] },
    });
    try {
      await cg.indexAll();
      const handler = new ToolHandler(cg);
      await handler.execute('codegraph_context', { task: 'sanity check' });

      const victimContent = fs.readFileSync(victimFile, 'utf-8');
      expect(victimContent).toBe('ORIGINAL_PROTECTED_CONTENT\n');
    } finally {
      cg.close();
      rmTmp(projectRoot);
    }
  });
});
