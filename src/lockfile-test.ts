// Selbsttest Workspace-Lockfile + npm-Aliase. Netzfrei: die Fixtures haben nur
// Workspace-interne Dependencies, der echte `npm install --package-lock-only`
// läuft damit offline.
//
// Regressionen (homeassistant #1/#2, mostheimer):
// - L1 Regen mit nur EINEM package.json → alle anderen Workspaces fliegen aus
//   dem Root-Lockfile, Root heißt wie der zuletzt geschriebene Workspace.
// - L2 `npm:`-Alias wurde durch die nackte Version ersetzt → E404.
// - L3 Fehlernotiz zeigte nur ERESOLVE-Warnungen statt der `npm error`-Zeile.

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { applyCveFixes, lockfileDamage, regenContext, regenerateLockfile, summarizeRegenError } from './fix-pr.js';
import type { RepoInfo } from './inventory.js';
import { applyPins, type PinDeps, type PinFinding } from './pinning.js';
import type { FileDeps } from './update-branch.js';

const REPO = { name: 'demo-repo' } as unknown as RepoInfo;
const json = (o: unknown): string => `${JSON.stringify(o, null, 2)}\n`;

const ROOT = json({ name: 'mono', version: '1.0.0', private: true, workspaces: ['apps/*', 'packages/*'] });
const WEB = json({ name: '@demo/web', version: '1.0.0', dependencies: { '@demo/sim': '1.0.0' } });
const SIM = json({ name: '@demo/sim', version: '1.0.0' });
const MANIFESTS: Record<string, string> = {
  'package.json': ROOT,
  'apps/web/package.json': WEB,
  'packages/sim/package.json': SIM,
};

/** Echtes Workspace-Lockfile einmalig mit npm erzeugen (offline). */
function buildLock(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lockfile-test-'));
  try {
    for (const [name, content] of Object.entries(MANIFESTS)) {
      fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
      fs.writeFileSync(path.join(dir, name), content);
    }
    execFileSync('npm', ['install', '--package-lock-only', '--ignore-scripts', '--no-audit', '--no-fund', '--offline'], {
      cwd: dir,
      stdio: 'pipe',
    });
    return fs.readFileSync(path.join(dir, 'package-lock.json'), 'utf8');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

interface Store {
  files: Record<string, string>;
  puts: string[];
}

function fileDeps(store: Store, regenerate: FileDeps['regenerate']): FileDeps {
  return {
    contentsGet: async (_r, p) =>
      p in store.files ? { sha: `sha-${p}`, content: Buffer.from(store.files[p]!).toString('base64') } : null,
    contentsPut: async (_r, p, _b, _s, content) => {
      store.files[p] = content;
      store.puts.push(p);
    },
    regenerate,
  };
}

const pinDepsFor = (store: Store, regenerate: FileDeps['regenerate']): PinDeps => ({
  ...fileDeps(store, regenerate),
  packument: async () => null,
  peerDepsOf: async () => null,
  versionsOf: async () => null,
  publishedAt: async () => ({ publishedAt: null }),
});

const finding = (pkg: string, current: string, latest: string, manifestPath = 'package.json'): PinFinding => ({
  pkg,
  current,
  latest,
  section: 'devDependencies',
  manifestPath,
  severity: 'info',
  eligibility: 'eligible',
});

const localKeys = (lock: string): string =>
  Object.keys((JSON.parse(lock) as { packages: Record<string, unknown> }).packages)
    .sort()
    .join(',');

export async function lockfileTest(): Promise<number> {
  let ok = true;
  const check = (label: string, pass: boolean, detail = ''): void => {
    process.stdout.write(`${pass ? 'OK  ' : 'FAIL'} ${label}${detail ? ` — ${detail}` : ''}\n`);
    ok &&= pass;
  };
  const lock = buildLock();
  const prefixed = (prefix: string): Record<string, string> => ({
    ...Object.fromEntries(Object.entries(MANIFESTS).map(([k, v]) => [`${prefix}${k}`, v])),
    [`${prefix}package-lock.json`]: lock,
  });

  // L1 Pins: Workspace-Manifest in Unterordner-Monorepo, echter npm-Regen.
  {
    const store: Store = { files: prefixed('home-app/'), puts: [] };
    const f = finding('@demo/sim', '1.0.0', '^1.0.0', 'home-app/apps/web/package.json');
    f.section = 'dependencies';
    const res = await applyPins(REPO, 'b', [f], pinDepsFor(store, regenerateLockfile));
    const after = store.files['home-app/package-lock.json']!;
    check('L1 Workspace-Manifest gebumpt, Regen erfolgreich', res.changes.length === 1, res.notes.join(' | '));
    check('L1 alle Workspaces + Links bleiben im Root-Lockfile', localKeys(after) === localKeys(lock), localKeys(after));
    check('L1 Root-Name unverändert', (JSON.parse(after) as { name: string }).name === 'mono');
  }

  // L1 CVE-Pfad: Root-Manifest, Regen braucht die Workspace-Manifeste.
  {
    const store: Store = { files: prefixed('home-app/'), puts: [] };
    const context = await regenContext(fileDeps(store, regenerateLockfile), REPO.name, 'home-app/', 'b', 'npm', lock);
    check(
      'L1 Regen-Kontext enthält alle Workspace-Manifeste',
      context['apps/web/package.json'] === WEB && context['packages/sim/package.json'] === SIM,
      Object.keys(context).join(',')
    );
    const regen = await regenerateLockfile('npm', ROOT, lock, context);
    check('L1 Root-Regen behält alle Workspaces', localKeys(regen.content ?? lock) === localKeys(lock) && !regen.note, regen.note);
  }

  // L1 Guard: kaputtes Ergebnis wird nie zurückgegeben.
  {
    const broken = await regenerateLockfile('npm', SIM, lock);
    check('L1 Regen ohne Workspaces → kein content, Note nennt Schaden', broken.content === undefined && /apps\/web/.test(broken.note ?? ''), broken.note);
    const damage = lockfileDamage('npm', lock, json({ name: 'mono', lockfileVersion: 3, packages: { '': { name: 'mono' } } }), {});
    check('L1 Guard: fehlende Workspaces erkannt', /apps\/web/.test(damage ?? ''), damage ?? 'null');
    const missing = JSON.parse(lock) as { packages: Record<string, unknown> };
    delete missing.packages['node_modules/@demo/sim'];
    check(
      'L1 Guard: fehlende direkte Dependency erkannt',
      lockfileDamage('npm', lock, json(missing), { 'apps/web': WEB }) !== null
    );
    check('L1 Guard: unveränderter Lock ist ok', lockfileDamage('npm', lock, lock, { '': ROOT, 'apps/web': WEB }) === null);
    const pnpm = "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies: {}\n\n  apps/web:\n    dependencies: {}\n\npackages:\n";
    check(
      'L1 Guard pnpm: fehlender Importer erkannt',
      /apps\/web/.test(lockfileDamage('pnpm', pnpm, pnpm.replace('  apps/web:\n    dependencies: {}\n', ''), {}) ?? '')
    );
  }

  // L2 npm-Alias bleibt erhalten (Pins- und CVE-Pfad), kein Downgrade.
  {
    const pkg = json({ name: 'demo', devDependencies: { '@typescript/native': 'npm:typescript@7.0.2' } });
    const regen: FileDeps['regenerate'] = async (_e, p) => ({ changed: true, content: p });
    const files = { 'package.json': pkg, 'package-lock.json': json({ name: 'demo', packages: {} }) };
    const store: Store = { files: { ...files }, puts: [] };
    await applyPins(REPO, 'b', [finding('@typescript/native', '7.0.2', '7.1.2')], pinDepsFor(store, regen));
    check('L2 Pins: Alias-Präfix erhalten', store.files['package.json']!.includes('"npm:typescript@7.1.2"'), store.files['package.json']);

    const old: Store = { files: { ...files }, puts: [] };
    await applyPins(REPO, 'b', [finding('@typescript/native', '7.0.2', '6.0.0')], pinDepsFor(old, regen));
    check('L2 Pins: Alias wird nie zurückgestuft', old.puts.length === 0, old.puts.join(','));

    const cve: Store = { files: { ...files }, puts: [] };
    await applyCveFixes(
      REPO,
      'b',
      [{ pkg: '@typescript/native', version: '7.0.2', patched: '7.1.2', ghsas: ['GHSA-x'], severity: 'high', manifestEco: 'npm', manifestPath: 'package-lock.json' }],
      fileDeps(cve, regen)
    );
    check('L2 CVE: Alias-Präfix erhalten', cve.files['package.json']!.includes('"npm:typescript@7.1.2"'), cve.files['package.json']);
  }

  // L3 Fehlernotiz zeigt die npm-error-Zeilen, nicht die Warnungen davor.
  {
    const stderr = `${'npm warn ERESOLVE overriding peer dependency\n'.repeat(20)}npm error code E404\nnpm error 404 Not Found - GET https://registry.npmjs.org/@typescript%2fnative/-/native-7.1.2.tgz\n`;
    const note = summarizeRegenError(Object.assign(new Error(`Command failed: npm install\n${stderr}`), { stderr }));
    check('L3 Note nennt E404-Zeile ohne Warnungen', note.includes('404 Not Found') && note.includes('native-7.1.2') && !note.includes('npm warn'), note);
    check('L3 ohne npm-error-Zeilen bleibt die Meldung', summarizeRegenError(new Error('spawn npm ENOENT')) === 'spawn npm ENOENT');
  }

  process.stdout.write(ok ? './ lockfile-test PASS\n' : '✗ lockfile-test FAIL\n');
  return ok ? 0 : 1;
}
