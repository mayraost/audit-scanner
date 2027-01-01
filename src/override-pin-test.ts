// Selbsttest „ein gemeldeter Bump ist auch installiert" (netzfrei, Fake-npm).
//
// Regression (homeassistant): root `overrides.ws = 8.23.0` überstimmt still den
// Workspace-Pin 8.23.4. `npm ci` ist grün, der PR meldete den Bump trotzdem.

import semver from 'semver';

import { applyCveFixes, type FixFinding } from './fix-pr.js';
import type { RepoInfo } from './inventory.js';
import { raiseOverrides, unmetClaim } from './overrides.js';
import { applyPins, type PinDeps, type PinFinding } from './pinning.js';
import type { FileDeps } from './update-branch.js';

const REPO = { name: 'demo-repo' } as unknown as RepoInfo;
const json = (o: unknown): string => `${JSON.stringify(o, null, 2)}\n`;

type Manifest = { name: string; dependencies?: Record<string, string>; overrides?: Record<string, unknown> };
type Lock = { name: string; lockfileVersion: 3; packages: Record<string, { name?: string; version?: string }> };

/** Ranges löst das Fake auf die Untergrenze auf. */
const resolve = (spec: string): string => semver.minVersion(spec)!.version;

/**
 * Minimal-npm: direkte Deps folgen globalen bzw. Workspace-Overrides; paket-
 * bezogene Overrides landen unter `node_modules/<parent>/node_modules/<pkg>`
 * und bleiben — wie beim echten npm — stehen, solange der alte Knoten im
 * Lockfile liegt.
 */
const fakeNpm: FileDeps['regenerate'] = async (_eco, rootText, lockText, extra) => {
  const root = JSON.parse(rootText) as Manifest;
  const old = JSON.parse(lockText) as Lock;
  const overrides = root.overrides ?? {};
  const packages: Lock['packages'] = { '': { name: root.name } };
  const manifests: Array<[string, Manifest]> = [['', root]];
  for (const [file, text] of Object.entries(extra ?? {})) {
    if (file.endsWith('/package.json')) manifests.push([file.slice(0, -'/package.json'.length), JSON.parse(text)]);
  }
  for (const [dir, manifest] of manifests) {
    if (dir) packages[dir] = { name: manifest.name };
    for (const [name, spec] of Object.entries(manifest.dependencies ?? {})) {
      const scoped = (overrides[manifest.name] as Record<string, string> | undefined)?.[name];
      const global = typeof overrides[name] === 'string' ? (overrides[name] as string) : undefined;
      const version = resolve(scoped ?? global ?? spec);
      const hoisted = packages[`node_modules/${name}`];
      const key = hoisted && hoisted.version !== version ? `${dir}/node_modules/${name}` : `node_modules/${name}`;
      packages[key] = { version };
    }
  }
  for (const [parent, value] of Object.entries(overrides)) {
    if (typeof value !== 'object' || manifests.some(([, m]) => m.name === parent)) continue;
    for (const [name, version] of Object.entries(value as Record<string, string>)) {
      const key = `node_modules/${parent}/node_modules/${name}`;
      packages[key] = old.packages[key] ?? { version: resolve(version) };
    }
  }
  const content = json({ name: root.name, lockfileVersion: 3, packages });
  return { changed: content !== lockText, content };
};

interface Store {
  files: Record<string, string>;
  puts: string[];
}

async function repoWith(overrides: Record<string, unknown>, deps: Record<string, string> = { ws: '8.23.0' }): Promise<Store> {
  const root = json({ name: 'mono', workspaces: ['apps/*'], overrides });
  const web = json({ name: '@demo/web', dependencies: deps });
  const seed = await fakeNpm('npm', root, json({ packages: {} }), { 'apps/web/package.json': web });
  return { files: { 'package.json': root, 'apps/web/package.json': web, 'package-lock.json': seed.content! }, puts: [] };
}

const fileDeps = (store: Store): FileDeps => ({
  contentsGet: async (_r, p) =>
    p in store.files ? { sha: `sha-${p}`, content: Buffer.from(store.files[p]!).toString('base64') } : null,
  contentsPut: async (_r, p, _b, _s, content) => {
    store.files[p] = content;
    store.puts.push(p);
  },
  regenerate: fakeNpm,
});

const pinDepsFor = (store: Store): PinDeps => ({
  ...fileDeps(store),
  packument: async () => null,
  peerDepsOf: async () => null,
  versionsOf: async () => null,
  publishedAt: async () => ({ publishedAt: null }),
});

const pin = (pkg: string, current: string, latest: string): PinFinding => ({
  pkg,
  current,
  latest,
  section: 'dependencies',
  manifestPath: 'apps/web/package.json',
  severity: 'warn',
  eligibility: 'eligible',
});

const cve = (pkg: string, version: string, patched: string): FixFinding => ({
  pkg,
  version,
  patched,
  ghsas: ['GHSA-x'],
  severity: 'high',
  manifestEco: 'npm',
  manifestPath: 'package-lock.json',
});

const installed = (store: Store, key: string): string | undefined =>
  (JSON.parse(store.files['package-lock.json']!) as Lock).packages[key]?.version;
const overridesOf = (store: Store): string => JSON.stringify((JSON.parse(store.files['package.json']!) as Manifest).overrides);

export async function overridePinTest(): Promise<number> {
  let ok = true;
  const check = (label: string, pass: boolean, detail = ''): void => {
    process.stdout.write(`${pass ? 'OK  ' : 'FAIL'} ${label}${detail ? ` — ${detail}` : ''}\n`);
    ok &&= pass;
  };

  // Pins: Override im selben Major wird mitgezogen.
  for (const [label, overrides] of [
    ['global', { ws: '8.23.0' }],
    ['workspace-bezogen', { '@demo/web': { ws: '8.23.0' } }],
  ] as const) {
    const store = await repoWith(overrides);
    const res = await applyPins(REPO, 'b', [pin('ws', '8.23.0', '8.23.4')], pinDepsFor(store));
    check(`O1 ${label}: Bump gemeldet und installiert`, res.changes.length === 1 && installed(store, 'node_modules/ws') === '8.23.4', res.notes.join(' | '));
    check(`O1 ${label}: Override mitgezogen + ausgewiesen`, overridesOf(store).includes('8.23.4') && res.notes.some((n) => /Override.*8\.23\.0 → 8\.23\.4/.test(n)), overridesOf(store));
  }

  // Pins: nicht zulässig → kein Bump, Grund im Bericht, Override unangetastet.
  for (const [label, override] of [
    ['anderer Major', '7.5.10'],
    ['Downgrade', '8.30.0'],
    ['Range', '~8.22.0'],
  ] as const) {
    const store = await repoWith({ ws: override });
    const res = await applyPins(REPO, 'b', [pin('ws', '8.23.0', '8.23.4')], pinDepsFor(store));
    check(`O2 ${label}: nichts geschrieben, nichts gemeldet`, res.changes.length === 0 && store.puts.length === 0, store.puts.join(','));
    check(`O2 ${label}: Grund nennt Paket und Override`, res.notes.some((n) => n.includes('ws') && n.includes(override)), res.notes.join(' | '));
  }

  // Pins: ein blockierter Kandidat reißt die anderen nicht mit.
  {
    const store = await repoWith({ ws: '7.5.10' }, { ws: '8.23.0', pg: '8.20.0' });
    const res = await applyPins(REPO, 'b', [pin('ws', '8.23.0', '8.23.4'), pin('pg', '8.20.0', '8.23.1')], pinDepsFor(store));
    check('O3 übrige Bumps bleiben', res.changes.length === 1 && /pg/.test(res.changes[0]!), res.changes.join(','));
    check('O3 blockierter Pin bleibt im Manifest alt, PR ist Draft', store.files['apps/web/package.json']!.includes('"ws": "8.23.0"') && res.draft === true);
  }

  // Pins: paketbezogener Override fremder Eltern berührt den direkten Pin nicht.
  {
    const store = await repoWith({ 'engine.io': { ws: '8.23.0' } });
    const res = await applyPins(REPO, 'b', [pin('ws', '8.23.0', '8.23.4')], pinDepsFor(store));
    check('O4 fremder paketbezogener Override bleibt', res.changes.length === 1 && overridesOf(store) === '{"engine.io":{"ws":"8.23.0"}}', overridesOf(store));
  }

  // CVE: jede Instanz zählt, auch verschachtelte paketbezogene.
  {
    const store = await repoWith({ ws: '8.23.0', 'engine.io': { ws: '8.23.0' } });
    const res = await applyCveFixes(REPO, 'b', [cve('ws', '8.23.0', '8.23.4')], fileDeps(store));
    const nested = installed(store, 'node_modules/engine.io/node_modules/ws');
    check('O5 CVE: direkte und verschachtelte Instanz gefixt', res.changes.length > 0 && installed(store, 'node_modules/ws') === '8.23.4' && nested === '8.23.4', `${nested} ${res.notes.join(' | ')}`);
  }
  {
    const store = await repoWith({ 'engine.io': { ws: '~8.23.0' } });
    const res = await applyCveFixes(REPO, 'b', [cve('ws', '8.23.0', '8.23.4')], fileDeps(store));
    check('O6 CVE: verbleibende Instanz → kein Fix gemeldet, nichts geschrieben', res.changes.length === 0 && store.puts.length === 0, res.changes.join(','));
    check('O6 CVE: Grund nennt Instanz und Override', res.notes.some((n) => n.includes('engine.io') && n.includes('~8.23.0')), res.notes.join(' | '));
  }
  // CVE: vorhandener neuerer Override wird nie zurückgestuft.
  {
    const store = await repoWith({ ws: '8.30.0' }, { other: '1.0.0' });
    await applyCveFixes(REPO, 'b', [cve('ws', '8.23.0', '8.23.4')], fileDeps(store));
    check('O7 CVE: kein Downgrade des Overrides', store.puts.length === 0 || overridesOf(store).includes('8.30.0'), overridesOf(store));
  }

  // Override-Formen inkl. pnpm-workspace.yaml.
  {
    const yaml = "packages:\n  - 'apps/*'\noverrides:\n  ws: 8.23.0\n  'engine.io>ws': '8.23.0'\n  \"ws@7\": 7.5.10\nonlyBuiltDependencies:\n  - sharp\n";
    const direct = raiseOverrides(json({ name: 'm' }), yaml, 'ws', '8.23.4', ['m']);
    check('O8 pnpm direkt: nur globaler Eintrag', direct.workspaceYaml === yaml.replace('  ws: 8.23.0', '  ws: 8.23.4'), direct.workspaceYaml ?? '');
    const all = raiseOverrides(json({ name: 'm' }), yaml, 'ws', '8.23.4', null);
    check(
      'O8 pnpm alle: auch parent>pkg, anderer Major bleibt',
      all.workspaceYaml === yaml.replace('  ws: 8.23.0', '  ws: 8.23.4').replace("'engine.io>ws': '8.23.0'", "'engine.io>ws': '8.23.4'"),
      all.workspaceYaml ?? ''
    );
    const dotted = raiseOverrides(json({ name: 'm', overrides: { ws: { '.': '8.23.0', a: '1.0.0' } }, pnpm: { overrides: { ws: 'npm:ws@8.23.0' } } }), null, 'ws', '8.23.4', ['m']);
    check('O8 "." und Alias im Override', /"\.": "8\.23\.4"/.test(dotted.rootPkg) && dotted.rootPkg.includes('npm:ws@8.23.4'), dotted.rootPkg);
  }

  // pnpm-Lockfile: Importer und packages werden geprüft.
  {
    const lock = "lockfileVersion: '9.0'\n\nimporters:\n\n  .: {}\n\n  apps/web:\n    dependencies:\n      ws:\n        specifier: 8.23.0\n        version: 8.23.0(bufferutil@4.0.0)\n\npackages:\n\n  ws@8.23.0:\n    resolution: {}\n\nsnapshots:\n";
    const claim = { pkg: 'ws', dir: 'apps/web', version: '8.23.4' };
    check('O9 pnpm: überstimmter Pin erkannt', /8\.23\.0/.test(unmetClaim('pnpm', lock, claim) ?? ''));
    check('O9 pnpm: installierter Pin ok', unmetClaim('pnpm', lock, { ...claim, version: '8.23.0' }) === null);
    check('O9 pnpm CVE: Instanz in packages erkannt', unmetClaim('pnpm', lock, { ...claim, dir: '', vulnerable: '8.23.0' }) !== null);
  }

  process.stdout.write(ok ? './ override-pin-test PASS\n' : '✗ override-pin-test FAIL\n');
  return ok ? 0 : 1;
}
