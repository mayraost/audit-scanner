// Selbsttest Pins-Qualität (v1.7.2) — OFFLINE: keine Registry, kein GitHub,
// kein Lockfile- Subprozess. Alle Außenkontakte (npm-Packument, GitHub
// contents GET/PUT, Lockfile-Regen, PR-Erzeugung) laufen über injizierte Fakes
// (`PIN_DEPS`), die Produktions-Pfade sind identisch (applyPins/syncUpdatePr/peerGate).
//
// Regressionen (belegt im CVE-Audit-Lauf 2026-11-07):
// - D1 `[skip ci]`: Commit-Marker ließ Coolify den Deploy still überspringen
//   (Webhook 200 OK, kein Deploy-Record). Keine Commit-Message darf ihn tragen.
// - D2 Peer-Blindheit: `graphql` ^17 gepinnt, Payload 3.93 verlangt ^16.8.1 →
//   `npm ci` ERESOLVE. Peer-Gate weicht auf die Range-Version aus bzw. lässt
//   den Pin fail-closed aus.
// - D3 Lockfile fail-open: Manifest-PUT vor dem Regen, Regen-Fehler führte nur
//   zu `continue` → Merges ohne Lockfile (private-ai-interface #5/#9,
//   scobio2026 #8, internal-dashboard #5). PR-Body behauptete trotzdem
//   "Lockfiles were regenerated". Jetzt: alles-oder-nichts, draft + ⚠️.
// - D4 Image-Release-Check: Registry-Tag-Präfix (Docker Hub ohne `v`, MCR mit
//   `v`, Quay) und nie "kein Image" aus einer unbelastbaren Probe.
//
// Ausführung: `npm run pinning-test` (bzw. `node dist/index.js pinning-test`).

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import semver from 'semver';

import type { PinDeps, PinFinding } from './pinning.js';
import type { GhFile } from './update-branch.js';
import {
  collectPinning,
  applyPins,
  effectiveVersion,
  peerConflictLabel,
  peerGate,
  prereleaseUpgradeTarget,
  renovateCandidatesToPinFindings,
  applyRenovateSoakingFallback,
  applyPeerGateToFindings,
  soakingFallbackVersion,
} from './pinning.js';
import { stripChangedFromLock } from './fix-pr.js';
import { isBelievable, registryTagCandidates, type ManifestProbe } from './release-check.js';
import { splitRef } from './image-scan.js';
import type { RepoInfo } from './inventory.js';
import { AUDIT_BRANCH, syncUpdatePr, type BranchDeps } from './update-branch.js';

/** Registry-Fixture: pkg → { latest, versions: {ver: peerDeps} }. */
interface FakePkg {
  latest: string;
  /** Weitere dist-tags (z. B. `beta`, `rc`, `next`). */
  tags?: Record<string, string>;
  versions: Record<string, Record<string, string>>;
}

export interface PinTestFakes {
  registry?: Record<string, FakePkg>;
  /** repo-relativer Pfad → Datei-Inhalt (Branch-Stand). */
  files?: Record<string, string>;
  /** `<pkg>@<version>` → Publish-Datum (Soaking); Default: alt genug. */
  published?: Record<string, string>;
  /** Regenerat: lockPath → geänderter Inhalt ODER Fehler-Note (null = unchanged). */
  regen?: (lockContent: string, pkgJson: string) => { content: string | null; note?: string };
  /** Kandidaten, für die der Regen fehlschlagen soll (pkg-Namen). */
  regenFailsFor?: string[];
  pr?: 'created' | 'fail';
  /** Crash-Rest: erster createRef liefert 'ref-exists' (Branch ohne PR). */
  refExists?: boolean;
}

export interface PinTestRecorder {
  puts: Array<{ path: string; message: string; content: string }>;
  prBodies: string[];
  prDrafts: boolean[];
  /** v1.8.1: gelöschte Crash-Rest-Branches (deleteRef-Aufrufe). */
  deletedRefs: string[];
}

const REPO = {
  name: 'demo-repo',
  private: false,
  defaultBranch: 'main',
  ecosystem: 'npm',
  manifestPaths: ['package.json'],
  archived: false,
  skipSource: null,
  configSkip: false,
} as unknown as RepoInfo;

/** Komplette Fake-`PinDeps` (nur die für die Tests relevanten Felder). */
export function fakeDeps(
  f: PinTestFakes,
  rec: PinTestRecorder
): PinDeps {
  const files = { ...(f.files ?? {}) };
  const reg = f.registry ?? {};
  const packument = (pkg: string) => {
    const p = reg[pkg];
    if (!p) return Promise.resolve(null);
    const versions: Record<string, { peerDependencies?: Record<string, string> }> = {};
    for (const [v, peers] of Object.entries(p.versions)) versions[v] = { peerDependencies: peers };
    return Promise.resolve({ 'dist-tags': { latest: p.latest, ...(p.tags ?? {}) }, versions });
  };
  return {
    packument,
    peerDepsOf: async (pkg, version) => (await packument(pkg))?.versions?.[version]?.peerDependencies ?? null,
    versionsOf: async (pkg) => {
      const p = await packument(pkg);
      return p?.versions ? Object.keys(p.versions) : null;
    },
    publishedAt: async (pkg, version) => ({
      publishedAt: f.published?.[`${pkg}@${version}`] ?? '2026-01-01T00:00:00Z',
    }),
    contentsGet: async (_repo, filePath): Promise<GhFile | null> =>
      filePath in files ? { sha: `sha-${filePath}`, content: Buffer.from(files[filePath]!, 'utf8').toString('base64') } : null,
    contentsPut: async (_repo, filePath, _branch, _sha, content, message) => {
      rec.puts.push({ path: filePath, message, content });
      files[filePath] = content;
    },
    regenerate: async (_eco, pkgJson, lockContent, extra) => {
      // Root-Manifest + Workspace-Manifeste (liegen seit dem Workspace-Fix in `extra`).
      const manifests = [pkgJson, ...Object.entries(extra ?? {}).filter(([k]) => k.endsWith('package.json')).map(([, v]) => v)];
      const names = manifests.flatMap((text) => {
        const pkg = JSON.parse(text) as { dependencies?: Record<string, string>; devDependencies?: Record<string, string> };
        return [...Object.keys(pkg.dependencies ?? {}), ...Object.keys(pkg.devDependencies ?? {})];
      });
      if (f.regenFailsFor?.some((p) => names.includes(p))) {
        return { changed: false, note: `simulierter ERESOLVE für ${f.regenFailsFor.join(', ')}` };
      }
      const r = f.regen ? f.regen(lockContent, manifests.join('')) : { content: lockContent };
      return r.content === null
        ? { changed: false, note: r.note ?? 'simulierter Regen-Fehler' }
        : { changed: r.content !== lockContent, content: r.content };
    },
  };
}

function finding(pkg: string, current: string, latest: string, extra: Partial<PinFinding> = {}): PinFinding {
  return {
    pkg,
    current,
    latest,
    section: 'dependencies',
    manifestPath: 'package.json',
    severity: 'warn',
    eligibility: 'eligible',
    ...extra,
  };
}

/** GitHub-Branch/PR-Fake: genau ein Branch, PR-Body/Draft werden mitgeschnitten. */
function fakeBranchDeps(f: PinTestFakes, rec: PinTestRecorder): BranchDeps {
  let exists = f.refExists ?? false;
  return {
    findOpenPr: async () => null,
    branchSha: async (_repo, branch) => (branch === 'main' || exists ? 'deadbeef' : null),
    createRef: async () => {
      if (exists) return 'ref-exists';
      exists = true;
      return 'created';
    },
    deleteRef: async (_repo, branch) => {
      // Nur den Crash-Rest zählen, nicht das Aufräumen eines leeren Branches.
      if (f.refExists && rec.puts.length === 0) rec.deletedRefs.push(branch);
      exists = false;
    },
    mergeBase: async () => 'up-to-date',
    aheadCommits: async () => ['chore(cve-audit): pin'],
    mergedHeadSha: async () => null,
    resetTreeTo: async () => {},
    createPr: async (_repo, o) => {
      if (f.pr === 'fail') throw new Error('simulierter PR-Fehler');
      rec.prBodies.push(o.body);
      rec.prDrafts.push(o.draft);
      return { number: 42, url: 'https://github.com/mayraost/demo-repo/pull/42' };
    },
    updatePrBody: async () => {},
    closePr: async () => {},
    listOpenPrs: async () => [],
  };
}

/**
 * Kompletter Pins-PR-Durchlauf ohne Netz: `collectPinning` wird nicht
 * gebraucht (Scan läuft im tmp-Checkout) — die Peer-Gate-Bewertung ist hier
 * explizit vorab gesetzt, damit der PR-Pfad isoliert testbar bleibt.
 */
async function runPr(f: PinTestFakes, findings: PinFinding[]): Promise<{ rec: PinTestRecorder; result: Awaited<ReturnType<typeof syncUpdatePr>> }> {
  const rec: PinTestRecorder = { puts: [], prBodies: [], prDrafts: [], deletedRefs: [] };
  const deps = fakeDeps(f, rec);
  const result = await syncUpdatePr(
    REPO,
    AUDIT_BRANCH,
    { title: 'pins', apply: () => applyPins(REPO, AUDIT_BRANCH, findings, deps) },
    fakeBranchDeps(f, rec)
  );
  return { rec, result };
}

/** Projekt-Fixture: Manifest mit Lockfile. */
const PKG = `${JSON.stringify(
  { name: 'demo', version: '1.0.0', dependencies: { lodash: '^4.17.0', '@payloadcms/next': '4.0.0-beta.7', graphql: '^16.8.1' } },
  null,
  2
)}\n`;
const LOCK = `${JSON.stringify({ name: 'demo', lockfileVersion: 3, packages: { '': { dependencies: {} } } }, null, 2)}\n`;

export async function pinningTest(): Promise<number> {
  let ok = true;
  const check = (label: string, pass: boolean, detail = ''): void => {
    process.stdout.write(`${pass ? 'OK  ' : 'FAIL'} ${label}${detail ? ` — ${detail}` : ''}\n`);
    ok &&= pass;
  };

  // ————————————————————— D2: Peer-Awareness (Offline-Registry) —————————————————
  // Real-Fall 2026-11-07: @payloadcms/next 4.0.0-beta.7 (bzw. 3.93.0) verlangt
  // peer graphql ^16.8.1, dist-tags.latest von graphql war 17.0.2.
  const lookup = {
    peerDepsOf: async (pkg: string, version: string): Promise<Record<string, string>> =>
      pkg === '@payloadcms/next' && version === '4.0.0-beta.7' ? { graphql: '^16.8.1' } : {},
    versionsOf: async (pkg: string) =>
      pkg === 'graphql'
        ? ['15.10.1', '16.8.1', '16.14.2', '17.0.0', '17.0.2']
        : pkg === '@payloadcms/next'
          ? ['4.0.0-beta.7']
          : null,
  };
  const clash = await peerGate('graphql', '17.0.2', { '@payloadcms/next': '4.0.0-beta.7' }, lookup);
  check(
    'D2 Peer-Konflikt erkannt (graphql 17.0.2 vs payload peer ^16.8.1)',
    clash?.dep === '@payloadcms/next' && clash.depVersion === '4.0.0-beta.7' && clash.range === '^16.8.1',
    clash ? JSON.stringify(clash) : 'kein Konflikt'
  );
  check('D2 Ausweichen auf höchste Range-Version (16.14.2, nicht 17.x)', clash?.fallback === '16.14.2', String(clash?.fallback));
  check(
    'D2 PR-Body-Label nennt Peer-Range + Ausweichversion',
    /peer-Konflikt mit @payloadcms\/next@4\.0\.0-beta\.7 \(requires \^16\.8\.1\) → Ausweichversion 16\.14\.2/.test(
      peerConflictLabel(clash!)
    ),
    peerConflictLabel(clash!)
  );
  const noConflict = await peerGate('graphql', '16.14.2', { '@payloadcms/next': '4.0.0-beta.7' }, lookup);
  check('D2 passendes latest → kein Konflikt', noConflict === null);

  // Kein Range-konformer Kandidat → fail-closed (null)
  const hopeless = await peerGate('graphql', '17.0.2', { '@payloadcms/next': '4.0.0-beta.7' }, {
    peerDepsOf: async (): Promise<Record<string, string>> => ({ graphql: '^16.8.1' }),
    versionsOf: async (pkg) => (pkg === 'graphql' ? ['17.0.0', '17.0.2'] : ['4.0.0-beta.7']),
  });
  check('D2 keine passende Version → fallback null (fail-closed)', hopeless !== null && hopeless.fallback === null);

  // Nicht-semver-Ranges (`*`, `latest`) dürfen keinen Pin blockieren
  const wildcard = await peerGate('graphql', '17.0.2', { payload: '3.93.0' }, {
    peerDepsOf: async (): Promise<Record<string, string>> => ({ graphql: '*' }),
    versionsOf: async (pkg) => (pkg === 'graphql' ? ['17.0.2'] : ['3.93.0']),
  });
  check('D2 peer "*" blockiert keinen Pin', wildcard === null);

  // floating Spec → "installierte" Version = höchste erlaubte Version
  check('D2 effectiveVersion(^16.8.1) = 16.14.2', effectiveVersion('^16.8.1', ['16.8.1', '16.14.2', '17.0.2']) === '16.14.2');
  check('D2 effectiveVersion(exakt) bleibt exakt', effectiveVersion('3.93.0', ['3.94.0']) === '3.93.0');

  // Findet der Regen trotz Peer-Gate einen Konflikt (transitive Peer), muss der
  // Manifest-Pin fail-closed draußen bleiben — Kern von D3.
  // (Das Manifest hat sonst keine Änderung; nur `graphql` ist floating.)
  const t3b = await runPr(
    {
      files: { 'package.json': PKG, 'package-lock.json': LOCK },
      regenFailsFor: ['graphql', '@payloadcms/next'],
    },
    [finding('graphql', '^16.8.1', '17.0.2', { peerConflict: { dep: '@payloadcms/next', depVersion: '4.0.0-beta.7', range: '^16.8.1', fallback: null } })]
  );
  check('D3b Peer-Konflikt ohne Fallback → kein Manifest-PUT', t3b.rec.puts.length === 0, `puts=${t3b.rec.puts.length}`);
  check(
    'D3b Status skipped, Note nennt Peer-Konflikt',
    t3b.result.status === 'skipped' && /peer/i.test(t3b.result.note ?? ''),
    `${t3b.result.status}/${t3b.result.note ?? ''}`
  );

  // ————————————— D3: Lockfile fail-closed (Regen scheitert → kein Pin) —————————————
  {
    const { rec, result } = await runPr(
      {
        files: { 'package.json': PKG, 'package-lock.json': LOCK },
        regenFailsFor: ['graphql'],
      },
      [finding('graphql', '^16.8.1', '17.0.2')]
    );
    const manifestPut = rec.puts.some((p) => p.path === 'package.json');
    const lockPut = rec.puts.some((p) => p.path === 'package-lock.json');
    check('D3 Regen scheitert → KEIN package.json-PUT', !manifestPut);
    check('D3 Regen scheitert → KEIN package-lock.json-PUT', !lockPut);
    check('D3 Regen scheitert → Status skipped (kein PR)', result.status === 'skipped', `${result.status} ${result.note ?? ''}`);
  }

  // Kein abdeckendes Lockfile → fail-closed
  {
    const { rec, result } = await runPr({ files: { 'package.json': PKG } }, [finding('lodash', '^4.17.0', '4.18.1')]);
    check('D3 kein Lockfile → kein Manifest-PUT', rec.puts.length === 0, `puts=${rec.puts.length}`);
    check('D3 kein Lockfile → skipped mit Note', result.status === 'skipped' && /Lockfile/i.test(result.note ?? ''), result.note ?? '');
  }

  // Erfolgsfall: Lockfile ZUERST, dann Manifest — beide im PR, kein [skip ci]
  {
    const { rec, result } = await runPr(
      {
        files: { 'package.json': PKG, 'package-lock.json': LOCK },
        regen: () => ({ content: LOCK.replace('{}', '{"lodash":"4.18.1"}') }),
      },
      [finding('lodash', '^4.17.0', '4.18.1')]
    );
    const order = rec.puts.map((p) => p.path);
    check('D3 Erfolg: Lockfile-Commit vor Manifest-Commit', order.join(',') === 'package-lock.json,package.json', order.join(','));
    check('D3 Erfolg: PR erstellt (nicht draft bei sauberem Lauf)', result.status === 'created' && rec.prDrafts[0] === false, `${result.status} draft=${rec.prDrafts[0]}`);
    check('D3 Erfolg: Manifest enthält exakten Pin', /"lodash": "4\.18\.1"/.test(rec.puts.find((p) => p.path === 'package.json')?.content ?? ''));
    const body = rec.prBodies[0] ?? '';
    check(
      'D3 Erfolg: PR-Body nennt regeneriertes Lockfile',
      /Lockfile\(s\) regenerated in-place/.test(body) && body.includes('`package-lock.json`'),
      body.split('\n').find((l) => /Lockfile/.test(l)) ?? '—'
    );
    check('D3 Erfolg: kein ⚠️-Skip-Block', !/NOT applied/.test(body));
  }

  // Teilausfall: von zwei Manifests scheitert eines → PR enthält nur das
  // saubere Manifest als Draft + ⚠️-Hinweis (nicht mergen als "vollständig").
  {
    const mono = {
      workspaces: ['packages/*'],
      dependencies: { lodash: '^4.17.21' },
    };
    const webPkg = `${JSON.stringify({ name: 'web', dependencies: { graphql: '^16.8.1' } }, null, 2)}\n`;
    const { rec, result } = await runPr(
      {
        files: {
          'package.json': `${JSON.stringify(mono, null, 2)}\n`,
          'package-lock.json': LOCK,
          'packages/web/package.json': webPkg,
        },
        regen: (lockContent, pkgJson) =>
          pkgJson.includes('"graphql"')
            ? { content: null, note: 'simulierter ERESOLVE für graphql' }
            : { content: `${lockContent} ` },
      },
      [
        finding('lodash', '^4.17.21', '4.18.1'),
        finding('graphql', '^16.8.1', '17.0.2', { manifestPath: 'packages/web/package.json' }),
      ]
    );
    const touched = rec.puts.map((p) => p.path);
    check('D3 Teilausfall: nur Root-Manifest+Lockfile geschrieben', touched.join(',') === 'package-lock.json,package.json', touched.join(',') || '—');
    const body = rec.prBodies[0] ?? '';
    check('D3 Teilausfall: PR ist Draft', rec.prDrafts[0] === true, String(rec.prDrafts[0]));
    check('D3 Teilausfall: PR-Body ⚠️ "NOT applied" + Kandidat genannt', /NOT applied/.test(body) && /graphql/.test(body));
    check('D3 Teilausfall: Status created', result.status === 'created', result.status);
  }

  // ————————————————— D1: kein [skip ci] in erzeugten Messages —————————————————
  {
    const { rec } = await runPr(
      {
        files: { 'package.json': PKG, 'package-lock.json': LOCK },
        regen: () => ({ content: `${LOCK} ` }),
      },
      [finding('lodash', '^4.17.0', '4.18.1')]
    );
    check('D1 Commit-Messages erzeugt (2)', rec.puts.length === 2, `n=${rec.puts.length}`);
    const withSkip = rec.puts.filter((p) => /\[skip (ci|cd)\]/i.test(p.message));
    check('D1 keine [skip ci]/[skip cd]-Marker in Pins-Commits', withSkip.length === 0, withSkip.map((p) => p.message).join(' | '));
    check(
      'D1 Commit-Messages im chore(cve-audit)-Format',
      rec.puts.every((p) => /^chore\(cve-audit\): /.test(p.message)),
      rec.puts.map((p) => p.message).join(' | ')
    );
  }

  // ————————————— D4: Image-Release-Tag-Präfix (Docker Hub / MCR / Quay) —————————————
  check('D4 Docker Hub: v0.76.2 → [v0.76.2, 0.76.2]', registryTagCandidates('v0.76.2').join('|') === 'v0.76.2|0.76.2');
  check('D4 Docker Hub: 0.76.2 → [0.76.2, v0.76.2]', registryTagCandidates('0.76.2').join('|') === '0.76.2|v0.76.2');
  check('D4 MCR: v0.0.84 → [v0.0.84, 0.0.84]', registryTagCandidates('v0.0.84').join('|') === 'v0.0.84|0.0.84');
  // MCR bestätigt live: manifests/v0.0.83 = 200, manifests/0.0.83 = 404.
  const mcrProbe: ManifestProbe = { status: 'absent', tried: ['v0.0.84', '0.0.84'] };
  check('D4 MCR beide 404 → "kein Image" erlaubt', isBelievable(mcrProbe) === 'absent');
  const mcrHit: ManifestProbe = { status: 'present', tried: ['v0.0.83', '0.0.83'], matched: 'v0.0.83' };
  check('D4 MCR v-Tag gefunden → present (kein falsches "kein Image")', isBelievable(mcrHit) === 'present');
  const flaky: ManifestProbe = { status: 'unknown', tried: ['v1.1.0', '1.1.0'], unknown: ['1.1.0'] };
  check('D4 unbelastbare Probe → unknown (keine Behauptung)', isBelievable(flaky) === 'unknown');
  // Quay verhält sich live wie MCR: Tag trägt `v` (quay.io/argoproj/argocd: v2.13.0 = 200).
  const quayProbe: ManifestProbe = { status: 'present', tried: ['v2.13.0', '2.13.0'] };
  check('D4 Quay v-Tag → present', isBelievable(quayProbe) === 'present');

  // Registry-Erkennung: quay.io → 'quay' (Release-Check nutzt denselben Präfix-Flip)
  check('D4 splitRef quay.io → registry=quay', splitRef('quay.io/argoproj/argocd:v2.13.0').registry === 'quay');
  check('D4 splitRef mcr → registry=mcr', splitRef('mcr.microsoft.com/playwright/mcp:v0.0.83').registry === 'mcr');
  check('D4 splitRef docker.io → registry=docker-hub', splitRef('aquasec/trivy:0.76.2').registry === 'docker-hub');
  check(
    'D4 ghcr-Build-Meta-Tag bleibt verbatim (kein erfundener Flip)',
    registryTagCandidates('2026.11.1-9ded3bec1').join('|') === '2026.11.1-9ded3bec1'
  );
  check('D4 Notizen/Tags: v2.13.0 flippt (Quay/MCR-Muster)', registryTagCandidates('v2.13.0').join('|') === 'v2.13.0|2.13.0');
  check('D4 Nicht-Versions-Tag bleibt verbatim', registryTagCandidates('main-20261101').join('|') === 'main-20261101');

  // ————————————— D5: Lockfile-Abdeckung (Owner-Anforderung v1.7.0) —————————————
  // Kern-Regel: JEDER PR mit Manifest-Änderung muss das abdeckende Lockfile
  // mit-schreiben. Root-Manifest → root-Lockfile; Monorepo-Nested-Manifest →
  // Workspace-Root-Lockfile; kein abdeckendes Lockfile → fail-closed.
  {
    // (a) Manifest im Repo-Root + package-lock.json → Lockfile wird mitgeändert
    const regenCalls: Array<{ eco: string; lockContent: string }> = [];
    const { rec } = await runPr(
      {
        files: { 'package.json': PKG, 'package-lock.json': LOCK },
        regen: (lockContent) => {
          regenCalls.push({ eco: 'npm', lockContent });
          return { content: LOCK.replace('{}', '{"lodash":"4.18.1"}') };
        },
      },
      [finding('lodash', '^4.17.0', '4.18.1')]
    );
    check(
      'D5a Root-Manifest: Lockfile + Manifest committet',
      rec.puts.some((p) => p.path === 'package-lock.json') && rec.puts.some((p) => p.path === 'package.json'),
      rec.puts.map((p) => p.path).join(',')
    );
    check('D5a Root-Manifest: Regen mit root-package-lock.json gefüttert', regenCalls.length === 1 && regenCalls[0]?.lockContent === LOCK);
  }

  {
    // (b) Monorepo: apps/web/package.json + package-lock.json im ROOT mit
    //     `workspaces` → zuständig ist das ROOT-Lockfile, nicht ein Fehlschlag.
    const mono = { workspaces: ['apps/*'], dependencies: {} } as Record<string, unknown>;
    const webPkg = `${JSON.stringify({ name: 'web', dependencies: { react: '18.2.0' } }, null, 2)}\n`;
    const fed: string[] = [];
    const { rec, result } = await runPr(
      {
        files: {
          'package.json': `${JSON.stringify(mono, null, 2)}\n`,
          'package-lock.json': LOCK,
          'apps/web/package.json': webPkg,
        },
        regen: (lockContent) => {
          fed.push(lockContent);
          return { content: LOCK.replace('{}', '{"react":"18.3.1"}') };
        },
      },
      [finding('react', '18.2.0', '18.3.1', { manifestPath: 'apps/web/package.json' })]
    );
    const touched = rec.puts.map((p) => p.path);
    check(
      'D5b Monorepo: Nested-Manifest ändert das ROOT-Lockfile mit',
      touched.join(',') === 'package-lock.json,apps/web/package.json',
      touched.join(',') || '—'
    );
    check('D5b Monorepo: Regen lief gegen root-package-lock.json', fed.length === 1 && fed[0] === LOCK);
    check('D5b Monorepo: kein Draft (kein Skip-Grund)', result.status === 'created' && rec.prDrafts[0] === false, `${result.status} draft=${rec.prDrafts[0]}`);
  }

  {
    // (c) Manifest ohne abdeckendes Lockfile → Kandidat ausgeschlossen, PR
    //     (Draft) nur mit dem Rest — nie ein PR mit unverändertem Lockfile.
    const webPkg = `${JSON.stringify({ name: 'web', dependencies: { react: '18.2.0' } }, null, 2)}\n`;
    const { rec, result } = await runPr(
      {
        files: {
          // Root ohne `workspaces` → root-Lockfile deckt apps/web NICHT ab.
          'package.json': `${JSON.stringify({ name: 'root', dependencies: { lodash: '^4.17.0' } }, null, 2)}\n`,
          'package-lock.json': LOCK,
          'apps/web/package.json': webPkg,
        },
        regen: () => ({ content: `${LOCK} ` }),
      },
      [
        finding('lodash', '^4.17.0', '4.18.1'),
        finding('react', '18.2.0', '18.3.1', { manifestPath: 'apps/web/package.json' }),
      ]
    );
    const touched = rec.puts.map((p) => p.path);
    check('D5c kein abdeckendes Lockfile → Nested-Manifest NICHT committet', !touched.includes('apps/web/package.json'), touched.join(','));
    check('D5c Rest des PRs bleibt (Root-Manifest + Lockfile)', touched.join(',') === 'package-lock.json,package.json', touched.join(','));
    const body = rec.prBodies[0] ?? '';
    check('D5c PR-Body: NOT applied + kein abdeckendes Lockfile', /NOT applied/.test(body) && /react/.test(body), body.split('\n').find((l) => /react/.test(l)) ?? '—');
    check('D5c PR ist Draft', result.status === 'created' && rec.prDrafts[0] === true, `${result.status} draft=${rec.prDrafts[0]}`);
  }

  {
    // (d) Renovate-Kandidat + Pinning-Kandidat landen im SELBEN PR, und der
    //     Lockfile-Regen deckt beide ab (Renovate-Ziel exakt gepinnt → Bump).
    const pkg = `${JSON.stringify({ name: 'demo', dependencies: { lodash: '^4.17.0', semver: '7.6.0' } }, null, 2)}\n`;
    const renovate = [
      {
        packageFile: 'package.json',
        depName: 'semver',
        depType: 'dependencies',
        currentValue: '7.6.0',
        newVersion: '7.8.6',
        updateType: 'minor',
        releaseTimestamp: '2026-11-02T17:05:43.359Z',
        ageDays: 5,
        isBreaking: false,
      },
    ];
    const renFindings = renovateCandidatesToPinFindings(renovate, []);
    check('D5d Renovate-Kandidat → PinFinding (exakt, minor)', renFindings.length === 1 && renFindings[0]?.pkg === 'semver' && renFindings[0]?.majorOrBreaking === false);
    const { rec, result } = await runPr(
      { files: { 'package.json': pkg, 'package-lock.json': LOCK }, regen: () => ({ content: `${LOCK} ` }) },
      [...renFindings, finding('lodash', '^4.17.0', '4.18.1')]
    );
    const manifest = rec.puts.find((p) => p.path === 'package.json')?.content ?? '';
    check('D5d beide Bumps in EINEM package.json-Commit', /"lodash": "4\.18\.1"/.test(manifest) && /"semver": "7\.8\.6"/.test(manifest));
    check('D5d Lockfile im selben PR regeneriert', rec.puts.some((p) => p.path === 'package-lock.json'), rec.puts.map((p) => p.path).join(','));
    check('D5d ein PR für beide Quellen', result.status === 'created' && rec.prBodies.length === 1);

    // (e) Renovate liefert auch zu junge Versionen (pendingChecks) → Scanner prüft selbst.
    const young = { ...renovate[0]!, releaseTimestamp: new Date().toISOString(), ageDays: 0 };
    const [fresh] = renovateCandidatesToPinFindings([young], []);
    check('D5e frische Renovate-Version ist too-young', fresh?.eligibility === 'too-young', String(fresh?.eligibility));
    const [pending] = renovateCandidatesToPinFindings(
      [{ ...young, releaseTimestamp: null, ageDays: null, pendingChecks: true }],
      []
    );
    check('D5e pending ohne Datum ist too-young', pending?.eligibility === 'too-young', String(pending?.eligibility));
  }

  // ————————————— v1.8.0: Beta-Kanal-PRs (beta → beta / beta → stable) —————————————
  // Regel: NUR Pakete, die schon auf einem Pre-Release stehen. Stabile Pakete
  // (z. B. payload 3.x) bekommen weiterhin KEINEN Beta-Hinweis und keinen PR.
  {
    const up = prereleaseUpgradeTarget('4.0.0-beta.7', { latest: '3.62.0', beta: '4.0.0-beta.9' });
    check('B1 beta → beta: neuestes Beta im selben Kanal', up?.target === '4.0.0-beta.9' && up.kind === 'beta', JSON.stringify(up));
    const grad = prereleaseUpgradeTarget('4.0.0-beta.7', { latest: '4.0.0', beta: '4.0.0-beta.9' });
    check('B2 beta → stable: stabiles Release schließt den Kanal ab', grad?.target === '4.0.0' && grad.kind === 'stable', JSON.stringify(grad));
    check(
      'B3 stable → beta ist verboten',
      prereleaseUpgradeTarget('3.62.0', { latest: '3.62.0', beta: '4.0.0-beta.9' }) === null
    );
    check(
      'B4 Kanal-Wechsel rc → beta ist verboten',
      prereleaseUpgradeTarget('4.0.0-rc.1', { beta: '4.0.0-beta.9' }) === null
    );
    check('B5 rc → rc im selben Kanal erlaubt', prereleaseUpgradeTarget('4.0.0-rc.1', { rc: '4.0.0-rc.2' })?.target === '4.0.0-rc.2');
    check('B6 kein neueres Beta → null (kein PR)', prereleaseUpgradeTarget('4.0.0-beta.9', { beta: '4.0.0-beta.9' }) === null);
    check(
      'B7 Exoten (nightly/next) sind kein Auto-Ziel',
      prereleaseUpgradeTarget('4.0.0-beta.7', { next: '4.0.0-nightly.20261117' }) === null
    );
  }

  // End-to-End: collectPinning (Fake-Registry) → findings/fixable → PR.
  {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pinning-beta-'));
    try {
      fs.writeFileSync(
        path.join(dir, 'package.json'),
        `${JSON.stringify(
          {
            name: 'beta-demo',
            dependencies: {
              '@payloadcms/db-postgres': '4.0.0-beta.7',
              '@payloadcms/ui': '^4.0.0-beta.7',
              '@payloadcms/live-preview-react': '^4.0.0-beta.7',
              '@payloadcms/richtext-lexical': '^3.93.0',
              payload: '4.0.0-beta.7',
              next: '16.0.0',
              lodash: '^4.17.0',
            },
          },
          null,
          2
        )}\n`
      );
      const registry: Record<string, FakePkg> = {
        '@payloadcms/db-postgres': {
          latest: '3.62.0',
          tags: { beta: '4.0.0-beta.9' },
          versions: { '4.0.0-beta.9': {} },
        },
        payload: { latest: '4.0.0', tags: { beta: '4.0.0-beta.9' }, versions: { '4.0.0': {} } },
        '@payloadcms/ui': {
          latest: '3.62.0',
          tags: { beta: '4.0.0-beta.9' },
          versions: { '4.0.0-beta.9': {} },
        },
        '@payloadcms/live-preview-react': {
          latest: '3.62.0',
          tags: { beta: '4.0.0-beta.7' },
          versions: { '4.0.0-beta.7': {} },
        },
        '@payloadcms/richtext-lexical': {
          latest: '3.93.0',
          tags: { beta: '4.0.0-beta.9' },
          versions: { '3.93.0': {} },
        },
        lodash: { latest: '4.18.1', versions: { '4.18.1': {} } },
      };
      const rec: PinTestRecorder = { puts: [], prBodies: [], prDrafts: [], deletedRefs: [] };
      const pin = await collectPinning(REPO, dir, fakeDeps({ registry }, rec));
      const db = pin.findings.find((f) => f.pkg === '@payloadcms/db-postgres');
      check(
        'B8 beta.7 → beta.9 als PR-Ziel erkannt',
        db?.pinTarget === '4.0.0-beta.9' && db.pinTargetKind === 'beta',
        JSON.stringify(db && { target: db.pinTarget, kind: db.pinTargetKind })
      );
      check('B8 Beta-Ziel ist soaking-reif', db?.eligibility === 'eligible', String(db?.eligibility));
      const payload = pin.findings.find((f) => f.pkg === 'payload');
      check(
        'B9 beta → stable: payload 4.0.0 als Ziel',
        payload?.pinTarget === '4.0.0' && payload.pinTargetKind === 'stable',
        JSON.stringify(payload && { target: payload.pinTarget, kind: payload.pinTargetKind })
      );
      check('B10 stabile exakte Pin (next 16.0.0) erzeugt KEIN Finding/Beta-Hinweis', !pin.findings.some((f) => f.pkg === 'next'));
      check(
        'B11 Beta-Ziele sind fixable (PR), floating lodash auch',
        pin.fixable.some((f) => f.pkg === '@payloadcms/db-postgres') &&
          pin.fixable.some((f) => f.pkg === 'payload') &&
          pin.fixable.some((f) => f.pkg === 'lodash'),
        pin.fixable.map((f) => `${f.pkg}@${f.pinTarget ?? f.latest}`).join(', ')
      );
      const ui = pin.findings.find((f) => f.pkg === '@payloadcms/ui');
      check(
        'B16 floating Beta-Range (^4.0.0-beta.7) → beta.9 erkannt',
        ui?.pinTarget === '4.0.0-beta.9' && ui?.pinTargetKind === 'beta' && ui?.betaPin === true,
        JSON.stringify(ui && { target: ui.pinTarget, kind: ui.pinTargetKind })
      );
      const lpr = pin.findings.find((f) => f.pkg === '@payloadcms/live-preview-react');
      check(
        'B17 floating Beta-Range ohne neueres Ziel → Pin auf Kanal-Untergrenze',
        lpr?.pinTarget === '4.0.0-beta.7' &&
          lpr?.betaPin === true &&
          pin.fixable.some((f) => f.pkg === '@payloadcms/live-preview-react'),
        JSON.stringify(lpr && { target: lpr.pinTarget, kind: lpr.pinTargetKind })
      );
      const stablePin = pin.findings.find((f) => f.pkg === '@payloadcms/richtext-lexical');
      check(
        'B18 stabiles Paket (payload 3.x) bekommt KEINEN Beta-Hinweis',
        stablePin !== undefined &&
          stablePin.betaPin === false &&
          stablePin.prereleaseHint === undefined &&
          stablePin.pinTarget === undefined,
        JSON.stringify(stablePin && { betaPin: stablePin.betaPin, hint: stablePin.prereleaseHint, target: stablePin.pinTarget })
      );

      // PR-Durchlauf mit demselben Ziel: Manifest + Body + Titel.
      const pkgJson = `${JSON.stringify({ name: 'beta-demo', dependencies: { payload: '4.0.0-beta.7' } }, null, 2)}\n`;
      const pr = await runPr(
        { files: { 'package.json': pkgJson, 'package-lock.json': LOCK }, regen: () => ({ content: `${LOCK} ` }) },
        [
          finding('payload', '4.0.0-beta.7', '4.0.0', {
            betaPin: true,
            pinTarget: '4.0.0-beta.9',
            pinTargetKind: 'beta',
            eligibility: 'eligible',
            eligibilityLabel: 'reif (3d)',
          }),
        ]
      );
      const manifest = pr.rec.puts.find((p) => p.path === 'package.json')?.content ?? '';
      check('B12 PR schreibt beta.9 ins Manifest', /"payload": "4\.0\.0-beta\.9"/.test(manifest), manifest.trim());
      const body = pr.rec.prBodies[0] ?? '';
      check('B13 PR-Body nennt Beta-Kanal-Update (beta → beta)', /Beta\/RC channel updates/.test(body) && /beta → beta/.test(body));
      check('B14 kein [skip ci] im Beta-Pins-PR', pr.rec.puts.every((p) => !/\[skip (ci|cd)\]/i.test(p.message)));

      // Zu junges Beta → Report, aber KEIN PR-Kandidat (Soaking).
      const youngRec: PinTestRecorder = { puts: [], prBodies: [], prDrafts: [], deletedRefs: [] };
      const young = await collectPinning(
        REPO,
        dir,
        fakeDeps(
          { registry, published: { '@payloadcms/db-postgres@4.0.0-beta.9': new Date().toISOString() } },
          youngRec
        )
      );
      const youngDb = young.findings.find((f) => f.pkg === '@payloadcms/db-postgres');
      check(
        'B15 zu junges Beta: Ziel im Report, nicht fixable',
        youngDb?.pinTarget === '4.0.0-beta.9' &&
          youngDb.eligibility === 'too-young' &&
          !young.fixable.some((f) => f.pkg === '@payloadcms/db-postgres'),
        `${youngDb?.eligibility}`
      );
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }

  // ————————————— v1.9.6: Soaking-Fallback (reife Zwischenversion) —————————————
  // Fall transformer-sharp: beta.11 gepinnt, npm: beta.12 (alt), beta.13 (reif),
  // beta.14 (zu jung) → Ziel beta.13, Hinweis auf beta.14. Zeitstempel relativ zu now.
  {
    const daysAgo = (n: number): string => new Date(Date.now() - n * 86_400_000 - 3_600_000).toISOString();
    const betaVersions = (names: string[]): Record<string, Record<string, string>> =>
      Object.fromEntries(names.map((v) => [v, {} as Record<string, string>]));
    const mkRec = (): PinTestRecorder => ({ puts: [], prBodies: [], prDrafts: [], deletedRefs: [] });
    const withDir = async (manifest: Record<string, unknown>, fn: (dir: string) => Promise<void>): Promise<void> => {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pinning-soak-'));
      try {
        fs.writeFileSync(path.join(dir, 'package.json'), `${JSON.stringify(manifest, null, 2)}\n`);
        await fn(dir);
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    };
    const TS = '@payloadcms/transformer-sharp';
    const allBeta = ['4.0.0-beta.11', '4.0.0-beta.12', '4.0.0-beta.13', '4.0.0-beta.14'];

    await withDir({ name: 'soak', dependencies: { [TS]: '4.0.0-beta.11' } }, async (dir) => {
      const registry: Record<string, FakePkg> = {
        [TS]: { latest: '3.62.0', tags: { beta: '4.0.0-beta.14' }, versions: betaVersions(allBeta) },
      };
      const published = {
        [`${TS}@4.0.0-beta.12`]: daysAgo(17),
        [`${TS}@4.0.0-beta.13`]: daysAgo(4),
        [`${TS}@4.0.0-beta.14`]: daysAgo(1),
      };
      const pin = await collectPinning(REPO, dir, fakeDeps({ registry, published }, mkRec()));
      const f = pin.findings.find((x) => x.pkg === TS);
      check('S1 transformer-sharp: Ziel = beta.13 (beta.14 zu jung)', f?.pinTarget === '4.0.0-beta.13' && f.eligibility === 'eligible', JSON.stringify(f && { t: f.pinTarget, e: f.eligibility }));
      check('S1 Hinweis: beta.14 zu jung, reif ab (+3d)', f?.newerTooYoung?.version === '4.0.0-beta.14' && /^\d{4}-\d\d-\d\d$/.test(f.newerTooYoung.matureOn ?? ''), JSON.stringify(f?.newerTooYoung));
      check('S1 fixable (PR-Ziel beta.13)', pin.fixable.some((x) => x.pkg === TS && x.pinTarget === '4.0.0-beta.13'));
      check('S1 Kanal beta → beta', f?.pinTargetKind === 'beta' && f.prereleaseHint === '4.0.0-beta.13');
    });

    await withDir({ name: 'soak', dependencies: { [TS]: '4.0.0-beta.11' } }, async (dir) => {
      const registry: Record<string, FakePkg> = {
        [TS]: { latest: '3.62.0', tags: { beta: '4.0.0-beta.14' }, versions: betaVersions(allBeta) },
      };
      const published = {
        [`${TS}@4.0.0-beta.12`]: daysAgo(2),
        [`${TS}@4.0.0-beta.13`]: daysAgo(1),
        [`${TS}@4.0.0-beta.14`]: daysAgo(0),
      };
      const pin = await collectPinning(REPO, dir, fakeDeps({ registry, published }, mkRec()));
      const f = pin.findings.find((x) => x.pkg === TS);
      check('S2 keine reife Zwischenversion → altes Verhalten (beta.14 zu jung)', f?.pinTarget === '4.0.0-beta.14' && f.eligibility === 'too-young' && !f.newerTooYoung && !pin.fixable.some((x) => x.pkg === TS), JSON.stringify(f && { t: f.pinTarget, e: f.eligibility }));
    });

    // Payload-Familie: je Paket verschiedener Fallback → nur anbieten, wenn alle gleich.
    const fam = { name: 'soak', dependencies: { [TS]: '4.0.0-beta.11', payload: '4.0.0-beta.11' } };
    await withDir(fam, async (dir) => {
      const registry: Record<string, FakePkg> = {
        [TS]: { latest: '3.62.0', tags: { beta: '4.0.0-beta.14' }, versions: betaVersions(allBeta) },
        payload: { latest: '3.62.0', tags: { beta: '4.0.0-beta.14' }, versions: betaVersions(allBeta) },
      };
      const same = {
        [`${TS}@4.0.0-beta.13`]: daysAgo(4), [`${TS}@4.0.0-beta.14`]: daysAgo(1),
        'payload@4.0.0-beta.13': daysAgo(4), 'payload@4.0.0-beta.14': daysAgo(1),
        [`${TS}@4.0.0-beta.12`]: daysAgo(17), 'payload@4.0.0-beta.12': daysAgo(17),
      };
      const ok1 = await collectPinning(REPO, dir, fakeDeps({ registry, published: same }, mkRec()));
      check('S3 Familie gleich → beide beta.13', ok1.fixable.length === 2 && ok1.fixable.every((x) => x.pinTarget === '4.0.0-beta.13'), ok1.fixable.map((x) => `${x.pkg}@${x.pinTarget}`).join(','));
      const mixed = { ...same, 'payload@4.0.0-beta.14': daysAgo(4) }; // payload: beta.14 reif, TS: beta.14 jung
      const bad = await collectPinning(REPO, dir, fakeDeps({ registry, published: mixed }, mkRec()));
      const tsF = bad.findings.find((x) => x.pkg === TS);
      check('S3 Familie uneinheitlich → Fallback zurückgebaut (TS bleibt beta.14 zu jung)', tsF?.pinTarget === '4.0.0-beta.14' && tsF.eligibility === 'too-young' && !tsF.newerTooYoung && !bad.fixable.some((x) => x.pkg === TS), JSON.stringify(tsF && { t: tsF.pinTarget, e: tsF.eligibility }));
    });

    // Stabil floating + Peer-Gate: Fallback-Kandidat läuft durchs Peer-Gate.
    await withDir({ name: 'soak', dependencies: { lodash: '^4.17.0', host: '1.0.0' } }, async (dir) => {
      const registry: Record<string, FakePkg> = {
        lodash: { latest: '4.18.1', tags: { next: '4.19.0-beta.1' }, versions: betaVersions(['4.17.0', '4.17.9', '4.18.0', '4.18.1', '4.19.0-beta.1']) },
        host: { latest: '1.0.0', versions: { '1.0.0': { lodash: '~4.17.0' } } },
      };
      const published = {
        'lodash@4.17.9': daysAgo(30), 'lodash@4.18.0': daysAgo(4), 'lodash@4.18.1': daysAgo(1), 'lodash@4.19.0-beta.1': daysAgo(9),
      };
      const peerPin = await collectPinning(REPO, dir, fakeDeps({ registry, published }, mkRec()));
      const lo = peerPin.findings.find((x) => x.pkg === 'lodash');
      check('S4 Fallback durchs Peer-Gate: 4.18.0 verletzt ~4.17 → 4.17.9', lo?.pinTarget === '4.17.9' && !!lo.peerConflict, JSON.stringify(lo && { t: lo.pinTarget, pc: lo.peerConflict?.range }));
      const noPeer = { ...registry, host: { latest: '1.0.0', versions: { '1.0.0': {} as Record<string, string> } } };
      const free = await collectPinning(REPO, dir, fakeDeps({ registry: noPeer, published }, mkRec()));
      const lf = free.findings.find((x) => x.pkg === 'lodash');
      check('S4 stabil: latest 4.18.1 jung → 4.18.0 reif (nie Prerelease 4.19.0-beta.1)', lf?.pinTarget === '4.18.0' && lf.eligibility === 'eligible' && lf.newerTooYoung?.version === '4.18.1' && free.fixable.some((x) => x.pkg === 'lodash'), JSON.stringify(lf && { t: lf.pinTarget, e: lf.eligibility }));
    });

    // Pure Regeln: Deprecated, Kanal, unbekanntes Alter, Obergrenze.
    {
      const mk = (versions: string[], pub: Record<string, string | null>, deprecated: string[] = []) => ({
        versionsOf: async () => versions,
        publishedAt: async (_p: string, v: string) => ({ publishedAt: pub[v] ?? null }),
        packument: async () => ({ versions: Object.fromEntries(versions.map((v) => [v, deprecated.includes(v) ? { deprecated: 'x' } : {}])) }),
      });
      const dep1 = await soakingFallbackVersion({
        pkg: 'p', current: '4.0.0-beta.1', target: '4.0.0-beta.5',
        deps: mk(['4.0.0-beta.2', '4.0.0-beta.3', '4.0.0-beta.4', '4.0.0-beta.5'], { '4.0.0-beta.2': daysAgo(20), '4.0.0-beta.3': daysAgo(10), '4.0.0-beta.4': daysAgo(9) }, ['4.0.0-beta.4']),
      });
      check('S5 deprecated übersprungen → beta.3', dep1?.version === '4.0.0-beta.3', dep1?.version);
      const rcOnly = await soakingFallbackVersion({
        pkg: 'p', current: '4.0.0-beta.1', target: '4.0.0-beta.5',
        deps: mk(['4.0.0-rc.1', '4.0.0-beta.5'], { '4.0.0-rc.1': daysAgo(20) }),
      });
      check('S5 Kanal-Wechsel beta → rc ist kein Fallback', rcOnly === null);
      const stableCur = await soakingFallbackVersion({
        pkg: 'p', current: '1.0.0', target: '1.2.0',
        deps: mk(['1.1.0-beta.1', '1.1.0-rc.1'], { '1.1.0-beta.1': daysAgo(20), '1.1.0-rc.1': daysAgo(20) }),
      });
      check('S5 stable → nie Prerelease als Fallback', stableCur === null);
      const unknown = await soakingFallbackVersion({
        pkg: 'p', current: '1.0.0', target: '1.2.0', deps: mk(['1.1.0'], { '1.1.0': null }),
      });
      check('S5 unbekanntes Alter ist nicht reif (kein Fallback)', unknown === null);
      const failing = await soakingFallbackVersion({
        pkg: 'p', current: '1.0.0', target: '1.2.0',
        deps: { versionsOf: async () => { throw new Error('boom'); }, publishedAt: async () => ({ publishedAt: null }), packument: async () => null },
      });
      check('S5 Fehler → fail-soft null', failing === null);
    }

    // Renovate: zu junges Ziel → reife Zwischenversion (gleicher Major) als pinTarget → PR.
    {
      const cand = (extra: Record<string, unknown> = {}) => ({
        packageFile: 'package.json', depName: 'semver', depType: 'dependencies', currentValue: '7.6.0', newVersion: '7.9.0',
        updateType: 'minor', releaseTimestamp: daysAgo(1), ageDays: 1, isBreaking: false, ...extra,
      });
      const registry: Record<string, FakePkg> = {
        semver: { latest: '8.0.0', versions: betaVersions(['7.6.0', '7.8.6', '7.9.0', '8.0.0']) },
      };
      const published = { 'semver@7.8.6': daysAgo(5), 'semver@7.9.0': daysAgo(1), 'semver@8.0.0': daysAgo(20) };
      const deps = fakeDeps({ registry, published, files: { 'package.json': `${JSON.stringify({ name: 'demo', dependencies: { semver: '7.6.0' } }, null, 2)}\n`, 'package-lock.json': LOCK }, regen: () => ({ content: `${LOCK} ` }) }, mkRec());
      const fs1 = renovateCandidatesToPinFindings([cand() as never], []);
      await applyRenovateSoakingFallback(fs1, deps);
      const r1 = fs1[0];
      check('S6 Renovate zu jung → Fallback 7.8.6 (nicht Major 8.0.0)', r1?.pinTarget === '7.8.6' && r1.eligibility === 'eligible' && r1.newerTooYoung?.version === '7.9.0', JSON.stringify(r1 && { t: r1.pinTarget, e: r1.eligibility }));
      const rec = mkRec();
      const prDeps = fakeDeps({ registry, published, files: { 'package.json': `${JSON.stringify({ name: 'demo', dependencies: { semver: '7.6.0' } }, null, 2)}\n`, 'package-lock.json': LOCK }, regen: () => ({ content: `${LOCK} ` }) }, rec);
      const applied = await applyPins(REPO, 'renovate-audit-updates', fs1, prDeps);
      const man = rec.puts.find((x) => x.path === 'package.json')?.content ?? '';
      check('S6 Renovate-PR schreibt 7.8.6 ins Manifest', /"semver": "7\.8\.6"/.test(man), `${applied.changes.length} ${man.trim()}`);
      const fsMajor = renovateCandidatesToPinFindings([cand({ updateType: 'major', newVersion: '8.0.0', releaseTimestamp: daysAgo(1) }) as never], []);
      await applyRenovateSoakingFallback(fsMajor, deps);
      check('S6 Major-Kandidat bekommt keinen Fallback', fsMajor[0]?.pinTarget === undefined);
      const fsNone = renovateCandidatesToPinFindings([cand() as never], []);
      await applyRenovateSoakingFallback(fsNone, { ...deps, versionsOf: async () => { throw new Error('offline'); } });
      check('S6 Renovate-Fallback fail-soft bei Registry-Fehler', fsNone[0]?.eligibility === 'too-young' && fsNone[0]?.pinTarget === undefined);
    }
  }

  // v1.9.8: Peer-Gate rechnet Geschwister mit ihrer ZIEL-Version (Payload 3.94.2 → 3.95.0 gemeinsam)
  {
    const daysAgo = (n: number): string => new Date(Date.now() - n * 86_400_000 - 3_600_000).toISOString();
    const mkRec = (): PinTestRecorder => ({ puts: [], prBodies: [], prDrafts: [], deletedRefs: [] });
    const registry: Record<string, FakePkg> = {
      payload: { latest: '3.95.0', versions: { '3.94.2': {}, '3.95.0': {} } },
      '@payloadcms/db-postgres': { latest: '3.95.0', versions: { '3.94.2': { payload: '3.94.2' }, '3.95.0': { payload: '3.95.0' } } },
    };
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pinning-family-'));
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'demo', dependencies: { payload: '3.94.2', '@payloadcms/db-postgres': '3.94.2' } }));
    const deps = fakeDeps({ registry, published: {} }, mkRec());
    const mk = (pkg: string, age: number) => ({ packageFile: 'package.json', depName: pkg, depType: 'dependencies', currentValue: '3.94.2', newVersion: '3.95.0', updateType: 'minor', releaseTimestamp: daysAgo(age), ageDays: age, isBreaking: false });
    const both = renovateCandidatesToPinFindings([mk('payload', 5), mk('@payloadcms/db-postgres', 5)] as never, []);
    await applyPeerGateToFindings(both, dir, deps);
    check('P1 Payload + db-postgres gemeinsam → kein Peer-Konflikt, beide 3.95.0', both.every((f) => !f.peerConflict && (f.pinTarget ?? f.latest) === '3.95.0'), JSON.stringify(both.map((f) => [f.pkg, f.pinTarget, !!f.peerConflict])));
    const young = renovateCandidatesToPinFindings([mk('payload', 5), mk('@payloadcms/db-postgres', 1)] as never, []);
    await applyPeerGateToFindings(young, dir, deps);
    const pl = young.find((f) => f.pkg === 'payload');
    check('P1 Geschwister zu jung → payload bleibt bei 3.94.2 (Konflikt)', !!pl?.peerConflict && pl.pinTarget === '3.94.2', JSON.stringify(pl && [pl.pinTarget, !!pl.peerConflict]));
    fs.rmSync(dir, { recursive: true, force: true });
  }

  // v1.9.8: ERESOLVE-Retry entfernt Lock-Knoten geänderter Deps (+ Payload-Familie)
  {
    const lock = JSON.stringify({ lockfileVersion: 3, packages: {
      '': { name: 'demo' },
      'node_modules/payload': { version: '3.94.2' },
      'node_modules/@payloadcms/db-postgres': { version: '3.94.2' },
      'node_modules/@payloadcms/drizzle': { version: '3.94.2' },
      'node_modules/lodash': { version: '4.17.20' },
      'node_modules/semver': { version: '7.6.0' },
      'node_modules/payload/node_modules/foo': { version: '1.0.0' },
    } });
    const pkg = JSON.stringify({ dependencies: { payload: '3.94.2', '@payloadcms/db-postgres': '3.95.0', lodash: '4.17.20', semver: '7.6.0' } });
    const out = stripChangedFromLock(lock, pkg);
    const keys = out ? Object.keys((JSON.parse(out) as { packages: Record<string, unknown> }).packages) : [];
    check('L1 Familie geändert → payload + @payloadcms/* raus, Rest bleibt', !keys.includes('node_modules/payload') && !keys.includes('node_modules/@payloadcms/db-postgres') && !keys.includes('node_modules/@payloadcms/drizzle') && keys.includes('node_modules/lodash') && keys.includes('node_modules/semver') && keys.includes('node_modules/payload/node_modules/foo'), keys.join(','));
    check('L1 nichts geändert → null', stripChangedFromLock(lock, JSON.stringify({ dependencies: { payload: '3.94.2', lodash: '4.17.20' } })) === null);
    check('L1 kaputtes JSON → null', stripChangedFromLock('{', pkg) === null);
  }

  // ————————————————————————— Crash-Rest (v1.8.1) —————————————————————————
  // Der Lauf starb zwischen createRef und createPr (nativer V8-Abbruch): der
  // Branch existiert ohne offenen PR. Ohne Neuaufsetzen bliebe `changed` false
  // und der PR entstünde nie (Vorfall 18.11.2026, 4 Repos).
  {
    const pkgJson = `${JSON.stringify({ name: 'crash-demo', dependencies: { lodash: '^4.17.0' } }, null, 2)}\n`;
    const pr = await runPr(
      {
        files: { 'package.json': pkgJson, 'package-lock.json': LOCK },
        regen: () => ({ content: `${LOCK} ` }),
        refExists: true,
      },
      [finding('lodash', '4.17.0', '4.17.21')]
    );
    check(
      'R1 Crash-Rest-Branch ohne PR → gelöscht, neu aufgesetzt, PR entsteht',
      pr.result.status === 'created' && pr.rec.deletedRefs.length === 1,
      `${pr.result.status}, deleted=${pr.rec.deletedRefs.join(',')}`
    );
  }

  // ————————————————————————— Manifest-Version in der Sandbox —————————————————————————
  // (nur als Guard: die Fixtures müssen semver-gültig bleiben)
  check('Fixture-PKG parst', semver.valid('4.0.0-beta.7') !== null);
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'pinning-test-'));
  try {
    fs.writeFileSync(path.join(tmp, 'package.json'), PKG);
    check('Fixture-PKG ist wohlgeformt', Object.keys(JSON.parse(fs.readFileSync(path.join(tmp, 'package.json'), 'utf8'))).length > 0);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }

  process.stdout.write(ok ? './ pinning-test PASS\n' : '✗ pinning-test FAIL\n');
  return ok ? 0 : 1;
}
