// Selbsttest Update-Branches (v1.9.0) — OFFLINE gegen ein In-Memory-GitHub.
// Ausführung: `npm run update-branch-test`.

import { publishUpdates, type PublishPlan } from './publish.js';
import { AUDIT_BRANCH, HIGH_BRANCH, RENOVATE_BRANCH, type BranchDeps, type FileDeps } from './update-branch.js';
import type { FixFinding } from './fix-pr.js';
import type { PinFinding } from './pinning.js';
import type { RepoInfo } from './inventory.js';
import type { State } from './state.js';

const REPO = { name: 'demo', defaultBranch: 'main', archived: false } as unknown as RepoInfo;

interface Branch {
  files: Record<string, string>;
  sha: string;
  /** Commit-Messages, die main nicht hat. */
  ahead: string[];
}

interface Pr {
  number: number;
  branch: string;
  title: string;
  body: string;
  state: 'open' | 'closed';
  mergedHead: string | null;
}

class FakeGitHub implements BranchDeps, FileDeps {
  branches = new Map<string, Branch>();
  prs: Pr[] = [];
  puts: string[] = [];
  merges: string[] = [];
  deleted: string[] = [];
  conflictOn = new Set<string>();
  private seq = 0;

  constructor(files: Record<string, string>) {
    this.branches.set('main', { files: { ...files }, sha: this.next(), ahead: [] });
  }
  private next(): string {
    return `sha${++this.seq}`;
  }
  file(branch: string, p: string): string {
    return this.branches.get(branch)?.files[p] ?? '';
  }
  open(branch: string): Pr[] {
    return this.prs.filter((p) => p.branch === branch && p.state === 'open');
  }
  seed(branch: string, files: Record<string, string>, ahead: string[], pr = true): void {
    this.branches.set(branch, { files: { ...this.branches.get('main')!.files, ...files }, sha: this.next(), ahead });
    if (pr) this.prs.push({ number: this.prs.length + 1, branch, title: 't', body: 'alt', state: 'open', mergedHead: null });
  }

  contentsGet = async (_r: string, p: string, ref: string) => {
    const content = this.branches.get(ref)?.files[p];
    return content === undefined ? null : { sha: `blob-${p}`, content: Buffer.from(content).toString('base64') };
  };
  contentsPut = async (_r: string, p: string, branch: string, _s: string | undefined, content: string, message: string) => {
    const b = this.branches.get(branch)!;
    b.files[p] = content;
    b.ahead.push(message);
    b.sha = this.next();
    this.puts.push(`${branch}:${p}`);
  };
  regenContexts: Record<string, string>[] = [];
  regenerate = async (_e: string, pkgJson: string, lock: string, extra?: Record<string, string>) => {
    this.regenContexts.push(extra ?? {});
    const content = `lock:${pkgJson}`;
    return { changed: content !== lock, content };
  };

  findOpenPr = async (_r: string, branch: string) => {
    const p = this.open(branch)[0];
    return p ? { number: p.number, url: `url/${p.number}`, body: p.body } : null;
  };
  branchSha = async (_r: string, branch: string) => this.branches.get(branch)?.sha ?? null;
  createRef = async (_r: string, branch: string) => {
    if (this.branches.has(branch)) return 'ref-exists' as const;
    const main = this.branches.get('main')!;
    this.branches.set(branch, { files: { ...main.files }, sha: main.sha, ahead: [] });
    return 'created' as const;
  };
  deleteRef = async (_r: string, branch: string) => {
    this.deleted.push(branch);
    this.branches.delete(branch);
  };
  mergeBase = async (_r: string, branch: string) => {
    if (this.conflictOn.has(branch)) return 'conflict' as const;
    this.merges.push(branch);
    return 'merged' as const;
  };
  aheadCommits = async (_r: string, _d: string, branch: string) => this.branches.get(branch)!.ahead;
  mergedHeadSha = async (_r: string, branch: string) =>
    this.prs.filter((p) => p.branch === branch).at(-1)?.mergedHead ?? null;
  resetTreeTo = async (_r: string, branch: string) => {
    const b = this.branches.get(branch)!;
    b.files = { ...this.branches.get('main')!.files };
    b.sha = this.next();
    this.conflictOn.delete(branch);
  };
  createPr = async (_r: string, o: { title: string; head: string; body: string }) => {
    const number = this.prs.length + 1;
    this.prs.push({ number, branch: o.head, title: o.title, body: o.body, state: 'open', mergedHead: null });
    return { number, url: `url/${number}` };
  };
  updatePrBody = async (_r: string, n: number, body: string) => {
    this.prs.find((p) => p.number === n)!.body = body;
  };
  closePr = async (_r: string, n: number) => {
    this.prs.find((p) => p.number === n)!.state = 'closed';
  };
  listOpenPrs = async () =>
    this.prs.filter((p) => p.state === 'open').map((p) => ({ number: p.number, url: `url/${p.number}`, branch: p.branch }));
}

const json = (o: unknown): string => `${JSON.stringify(o, null, 2)}\n`;
const PKG = json({ name: 'demo', dependencies: { lodash: '^4.17.0', express: '4.0.0' } });
const FILES = { 'package.json': PKG, 'package-lock.json': 'old', Dockerfile: 'FROM node:24.1.0\n' };

const pin = (pkg: string, current: string, latest: string): PinFinding => ({
  pkg,
  current,
  latest,
  section: 'dependencies',
  manifestPath: 'package.json',
  severity: 'warn',
  eligibility: 'eligible',
});
const cve = (patched: string): FixFinding => ({
  pkg: 'express',
  version: '4.0.0',
  patched,
  ghsas: ['GHSA-x'],
  severity: 'high',
  manifestEco: 'npm',
  manifestPath: 'package-lock.json',
});
const imagePlan = (to: string, from = 'node:24.1.0') => [{ file: 'Dockerfile', bumps: [{ from, to }] }];

const EMPTY: PublishPlan = { fixes: [], imagePlan: [], vulnerableImages: new Set(), pins: [] };

export async function updateBranchTest(): Promise<number> {
  let ok = true;
  const check = (label: string, pass: boolean, detail = ''): void => {
    process.stdout.write(`${pass ? 'OK  ' : 'FAIL'} ${label}${detail ? ` — ${detail}` : ''}\n`);
    ok &&= pass;
  };
  const run = (gh: FakeGitHub, plan: Partial<PublishPlan>, state: State = { prs: {} }) =>
    publishUpdates(REPO, { ...EMPTY, ...plan }, state, { branch: gh, files: gh });
  const deps = (gh: FakeGitHub, branch: string): Record<string, string> =>
    (JSON.parse(gh.file(branch, 'package.json') || '{}') as { dependencies?: Record<string, string> }).dependencies ?? {};

  // v1.9.3: Renovate-Pins → eigener Branch/PR, Floating-Pins bleiben im Audit-PR
  {
    const gh = new FakeGitHub(FILES);
    const state: State = { prs: {} };
    const rnv = { ...pin('lodash', '^4.17.0', '4.17.21'), source: 'renovate' as const };
    const d = await run(gh, { pins: [rnv, pin('express', '^4.0.0', '4.18.0')] }, state);
    check('R1 Renovate-Pin: eigener PR auf renovate-audit-updates', d.renovatePr?.status === 'created' && d.renovatePr.branch === RENOVATE_BRANCH, d.renovatePr?.status);
    check('R1 Floating-Pin bleibt im audit-updates-PR', d.auditPr?.status === 'created' && d.auditPr.branch === AUDIT_BRANCH);
    check('R1 zwei getrennte PRs', gh.prs.length === 2 && d.renovatePr?.prNumber !== d.auditPr?.prNumber);
    const d2 = await run(gh, { pins: [pin('express', '^4.0.0', '4.18.0')] }, state);
    check('R2 ohne Renovate-Plan: Renovate-PR bleibt offen (nur Merge)', d2.renovatePr?.status === 'exists' || d2.renovatePr?.status === 'updated', d2.renovatePr?.status);
  }

  // Tag 1 + Tag 2: fester Branch, ein PR, main wird reingemergt
  {
    const gh = new FakeGitHub(FILES);
    const state: State = { prs: {} };
    const d1 = await run(gh, { pins: [pin('lodash', '^4.17.0', '4.17.20')] }, state);
    check('U1 Tag 1: PR auf audit-updates', d1.auditPr?.status === 'created' && d1.auditPr.branch === AUDIT_BRANCH);
    const d2 = await run(gh, { pins: [pin('lodash', '^4.17.0', '4.17.21')] }, state);
    check('U2 Tag 2: derselbe PR aktualisiert', d2.auditPr?.status === 'updated' && d2.auditPr.prNumber === d1.auditPr?.prNumber, d2.auditPr?.status);
    check('U2 Tag 2: main reingemergt', gh.merges.includes(AUDIT_BRANCH));
    check('U2 Tag 2: neuer Pin auf dem Branch', deps(gh, AUDIT_BRANCH).lodash === '4.17.21');
    check('U2 Tag 2: PR-Body fortgeschrieben', /### Update [\s\S]*4\.17\.21/.test(gh.prs[0]!.body));
    check('U2 genau ein Branch neben main, ein PR', gh.branches.size === 2 && gh.prs.length === 1, [...gh.branches.keys()].join(','));
    check('U2 State: genau ein Eintrag', state.prs.demo?.length === 1 && state.prs.demo[0]?.kind === 'pins');
    const puts = gh.puts.length;
    const d3 = await run(gh, { pins: [pin('lodash', '^4.17.0', '4.17.21')] }, state);
    check('U3 Tag 3 ohne Neues: nur Merge, kein Commit', d3.auditPr?.status === 'exists' && gh.puts.length === puts, d3.auditPr?.status);
    await run(gh, { pins: [pin('lodash', '^4.17.0', '4.17.19')] }, state);
    check('U4 Pins stufen nie zurück', deps(gh, AUDIT_BRANCH).lodash === '4.17.21');
    await run(gh, {}, state);
    check('U5 leerer Plan: offener PR bekommt trotzdem main', gh.merges.length === 4, String(gh.merges.length));
  }

  // High/Critical → eigener Branch
  {
    const gh = new FakeGitHub({ ...FILES, 'compose.yml': 'image: redis:7.0.0\n' });
    const state: State = { prs: {} };
    const plan = {
      fixes: [cve('4.19.2')],
      pins: [pin('lodash', '^4.17.0', '4.17.21')],
      imagePlan: [...imagePlan('node:24.2.0'), { file: 'compose.yml', bumps: [{ from: 'redis:7.0.0', to: 'redis:7.4.0' }] }],
      vulnerableImages: new Set(['node:24.1.0']),
    };
    const r = await run(gh, plan, state);
    check('H1 zwei PRs: high + regulär', r.highPr?.status === 'created' && r.auditPr?.status === 'created');
    check('H1 CVE-Fix nur auf high-audit-updates', deps(gh, HIGH_BRANCH).express === '4.19.2' && deps(gh, AUDIT_BRANCH).express === '4.0.0');
    check('H1 verwundbares Image nur auf high', gh.file(HIGH_BRANCH, 'Dockerfile').includes('24.2.0') && gh.file(AUDIT_BRANCH, 'Dockerfile').includes('24.1.0'));
    check('H1 sauberes Image + Pins nur regulär', gh.file(AUDIT_BRANCH, 'compose.yml').includes('7.4.0') && gh.file(HIGH_BRANCH, 'compose.yml').includes('7.0.0') && deps(gh, HIGH_BRANCH).lodash === '^4.17.0');
    check('H1 State: cve-Eintrag mit Findings', state.prs.demo?.find((e) => e.branch === HIGH_BRANCH)?.findings[0]?.ghsaId === 'GHSA-x');
    const puts = gh.puts.length;
    const again = await run(gh, plan, state);
    check('H2 zweiter Lauf ohne Neues: keine Commits', gh.puts.length === puts && again.highPr?.status === 'exists', gh.puts.slice(puts).join(','));
    await run(gh, { ...plan, imagePlan: imagePlan('node:24.3.0') }, state);
    check('H3 neuerer Image-Tag ersetzt den gestrigen Bump', gh.file(HIGH_BRANCH, 'Dockerfile') === 'FROM node:24.3.0\n', gh.file(HIGH_BRANCH, 'Dockerfile'));
    await run(gh, { fixes: [cve('4.18.0')] }, state);
    check('H4 CVE-Fix stuft nie zurück', deps(gh, HIGH_BRANCH).express === '4.19.2');
  }

  // Konflikte und fremde Commits
  {
    const gh = new FakeGitHub(FILES);
    gh.seed(AUDIT_BRANCH, { 'package.json': json({ dependencies: { lodash: '4.0.0' } }) }, ['chore(cve-audit): pin']);
    gh.conflictOn.add(AUDIT_BRANCH);
    const r = await run(gh, { pins: [pin('lodash', '^4.17.0', '4.17.21')] });
    check('K1 Konflikt (nur Scanner-Commits): neu auf main aufgebaut', r.auditPr?.status === 'updated' && deps(gh, AUDIT_BRANCH).express === '4.0.0' && deps(gh, AUDIT_BRANCH).lodash === '4.17.21', r.auditPr?.status);
    check('K1 PR bleibt, Branch nicht gelöscht', gh.open(AUDIT_BRANCH).length === 1 && gh.deleted.length === 0);
  }
  {
    const gh = new FakeGitHub(FILES);
    gh.seed(AUDIT_BRANCH, { 'package.json': 'hand' }, ['fix: von Hand']);
    gh.conflictOn.add(AUDIT_BRANCH);
    const r = await run(gh, { pins: [pin('lodash', '^4.17.0', '4.17.21')] });
    check('K2 Konflikt mit fremdem Commit: nichts angefasst', r.auditPr?.status === 'failed' && gh.file(AUDIT_BRANCH, 'package.json') === 'hand' && gh.puts.length === 0, r.auditPr?.note);
  }
  {
    const gh = new FakeGitHub(FILES);
    gh.seed(AUDIT_BRANCH, {}, ['chore(cve-audit): pin'], false);
    const r = await run(gh, { pins: [pin('lodash', '^4.17.0', '4.17.21')] });
    check('S1 Branch ohne PR (gemergt/Crash): frisch von main', r.auditPr?.status === 'created' && gh.deleted.join() === AUDIT_BRANCH);
  }
  {
    const gh = new FakeGitHub(FILES);
    gh.seed(AUDIT_BRANCH, {}, ['fix: von Hand'], false);
    const r = await run(gh, { pins: [pin('lodash', '^4.17.0', '4.17.21')] });
    check('S2 fremde Commits ohne PR: Branch bleibt', r.auditPr?.status === 'failed' && gh.deleted.length === 0);
  }
  {
    const gh = new FakeGitHub(FILES);
    const r = await run(gh, {});
    check('S3 nichts zu tun: kein Branch, kein PR', gh.branches.size === 1 && gh.prs.length === 0 && r.auditPr?.status === 'skipped');
    await run(gh, { pins: [pin('fehlt', '^1.0.0', '1.0.1')] });
    check('S4 Plan ohne wirksame Änderung: kein verwaister Branch', gh.branches.size === 1 && gh.prs.length === 0);
  }

  // Alte datierte Branches ablösen
  {
    const gh = new FakeGitHub(FILES);
    gh.seed('cve-audit/pins-2026-12-01', {}, ['chore(cve-audit): pin']);
    gh.seed('cve-audit/pins-2026-12-02', {}, ['fix: von Hand']);
    gh.seed('cve-audit/fixes-2026-12-01', {}, ['chore(cve-audit): bump']);
    const state: State = {
      prs: {
        demo: [
          { branch: 'cve-audit/pins-2026-12-01', prUrl: 'url/1', prNumber: 1, ghsaIds: [], createdAt: '', lastSeen: '', findings: [], kind: 'pins' },
        ],
      },
    };
    await run(gh, { pins: [pin('lodash', '^4.17.0', '4.17.21')] }, state);
    check('L1 alter Pins-PR geschlossen + Branch gelöscht', gh.prs[0]!.state === 'closed' && !gh.branches.has('cve-audit/pins-2026-12-01'));
    check('L2 alter PR mit fremdem Commit bleibt', gh.prs[1]!.state === 'open');
    check('L3 alter CVE-PR bleibt ohne Ersatz-PR', gh.prs[2]!.state === 'open');
    check('L4 State kennt nur noch den neuen PR', state.prs.demo?.map((e) => e.branch).join() === AUDIT_BRANCH);
  }

  // Lockfile-Regen bekommt die Begleitdateien des Repos
  {
    const npmrc = 'legacy-peer-deps=true\nregistry=https://example.invalid/\n//example.invalid/:_authToken=${GITHUB_TOKEN}\n';
    const gh = new FakeGitHub({ ...FILES, '.npmrc': npmrc });
    await run(gh, { pins: [pin('lodash', '^4.17.0', '4.17.21')], fixes: [cve('4.0.1')] });
    check(
      'N1 .npmrc: nur Resolver-Flags an den Regen',
      gh.regenContexts.length === 2 && gh.regenContexts.every((c) => c['.npmrc'] === 'legacy-peer-deps=true\n'),
      JSON.stringify(gh.regenContexts)
    );

    const ws = 'overrides:\n  "a": "1.0.0"\npatchedDependencies:\n  x@1.0.0: patches/x.patch\n  y: ../evil.patch\n';
    const pnpm = new FakeGitHub({ 'package.json': PKG, 'pnpm-lock.yaml': 'old', 'pnpm-workspace.yaml': ws, 'patches/x.patch': 'diff' });
    await run(pnpm, { fixes: [{ ...cve('4.0.1'), manifestEco: 'pnpm', manifestPath: 'pnpm-lock.yaml' }] });
    check('N2 pnpm: vorhandene pnpm-workspace.yaml beim Regen dabei', pnpm.regenContexts[0]?.['pnpm-workspace.yaml'] === ws);
    check(
      'N3 pnpm: Patch-Dateien dabei, kein Pfad außerhalb',
      Object.keys(pnpm.regenContexts[0] ?? {}).sort().join() === 'patches/x.patch,pnpm-workspace.yaml',
      Object.keys(pnpm.regenContexts[0] ?? {}).join()
    );
  }

  process.stdout.write(ok ? './ update-branch-test PASS\n' : '✗ update-branch-test FAIL\n');
  return ok ? 0 : 1;
}
