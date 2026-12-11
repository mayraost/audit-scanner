// Verteilt die Funde eines Repos auf die beiden festen Update-PRs, pflegt den
// State und löst die datierten PRs der Versionen bis 1.8.x ab.

import { log } from './config.js';
import { applyCveFixes, type FixFinding } from './fix-pr.js';
import { applyImageBumps, type ImageBumpPlan } from './image-scan.js';
import type { RepoInfo } from './inventory.js';
import { applyPins, pinDeps, type PinFinding } from './pinning.js';
import { entriesForRepo, removeEntry, upsertEntry, type State, type StateFinding } from './state.js';
import {
  AUDIT_BRANCH,
  HIGH_BRANCH,
  RENOVATE_BRANCH,
  LEGACY_BRANCH_RE,
  defaultBranchDeps,
  defaultFileDeps,
  onlyScannerCommits,
  syncUpdatePr,
  type ApplyResult,
  type BranchDeps,
  type FileDeps,
  type FixResult,
} from './update-branch.js';

export interface PublishPlan {
  /** High/Critical-CVE-Fixes (alle aktuellen, auch bereits gemeldete). */
  fixes: FixFinding[];
  imagePlan: ImageBumpPlan[];
  /** Image-Refs (= `bump.from`) mit High/Critical-CVEs. */
  vulnerableImages: Set<string>;
  pins: PinFinding[];
}

export interface PublishResult {
  highPr?: FixResult;
  auditPr?: FixResult;
  /** v1.9.3: Low-Prio-PR `renovate-audit-updates`. */
  renovatePr?: FixResult;
}

/** Mehrere Appliers auf EINEM Branch; ein Fehler blockiert die anderen nicht. */
async function applyAll(parts: Array<() => Promise<ApplyResult>>): Promise<ApplyResult> {
  const out: ApplyResult = { changes: [], notes: [] };
  const bodies: string[] = [];
  const errors: string[] = [];
  for (const part of parts) {
    try {
      const r = await part();
      out.changes.push(...r.changes);
      out.notes.push(...r.notes);
      out.draft ||= r.draft;
      if (r.changes.length > 0 && r.body) bodies.push(r.body);
    } catch (err) {
      errors.push(err instanceof Error ? err.message : String(err));
    }
  }
  if (errors.length > 0 && out.changes.length === 0) throw new Error(errors.join('; '));
  out.notes.push(...errors);
  if (bodies.length > 0) out.body = bodies.join('\n\n---\n\n');
  return out;
}

/** Image-Plan in High/Critical und Rest teilen. */
function splitImagePlan(plan: PublishPlan): { high: ImageBumpPlan[]; rest: ImageBumpPlan[] } {
  const pick = (vulnerable: boolean): ImageBumpPlan[] =>
    plan.imagePlan
      .map((p) => ({ file: p.file, bumps: p.bumps.filter((b) => plan.vulnerableImages.has(b.from) === vulnerable) }))
      .filter((p) => p.bumps.length > 0);
  return { high: pick(true), rest: pick(false) };
}

/** `package.json` (Root oder Unterordner) — nur dort kann applyPins schreiben. */
export function isNpmManifest(manifestPath: string): boolean {
  return /(^|\/)package\.json$/.test(manifestPath);
}

/**
 * Renovate-Fund PR-fähig? Nur `dependencies`/`devDependencies` in einer
 * package.json — `overrides`, `engines`, `packageManager` u. ä. stehen nicht
 * in diesen Sektionen (applyPins fand sie nie → „keine anwendbaren Updates“).
 */
export function isRenovatePrable(p: { manifestPath: string; depType?: string }): boolean {
  return isNpmManifest(p.manifestPath) && (p.depType === undefined || p.depType === 'dependencies' || p.depType === 'devDependencies');
}

export async function publishUpdates(
  repo: RepoInfo,
  plan: PublishPlan,
  state: State,
  deps: { branch: BranchDeps; files: FileDeps } = { branch: defaultBranchDeps(), files: defaultFileDeps() }
): Promise<PublishResult> {
  const { high, rest } = splitImagePlan(plan);

  const highParts: Array<() => Promise<ApplyResult>> = [];
  if (plan.fixes.length > 0) highParts.push(() => applyCveFixes(repo, HIGH_BRANCH, plan.fixes, deps.files));
  if (high.length > 0) highParts.push(() => applyImageBumps(repo, HIGH_BRANCH, high, deps.files));

  const auditParts: Array<() => Promise<ApplyResult>> = [];
  // v1.9.3: Renovate-Vorschläge (Low-Prio) in eigenem Branch/PR, Floating-/Beta-Pins bleiben im Audit-PR.
  // Nur npm-`package.json`: andere Renovate-Manager (compose, pnpm-workspace, …) sind report-only.
  const renovatePins = plan.pins.filter((p) => p.source === 'renovate' && isRenovatePrable(p));
  const auditPins = plan.pins.filter((p) => p.source !== 'renovate');
  if (auditPins.length > 0) {
    auditParts.push(() => applyPins(repo, AUDIT_BRANCH, auditPins, { ...pinDeps(), ...deps.files }));
  }
  if (rest.length > 0) auditParts.push(() => applyImageBumps(repo, AUDIT_BRANCH, rest, deps.files));

  const highPr = await syncUpdatePr(
    repo,
    HIGH_BRANCH,
    highParts.length > 0
      ? { title: 'chore(cve-audit): fix high/critical vulnerabilities', apply: () => applyAll(highParts) }
      : null,
    deps.branch
  );
  const auditPr = await syncUpdatePr(
    repo,
    AUDIT_BRANCH,
    auditParts.length > 0
      ? { title: 'chore(cve-audit): dependency and image updates', apply: () => applyAll(auditParts) }
      : null,
    deps.branch
  );

  const renovatePr = await syncUpdatePr(
    repo,
    RENOVATE_BRANCH,
    renovatePins.length > 0
      ? {
          title: 'chore(cve-audit): renovate dependency updates (low priority)',
          apply: () => applyPins(repo, RENOVATE_BRANCH, renovatePins, { ...pinDeps(), ...deps.files }),
        }
      : null,
    deps.branch
  );

  record(state, repo.name, highPr, 'cve', stateFindings(plan.fixes));
  record(state, repo.name, auditPr, auditPins.length > 0 ? 'pins' : 'image', []);
  record(state, repo.name, renovatePr, 'pins', []);
  await closeLegacyPrs(repo, state, { highPr, auditPr }, deps.branch);
  return { highPr, auditPr, renovatePr };
}

function stateFindings(fixes: FixFinding[]): StateFinding[] {
  return fixes.flatMap((f): StateFinding[] => {
    const base = { package: f.pkg, version: f.version, severity: f.severity };
    return f.ghsas.length === 0 ? [{ ...base, ghsaId: null }] : f.ghsas.map((ghsaId) => ({ ...base, ghsaId }));
  });
}

/** Je Branch genau ein State-Eintrag. */
function record(
  state: State,
  repo: string,
  pr: FixResult,
  kind: 'cve' | 'pins' | 'image',
  findings: StateFinding[]
): void {
  if (!pr.prUrl || pr.prNumber === undefined || !pr.branch) return;
  const previous = entriesForRepo(state, repo).find((e) => e.branch === pr.branch);
  const same = previous?.prNumber === pr.prNumber ? previous : undefined;
  for (const e of entriesForRepo(state, repo)) {
    if (e.branch === pr.branch) removeEntry(state, repo, e.prNumber);
  }
  const now = new Date().toISOString();
  const current = findings.length > 0 ? findings : (same?.findings ?? []);
  upsertEntry(state, repo, {
    branch: pr.branch,
    prUrl: pr.prUrl,
    prNumber: pr.prNumber,
    ghsaIds: current.flatMap((f) => (f.ghsaId ? [f.ghsaId] : [])),
    createdAt: same?.createdAt ?? now,
    lastSeen: now,
    findings: current,
    // Einmal Pins im PR → bleibt in der Pins-Erinnerung.
    kind: same?.kind === 'pins' ? 'pins' : kind,
  });
}

/**
 * Datierte PRs (bis 1.8.x) schließen, sobald der Ersatz-PR offen ist. Branches
 * mit fremden Commits bleiben unangetastet.
 */
async function closeLegacyPrs(
  repo: RepoInfo,
  state: State,
  result: PublishResult,
  deps: BranchDeps
): Promise<void> {
  const live = (r?: FixResult): boolean => !!r?.prUrl && r.status !== 'failed';
  const high = live(result.highPr);
  const audit = live(result.auditPr);
  if (!high && !audit) return;
  const replaced: Record<string, boolean> = { fixes: high, images: high || audit, pins: audit };
  try {
    for (const pr of await deps.listOpenPrs(repo.name)) {
      const kind = LEGACY_BRANCH_RE.exec(pr.branch)?.[1];
      if (!kind || !replaced[kind]) continue;
      if (!(await onlyScannerCommits(repo, pr.branch, deps))) {
        log(`${repo.name}: alter PR #${pr.number} (${pr.branch}) hat fremde Commits — bleibt offen.`);
        continue;
      }
      await deps.closePr(repo.name, pr.number);
      await deps.deleteRef(repo.name, pr.branch);
      removeEntry(state, repo.name, pr.number);
      log(`${repo.name}: alter PR #${pr.number} (${pr.branch}) abgelöst und geschlossen.`);
    }
  } catch (err) {
    log(`WARN: Alte PRs für ${repo.name} nicht aufgeräumt: ${err instanceof Error ? err.message : String(err)}`);
  }
}
