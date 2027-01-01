// High/Critical-CVE-Fixes (opt-in, ENABLE_FIX_PRS=1): REST-only, kein git clone.
// Branch + PR verwaltet update-branch.ts; hier werden nur Commits auf den Branch
// geschrieben. Idempotent: ein zweiter Lauf ohne Neues erzeugt keinen Commit.
// - npm-Familie: Manifest-Ort aus dem Trivy-Evidenzpfad; direkte Bumps in
//   dependencies/…, transitive via `overrides` bzw. pnpm-workspace.yaml.
// - pip: requirements.txt-Zeile auf die gepatchte Version.
// - Lockfile-Regen VOR jedem Schreiben (npm/pnpm): scheitert er, bleibt das
//   Verzeichnis unangetastet — der Branch lebt weiter, Halbstände blieben sonst.
// - Nie zurückstufen: steht auf dem Branch schon eine gleich/neuere Version, bleibt sie.

import { execFile } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';

import semver from 'semver';

import { log } from './config.js';
import { generatePrBodyCveSections } from './llm.js';
import type { RepoInfo } from './inventory.js';
import { raisedValue, regenVerified, splitAlias, type Claim } from './overrides.js';
import { readFile, type ApplyResult, type FileDeps } from './update-branch.js';

export interface FixFinding {
  pkg: string;
  version: string;
  patched: string | null; // aus first_patched_version.identifier
  ghsas: string[];
  severity: string;
  summary?: string; // Advisory-Summary (für LLM-PR-Body)
  /** Ökosystem des Evidenz-Manifests (Trivy-Type-Ebene, npm-Familie oder pip). */
  manifestEco: 'npm' | 'pnpm' | 'yarn' | 'pip' | 'go' | 'cargo';
  /** Repo-relativer Pfad des Evidenz-Manifests (z. B. package-lock.json). */
  manifestPath: string;
}

const SECTIONS = [
  'dependencies',
  'devDependencies',
  'optionalDependencies',
  'peerDependencies',
] as const;

const execFileP = promisify(execFile);

/** npm-Familie: dir-Prefix für contents-API aus einem repo-relativen Pfad. */
function dirPrefix(rel: string): string {
  const dir = path.posix.dirname(rel);
  return dir === '.' ? '' : `${dir}/`;
}

/** Findings nach Ziel-Manifest gruppieren (npm-Familie: package.json-Dir, pip: Datei). */
function groupByManifest(
  findings: FixFinding[]
): Array<{ dir: string; eco: FixFinding['manifestEco']; findings: FixFinding[] }> {
  const byDir = new Map<string, FixFinding[]>();
  const byFile = new Map<string, FixFinding[]>();
  for (const f of findings) {
    if (f.manifestEco === 'pip') {
      const cur = byFile.get(f.manifestPath);
      if (cur) cur.push(f);
      else byFile.set(f.manifestPath, [f]);
    } else {
      const dir = dirPrefix(f.manifestPath);
      const key = `${dir}|${f.manifestEco}`;
      const cur = byDir.get(key);
      if (cur) cur.push(f);
      else byDir.set(key, [f]);
    }
  }
  const out: Array<{ dir: string; eco: FixFinding['manifestEco']; findings: FixFinding[] }> = [];
  for (const [key, fs] of byDir) {
    const [dir, eco] = key.split('|');
    out.push({ dir: dir ?? '', eco: eco as FixFinding['manifestEco'], findings: fs });
  }
  for (const [file, fs] of byFile) out.push({ dir: file, eco: 'pip', findings: fs });
  return out;
}

/**
 * Flaches `overrides` gilt für jeden Konsumenten. Liegt ein transitives Paket in
 * einem anderen Major als dem Patch im Lockfile, würde das Override diese
 * Konsumenten brechen → nicht automatisch anwenden, nur melden.
 * Ohne (npm-)Lockfile keine Aussage möglich → unverändert.
 */
export function filterUnsafeOverrides(
  pkgJson: string,
  lockContent: string | null,
  findings: FixFinding[]
): { safe: FixFinding[]; skipped: string[] } {
  let lock: { packages?: Record<string, { version?: string }> } = {};
  let pkg: Record<string, Record<string, unknown> | undefined> = {};
  try {
    lock = JSON.parse(lockContent ?? '{}');
    pkg = JSON.parse(pkgJson);
  } catch {
    return { safe: findings, skipped: [] };
  }
  const skipped: string[] = [];
  const safe = findings.filter((f) => {
    if (!f.patched || SECTIONS.some((s) => f.pkg in (pkg[s] ?? {}))) return true;
    const target = semver.coerce(f.patched);
    const majors = new Set<number>();
    for (const [key, node] of Object.entries(lock.packages ?? {})) {
      if (!key.endsWith(`node_modules/${f.pkg}`)) continue;
      const v = semver.coerce(node.version);
      if (v) majors.add(v.major);
    }
    if (!target || [...majors].every((m) => m === target.major)) return true;
    skipped.push(
      `${f.pkg} → ${f.patched}: kein flaches Override (Majors ${[...majors].sort((a, b) => a - b).join(', ')} im Lockfile) — manuell fixen`
    );
    return false;
  });
  return { safe, skipped: [...new Set(skipped)] };
}

/** Commits für alle fixbaren Findings auf `branch` schreiben. */
export async function applyCveFixes(
  repo: RepoInfo,
  branch: string,
  findings: FixFinding[],
  deps: FileDeps
): Promise<ApplyResult> {
  const supportable: ReadonlySet<string> = new Set(['npm', 'pnpm', 'yarn', 'pip']);
  const bumped: string[] = [];
  const overridesAdded: string[] = [];
  const notes: string[] = [];
  let lockNote: string | null = null;

  const unsupported = findings.filter((f) => f.patched && !supportable.has(f.manifestEco));
  if (unsupported.length > 0) {
    notes.push(
      `kein Auto-Fix möglich für Ökosystem(e): ${[...new Set(unsupported.map((f) => f.manifestEco))].join(', ')}`
    );
  }

  for (const group of groupByManifest(findings.filter((f) => f.patched && supportable.has(f.manifestEco)))) {
    const names = group.findings.map((f) => f.pkg).join(', ');
    if (group.eco === 'pip') {
      const reqPath = group.dir; // = requirements.txt-Repo-Pfad
      const req = await readFile(deps, repo.name, reqPath, branch);
      if (!req) {
        notes.push(`pip: ${reqPath} fehlt auf Branch — ${names} nicht automatisch fixbar`);
        continue;
      }
      const { updated, bumped: pb } = bumpRequirementsTxt(req.text, group.findings);
      if (!updated) continue;
      await deps.contentsPut(
        repo.name,
        reqPath,
        branch,
        req.sha,
        updated,
        `chore(cve-audit): bump ${names} in ${reqPath}`
      );
      bumped.push(...pb);
      continue;
    }

    // npm-Familie: package.json im Evidenz-Verzeichnis (dir '' = Repo-Root)
    const pkgPath = `${group.dir}package.json`;
    const pkg = await readFile(deps, repo.name, pkgPath, branch);
    if (!pkg) {
      notes.push(`${pkgPath} fehlt auf Branch — ${names} nicht automatisch fixbar`);
      continue;
    }
    const npmLock =
      group.eco === 'npm' ? await readFile(deps, repo.name, `${group.dir}package-lock.json`, branch) : null;
    const guard = filterUnsafeOverrides(pkg.text, npmLock?.text ?? null, group.findings);
    notes.push(...guard.skipped);

    // Wird ein Bump nicht wirklich installiert, fällt er raus und der Rest läuft neu.
    let active = guard.safe;
    while (active.length > 0) {
      const applied = applyBumps(pkg.text, group.eco, active);
      notes.push(...applied.blocked.filter((n) => !notes.includes(n)));
      const { updatedPkg, bumped: b, overridesAdded: o } = applied;
      if (!updatedPkg) break;

      // pnpm >= 12 liest pnpm.overrides aus package.json NICHT mehr → top-level
      // Block in pnpm-workspace.yaml (Root).
      let workspace: { sha?: string; text: string; updated: string } | null = null;
      if (group.eco === 'pnpm' && o.length > 0) {
        const file = await readFile(deps, repo.name, 'pnpm-workspace.yaml', branch);
        const text = file?.text ?? '';
        workspace = { sha: file?.sha, text, updated: renderPnpmWorkspaceYaml(text, parseOverridesAdded(o)) };
      }

      // Lockfile VOR dem Schreiben regenerieren (alles-oder-nichts).
      const lock = lockfilePath(group.eco, null);
      const lockPath = lock ? `${group.dir}${lock}` : null;
      const lockFile = lockPath ? await readFile(deps, repo.name, lockPath, branch) : null;
      const context = await regenContext(deps, repo.name, group.dir, branch, group.eco, lockFile?.text);
      if (workspace) context['pnpm-workspace.yaml'] = workspace.updated;
      // Nur schreiben, wenn sich inhaltlich etwas ändert (kein Format-Churn).
      const differs = (next: string): boolean => JSON.stringify(JSON.parse(pkg.text)) !== JSON.stringify(JSON.parse(next));
      if (!differs(updatedPkg) && !(workspace && workspace.updated !== workspace.text)) break;

      let lockContent: string | null = null;
      let nextPkg = updatedPkg;
      let raised: string[] = [];
      if (lockFile) {
        const claims: Claim[] = active.flatMap((f) => {
          const direct = b.some((line) => line.startsWith(`${f.pkg}: `));
          if (!direct && !o.some((line) => line.startsWith(`${f.pkg} → `))) return [];
          const claim: Claim = { pkg: f.pkg, dir: '', version: f.patched!, vulnerable: f.version };
          return direct ? [claim, { pkg: f.pkg, dir: '', version: f.patched!, atLeast: true }] : [claim];
        });
        const result = await regenVerified({
          eco: group.eco,
          regenerate: deps.regenerate,
          rootPkg: updatedPkg,
          lock: lockFile.text,
          context,
          claims,
        });
        if (result.unmet.length > 0) {
          for (const u of result.unmet) {
            const note = `${pkgPath}: ${u.pkg} nicht gefixt — ${u.reason}`;
            if (!notes.includes(note)) notes.push(note);
          }
          active = active.filter((f) => !result.unmet.some((u) => u.pkg === f.pkg));
          continue;
        }
        const { regen } = result;
        if (regen.changed && regen.content !== undefined) {
          lockContent = regen.content;
        } else if (regen.note && regen.content === undefined) {
          // yarn hat keinen Auto-Regen → Manifest trotzdem, mit Hinweis.
          if (group.eco !== 'yarn') {
            notes.push(`${pkgPath}: ${regen.note} — ${names} nicht angewandt`);
            break;
          }
          lockNote = regen.note;
        }
        nextPkg = result.rootPkg;
        raised = result.raised;
        if (result.workspaceYaml !== null) {
          if (workspace) workspace.updated = result.workspaceYaml;
          else if (result.workspaceYaml !== context['pnpm-workspace.yaml']) {
            const file = await readFile(deps, repo.name, 'pnpm-workspace.yaml', branch);
            workspace = { sha: file?.sha, text: file?.text ?? '', updated: result.workspaceYaml };
          }
        }
      }
      if (raised.length > 0) notes.push(`Override mitgezogen — ${raised.join(', ')}`);

      if (lockContent !== null) {
        await deps.contentsPut(repo.name, lockPath!, branch, lockFile!.sha, lockContent, `chore(cve-audit): regen ${lockPath}`);
      }
      if (workspace && workspace.updated !== workspace.text) {
        await deps.contentsPut(
          repo.name,
          'pnpm-workspace.yaml',
          branch,
          workspace.sha,
          workspace.updated,
          'chore(cve-audit): pnpm overrides in pnpm-workspace.yaml'
        );
        overridesAdded.push(...o);
      }
      if (differs(nextPkg)) {
        await deps.contentsPut(
          repo.name,
          pkgPath,
          branch,
          pkg.sha,
          nextPkg,
          `chore(cve-audit): bump vulnerable dependencies in ${pkgPath}`
        );
        if (group.eco !== 'pnpm') overridesAdded.push(...o);
      }
      bumped.push(...b);
      break;
    }
  }

  const changes = [...bumped, ...overridesAdded];
  if (changes.length === 0) return { changes, notes };
  return { changes, notes, body: await prBody(repo.name, findings, bumped, overridesAdded, lockNote, notes) };
}

/** `.npmrc`-Schlüssel, die das Lockfile beeinflussen und gefahrlos sind. */
const NPMRC_KEYS = /^\s*(legacy-peer-deps|strict-peer-deps|install-links)\s*=/;

/**
 * Nur Resolver-Flags übernehmen: eine komplette Repo-`.npmrc` könnte Registry
 * oder `${ENV}`-Tokens setzen und so Scanner-Secrets nach außen tragen.
 */
export function safeNpmrc(text: string): string {
  const lines = text.split(/\r?\n/).filter((l) => NPMRC_KEYS.test(l) && !l.includes('$'));
  return lines.length > 0 ? `${lines.join('\n')}\n` : '';
}

/** Relative `.patch`-Pfade aus pnpm-workspace.yaml (ohne `..`, nie absolut). */
function patchPaths(workspaceYaml: string): string[] {
  const hits = workspaceYaml.matchAll(/:[ \t]*["']?([\w@][\w@+./-]*\.patch)["']?[ \t]*$/gm);
  return [...new Set([...hits].map((m) => m[1]!))].filter((p) => !p.split('/').includes('..'));
}

/** Begleitdateien, ohne die der Lockfile-Regen anders auflöst als das Repo. */
export async function regenContext(
  deps: Pick<FileDeps, 'contentsGet'>,
  repo: string,
  dir: string,
  branch: string,
  eco: string,
  lockContent?: string
): Promise<Record<string, string>> {
  const files: Record<string, string> = {};
  // Ohne die Manifeste ALLER Workspaces streicht der Regen diese aus dem Lockfile.
  for (const member of lockContent ? memberDirs(eco, lockContent) : []) {
    const manifest = await deps.contentsGet(repo, `${dir}${member}/package.json`, branch);
    if (manifest) files[`${member}/package.json`] = Buffer.from(manifest.content, 'base64').toString('utf8');
  }
  const npmrc = await deps.contentsGet(repo, `${dir}.npmrc`, branch);
  const safe = npmrc ? safeNpmrc(Buffer.from(npmrc.content, 'base64').toString('utf8')) : '';
  if (safe) files['.npmrc'] = safe;
  if (eco === 'pnpm') {
    const ws = await deps.contentsGet(repo, 'pnpm-workspace.yaml', branch);
    if (ws) {
      const text = Buffer.from(ws.content, 'base64').toString('utf8');
      files['pnpm-workspace.yaml'] = text;
      // patchedDependencies: ohne die Patch-Dateien bricht pnpm ab.
      for (const patch of patchPaths(text)) {
        const file = await deps.contentsGet(repo, patch, branch);
        if (file) files[patch] = Buffer.from(file.content, 'base64').toString('utf8');
      }
    }
  }
  return files;
}

/** "pkg → version"-Einträge aus overridesAdded zurück in eine Map zerlegen. */
function parseOverridesAdded(entries: string[]): Record<string, string> {
  const map: Record<string, string> = {};
  for (const e of entries) {
    const m = /^(.+?) → (.+)$/.exec(e);
    if (m) map[m[1]!] = m[2]!;
  }
  return map;
}

/** Flache Overrides in pnpm-workspace.yaml ergänzen/anheben; alles andere bleibt. */
function renderPnpmWorkspaceYaml(text: string, ov: Record<string, string>): string {
  let out = text;
  for (const [pkg, target] of Object.entries(ov)) {
    const entry = new RegExp(`^([ \\t]+(["']?)${pkg.replace(/[.]/g, '\\.')}\\2:[ \\t]*(["']?))([^"'#\\n]+?)(\\3[ \\t]*(?:#.*)?)$`, 'm');
    const hit = /^overrides:/m.test(out) ? entry.exec(out) : null;
    if (hit) {
      const next = raisedValue(pkg, hit[4]!, target);
      if (next) out = out.replace(entry, (_m, head: string, _q1, _q2, _old, tail: string) => `${head}${next}${tail}`);
    } else if (/^overrides:[ \t]*$/m.test(out)) {
      out = out.replace(/^overrides:[ \t]*$/m, (head) => `${head}\n  "${pkg}": "${target}"`);
    } else {
      out = `${out.replace(/\n*$/, '\n\n')}overrides:\n  "${pkg}": "${target}"\n`;
    }
  }
  return out;
}

function lockfilePath(eco: string, fallback: string | null): string | null {
  const known: Record<string, string> = {
    npm: 'package-lock.json',
    pnpm: 'pnpm-lock.yaml',
    yarn: 'yarn.lock',
  };
  const hit = known[eco];
  return hit ?? fallback ?? null;
}

/** package.json-Fixes anwenden; Returns null-Content, wenn NICHTS pratikabel verändert wurde. */
function applyBumps(
  pkgJson: string,
  eco: FixFinding['manifestEco'],
  findings: FixFinding[]
): { updatedPkg: string | null; bumped: string[]; overridesAdded: string[]; blocked: string[] } {
  let json: Record<string, unknown>;
  try {
    json = JSON.parse(pkgJson) as Record<string, unknown>;
  } catch {
    return { updatedPkg: null, bumped: [], overridesAdded: [], blocked: [] };
  }
  const blocked: string[] = [];
  const bumped: string[] = [];
  const overridesAdded: string[] = [];

  const fixes = findings.filter((f) => f.patched !== null);
  for (const f of fixes) {
    const patched = f.patched as string;
    let directSection: (typeof SECTIONS)[number] | null = null;
    for (const section of SECTIONS) {
      const obj = json[section];
      if (obj && typeof obj === 'object' && f.pkg in (obj as Record<string, unknown>)) {
        directSection = section;
        break;
      }
    }
    if (directSection) {
      const dep = json[directSection] as Record<string, string>;
      const old = dep[f.pkg];
      // Downgrade-Guard: first_patched kann unterhalb der installierten Version
      // liegen (mehrgliedrige Advisory-Ranges) → kein Major-Rückwärts-Bump
      // (z. B. mermaid ^11.4.1 → ^10.9.3). Stattdessen Finding überspringen.
      const { prefix, version: oldVersion } = splitAlias(old ?? '');
      const oldCoerced = oldVersion ? semver.coerce(oldVersion) : null;
      const patchedCoerced = semver.coerce(patched);
      if (
        oldCoerced &&
        patchedCoerced &&
        semver.major(patchedCoerced) < semver.major(oldCoerced)
      ) {
        log(`Fix-PR: ${f.pkg} ${patched} < ${old} (Major-Downgrade) — übersprungen.`);
        continue;
      }
      // v1.5.0 Pinning-Regel (AGENTS.md "Keine floating versions"): exakte
      // gepatchte Version statt Repos-Stil (^/~) — keine Range-Notation in
      // package.json, Fix-Deps werden wie pins-PRs exakt geschrieben.
      const target = patched;
      // Branch trägt bereits eine neuere exakte Version (Vortag) → behalten.
      const newer = semver.valid(oldVersion) && semver.valid(target) && semver.gte(oldVersion, target);
      if (oldVersion !== target && !newer) {
        dep[f.pkg] = `${prefix}${target}`;
        bumped.push(`${f.pkg}: ${old ?? '?'} → ${prefix}${target}`);
      }
      continue;
    }
    // Transitive: overrides statt fake Bump in dependencies
    if (eco === 'npm' || eco === 'yarn') {
      const ov = (json.overrides ??= {}) as Record<string, unknown>;
      // Objekt-Form: nur der Eintrag für das Paket selbst (`.`), Rest bleibt.
      const nested = typeof ov[f.pkg] === 'object' ? (ov[f.pkg] as Record<string, unknown>) : null;
      const holder = nested ?? ov;
      const key = nested ? '.' : f.pkg;
      const old = holder[key] as string | undefined;
      const target = old === undefined ? patched : raisedValue(f.pkg, old, patched);
      if (target) {
        holder[key] = target;
        overridesAdded.push(`${f.pkg} → ${target}`);
      } else if (old !== patched) {
        blocked.push(`${f.pkg} nicht gefixt — vorhandener Override ${old} lässt sich nicht auf ${patched} anheben`);
      }
    } else if (eco === 'pnpm') {
      // pnpm >= 12: pnpm.overrides in package.json wird NICHT mehr gelesen →
      // nur Auflistung; Block landet in pnpm-workspace.yaml (siehe createFixPr).
      const target = patched;
      overridesAdded.push(`${f.pkg} → ${target}`);
    }
  }

  if (bumped.length === 0 && overridesAdded.length === 0) {
    return { updatedPkg: null, bumped, overridesAdded, blocked };
  }
  return { updatedPkg: `${JSON.stringify(json, null, 2)}\n`, bumped, overridesAdded, blocked };
}

type NpmLockEntry = { name?: string; version?: string; link?: boolean; extraneous?: boolean };
type NpmLock = { name?: string; packages?: Record<string, NpmLockEntry> };

/** Workspace-/`file:`-Verzeichnisse, die ein Lockfile abdeckt (ohne Root). */
function localDirs(eco: string, lockContent: string): string[] {
  if (eco === 'npm') {
    const lock = JSON.parse(lockContent) as NpmLock;
    return Object.entries(lock.packages ?? {})
      .filter(([key, node]) => key !== '' && !/(^|\/)node_modules\//.test(key) && !node.extraneous)
      .map(([key]) => key);
  }
  const dirs: string[] = [];
  let inImporters = false;
  for (const line of lockContent.split(/\r?\n/)) {
    if (/^\S/.test(line)) inImporters = line === 'importers:';
    else if (inImporters) {
      const m = /^ {2}(['"]?)([^ '"].*?)\1:(\s*\{\})?\s*$/.exec(line);
      if (m && m[2] !== '.') dirs.push(m[2]!);
    }
  }
  return dirs;
}

/** Unlesbares Lockfile → leer; den Regen selbst bricht dann npm bzw. der Guard ab. */
function memberDirs(eco: string, lockContent: string): string[] {
  try {
    return localDirs(eco, lockContent).filter(insideRepo);
  } catch {
    return [];
  }
}

const insideRepo = (dir: string): boolean => !path.posix.isAbsolute(dir) && !dir.split('/').includes('..');

/**
 * Schutz vor kaputten Lockfiles: ein Regen darf weder den Root-Namen ändern
 * noch Workspaces/Links verlieren, und jede direkte Dependency aller Manifeste
 * muss auflösbar bleiben. `manifests` = Verzeichnis ('' = Root) → package.json.
 * Rückgabe: Beschreibung des Schadens oder null.
 */
export function lockfileDamage(
  eco: string,
  before: string,
  after: string,
  manifests: Record<string, string>
): string | null {
  try {
    const kept = new Set(localDirs(eco, after));
    const lost = localDirs(eco, before).filter((d) => !kept.has(d));
    if (lost.length > 0) return `Workspaces fehlen: ${lost.join(', ')}`;
    if (eco !== 'npm') return null;

    const old = JSON.parse(before) as NpmLock;
    const next = JSON.parse(after) as NpmLock;
    const oldName = old.packages?.['']?.name ?? old.name;
    const newName = next.packages?.['']?.name ?? next.name;
    if (oldName && oldName !== newName) return `Root-Name ${oldName} → ${newName ?? '?'}`;
    if (old.packages && !next.packages) return 'packages-Block fehlt';
    const packages = next.packages ?? {};

    const links = Object.entries(old.packages ?? {})
      .filter(([key, node]) => node.link && !packages[key]?.link)
      .map(([key]) => key);
    if (links.length > 0) return `Links fehlen: ${links.join(', ')}`;

    const unresolved: string[] = [];
    for (const [dir, content] of Object.entries(manifests)) {
      const manifest = JSON.parse(content) as Record<string, Record<string, string> | undefined>;
      for (const name of Object.keys({ ...manifest.dependencies, ...manifest.devDependencies })) {
        const parts = dir ? dir.split('/') : [];
        let found = false;
        for (let i = parts.length; i >= 0 && !found; i--) {
          found = [...parts.slice(0, i), 'node_modules', name].join('/') in packages;
        }
        if (!found) unresolved.push(dir ? `${dir}: ${name}` : name);
      }
    }
    return unresolved.length > 0 ? `Dependencies fehlen: ${unresolved.slice(0, 5).join(', ')}` : null;
  } catch (err) {
    return `Lockfile nicht lesbar (${err instanceof Error ? err.message : String(err)})`;
  }
}

/** Die `npm error`-/`ERR_PNPM`-Zeilen statt der Warnungen davor. */
export function summarizeRegenError(err: unknown): string {
  const e = err as { message?: string; stderr?: string; stdout?: string };
  const message = e?.message ?? String(err);
  const errors = `${e?.stdout ?? ''}\n${e?.stderr ?? message}`
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => /^npm (error|ERR!)\s+\S|ERR_PNPM/.test(l) && !/complete log|debug-\d+\.log/.test(l))
    .slice(0, 8);
  return errors.length > 0 ? errors.join(' | ').slice(0, 500) : message.slice(0, 150);
}

interface RegenResult {
  changed: boolean;
  content?: string;
  note?: string;
}

/**
 * ERESOLVE-Retry (v1.9.8): Exakt gepinnte Peer-Gruppen (Payload: `payload` und alle
 * `@payloadcms/*` verlangen `peer payload@<exakt>`) lassen sich mit `--package-lock-only`
 * nicht schrittweise anheben — npm hält die alten Lock-Knoten fest und meldet ERESOLVE.
 * Lösung: Lock-Einträge der direkt geänderten Deps (plus der Payload-Familie, sobald ein
 * Mitglied geändert ist) entfernen, npm löst sie dann gemeinsam neu auf. Rest des Locks bleibt.
 * null = nichts zu entfernen / kein `packages`-Lock (v1).
 */
export function stripChangedFromLock(
  lockContent: string,
  pkgJson: string,
  members: Record<string, string> = {}
): string | null {
  let lock: { packages?: Record<string, { version?: string }> };
  let manifests: Array<[string, Record<string, Record<string, string> | undefined>]>;
  try {
    lock = JSON.parse(lockContent);
    manifests = [['', pkgJson] as const, ...Object.entries(members)].map(([dir, text]) => [dir, JSON.parse(text)]);
  } catch {
    return null;
  }
  if (!lock.packages) return null;
  const isFamily = (n: string): boolean => n === 'payload' || n.startsWith('@payloadcms/');
  const changed: string[] = [];
  for (const [dir, pkg] of manifests) {
    const direct = { ...pkg.dependencies, ...pkg.devDependencies, ...pkg.optionalDependencies };
    for (const [n, spec] of Object.entries(direct)) {
      const own = dir ? lock.packages[`${dir}/node_modules/${n}`]?.version : undefined;
      const have = own ?? lock.packages[`node_modules/${n}`]?.version;
      if (have !== undefined && /^\d+\.\d+\.\d+/.test(spec) && have !== spec) changed.push(n);
    }
  }
  if (changed.length === 0) return null;
  const familyChanged = changed.some(isFamily);
  const drop = new Set(changed);
  let removed = 0;
  for (const key of Object.keys(lock.packages)) {
    const m = /^(?:(.+?)\/)?node_modules\/((?:@[^/]+\/)?[^/]+)$/.exec(key);
    if (!m || (m[1] !== undefined && !(m[1] in members))) continue;
    if (drop.has(m[2]!) || (familyChanged && isFamily(m[2]!))) {
      delete lock.packages[key];
      removed++;
    }
  }
  return removed > 0 ? `${JSON.stringify(lock, null, 2)}\n` : null;
}

/** Lockfile im tmp-Checkout regenerieren (Spec: npm/pnpm, keine Scripts, kein node_modules). */
export async function regenerateLockfile(
  eco: string,
  pkgJson: string,
  lockContent: string,
  extraFiles?: Record<string, string>
): Promise<RegenResult> {
  const lockPath = lockfilePath(eco, null);
  if (!lockPath) return { changed: false, note: 'kein bekanntes Lockfile' };

  // Ohne `name` im Root-Manifest benennt npm das Lockfile nach dem Verzeichnis.
  let lockName: unknown;
  try {
    lockName = eco === 'npm' ? (JSON.parse(lockContent) as NpmLock).name : undefined;
  } catch {
    lockName = undefined;
  }
  const tmp = mkdtempSync(path.join(os.tmpdir(), `cve-fix-${eco}-`));
  const dir = typeof lockName === 'string' && /^[\w-][\w.-]*$/.test(lockName) ? path.join(tmp, lockName) : tmp;
  mkdirSync(dir, { recursive: true });
  writeFileSync(path.join(dir, 'package.json'), pkgJson);
  writeFileSync(path.join(dir, lockPath), lockContent);
  // Verzeichnis → Workspace-Manifest (für ERESOLVE-Retry und Schadens-Guard).
  const members: Record<string, string> = {};
  for (const [name, content] of Object.entries(extraFiles ?? {})) {
    if (name.endsWith('/package.json')) members[path.posix.dirname(name)] = content;
    mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    writeFileSync(path.join(dir, name), content);
  }

  try {
    if (eco === 'npm') {
      const runNpm = (): Promise<unknown> =>
        execFileP('npm', ['install', '--package-lock-only', '--ignore-scripts', '--no-audit', '--no-fund'], {
          cwd: dir,
          // npm >= 12 schließt remote-tarball-Bezüge standardmäßig vom
          // Regenerieren aus (EALLOWREMOTE); für lockfile-only Regen erlaubt.
          env: { ...process.env, NPM_CONFIG_ALLOW_REMOTE: 'all' },
          timeout: 5 * 60_000,
        });
      try {
        await runNpm();
      } catch (first) {
        const text = `${first instanceof Error ? first.message : ''}${(first as { stderr?: string }).stderr ?? ''}`;
        const stripped = /ERESOLVE/.test(text) ? stripChangedFromLock(lockContent, pkgJson, members) : null;
        if (!stripped) throw first;
        writeFileSync(path.join(dir, lockPath), stripped);
        await runNpm();
      }
    } else if (eco === 'pnpm') {
      await execFileP('corepack', ['pnpm', 'install', '--lockfile-only'], {
        cwd: dir,
        env: { ...process.env, COREPACK_ENABLE_DOWNLOAD_PROMPT: '0' },
        timeout: 5 * 60_000,
      });
    } else {
      // yarn 1: regen (install --no-save) braucht Workspace-Kontext → Flag im PR-Body nennen
      return {
        changed: false,
        note: 'yarn.lock-Regen nicht automatisiert — nach Merge manuell `yarn install` laufen lassen',
      };
    }
  } catch (err) {
    return {
      changed: false,
      note: `Lockfile-Regen fehlgeschlagen (${summarizeRegenError(err)}) — manuell regenerieren`,
    };
  }
  const out = readFileSync(path.join(dir, lockPath), 'utf8');
  const damage = lockfileDamage(eco, lockContent, out, { '': pkgJson, ...members });
  if (damage) {
    return { changed: false, note: `Lockfile-Regen verworfen, Ergebnis beschädigt (${damage}) — manuell regenerieren` };
  }
  return { changed: out !== lockContent, content: out };
}

/**
 * requirements.txt-Bumps (pip): `pkg==X` → gepatchte Version (Pin-Stil erhalten),
 * `pkg>=X` → Minimum auf Patch heben. Namen case-insensitive mit _/--Normalisierung.
 * Inline-Kommentar `# cve-audit GHSA-…: old → new` (bestehenden Kommentar ersetzen).
 * Downgrade-Guard wie bei npm: Major von patched < Major installiert → überspringen.
 */
export function bumpRequirementsTxt(
  content: string,
  findings: FixFinding[]
): { updated: string | null; bumped: string[] } {
  const eol = content.includes('\r\n') ? '\r\n' : '\n';
  const lines = content.split(/\r?\n/);
  const bumped: string[] = [];
  const norm = (s: string) => s.toLowerCase().replace(/_/g, '-');

  for (const f of findings) {
    const patched = f.patched;
    if (!patched) continue;
    if (norm(patched) === norm(f.version)) continue;

    // Downgrade-Guard (Major): patch-Basis muss >= installierter Major sein
    const oldCoerced = semver.coerce(f.version);
    const patchedCoerced = semver.coerce(patched);
    if (
      oldCoerced &&
      patchedCoerced &&
      semver.major(patchedCoerced) < semver.major(oldCoerced)
    ) {
      log(`Fix-PR (pip): ${f.pkg} ${patched} < ${f.version} (Major-Downgrade) — übersprungen.`);
      continue;
    }

    const idx = lines.findIndex((line) => {
      const m = /^\s*([A-Za-z0-9._-]+)(\[[^\]]*\])?\s*(==|>=)\s*([A-Za-z0-9._*+!-]+)/.exec(line);
      return m != null && norm(m[1]!) === norm(f.pkg);
    });
    if (idx === -1) {
      log(`Fix-PR (pip): ${f.pkg} nicht in requirements.txt gefunden — übersprungen.`);
      continue;
    }
    const line = lines[idx] as string;
    const m = /^(\s*)([A-Za-z0-9._-]+)(\[[^\]]*\])?\s*(==|>=)\s*([A-Za-z0-9._*+!-]+)(.*)$/.exec(line);
    if (!m) continue;
    const [, indent, name, extras, op, oldVer] = m;
    if (oldVer === patched) continue; // schon auf dem Branch angewandt
    if (oldVer && semver.valid(oldVer) && semver.valid(patched) && semver.lt(patched, oldVer)) {
      log(`Fix-PR (pip): ${f.pkg} ${patched} < gepinnt ${oldVer} — übersprungen.`);
      continue;
    }
    // Rest der Zeile (bestehender Inline-Kommentar) → durch Audit-Kommentar ersetzen
    const target = op === '==' ? `==${patched}` : `>=${patched}`;
    const comment = `# cve-audit ${f.ghsas.join(',') || 'no GHSA'}: ${oldVer ?? '?'} → ${patched}`;
    lines[idx] = `${indent ?? ''}${name}${extras ?? ''}${target}  ${comment}`;
    bumped.push(`requirements.txt: ${name} ${oldVer ?? '?'} → ${patched} (${f.ghsas.join(', ')})`);
  }

  if (bumped.length === 0) return { updated: null, bumped };
  return { updated: lines.join(eol), bumped };
}

async function prBody(
  repo: string,
  findings: FixFinding[],
  bumped: string[],
  overridesAdded: string[],
  lockNote: string | null,
  notes: string[] = []
): Promise<string> {
  // CVE-Absätze via LLM (ENGLISCH), falls enabled — deterministischer Fallback:
  // kompakte Bullet-Liste wie bisher.
  const cveLlm = await generatePrBodyCveSections({
    repo,
    findings: findings
      .filter((f) => f.patched)
      .map((f) => ({
        pkg: f.pkg,
        version: f.version,
        patched: f.patched,
        ghsas: f.ghsas,
        severity: f.severity,
        summaries: f.summary ? [f.summary] : [],
      })),
  });

  const lines: string[] = [
    'Automatically generated by the `audit-scanner` (CVE auto-fix run).',
    '',
    '### Affected dependencies (high/critical)',
  ];
  for (const f of findings.filter((f) => f.patched)) {
    lines.push(
      `- \`${f.pkg}@${f.version}\` → \`${f.patched}\` (${f.severity}; ${f.ghsas.join(', ') || 'no GHSA ids in scope'}; manifest: \`${f.manifestPath}\`)`
    );
  }
  if (cveLlm) {
    lines.push('', '### CVE details', '', cveLlm);
  }
  if (bumped.length) {
    lines.push('', '### Direct bumps');
    for (const b of bumped) lines.push(`- ${b}`);
  }
  if (overridesAdded.length) {
    lines.push('', '### Transitive dependencies (overrides block)');
    for (const o of overridesAdded) lines.push(`- ${o}`);
  }
  for (const n of notes) {
    lines.push('', `> ℹ️ ${n}`);
  }
  if (lockNote) {
    lines.push('', `> ⚠️ ${lockNote}`);
  }
  lines.push(
    '',
    '### Checks before merge',
    'CI must be green before merging. No auto-merge — human approval required.'
  );
  return lines.join('\n');
}
