// Ein Bump gilt erst als erledigt, wenn das regenerierte Lockfile ihn wirklich
// installiert. `overrides` (npm, pnpm) überstimmen Pins ohne jede Fehlermeldung.
// Ein überstimmender Override wird mitgezogen — nur exakte Versionen, nur
// aufwärts, nur im selben Major. Alles andere bleibt stehen und wird gemeldet.

import semver from 'semver';

import type { regenerateLockfile } from './fix-pr.js';

/**
 * `npm:`-Alias zerlegen: `npm:typescript@7.0.2` → Präfix `npm:typescript@`,
 * Version `7.0.2`. Ohne Alias ist das Präfix leer.
 */
export function splitAlias(spec: string): { prefix: string; version: string } {
  const m = /^(npm:@?[^@]+)(?:@(.*))?$/.exec(spec);
  return m ? { prefix: `${m[1]!}@`, version: m[2] ?? '' } : { prefix: '', version: spec };
}

export interface Claim {
  pkg: string;
  /** Workspace-Verzeichnis relativ zum Lockfile ('' = Root). */
  dir: string;
  version: string;
  /** Höher als `version` ist auch in Ordnung (CVE-Fix). */
  atLeast?: boolean;
  /** Gesetzt = ALLE Instanzen prüfen, nicht nur die Auflösung des Workspaces. */
  vulnerable?: string;
}

// ———————————————————————————— Overrides lesen/ändern ————————————————————————

const packageName = (selector: string): string => {
  const at = selector.indexOf('@', 1);
  return at === -1 ? selector : selector.slice(0, at);
};

/** Neue Override-Angabe, falls das Anheben zulässig ist, sonst null. */
export function raisedValue(pkg: string, value: string, target: string): string | null {
  const { prefix, version } = splitAlias(value);
  if (prefix && prefix !== `npm:${pkg}@`) return null; // Ersatzpaket
  if (!semver.valid(version) || !semver.valid(target)) return null; // Range, $ref, "-"
  if (semver.major(version) !== semver.major(target) || !semver.lt(version, target)) return null;
  return `${prefix}${target}`;
}

interface OverrideEntry {
  /** Lesbarer Pfad, z. B. `engine.io>ws`. */
  path: string;
  parents: string[];
  name: string;
  value: string;
  replace: (value: string) => void;
}

function jsonEntries(node: Record<string, unknown>, parents: string[], out: OverrideEntry[]): void {
  for (const [key, value] of Object.entries(node)) {
    const chain = key === '.' ? parents : [...parents, ...key.split('>').map(packageName)];
    if (typeof value === 'string') {
      out.push({
        path: [...parents, key].join('>'),
        parents: chain.slice(0, -1),
        name: chain.at(-1) ?? '',
        value,
        replace: (next) => void (node[key] = next),
      });
    } else if (value && typeof value === 'object') {
      jsonEntries(value as Record<string, unknown>, chain, out);
    }
  }
}

const YAML_ENTRY = /^([ \t]+(['"]?)([^'"\n]+?)\2[ \t]*:[ \t]*(['"]?))([^'"#\n]+?)(\4[ \t]*(?:#.*)?)$/;

function yamlEntries(lines: string[]): OverrideEntry[] {
  const out: OverrideEntry[] = [];
  let inside = false;
  lines.forEach((line, i) => {
    if (/^\S/.test(line)) inside = /^overrides:\s*$/.test(line);
    const m = inside ? YAML_ENTRY.exec(line) : null;
    if (!m) return;
    const chain = m[3]!.split('>').map(packageName);
    out.push({
      path: m[3]!,
      parents: chain.slice(0, -1),
      name: chain.at(-1)!,
      value: m[5]!,
      replace: (next) => void (lines[i] = `${m[1]}${next}${m[6]}`),
    });
  });
  return out;
}

function readOverrides(rootPkg: string, workspaceYaml: string | null) {
  const json = JSON.parse(rootPkg) as { overrides?: Record<string, unknown>; pnpm?: { overrides?: Record<string, unknown> } };
  const entries: OverrideEntry[] = [];
  jsonEntries(json.overrides ?? {}, [], entries);
  jsonEntries(json.pnpm?.overrides ?? {}, [], entries);
  const fromJson = entries.length;
  const lines = workspaceYaml?.split('\n') ?? [];
  entries.push(...yamlEntries(lines));
  return { json, lines, entries, fromJson };
}

/**
 * Overrides für `pkg` auf `target` anheben. `scopes` = Paketnamen, unter denen
 * ein paketbezogener Override den direkten Pin eines Workspaces trifft;
 * null = alle Overrides (CVE: jede Instanz zählt).
 */
export function raiseOverrides(
  rootPkg: string,
  workspaceYaml: string | null,
  pkg: string,
  target: string,
  scopes: string[] | null
): { rootPkg: string; workspaceYaml: string | null; raised: string[] } {
  const { json, lines, entries, fromJson } = readOverrides(rootPkg, workspaceYaml);
  const raised: string[] = [];
  let jsonChanged = false;
  entries.forEach((entry, i) => {
    if (entry.name !== pkg || (scopes && !entry.parents.every((p) => scopes.includes(p)))) return;
    const next = raisedValue(pkg, entry.value, target);
    if (!next) return;
    entry.replace(next);
    jsonChanged ||= i < fromJson;
    raised.push(`${entry.path}: ${entry.value} → ${next}`);
  });
  return {
    rootPkg: jsonChanged ? `${JSON.stringify(json, null, 2)}\n` : rootPkg,
    workspaceYaml: workspaceYaml === null ? null : lines.join('\n'),
    raised,
  };
}

function describeOverrides(rootPkg: string, workspaceYaml: string | null, pkg: string): string {
  const hits = readOverrides(rootPkg, workspaceYaml).entries.filter((e) => e.name === pkg);
  return hits.length > 0 ? `Override ${hits.map((e) => `${e.path} = ${e.value}`).join(', ')}` : 'kein Override gefunden';
}

// —————————————————————————————— Lockfile prüfen ——————————————————————————————

function violates(found: string, claim: Claim): boolean {
  const have = semver.valid(found);
  if (!have) return false; // link:, file:, git — keine Registry-Version
  if (claim.vulnerable) {
    return have === claim.vulnerable || (semver.major(have) === semver.major(claim.version) && semver.lt(have, claim.version));
  }
  return claim.atLeast ? semver.lt(have, claim.version) : have !== claim.version;
}

function unmetNpm(lockContent: string, claim: Claim): string | null {
  type Node = { name?: string; version?: string; link?: boolean };
  let packages: Record<string, Node>;
  try {
    packages = (JSON.parse(lockContent) as { packages?: Record<string, Node> }).packages ?? {};
  } catch {
    return null; // Unlesbare Lockfiles verwirft schon der Regen-Guard.
  }
  if (!Object.keys(packages).some((k) => k.includes('node_modules/'))) return null;
  const suffix = `node_modules/${claim.pkg}`;
  if (claim.vulnerable) {
    const bad = Object.entries(packages).filter(
      ([key, node]) => (key === suffix || key.endsWith(`/${suffix}`)) && violates(node.version ?? '', claim)
    );
    return bad.length > 0 ? bad.map(([key, node]) => `${key}@${node.version}`).join(', ') : null;
  }
  const parts = claim.dir ? claim.dir.split('/') : [];
  for (let i = parts.length; i >= 0; i--) {
    const key = [...parts.slice(0, i), suffix].join('/');
    const node = packages[key];
    if (node) return violates(node.version ?? '', claim) ? `${key}@${node.version}` : null;
  }
  return `${claim.pkg} fehlt`;
}

const unquote = (s: string): string => s.replace(/^(['"])(.*)\1$/, '$2');

/** Version ohne Peer-Suffix `(…)` und ohne Alias-Namen `typescript@`. */
const pnpmVersion = (raw: string): string => {
  const plain = unquote(raw).split('(')[0]!;
  return plain.slice(plain.lastIndexOf('@') + 1);
};

function unmetPnpm(lockContent: string, claim: Claim): string | null {
  const importer = claim.dir || '.';
  const instances: string[] = [];
  let block = '';
  let current = '';
  let dep = '';
  let importerSeen = false;
  let direct: string | null = null;
  for (const line of lockContent.split(/\r?\n/)) {
    if (/^\S/.test(line)) {
      block = line;
    } else if (block === 'packages:') {
      const m = /^ {2}['"]?\/?((?:@[^/@'"]+\/)?[^@'"/(]+)@([^('":]+)/.exec(line);
      if (m && m[1] === claim.pkg) instances.push(m[2]!);
    } else if (block === 'importers:') {
      const head = /^ {2}(\S.*?):(?:\s*\{\})?\s*$/.exec(line);
      if (head) {
        current = unquote(head[1]!);
        dep = '';
        importerSeen ||= current === importer;
      } else if (current === importer) {
        const name = /^ {6}(\S.*?):\s*$/.exec(line);
        if (name) dep = unquote(name[1]!);
        const version = /^ {8}version:\s*(.+)$/.exec(line);
        if (version && dep === claim.pkg) direct = version[1]!;
      }
    }
  }
  if (claim.vulnerable) {
    const bad = instances.filter((v) => violates(v, claim));
    return bad.length > 0 ? bad.map((v) => `${claim.pkg}@${v}`).join(', ') : null;
  }
  if (!importerSeen) return null;
  if (direct === null) return `${claim.pkg} fehlt`;
  if (/^(link|file|workspace):/.test(unquote(direct))) return null;
  return violates(pnpmVersion(direct), claim) ? `${importer}: ${claim.pkg}@${pnpmVersion(direct)}` : null;
}

/** Was im Lockfile dem Claim widerspricht, sonst null. */
export function unmetClaim(eco: string, lockContent: string, claim: Claim): string | null {
  if (eco === 'npm') return unmetNpm(lockContent, claim);
  return eco === 'pnpm' ? unmetPnpm(lockContent, claim) : null;
}

// ———————————————————————————— Regen mit Nachweis ————————————————————————————

/** Lock-Knoten der Pakete entfernen: npm hält sie sonst trotz neuem Override fest. */
function dropFromLock(lockContent: string, pkgs: string[]): string {
  try {
    const lock = JSON.parse(lockContent) as { packages?: Record<string, unknown> };
    for (const key of Object.keys(lock.packages ?? {})) {
      if (pkgs.some((p) => key === `node_modules/${p}` || key.endsWith(`/node_modules/${p}`))) delete lock.packages![key];
    }
    return `${JSON.stringify(lock, null, 2)}\n`;
  } catch {
    return lockContent;
  }
}

export interface VerifiedRegen {
  regen: Awaited<ReturnType<typeof regenerateLockfile>>;
  rootPkg: string;
  workspaceYaml: string | null;
  /** Mitgezogene Overrides (`pfad: alt → neu`). */
  raised: string[];
  /** Nicht erfüllte Bumps; dann darf nichts aus diesem Lauf geschrieben werden. */
  unmet: Array<{ pkg: string; reason: string }>;
}

export async function regenVerified(opts: {
  eco: string;
  regenerate: typeof regenerateLockfile;
  rootPkg: string;
  lock: string;
  context: Record<string, string>;
  claims: Claim[];
}): Promise<VerifiedRegen> {
  const { eco, regenerate, lock, context, claims } = opts;
  let rootPkg = opts.rootPkg;
  let workspaceYaml = context['pnpm-workspace.yaml'] ?? null;
  const raised: string[] = [];
  const run = (lockContent: string) =>
    regenerate(eco, rootPkg, lockContent, workspaceYaml === null ? context : { ...context, 'pnpm-workspace.yaml': workspaceYaml });
  const check = (content: string): VerifiedRegen['unmet'] =>
    claims.flatMap((claim) => {
      const found = unmetClaim(eco, content, claim);
      return found
        ? [{ pkg: claim.pkg, reason: `nicht installiert (${found}; ${describeOverrides(rootPkg, workspaceYaml, claim.pkg)})` }]
        : [];
    });
  const done = (regen: VerifiedRegen['regen'], unmet: VerifiedRegen['unmet']): VerifiedRegen => ({
    regen,
    rootPkg,
    workspaceYaml,
    raised,
    unmet,
  });

  const first = await run(lock);
  const firstUnmet = first.content === undefined ? [] : check(first.content);
  if (first.content !== undefined && firstUnmet.length === 0) return done(first, []);

  const suspects = first.content === undefined ? claims : claims.filter((c) => firstUnmet.some((u) => u.pkg === c.pkg));
  const nameOf = (text: string | undefined): string[] => {
    const name = text ? (JSON.parse(text) as { name?: string }).name : undefined;
    return name ? [name] : [];
  };
  for (const claim of suspects) {
    const member = claim.dir ? context[`${claim.dir}/package.json`] : undefined;
    const scopes = claim.vulnerable ? null : [...nameOf(rootPkg), ...nameOf(member)];
    const next = raiseOverrides(rootPkg, workspaceYaml, claim.pkg, claim.version, scopes);
    rootPkg = next.rootPkg;
    workspaceYaml = next.workspaceYaml;
    raised.push(...next.raised);
  }

  if (first.content === undefined && raised.length === 0) {
    // npm verweigert Override ≠ direkte Root-Dependency: Verursacher benennen.
    const conflicting = /EOVERRIDE/.test(first.note ?? '') ? claims.filter((c) => first.note!.includes(`${c.pkg}@`)) : [];
    return done(
      first,
      conflicting.map((c) => ({ pkg: c.pkg, reason: `EOVERRIDE (${describeOverrides(rootPkg, workspaceYaml, c.pkg)})` }))
    );
  }

  const second = await run(eco === 'npm' ? dropFromLock(lock, suspects.map((c) => c.pkg)) : lock);
  if (second.content === undefined) {
    return done(
      second,
      firstUnmet.map((u) => ({ ...u, reason: `${u.reason}; Regen mit angehobenem Override: ${second.note ?? 'fehlgeschlagen'}` }))
    );
  }
  return done({ ...second, changed: second.content !== lock }, check(second.content));
}
