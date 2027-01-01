// Pinning-Enforcement (v1.5.0, Regel „Dependency-Pinning & Update-Pflicht" aus
// AGENTS.md): KEINE floating versions — npm-Specifier müssen exakt sein.
// - Detection je gescanntes Repo: alle deps aus dependencies/devDependencies
//   (Fix-Kandidaten) + optionalDependencies/peerDependencies (observed,
//   report-only). Floating = semver.valid(spec) === null (startet mit ^ ~ >= * x,
//   Ranges, "latest", Teilversionen wie 1.x / 1.2).
// - severity: warn = production dep (dependencies), info = devDependencies +
//   optional/peer. Kein CVE-Bezug, KEIN LLM (deterministisch).
// - latest über registry.npmjs.org (dist-tags.latest), Cache pro pkg.
// - Fix-PR (immer-PR-Policy): ALLE floating deps eines Repos → exakte latest-
//   Versionen in EINEM PR (Branch audit-updates), alle package.json-
//   Manifests des Repos in derselben Branch. Downgrade-Guard analog CVE-Fix
//   (niemals auf kleinere Version). Lockfile-Regen im Manifestverzeichnis.
//
// v1.7.2 (belegt 2026-11-07, CVE-Audit-Lauf):
// - KEIN `[skip ci]` mehr in Pins-PR-Commits: Coolify überspringt bei dem Marker
//   den Auto-Deploy und antwortet dem Webhook trotzdem 200 OK → 5 Apps ohne
//   Deploy-Record bei komplett grünen Webhooks.
// - Peer-Awareness: der Pin berücksichtigt `peerDependencies` anderer direkter
//   Deps (payload 3.x verlangt graphql ^16, latest war 17.x → `npm ci` ERESOLVE).
// - Lockfile-Regen + Manifest-Schreibvorgang sind ALLES-ODER-NICHTS und laufen
//   VOR dem PUT (vorher: Manifest-PUT zuerst, Regen-Fehler danach → Manifest
//   ohne Lockfile im PR, PR-Body behauptete trotzdem "regenerated").
//
// v1.8.0 (Beta-Kanal-PRs): Pakete, die BEREITS auf einem Pre-Release stehen
// (`payload 4.0.0-beta.7`), bekommen ein echtes Update-Ziel und damit einen
// Pins-PR:
// - beta → beta: neuestes Beta/RC im SELBEN Kanal (`beta.7 → beta.9`).
// - beta → stable: das stabile Release ist da (`4.0.0-beta.7 → 4.0.0`).
// - NIE stable → beta: stabile Pins laufen nicht in diesen Zweig (kein
//   Beta-Hinweis, kein PR) — Owner-Regel, verhindert Dauerrauschen.
// - Weiterhin Info-only: Exoten (nightly/canary/insiders), optional/peer-Deps
//   und Kandidaten ohne Soaking-Reife.

import fs from 'node:fs';
import path from 'node:path';

import semver from 'semver';

import { log } from './config.js';
import { decodeB64 } from './github.js';
import { regenContext } from './fix-pr.js';
import type { RepoInfo } from './inventory.js';
import { channelCompatible, classifyPrerelease } from './prerelease.js';
import { regenVerified, splitAlias, type Claim, type VerifiedRegen } from './overrides.js';
import { npmVersionPublishedAt } from './publish-dates.js';
import type { RenovateCandidate } from './renovate.js';
import { collectRenovateCandidates, renovateEnabled } from './renovate.js';
import { ageInDays, matureOnDate, soakingMinAgeDays, updateEligibility, type Eligibility, type EligibilityResult } from './soaking.js';
import { defaultFileDeps, type ApplyResult, type FileDeps } from './update-branch.js';


export type PinSection =
  | 'dependencies'
  | 'devDependencies'
  | 'optionalDependencies'
  | 'peerDependencies';

export interface PinFinding {
  pkg: string;
  current: string;
  /** dist-tags.latest der npm-Registry (null = lookup fehlgeschlagen). */
  latest: string | null;
  /** v1.9.7: Renovate-depType (dependencies/devDependencies/overrides/engines/…). */
  depType?: string;
  section: PinSection;
  /** Repo-relativer package.json-Pfad (z. B. apps/web/package.json). */
  manifestPath: string;
  /** warn = production dep; info = dev/optional/peer (kein CVE). */
  severity: 'info' | 'warn';
  /** v1.7.0: woher der Vorschlag stammt (floating-Pin oder Renovate-Analyse). */
  source?: 'pinning' | 'renovate';
  /** v1.7.0: Renovate-updateType (major/minor/patch/pin/digest). */
  updateType?: string;
  /** v1.7.0: Alter der Zielversion in Tagen (Renovate releaseTimestamp). */
  releaseAgeDays?: number | null;
  /** v1.7.0: Major-/Breaking-Update → nur Report, nie PR. */
  majorOrBreaking?: boolean;
  /** v1.6.0: Paket steht bereits auf einem Pre-Release-Kanal (beta/rc/alpha). */
  betaPin?: boolean;
  /** v1.6.0: Publish-Datum der Ziel-Version (Soaking). */
  latestPublishedAt?: string | null;
  /** v1.6.0: Soaking-Entscheidung für das Pin-Ziel. */
  eligibility?: Eligibility;
  eligibilityLabel?: string;
  ageDays?: number | null;
  /**
   * v1.6.0/v1.8.0: neuerer Beta/RC-Kandidat im selben Kanal. Seit v1.8.0 ein
   * echtes PR-Ziel (beta → beta), nicht mehr nur Info.
   */
  prereleaseHint?: string | null;
  /** v1.6.0: Publish-Datum des Beta-Kandidaten. */
  prereleasePublishedAt?: string | null;
  /** v1.6.0: Soaking-Entscheidung für den Beta-Kandidaten. */
  prereleaseEligibility?: Eligibility;
  prereleaseLabel?: string;
  /** v1.7.2: Peer-Konflikt — der Kandidat wurde bewusst NICHT auf `latest` gepinnt. */
  peerConflict?: PeerConflict;
  /**
   * v1.7.2: tatsächliches Pin-Ziel. Abweichung von `latest` bei Peer-Ausweichen
   * (v1.7.2) und bei Beta-Kanal-Updates (v1.8.0: beta → beta oder beta → stable).
   */
  pinTarget?: string;
  /** v1.8.0: Art des Beta-Ziels — `beta` = Kanal-Update, `stable` = Kanal-Abschluss. */
  pinTargetKind?: 'beta' | 'stable';
  /**
   * v1.9.6 Soaking-Fallback: die NEUESTE Zielversion war zu jung, `pinTarget`
   * ist die neueste REIFE Zwischenversion. Hier steht die übersprungene zu junge.
   */
  newerTooYoung?: { version: string; ageDays: number | null; matureOn: string | null };
  /** v1.9.6: Zustand vor dem Fallback (Rückbau, wenn die Payload-Familie auseinanderliefe). */
  soakFallbackOrig?: Pick<
    PinFinding,
    | 'pinTarget'
    | 'pinTargetKind'
    | 'latestPublishedAt'
    | 'eligibility'
    | 'eligibilityLabel'
    | 'ageDays'
    | 'prereleaseHint'
    | 'prereleasePublishedAt'
    | 'prereleaseEligibility'
    | 'prereleaseLabel'
  >;
}

export interface PinScanResult {
  findings: PinFinding[];
  /**
   * PR-Kandidaten: deps/devDeps, Ziel vorhanden (floating → `latest`, Beta →
   * `pinTarget`), kein Protocol/Path-Spec, kein Downgrade, Soaking reif.
   */
  fixable: PinFinding[];
}

const PIN_SECTIONS: PinSection[] = [
  'dependencies',
  'devDependencies',
  'optionalDependencies',
  'peerDependencies',
];

const PR_SECTIONS: PinSection[] = ['dependencies', 'devDependencies'];

// ———————————————— v1.7.2: injizierbare Abhängigkeiten (Tests offline) —————————
//
// Der Pins-Pfad hat drei Kontaktpunkte nach außen: npm-Registry (Packument),
// GitHub-contents-API (GET/PUT) und den Lockfile-Regen (spawn npm/pnpm).
// Alle laufen über dieses Interface, damit `pinning-test` mit Fakes laufen und
// die PR-Erzeugung (Commit-Reihenfolge, fail-closed, Peer-Gate) beweisen kann,
// ohne Netz und ohne echte PRs. Default = Produktions-Implementierung.

/** Peer-Konflikt: `dep` deklariert eine Peer-Range, die das Pin-Ziel verletzt. */
export interface PeerConflict {
  /** Paket, das die Peer-Range deklariert (z. B. `@payloadcms/next`). */
  dep: string;
  /** Version dieser dep, aus der die Range stammt (z. B. `4.0.0-beta.7`). */
  depVersion: string;
  /** Deklarierte Range (z. B. `^16.8.1`). */
  range: string;
  /** Range-konforme Ausweichversion (null = keine ermittelbar). */
  fallback: string | null;
}

export interface PinDeps extends FileDeps {
  /** npm-Packument (dist-tags + time[]) oder null bei Fehler. */
  packument: (pkg: string) => Promise<NpmPackument | null>;
  /** `peerDependencies` einer Paketversion (`npm view pkg@ver peerDependencies`). */
  peerDepsOf: (pkg: string, version: string) => Promise<Record<string, string> | null>;
  /** Versionsliste eines Pakets (für Range-Ausweichkandidaten); null = unbekannt. */
  versionsOf: (pkg: string) => Promise<string[] | null>;
  /** Publish-Datum einer Version (Soaking) — injizierbar für Offline-Tests. */
  publishedAt: (pkg: string, version: string) => Promise<{ publishedAt: string | null }>;
}

/** Default-Deps = echte Registry/API/CLI. Tests überschreiben einzelne Felder. */
export function pinDeps(): PinDeps {
  return {
    packument: (pkg) => npmPackument(pkg),
    peerDepsOf: (pkg, version) => npmPeerDependencies(pkg, version),
    versionsOf: (pkg) => npmVersions(pkg),
    publishedAt: async (pkg, version) => {
      const r = await npmVersionPublishedAt(pkg, version);
      return { publishedAt: r.publishedAt };
    },
    ...defaultFileDeps(),
  };
}

/**
 * Floating-Detection je specifier. Exakt NUR für `semver.valid(spec)`.
 * Protocol-/Path-/Composite-Specs (workspace:, link:, file:, npm:, git*, http*)
 * sind keine Registry-Versions-Specs → kein Finding (sonst würde pins-PR
 * "workspace:*"-Refs sinnlos auf feste Versionen setzen).
 */
export function isFloatingSpec(spec: unknown): spec is string {
  const s = typeof spec === 'string' ? spec.trim() : '';
  if (!s) return false;
  if (/^[a-z][a-z0-9+.-]*:/i.test(s)) return false; // workspace:/npm:/git+ssh:/http:
  if (!s.startsWith('@') && s.includes('/')) return false; // Pfad-Spec (packages/utils, ../lib)
  return semver.valid(s) === null;
}

/**
 * Exakt gepinnter PRE-RELEASE (v1.6.0, N2): `"7.1.0-beta"` ist `semver.valid`
 * → per Definition nicht "floating", aber wir wollen trotzdem wissen, ob im
 * selben Kanal ein neueres Beta existiert (Owner: "Beta updates nur anzeigen,
 * wenn package bereits als beta hinterlegt ist"). Kein Pins-PR, keine Zensur.
 */
export function isPinnedPrereleaseSpec(spec: unknown): spec is string {
  const s = typeof spec === 'string' ? spec.trim() : '';
  if (!s || s.includes(' ')) return false;
  const v = semver.valid(s);
  if (!v) return false;
  return semver.prerelease(v) !== null;
}

/**
 * Untergrenze einer Floating-Range, sofern diese ein Pre-Release ist (v1.8.0):
 * `^4.0.0-beta.7` → `4.0.0-beta.7`. Stabile Ranges/`*` → null. Damit werden
 * auch Ranges als Beta-Kanal erkannt (nie aber `stable → beta`, weil eine
 * stabile Untergrenze null ergibt).
 */
export function prereleaseFloor(spec: unknown): string | null {
  const s = typeof spec === 'string' ? spec.trim() : '';
  if (!s) return null;
  const min = semver.minVersion(s);
  if (!min || semver.prerelease(min.version) === null) return null;
  return min.version;
}

/** Sammle package.json-Dateien (repoDir-Checkout nach Tarball-Entpacken). */
function findPackageJsonFiles(root: string): string[] {
  const out: string[] = [];
  const walk = (dir: string): void => {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, e.name);
      if (e.isDirectory()) {
        if (e.name === 'node_modules' || e.name === '.git' || e.name === '.next' || e.name === 'dist') continue;
        walk(full);
      } else if (e.isFile() && e.name === 'package.json') {
        out.push(full);
      }
    }
  };
  walk(root);
  return out;
}

// ————————————————— npm-Registry latest-Lookup (cache pro pkg) —————————————————

interface NpmPackument {
  'dist-tags'?: Record<string, string>;
  time?: Record<string, string>;
  /** Alle veröffentlichten Versionen mit Metadaten (v1.7.2: Peer-Gate). */
  versions?: Record<string, { peerDependencies?: Record<string, string>; deprecated?: string }>;
}

/**
 * Öffentlicher Read-only-Blick in das Packument (v1.7.2): nur `versions` +
 * `time` + `dist-tags` — bewusst eine Kopie via JSON-Roundtrip (dieselbe
 * Form wie `npm view <pkg> --json`), damit Aufrufer wie `pinning-test` bzw.
 * Triage-Code nicht die großen Metadaten-Blobs in den Speicher halten.
 */
export interface PackumentView {
  'dist-tags'?: Record<string, string>;
  time?: Record<string, string>;
  versions?: Record<string, { peerDependencies?: Record<string, string>; deprecated?: string }>;
}

const packumentCache = new Map<string, PackumentView | null>();

/**
 * Packument (dist-tags + time[] + versions[] inkl. peerDependencies) via
 * registry.npmjs.org. Fehler → null. Ein Fetch je pkg deckt damit sowohl den
 * latest-Lookup als auch das Peer-Gate (v1.7.2) ab; `time`/`versions` werden
 * konsumiert, die großen `versions` — nur die relevanten Felder bleiben im
 * Speicher (dist-tags/time/peerDependencies), der Rest nicht.
 */
export async function npmPackument(pkg: string): Promise<PackumentView | null> {
  if (packumentCache.has(pkg)) return packumentCache.get(pkg)!;
  let out: PackumentView | null = null;
  try {
    // Pkg-Namen sind restriktives Charset ([a-z0-9@/._-]) → direkt in URL ok;
    // scoped '@scope/name' mit unverschlüsseltem Slash (npm-Registry-Konvention).
    const res = await fetch(`https://registry.npmjs.org/${pkg}`, { signal: AbortSignal.timeout(10_000) });
    if (res.ok) {
      // v1.9.7: nur dist-tags/time/peerDependencies behalten — das volle Packument
      // (dist, dependencies, readme … je Version) hielt bei Payload & Co. hunderte MB
      // im Cache (Heap-Peak 804 MB im echten Lauf).
      const full = (await res.json()) as NpmPackument;
      const versions: Record<string, { peerDependencies?: Record<string, string> }> = {};
      for (const [v, meta] of Object.entries(full.versions ?? {})) {
        versions[v] = meta?.peerDependencies ? { peerDependencies: meta.peerDependencies } : {};
      }
      out = { 'dist-tags': full['dist-tags'], time: full.time, versions: full.versions ? versions : undefined };
    }
  } catch (err) {
    log(`npm-Latest-Lookup fehlgeschlagen für ${pkg}: ${err instanceof Error ? err.message : '?'}`);
  }
  packumentCache.set(pkg, out);
  return out;
}

/** dist-tags.latest (Kompatibilitäts-Wrapper, v1.5.0). */
async function npmLatest(pkg: string): Promise<string | null> {
  const p = await npmPackument(pkg);
  return p?.['dist-tags']?.latest ?? null;
}

/**
 * Versionsliste eines Pakets (v1.7.2, Peer-Gate): alle `versions[]` aus dem
 * Packument. Fehler → null (Aufrufer fail-closed).
 */
async function npmVersions(pkg: string): Promise<string[] | null> {
  const p = await npmPackument(pkg);
  return p?.versions ? Object.keys(p.versions) : null;
}

/**
 * `peerDependencies` einer konkreten Paketversion (v1.7.2) — funktional
 * gleichwertig zu `npm view <pkg>@<ver> peerDependencies --json`, aber über das
 * ohnehin gecachte Packument (kein spawn, kein zusätzlicher HTTP-Call).
 * Version unbekannt → null ("keine Peer-Aussage"), vorhanden ohne peers → {}.
 */
async function npmPeerDependencies(pkg: string, version: string): Promise<Record<string, string> | null> {
  const p = await npmPackument(pkg);
  const v = p?.versions?.[version];
  if (!v) return null;
  return v.peerDependencies ?? {};
}

/**
 * Upgrade-Ziel für ein Paket, das BEREITS auf einem Pre-Release-Kanal liegt
 * (v1.8.0). Höchste neuere Version aus den dist-tags, die entweder
 *
 * - denselben Kanal hat (`beta → beta`, `rc → rc`, `alpha → alpha`), oder
 * - ein STABILES Release ist (`beta → stable` = Kanal abgeschlossen).
 *
 * Bewusst NICHT möglich: `stable → beta` (Aufrufer prüft `current`), Kanal-
 * Wechsel (`rc → beta`) und Exoten (`nightly`/`canary`/`insiders` — die werden
 * nie automatisch gebumpt, unabhängig von `SHOW_EXOTIC_PRERELEASES`).
 *
 * `kind` steuert Report/PR-Body: `beta` = Kanal-Update, `stable` = Abschluss.
 */
export function prereleaseUpgradeTarget(
  current: string,
  distTags: Record<string, string> | undefined
): { target: string; kind: 'beta' | 'stable' } | null {
  if (!distTags) return null;
  // WICHTIG: die VOLLE Version vergleichen, nicht coerce() — coerce() strippt
  // den Prerelease-Teil ("4.0.0-beta.7" → "4.0.0"), wodurch 4.0.0-beta.8 nie
  // größer wäre (Bug v1.6.0, im Prod-Report aufgefallen).
  const cur = semver.valid(current) ?? semver.coerce(current)?.version ?? null;
  // Nur Pakete, die SCHON im Pre-Release-Kanal sind → nie stable → beta.
  if (!cur || semver.prerelease(cur) === null) return null;
  const candidates: Array<{ target: string; kind: 'beta' | 'stable' }> = [];
  for (const version of Object.values(distTags)) {
    if (!semver.valid(version)) continue;
    if (!semver.gt(version, cur)) continue;
    if (semver.prerelease(version) === null) {
      candidates.push({ target: version, kind: 'stable' });
      continue;
    }
    const cls = classifyPrerelease(version);
    if (cls.cls === 'exotic') continue; // nightly/canary/insiders: nie automatisch
    if (!channelCompatible(current, version)) continue; // rc ≠ beta
    candidates.push({ target: version, kind: 'beta' });
  }
  if (candidates.length === 0) return null;
  // Höchste Version gewinnt: liegt das stabile Release über dem neuesten Beta,
  // ist das der Abschluss (beta.9 < 4.0.0 → stable).
  candidates.sort((a, b) => semver.rcompare(a.target, b.target));
  return candidates[0] ?? null;
}

// ————————————————— v1.9.6: Soaking-Fallback (reife Zwischenversion) ——————————————
//
// Ist die NEUESTE Zielversion zu jung (UPDATE_MIN_AGE_DAYS), wird die neueste
// REIFE Version v mit current < v < Ziel angeboten (statt nur "zu jung, reif ab
// X" zu melden). Kanal-Regeln: Ziel stable → nie Prerelease; Pre-Release-Kandidat
// nur, wenn current selbst Prerelease ist und der Kanal passt (channelCompatible),
// nie Exoten, nie stable → beta. Deprecated Versionen entfallen. Unbekanntes
// Alter zählt NICHT als reif (ein Fallback ist optional, kein fail-open).
// Fail-soft: jeder Fehler → null → altes Verhalten ("zu jung").

export { matureOnDate };

export interface SoakFallbackResult {
  version: string;
  kind: 'beta' | 'stable';
  publishedAt: string | null;
  el: EligibilityResult;
  newerTooYoung: NonNullable<PinFinding['newerTooYoung']>;
}

export async function soakingFallbackVersion(opts: {
  pkg: string;
  current: string;
  /** Die zu junge Zielversion (exklusive Obergrenze). */
  target: string;
  /** Publish-Datum der zu jungen Zielversion (für "reif ab"). */
  targetPublishedAt?: string | null;
  deps: Pick<PinDeps, 'versionsOf' | 'publishedAt' | 'packument'>;
  /** true = Fallback bleibt im selben Major wie `current` (Renovate: Major nie auto). */
  sameMajor?: boolean;
  minAgeDays?: number;
  now?: Date;
}): Promise<SoakFallbackResult | null> {
  try {
    const minAge = opts.minAgeDays ?? soakingMinAgeDays();
    if (minAge === 0) return null;
    const cur = semver.valid(opts.current) ?? semver.coerce(opts.current)?.version ?? null;
    if (!cur || !semver.valid(opts.target) || !semver.gt(opts.target, cur)) return null;
    const curIsPre = semver.prerelease(cur) !== null;
    const targetIsPre = semver.prerelease(opts.target) !== null;
    const versions = (await opts.deps.versionsOf(opts.pkg)) ?? [];
    const pack = await opts.deps.packument(opts.pkg);
    const cands = versions
      .filter((v) => {
        if (!semver.valid(v) || !semver.gt(v, cur) || !semver.lt(v, opts.target)) return false;
        if (opts.sameMajor && semver.major(v) !== semver.major(cur)) return false;
        if (pack?.versions?.[v]?.deprecated) return false;
        if (semver.prerelease(v) === null) return true; // stabil zwischen den Stufen: ok
        if (!targetIsPre || !curIsPre) return false; // bei stable-Ziel/stable-current nie Prerelease
        if (classifyPrerelease(v).cls === 'exotic') return false;
        return channelCompatible(cur, v);
      })
      .sort((a, b) => semver.rcompare(a, b))
      .slice(0, 12); // Registry-Last begrenzen
    for (const v of cands) {
      const pub = await opts.deps.publishedAt(opts.pkg, v);
      const age = ageInDays(pub.publishedAt, opts.now);
      if (age === null || age < minAge) continue;
      const el = updateEligibility({ variantChange: false, publishedAt: pub.publishedAt, cveFix: false, minAgeDays: minAge, now: opts.now });
      return {
        version: v,
        kind: semver.prerelease(v) === null ? 'stable' : 'beta',
        publishedAt: pub.publishedAt,
        el,
        newerTooYoung: {
          version: opts.target,
          ageDays: ageInDays(opts.targetPublishedAt ?? null, opts.now),
          matureOn: matureOnDate(opts.targetPublishedAt ?? null, minAge),
        },
      };
    }
    return null;
  } catch (err) {
    log(`Soaking-Fallback ${opts.pkg}: ${err instanceof Error ? err.message : '?'} — altes Verhalten.`);
    return null;
  }
}

/** Fallback-Hinweis als Klartext: "4.0.0-beta.14 zu jung, reif ab 2026-12-13". */
export function newerTooYoungNote(f: Pick<PinFinding, 'newerTooYoung'>): string | null {
  const n = f.newerTooYoung;
  if (!n) return null;
  return `${n.version} zu jung${n.matureOn ? `, reif ab ${n.matureOn}` : ''}`;
}

/** Fallback auf ein Finding anwenden (Original merken für den Familien-Rückbau). */
function applyFallback(f: PinFinding, fb: SoakFallbackResult, beta: boolean): void {
  f.soakFallbackOrig = {
    pinTarget: f.pinTarget,
    pinTargetKind: f.pinTargetKind,
    latestPublishedAt: f.latestPublishedAt,
    eligibility: f.eligibility,
    eligibilityLabel: f.eligibilityLabel,
    ageDays: f.ageDays,
    prereleaseHint: f.prereleaseHint,
    prereleasePublishedAt: f.prereleasePublishedAt,
    prereleaseEligibility: f.prereleaseEligibility,
    prereleaseLabel: f.prereleaseLabel,
  };
  f.pinTarget = fb.version;
  f.latestPublishedAt = fb.publishedAt;
  f.eligibility = fb.el.eligibility;
  f.eligibilityLabel = fb.el.label;
  f.ageDays = fb.el.ageDays;
  f.newerTooYoung = fb.newerTooYoung;
  if (beta) {
    f.pinTargetKind = fb.kind;
    if (fb.kind === 'beta') {
      f.prereleaseHint = fb.version;
      f.prereleasePublishedAt = fb.publishedAt;
      f.prereleaseEligibility = fb.el.eligibility;
      f.prereleaseLabel = fb.el.label;
    } else {
      f.prereleaseHint = null;
    }
  }
}

function revertFallback(f: PinFinding): void {
  if (!f.soakFallbackOrig) return;
  Object.assign(f, f.soakFallbackOrig);
  delete f.newerTooYoung;
  delete f.soakFallbackOrig;
}

/** Payload-Familie: alle Pakete müssen dieselbe Version tragen. */
function isPayloadFamily(pkg: string): boolean {
  return pkg === 'payload' || pkg.startsWith('@payloadcms/');
}

/**
 * Familien-Guard (v1.9.6): Payload-Pakete eines Manifests dürfen nicht
 * auseinanderlaufen. Fiele der Fallback je Paket unterschiedlich aus (oder
 * hätte ein Familienmitglied ein anderes Ziel), werden alle Fallbacks der
 * Familie zurückgebaut (→ altes Verhalten "zu jung").
 */
export function enforceFamilyConsistency(findings: PinFinding[]): void {
  const groups = new Map<string, PinFinding[]>();
  for (const f of findings) {
    if (!isPayloadFamily(f.pkg) || !PR_SECTIONS.includes(f.section)) continue;
    groups.set(f.manifestPath, [...(groups.get(f.manifestPath) ?? []), f]);
  }
  for (const [manifest, group] of groups) {
    const withFb = group.filter((f) => f.soakFallbackOrig);
    if (withFb.length === 0) continue;
    const targets = new Set(group.filter((f) => f.pinTarget).map((f) => f.pinTarget));
    if (targets.size <= 1) continue;
    for (const f of withFb) revertFallback(f);
    log(`Soaking-Fallback: Payload-Familie in ${manifest} uneinheitlich — Fallback zurückgebaut.`);
  }
}

/**
 * Renovate-Kandidaten (v1.9.6): Renovate liefert nur die höchste Version. Zu
 * junge npm-Kandidaten (Minor/Patch, kein Major) bekommen die neueste reife
 * Zwischenversion im selben Major als `pinTarget` → fließt in den Renovate-PR.
 * Fail-soft (Fehler/keine reife Version → Finding unverändert).
 */
export async function applyRenovateSoakingFallback(findings: PinFinding[], deps: PinDeps): Promise<void> {
  for (const f of findings) {
    if (f.source !== 'renovate' || f.eligibility !== 'too-young' || f.majorOrBreaking) continue;
    if (!PR_SECTIONS.includes(f.section) || !f.latest || f.pinTarget) continue;
    if (!semver.valid(f.current) || !semver.valid(f.latest)) continue;
    let targetPub: string | null = null;
    try {
      targetPub = (await deps.publishedAt(f.pkg, f.latest)).publishedAt;
    } catch {
      targetPub = null;
    }
    const fb = await soakingFallbackVersion({
      pkg: f.pkg,
      current: f.current,
      target: f.latest,
      targetPublishedAt: targetPub ?? f.latestPublishedAt ?? null,
      deps,
      sameMajor: true,
    });
    if (!fb) continue;
    applyFallback(f, fb, false);
  }
}

/**
 * Renovate-Kandidaten (v1.7.0) in PinFinding überführen.
 *
 * Arbeitsteilung: der Pinning-Scanner findet FLOATING Specs (`^1.2.3`),
 * Renovate ergänzt EXAKT gepinnte deps, für die es eine neuere Version gibt —
 * die sieht der Pinning-Scanner per Definition nicht. Das Alter wird hier
 * erneut geprüft (siehe renovateSoaking).
 *
 * Guards: Major/Breaking → nur Report, nie PR (Owner-Regel "Major-Sprünge nur
 * bewusst"). Major-Sprünge müssen von Hand entschieden werden.
 */
export function renovateToPinFindings(
  repoDir: string,
  candidates: RenovateCandidate[],
  findings: PinFinding[]
): PinFinding[] {
  return mapRenovateCandidates(candidates, findings, (c) =>
    path.posix.join(...path.relative(repoDir, path.join(repoDir, c.packageFile)).split(path.sep))
  );
}

/**
 * Server-Variante ohne Checkout: `packageFile` aus dem Renovate-Log ist bereits
 * repo-relativ (`--platform=local` mit cwd = Repo-Root). Verhalten identisch zu
 * `renovateToPinFindings` — Tests nutzen diese Form (kein tmp-Repo nötig).
 */
export function renovateCandidatesToPinFindings(
  candidates: RenovateCandidate[],
  findings: PinFinding[]
): PinFinding[] {
  return mapRenovateCandidates(candidates, findings, (c) =>
    path.posix.normalize(c.packageFile).replace(/^\.\//, '')
  );
}

/**
 * Soaking selbst prüfen: Renovate liefert trotz `minimumReleaseAge` auch zu
 * junge Versionen (`pendingChecks`), wenn kein älteres Update existiert.
 */
function renovateSoaking(c: RenovateCandidate): Pick<PinFinding, 'eligibility' | 'eligibilityLabel' | 'ageDays'> {
  const publishedAt =
    c.releaseTimestamp ?? (c.ageDays === null ? null : new Date(Date.now() - c.ageDays * 86_400_000).toISOString());
  if (publishedAt === null && c.pendingChecks) {
    return { eligibility: 'too-young', eligibilityLabel: 'zu jung (Renovate pending)', ageDays: null };
  }
  const el = updateEligibility({ variantChange: false, publishedAt, cveFix: false });
  return { eligibility: el.eligibility, eligibilityLabel: el.label, ageDays: el.ageDays };
}

function mapRenovateCandidates(
  candidates: RenovateCandidate[],
  findings: PinFinding[],
  manifestRel: (c: RenovateCandidate) => string
): PinFinding[] {
  const out: PinFinding[] = [];
  const seen = new Set(findings.map((f) => `${f.manifestPath}|${f.pkg}`));
  for (const c of candidates) {
    const rel = manifestRel(c);
    const key = `${rel}|${c.depName}`;
    if (seen.has(key)) continue; // schon als floating Pin erfasst → keine Doppelmeldung
    seen.add(key);
    const section: PinSection = c.depType === 'devDependencies' ? 'devDependencies' : 'dependencies';
    out.push({
      pkg: c.depName,
      current: c.currentValue,
      latest: c.newVersion,
      section,
      manifestPath: rel,
      severity: section === 'dependencies' ? 'warn' : 'info',
      source: 'renovate',
      depType: c.depType,
      updateType: c.updateType,
      releaseAgeDays: c.ageDays,
      ...renovateSoaking(c),
      // Major/Breaking bleiben report-only (kein PR).
      majorOrBreaking: c.updateType === 'major' || c.isBreaking === true,
    });
  }
  return out;
}

// ———————————————— v1.7.2: Peer-Awareness beim Pinnen (Defekt 2) ——————————————
//
// Beleg 2026-11-07 (private-ai-interface): der Scanner pinnte `graphql` blind auf
// `dist-tags.latest` (17.0.2), Payload 3.93.0 deklariert aber
// `peerDependencies.graphql: "^16.8.1"` → `npm ci` bricht mit ERESOLVE, Deploy
// failed. Ein früherer Hand-Commit hatte das dort schon auf 16.14.2 gelöst —
// der Scanner hat es rückgängig gemacht.
//
// Regel: bevor ein `latest` angewandt wird, prüfen, ob ANDERE direkte Deps
// desselben Manifests eine Peer-Range für dieses Paket deklarieren. Passt
// `latest` nicht, wird auf die höchste Range-konforme Version ausgewichen; ist
// keine ermittelbar, fliegt der Kandidat aus dem PR (fail-closed).
//
// Bewusste Grenzen:
// - "Installierte" Version = die im Manifest deklarierte (exakt) bzw. die
//   höchste von der floating Spec erlaubte (Scanner installiert nie).
// - Peer-Deklarationen aus transitive Deps im Lockfile können Registry-only
//   nicht erreicht werden (kein Install) — dafür bleibt der Lockfile-Regen +
//   der fail-closed-Pfad (Defekt 3) die Netz-Absicherung: bricht npm, kommt
//   der Pin gar nicht erst in den PR.

const DIRECT_SECTIONS: PinSection[] = ['dependencies', 'devDependencies', 'optionalDependencies'];

/** Höchste Version, die eine (floating) Spec zulässt — Basis für peerDepsOf. */
export function effectiveVersion(spec: string, versions: string[] | null): string | null {
  const s = spec.trim();
  const exact = semver.valid(s);
  if (exact) return exact;
  if (!versions || versions.length === 0) return null;
  const stable = versions.filter((v) => semver.valid(v) && semver.prerelease(v) === null);
  const pool = stable.length > 0 ? stable : versions.filter((v) => semver.valid(v));
  let range: semver.Range | null = null;
  try {
    range = new semver.Range(s);
  } catch {
    range = null;
  }
  const allowed = range ? pool.filter((v) => range!.test(v)) : pool;
  if (allowed.length === 0) return null;
  return allowed.sort((a, b) => semver.rcompare(a, b))[0] ?? null;
}

/**
 * Peer-Gate für ein Pin-Ziel (v1.7.2).
 *
 * `deps` = direkte Deps des Manifests (ohne das zu pinnende Paket).
 * Rückgabe:
 * - `null` → niemand deklariert eine Peer-Range mit Einspruch → `latest` ok.
 * - `PeerConflict` mit `fallback` → Ausweichversion innerhalb der Range.
 * - `PeerConflict` mit `fallback: null` → Kandidat auslassen (fail-closed).
 *
 * Nicht-semver-Ranges (`*`, `>=", `latest`, `workspace:*`) werden ignoriert —
 * sie können nicht "verletzt" werden. Auflösbare Ausweichkandidaten schließen
 * Pre-Releases aus (Owner-Regel: keine Beta-Zukäufe durch den Scanner).
 */
export async function peerGate(
  pkg: string,
  latest: string,
  deps: Record<string, string>,
  lookup: {
    peerDepsOf: PinDeps['peerDepsOf'];
    versionsOf: PinDeps['versionsOf'];
  }
): Promise<PeerConflict | null> {
  const violations: Array<{ dep: string; depVersion: string; range: string }> = [];
  for (const [dep, spec] of Object.entries(deps)) {
    if (dep === pkg) continue;
    // Non-string-Specs (künftige npm-Aliase etc.) sind keine Versionsangabe.
    const specStr = typeof spec === 'string' ? spec : '';
    if (semver.valid(specStr) === null && !isFloatingSpec(specStr)) continue; // Protocol/Path
    const versions = await lookup.versionsOf(dep);
    const depVersion = effectiveVersion(specStr, versions);
    if (!depVersion) continue; // Version nicht bestimmbar → keine Peer-Aussage
    const peers = await lookup.peerDepsOf(dep, depVersion);
    const range = peers?.[pkg];
    if (!range || !semver.validRange(range)) continue;
    if (semver.satisfies(latest, range)) continue;
    violations.push({ dep, depVersion, range });
  }
  if (violations.length === 0) return null;

  // Ausweichkandidat: höchste Version, die ALLE verletzten Ranges erfüllt.
  const allVersions = (await lookup.versionsOf(pkg)) ?? [];
  const candidates = allVersions.filter(
    (v) => semver.valid(v) && semver.prerelease(v) === null && violations.every((x) => semver.satisfies(v, x.range))
  );
  const fallback = candidates.sort((a, b) => semver.rcompare(a, b))[0] ?? null;
  const primary = violations[0]!;
  return { ...primary, fallback };
}

/** Peer-Konflikt als PR-Body-Zeile. */
export function peerConflictLabel(c: PeerConflict): string {
  const head = `peer-Konflikt mit ${c.dep}@${c.depVersion} (requires ${c.range})`;
  return c.fallback ? `${head} → Ausweichversion ${c.fallback}` : `${head} — keine passende Version, Pin ausgelassen`;
}

/**
 * Peer-Gate über eine Liste von Findings anwenden (v1.7.2): liest je Finding
 * die direkten Deps des Manifests aus dem Checkout und setzt `peerConflict`
 * bzw. `pinTarget`. Wird für Renovate-Kandidaten genutzt (der Floating-Pfad
 * gated bereits beim Parsen, weil er die Sektionen ohnehin offen hat).
 */
export async function applyPeerGateToFindings(
  findings: PinFinding[],
  repoDir: string,
  deps: PinDeps
): Promise<void> {
  const manifestCache = new Map<string, Record<string, unknown>>();
  // v1.9.8: Geschwister, die im selben Lauf gebumpt werden (reif, kein Major), zählen mit
  // ihrer ZIEL-Version. Sonst blockiert z. B. `payload@3.95.0` gegen
  // `@payloadcms/db-postgres@3.94.2` (Peer `3.95.0`), obwohl beide zusammen auf 3.95.0
  // gehen → Fallback auf current, Rest geht hoch → `npm install` ERESOLVE.
  const planned = new Map<string, string>();
  for (const g of findings) {
    if (!PR_SECTIONS.includes(g.section) || g.betaPin || g.majorOrBreaking || g.eligibility === 'too-young') continue;
    const t = g.pinTarget ?? g.latest;
    if (t && semver.valid(t)) planned.set(`${g.manifestPath}|${g.pkg}`, t);
  }
  for (const f of findings) {
    if (!PR_SECTIONS.includes(f.section) || !f.latest || f.betaPin || f.majorOrBreaking) continue;
    let json = manifestCache.get(f.manifestPath);
    if (!json) {
      try {
        json = JSON.parse(fs.readFileSync(path.join(repoDir, f.manifestPath), 'utf8')) as Record<string, unknown>;
      } catch {
        continue; // Manifest nicht lesbar → keine Peer-Aussage (Regen ist Netz)
      }
      manifestCache.set(f.manifestPath, json);
    }
    const others: Record<string, string> = {};
    for (const s of DIRECT_SECTIONS) {
      const sect = json[s];
      if (!sect || typeof sect !== 'object') continue;
      for (const [k, v] of Object.entries(sect as Record<string, unknown>)) {
        if (typeof v === 'string' && k !== f.pkg) others[k] = planned.get(`${f.manifestPath}|${k}`) ?? v;
      }
    }
    const conflict = await peerGate(f.pkg, f.pinTarget ?? f.latest, others, {
      peerDepsOf: deps.peerDepsOf,
      versionsOf: deps.versionsOf,
    });
    if (!conflict) continue;
    f.peerConflict = conflict;
    if (conflict.fallback) f.pinTarget = conflict.fallback;
  }
}

/**
 * Pinning-Scan je Repo: alle package.json (ohne node_modules) parsen, floating
 * deps sammeln, je pkg latest bestimmen. Der Pr-RepoDir-Checkout ist bereits
 * entpackt (scan.ts ruft das nach downloadTarball).
 */
export async function collectPinning(
  repo: RepoInfo,
  repoDir: string,
  deps: PinDeps = pinDeps()
): Promise<PinScanResult> {
  const findings: PinFinding[] = [];
  const files = findPackageJsonFiles(repoDir);
  for (const file of files) {
    const rel = path.posix.join(...path.relative(repoDir, file).split(path.sep));
    let json: Record<string, unknown>;
    try {
      json = JSON.parse(fs.readFileSync(file, 'utf8')) as Record<string, unknown>;
    } catch (err) {
      log(`Pinning-Scan ${repo.name}: ${rel} unparsable — ${err instanceof Error ? err.message : '?'}`);
      continue;
    }
    for (const section of PIN_SECTIONS) {
      const sectionDeps = json[section];
      if (!sectionDeps || typeof sectionDeps !== 'object') continue;
      for (const [pkg, spec] of Object.entries(sectionDeps as Record<string, unknown>)) {
        const specStr = typeof spec === 'string' ? spec.trim() : String(spec);
        const floating = isFloatingSpec(spec);
        const betaPinned = !floating && isPinnedPrereleaseSpec(spec);
        if (!floating && !betaPinned) continue;
        const packument = await deps.packument(pkg);
        const latest = packument?.['dist-tags']?.latest ?? null;
        // v1.8.0: Basis des Beta-Kanals. Exakter Pre-Release-Pin → die Version
        // selbst; floating Pre-Release-Range (`^4.0.0-beta.7`) → ihre
        // Untergrenze. Stabile Specs liefern null (nie stable → beta).
        const betaBase = betaPinned ? specStr : floating ? prereleaseFloor(specStr) : null;
        const finding: PinFinding = {
          pkg,
          current: specStr,
          latest,
          section,
          manifestPath: rel,
          severity: section === 'dependencies' ? 'warn' : 'info',
          betaPin: betaBase !== null,
        };
        // Soaking (v1.6.0): Alter des Ziel-Kandidaten bestimmen. latest ist kein
        // CVE-Fix (kein Advisory-Bezug im Pinning-Pfad) → nur die 3-Tage-Regen.
        // Beta-Pakete bekommen ihr Ziel weiter unten (latest ist dort oft die
        // stabile 3.x-Linie und damit kein sinnvolles Pin-Ziel).
        if (floating && latest && betaBase === null) {
          const pub = await deps.publishedAt(pkg, latest);
          const el = updateEligibility({
            variantChange: false,
            publishedAt: pub.publishedAt,
            cveFix: false,
          });
          finding.latestPublishedAt = pub.publishedAt;
          finding.eligibility = el.eligibility;
          finding.eligibilityLabel = el.label;
          finding.ageDays = el.ageDays;
          // v1.9.6 Soaking-Fallback: neueste reife Zwischenversion statt "zu jung".
          if (el.eligibility === 'too-young' && /^[\^~>=\s]*\d/.test(specStr)) {
            const floor = semver.validRange(specStr) ? semver.minVersion(specStr)?.version : null;
            if (floor) {
              const fb = await soakingFallbackVersion({
                pkg,
                current: floor,
                target: latest,
                targetPublishedAt: pub.publishedAt,
                deps,
              });
              if (fb) applyFallback(finding, fb, false);
            }
          }
        }
        // Beta-Kanal (v1.8.0): Pakete, die BEREITS auf einem Pre-Release
        // stehen, bekommen ein echtes Update-Ziel — beta → beta (neueres Beta
        // im selben Kanal) oder beta → stable (Kanal abgeschlossen). NIE
        // stable → beta: stabile Pins laufen gar nicht erst in diesen Zweig.
        if (betaBase !== null) {
          const up = prereleaseUpgradeTarget(betaBase, packument?.['dist-tags']);
          if (up) {
            const pub = await deps.publishedAt(pkg, up.target);
            const el = updateEligibility({
              variantChange: false,
              publishedAt: pub.publishedAt,
              cveFix: false,
            });
            finding.pinTarget = up.target;
            finding.pinTargetKind = up.kind;
            finding.latestPublishedAt = pub.publishedAt;
            finding.eligibility = el.eligibility;
            finding.eligibilityLabel = el.label;
            finding.ageDays = el.ageDays;
            if (up.kind === 'beta') {
              // Report-Spalte "Beta/RC" zeigt den Kanal-Kandidaten (Kompat.).
              finding.prereleaseHint = up.target;
              finding.prereleasePublishedAt = pub.publishedAt;
              finding.prereleaseEligibility = el.eligibility;
              finding.prereleaseLabel = el.label;
            }
            // v1.9.6 Soaking-Fallback: neuestes Ziel zu jung → neueste reife
            // Zwischenversion im selben Kanal (beta.14 jung → beta.13 reif).
            if (el.eligibility === 'too-young') {
              const fb = await soakingFallbackVersion({
                pkg,
                current: betaBase,
                target: up.target,
                targetPublishedAt: pub.publishedAt,
                deps,
              });
              if (fb) applyFallback(finding, fb, true);
            }
          } else if (floating) {
            // Kein neueres Ziel: floating Pre-Release trotzdem auf die
            // Kanal-Untergrenze pinnen (Pinning-Policy: keine Ranges).
            finding.pinTarget = betaBase;
            finding.pinTargetKind = 'beta';
            finding.eligibilityLabel = 'Pin auf Kanal-Untergrenze';
          }
        }
        // Peer-Gate (v1.7.2): nur PR-Sektionen, nur mit echtem Pin-Ziel. Die
        // Range-/Versions-Lookups laufen über dieselben injizierten Deps wie
        // der Packument-Fetch (Tests: offline).
        if (PR_SECTIONS.includes(section) && latest && !finding.betaPin) {
          const others: Record<string, string> = {};
          for (const s of DIRECT_SECTIONS) {
            const sect = json[s];
            if (!sect || typeof sect !== 'object') continue;
            for (const [k, v] of Object.entries(sect as Record<string, unknown>)) {
              if (typeof v === 'string' && k !== pkg) others[k] = v;
            }
          }
          // v1.9.6: der Fallback-Kandidat (falls gesetzt) läuft durchs Peer-Gate.
          const conflict = await peerGate(pkg, finding.pinTarget ?? latest, others, {
            peerDepsOf: deps.peerDepsOf,
            versionsOf: deps.versionsOf,
          });
          if (conflict) {
            finding.peerConflict = conflict;
            if (conflict.fallback) {
              // Ausweichen: Range-konforme Version pinnt die dep, ohne deren
              // Peer-Vertrag zu brechen. `latest` bleibt informativ erhalten.
              if (finding.pinTarget !== conflict.fallback) delete finding.newerTooYoung;
              finding.pinTarget = conflict.fallback;
              if (conflict.fallback !== finding.current) {
                const pub = await deps.publishedAt(pkg, conflict.fallback);
                const el = updateEligibility({
                  variantChange: false,
                  publishedAt: pub.publishedAt,
                  cveFix: false,
                });
                finding.latestPublishedAt = pub.publishedAt;
                finding.eligibility = el.eligibility;
                finding.eligibilityLabel = el.label;
                finding.ageDays = el.ageDays;
              }
            }
            log(`Pinning-Scan ${repo.name}: ${pkg} — ${peerConflictLabel(conflict)}`);
          }
        }
        findings.push(finding);
      }
    }
  }

  // Renovate-Analyse (v1.7.0): ergänzt EXAKT gepinnte deps, die der Floating-
  // Scanner prinzipiell nicht sieht. Renovate erzeugt NIE eigene PRs — die
  // Vorschläge landen im gemeinsamen Pins-PR. Nicht verfügbar → silent skip.
  if (renovateEnabled()) {
    const ren = await collectRenovateCandidates(repoDir);
    if (ren.ok) {
      // v1.7.2: auch Renovate-Ziele laufen durch das Peer-Gate — ein
      // Renovate-Bump in eine fremde Peer-Range bricht `npm ci` genauso
      // (gleicher ERESOLVE-Klassiker wie graphql/payload).
      const bumped = renovateToPinFindings(repoDir, ren.candidates, findings);
      // v1.9.6: zu junge Renovate-Ziele → neueste reife Zwischenversion (fail-soft).
      await applyRenovateSoakingFallback(bumped, deps);
      await applyPeerGateToFindings(bumped, repoDir, deps);
      findings.push(...bumped);
    } else if (ren.note) {
      log(`Renovate ${repo.name}: ${ren.note}`);
    }
  }

  enforceFamilyConsistency(findings);

  const fixable: PinFinding[] = [];
  for (const f of findings) {
    if (!PR_SECTIONS.includes(f.section)) continue; // optional/peer = report-only
    // Beta-Kanal (v1.8.0): ein echtes Ziel gibt es nur bei beta → beta oder
    // beta → stable. Ohne Ziel (kein neueres Beta, kein stabiles Release)
    // bleibt das Finding reine Report-Info. Soaking gilt auch hier.
    if (f.betaPin) {
      if (!f.pinTarget) continue;
      if (f.eligibility === 'too-young') continue;
      fixable.push(f);
      continue;
    }
    if (!f.latest) continue;
    // Peer-Konflikt ohne Ausweichversion → fail-closed, kein Pin (v1.7.2).
    if (f.peerConflict && !f.pinTarget) continue;
    // Renovate-Major-/Breaking-Updates: nur Report, nie PR (Owner-Regel).
    if (f.majorOrBreaking) continue;
    // Soaking (v1.6.0): nur reife Ziel-Versionen werden gepinnt. Zu junge
    // Kandidaten bleiben im Report ("zu jung (2d)") und warten auf den nächsten Lauf.
    if (f.eligibility === 'too-young') continue;
    // Downgrade-Guard: latest muss >= (Major) der floating Referenz liegen
    const target = f.pinTarget ?? f.latest;
    const curCoerced = semver.coerce(f.current);
    const latestCoerced = semver.valid(target) ? semver.coerce(target) : null;
    if (curCoerced && latestCoerced && semver.lt(latestCoerced, curCoerced)) {
      log(`Pinning-Scan: ${f.pkg} ${target} < ${f.current} (Downgrade) — report-only.`);
      continue;
    }
    fixable.push(f);
  }

  return { findings, fixable };
}

// ——————————————————————————————— Pins-Fix-PR ————————————————————————————————

/**
 * Pins (deterministisch OHNE LLM): alle fixable floating deps eines Repos auf
 * einen Branch, Lockfile-Regen über das ABDECKENDE Lockfile — siehe
 * findCoveringLockfile; ohne Lockfile wird der Kandidat fail-closed ausgelassen.
 */
/** Vom Regen berücksichtigte Lockfile-Variante + abgedecktes Manifest. */
export interface LockTarget {
  eco: 'npm' | 'pnpm' | 'yarn';
  /** Repo-relativer Pfad des Lockfiles (z. B. `package-lock.json`). */
  path: string;
  sha: string;
  content: string;
}

/**
 * Lockfile bestimmen, das ein Manifest abdeckt (v1.7.0, Owner-Anforderung).
 *
 * Reihenfolge:
 * 1. Verzeichnis des Manifests selbst (`apps/web/package.json` →
 *    `apps/web/package-lock.json`) — eigenständiges Projekt.
 * 2. Aufwärts bis Repo-Root: das erste gefundene Lockfile. Ein npm-Root-
 *    `package-lock.json` mit `workspaces` deckt alle Nested-Manifeste ab;
 *    `pnpm-lock.yaml` an der Workspace-Wurzel ebenso.
 *
 * `null` = kein abdeckendes Lockfile → Aufrufer muss fail-closed abbrechen.
 */
export async function findCoveringLockfile(
  repo: string,
  branch: string,
  manifestPath: string,
  deps: PinDeps = pinDeps()
): Promise<LockTarget | null> {
  const LOCK_NAMES: Array<{ name: string; eco: 'npm' | 'pnpm' | 'yarn' }> = [
    { name: 'package-lock.json', eco: 'npm' },
    { name: 'pnpm-lock.yaml', eco: 'pnpm' },
    { name: 'yarn.lock', eco: 'yarn' },
  ];
  // Kandidaten-Verzeichnisse: Manifest-Dir, dann jede Ebene bis zum Root.
  const dirs: string[] = [];
  let dir = path.posix.dirname(manifestPath);
  dirs.push(dir === '.' ? '' : dir);
  while (dirs[dirs.length - 1] !== '' && dirs.length < 12) {
    const parent = path.posix.dirname(dirs[dirs.length - 1]!);
    dirs.push(parent === '.' ? '' : parent);
  }

  for (const d of dirs) {
    for (const lock of LOCK_NAMES) {
      const lockPath = d ? `${d}/${lock.name}` : lock.name;
      const file = await deps.contentsGet(repo, lockPath, branch);
      if (!file) continue;
      // yarn.lock-Regen ist nicht automatisiert (siehe fix-pr.ts) → nicht
      // als "abdeckend" melden, sonst entstünde wieder ein PR ohne Lockfile.
      if (lock.eco === 'yarn') {
        log(`Pins-PR ${repo}: ${lockPath} gefunden, yarn-Regen nicht automatisiert — übersprungen.`);
        continue;
      }
      // Nested-Manifest: Root-Lockfile deckt nur ab, wenn es Workspaces nutzt.
      if (d === '' && manifestPath.includes('/')) {
        const rootPkg = await deps.contentsGet(repo, 'package.json', branch);
        const ws = rootPkg
          ? (JSON.parse(decodeB64(rootPkg.content)) as { workspaces?: unknown }).workspaces
          : undefined;
        if (!ws) continue; // Root-Lockfile ohne workspaces deckt Nested-Manifest nicht ab
      }
      return { eco: lock.eco, path: lockPath, sha: file.sha, content: decodeB64(file.content) };
    }
  }
  return null;
}

export async function applyPins(
  repo: RepoInfo,
  branch: string,
  findings: PinFinding[],
  deps: PinDeps = pinDeps()
): Promise<ApplyResult> {
  const byManifest = new Map<string, PinFinding[]>();
  for (const f of findings) {
    const cur = byManifest.get(f.manifestPath);
    if (cur) cur.push(f);
    else byManifest.set(f.manifestPath, [f]);
  }

  const bumped: string[] = [];
  const notes: string[] = [];
  const lockfiles: string[] = [];
  const skipped: string[] = [];
  let changed = false;
  for (const [manifestPath, manifestFindings] of byManifest) {
    const pkgFile = await deps.contentsGet(repo.name, manifestPath, branch);
    if (!pkgFile) {
      notes.push(`${manifestPath} fehlt auf Branch — ${manifestFindings.map((f) => f.pkg).join(', ')} übersprungen`);
      continue;
    }
    let json: Record<string, unknown>;
    try {
      json = JSON.parse(decodeB64(pkgFile.content)) as Record<string, unknown>;
    } catch {
      notes.push(`${manifestPath}: unparsable — ${manifestFindings.map((f) => f.pkg).join(', ')} übersprungen`);
      continue;
    }
    const planned: Array<{ f: PinFinding; value: string; target: string; line: string }> = [];
    for (const f of manifestFindings) {
      const dep = json[f.section] as Record<string, string> | undefined;
      if (!dep || dep[f.pkg] === undefined) continue;
      const target = f.pinTarget ?? f.latest;
      if (!target) continue;
      // `npm:`-Alias: nur die Version tauschen, das Präfix bleibt.
      const { prefix, version } = splitAlias(dep[f.pkg]!);
      if (version === target) continue; // zwischendrin exakt geworden
      // Nie zurückstufen (Branch vom Vortag oder CVE-Fix auf main ist neuer).
      const have = semver.valid(version);
      if (have && !f.peerConflict && semver.valid(target) && semver.lt(target, have)) continue;
      // Peer-Konflikt ohne Ausweichversion → dieser Kandidat bleibt draußen
      // (fail-closed; der Grund steht im PR-Body, nicht im Manifest-Commit).
      if (f.peerConflict && !f.pinTarget) {
        skipped.push(`${manifestPath}: ${f.pkg} — ${peerConflictLabel(f.peerConflict)}`);
        continue;
      }
      const peerSuffix = f.peerConflict
        ? `, Peer-Ausweichen: ${f.peerConflict.dep}@${f.peerConflict.depVersion} requires ${f.peerConflict.range} (latest wäre ${f.latest})`
        : '';
      const soakNote = newerTooYoungNote(f);
      const soakSuffix = soakNote ? `, Soaking-Fallback (${soakNote})` : '';
      const betaSuffix = f.betaPin
        ? f.pinTargetKind === 'stable'
          ? ', Beta-Kanal abgeschlossen (beta → stable)'
          : f.pinTarget !== (prereleaseFloor(f.current) ?? f.current)
            ? ', Beta-Kanal (beta → beta)'
            : ', Beta-Kanal (Range → exakt)'
        : '';
      const line = `${f.pkg}: ${f.current} → ${prefix}${target} (${f.section}${
          semver.major(semver.coerce(target) ?? '0.0.0') !== semver.major(semver.coerce(splitAlias(f.current).version) ?? '0.0.0')
            ? ', ⚠️ major jump'
            : ''
        }${peerSuffix}${betaSuffix}${soakSuffix})`;
      planned.push({ f, value: `${prefix}${target}`, target, line });
    }
    if (planned.length === 0) continue;
    const fileBumped = planned.map((p) => p.line);

    // Lockfile-Regeneration (v1.7.0): das Manifest kann im Repo-Root liegen
    // ODER in einem Unterverzeichnis (Monorepo). Zuständig ist das Lockfile,
    // das das Manifest abdeckt: bei npm das Root-`package-lock.json` mit
    // `workspaces`, sonst das nächste Lockfile im eigenen Verzeichnis.
    // Findet sich keines, fliegt der Kandidat fail-closed aus dem PR —
    // ein PR ohne passendes Lockfile bricht `npm ci` und ist wertlos.
    const lockTarget = await findCoveringLockfile(repo.name, branch, manifestPath, deps);
    if (!lockTarget) {
      skipped.push(...fileBumped.map((b) => `${manifestPath}: ${b} — kein abdeckendes Lockfile gefunden`));
      notes.push(`${manifestPath}: kein abdeckendes Lockfile gefunden — Pin nicht angewandt (fail-closed)`);
      continue;
    }
    // ALLES-ODER-NICHTS (v1.7.2, Defekt 3): der Regen läuft VOR jedem
    // Schreibzugriff. Schlägt er fehl, wird weder Manifest noch Lockfile
    // geschrieben — vorher landete das Manifest trotzdem im PR und der
    // Body behauptete fälschlich "Lockfiles were regenerated".
    const lockDir = lockTarget.path.slice(0, lockTarget.path.lastIndexOf('/') + 1);
    const relative = manifestPath.slice(lockDir.length);
    const memberDir = relative.slice(0, Math.max(0, relative.lastIndexOf('/')));
    // Ein Bump, den das Lockfile nicht installiert, fällt raus; der Rest läuft neu.
    let active = planned;
    let updatedPkg = '';
    let rootSha = pkgFile.sha;
    let result: VerifiedRegen | null = null;
    let failure = '';
    let oldYaml: string | null = null;
    while (active.length > 0) {
      const next = structuredClone(json);
      for (const p of active) (next[p.f.section] as Record<string, string>)[p.f.pkg] = p.value;
      updatedPkg = `${JSON.stringify(next, null, 2)}\n`;
      try {
        const context = await regenContext(deps, repo.name, lockDir, branch, lockTarget.eco, lockTarget.content);
        // Workspace-Manifest: der Regen läuft mit dem Root-Manifest NEBEN dem
        // Lockfile, das geänderte Manifest liegt an seinem relativen Pfad.
        let rootPkg = updatedPkg;
        if (relative !== 'package.json') {
          const root = await deps.contentsGet(repo.name, `${lockDir}package.json`, branch);
          if (!root) throw new Error(`${lockDir}package.json fehlt`);
          rootPkg = decodeB64(root.content);
          rootSha = root.sha;
          context[relative] = updatedPkg;
        }
        oldYaml = context['pnpm-workspace.yaml'] ?? null;
        const claims: Claim[] = active
          .filter((p) => semver.valid(p.target))
          .map((p) => ({ pkg: p.f.pkg, dir: memberDir, version: p.target }));
        result = await regenVerified({
          eco: lockTarget.eco,
          regenerate: deps.regenerate,
          rootPkg,
          lock: lockTarget.content,
          context,
          claims,
        });
      } catch (err) {
        result = null;
        failure = err instanceof Error ? err.message : String(err);
        break;
      }
      const { unmet } = result;
      if (unmet.length === 0) break;
      for (const p of active) {
        const hit = unmet.find((u) => u.pkg === p.f.pkg);
        if (hit) skipped.push(`${manifestPath}: ${p.line} — ${hit.reason}`);
      }
      active = active.filter((p) => !unmet.some((u) => u.pkg === p.f.pkg));
      result = null;
    }
    if (active.length === 0) continue;
    const regen = result?.regen;
    if (!result || !regen?.changed || regen.content === undefined) {
      skipped.push(...active.map((p) => `${manifestPath}: ${p.line} — Lockfile-Regen ${lockTarget.path} fehlgeschlagen`));
      const reason = regen?.note ?? failure;
      notes.push(
        `${manifestPath}: Lockfile-Regen von ${lockTarget.path} fehlgeschlagen` +
          `${reason ? ` (${reason})` : ''} — Pin nicht angewandt`
      );
      continue;
    }
    if (result.raised.length > 0) notes.push(`${manifestPath}: Override mitgezogen — ${result.raised.join(', ')}`);
    if (relative === 'package.json') updatedPkg = result.rootPkg;
    // Reihenfolge: erst Lockfile, dann Manifest. Bricht der zweite PUT, ist
    // der PR unvollständig statt inkonsistent auf branch-Ebene — beide
    // Commits entstehen aber vor dem PR, ein offener PR zeigt stets beides.
    await deps.contentsPut(
      repo.name,
      lockTarget.path,
      branch,
      lockTarget.sha,
      regen.content,
      `chore(cve-audit): regen ${lockTarget.path} (exact pins)`
    );
    await deps.contentsPut(
      repo.name,
      manifestPath,
      branch,
      pkgFile.sha,
      updatedPkg,
      `chore(cve-audit): pin dependencies in ${manifestPath} to exact versions`
    );
    // Mitgezogene Overrides stehen im Root-Manifest bzw. in pnpm-workspace.yaml.
    if (relative !== 'package.json' && result.raised.length > 0) {
      const root = await deps.contentsGet(repo.name, `${lockDir}package.json`, branch);
      if (root && decodeB64(root.content) !== result.rootPkg) {
        await deps.contentsPut(repo.name, `${lockDir}package.json`, branch, rootSha, result.rootPkg, 'chore(cve-audit): raise overrides');
      }
    }
    if (result.workspaceYaml !== null && result.workspaceYaml !== oldYaml) {
      const file = await deps.contentsGet(repo.name, 'pnpm-workspace.yaml', branch);
      await deps.contentsPut(repo.name, 'pnpm-workspace.yaml', branch, file?.sha, result.workspaceYaml, 'chore(cve-audit): raise overrides');
    }
    changed = true;
    bumped.push(...active.map((p) => p.line));
    if (!lockfiles.includes(lockTarget.path)) lockfiles.push(lockTarget.path);
  }

  const allNotes = [...notes, ...skipped];
  if (!changed) return { changes: [], notes: allNotes };
  return {
    changes: bumped,
    notes: allNotes,
    body: pinsPrBody(repo.name, findings, bumped, notes, lockfiles, skipped),
    // Draft, wenn ein Kandidat fail-closed rausflog: bewusst unvollständig.
    draft: skipped.length > 0,
  };
}

function pinsPrBody(
  repo: string,
  findings: PinFinding[],
  bumped: string[],
  notes: string[],
  lockfiles: string[] = [],
  skipped: string[] = []
): string {
  const lines: string[] = [
    'Automatically generated by the `audit-scanner` (pinning enforcement run).',
    '',
    '### Why',
    'Per repo policy ("Dependency-Pinning & Update-Pflicht"): **no floating',
    'versions** — all npm specifiers must be exact (`x.y.z`), never `^`/`~`/',
    'ranges/`*`. This PR pins every floating dependency to the latest exact',
    'version published at the time of the scan.',
    '',
    'Packages that are **already on a pre-release channel** are updated inside',
    'that channel (`beta → beta`) or to the stable release that closes it',
    '(`beta → stable`). A package on stable is **never** moved into a pre-release',
    'channel.',
    '',
    'Peer contracts are respected: if another direct dependency declares a',
    '`peerDependencies` range for a package, the pin is the highest version',
    'inside that range (never a version that would break `npm ci` with ERESOLVE).',
    '',
    '### Pinned to exact versions',
  ];
  for (const b of bumped) lines.push(`- ${b}`);
  const betaBumps = findings.filter(
    (f) =>
      f.betaPin &&
      f.pinTarget &&
      // Nur echte Updates listen — ein reiner Range→exakt-Pin (Untergrenze)
      // steht schon in der Liste oben.
      f.pinTarget !== (prereleaseFloor(f.current) ?? f.current)
  );
  if (betaBumps.length > 0) {
    lines.push(
      '',
      '### Beta/RC channel updates',
      'Only packages already on a pre-release channel (no `stable → beta`):'
    );
    for (const f of betaBumps) {
      const kind = f.pinTargetKind === 'stable' ? 'beta → stable' : 'beta → beta';
      const ty = newerTooYoungNote(f);
      lines.push(`- \`${f.pkg}\`: ${f.current} → ${f.pinTarget} (${kind}, ${f.eligibilityLabel ?? '?'}${ty ? `; ${ty}` : ''})`);
    }
  }
  const peerSkipped = findings.filter(
    (f) => f.peerConflict && !f.pinTarget && !f.betaPin && (f.section === 'dependencies' || f.section === 'devDependencies')
  );
  if (peerSkipped.length > 0) {
    lines.push('', '### Not pinned — peer conflict (fail-closed):');
    for (const f of peerSkipped) lines.push(`- \`${f.pkg}@${f.current}\` in \`${f.manifestPath}\` — ${peerConflictLabel(f.peerConflict!)}`);
  }
  const unreported = findings.filter((f) => f.section === 'optionalDependencies' || f.section === 'peerDependencies');
  if (unreported.length > 0) {
    lines.push('', '### Report-only (optional/peer dependencies — not pinned by policy):');
    for (const f of unreported) lines.push(`- \`${f.pkg}@${f.current}\` in \`${f.manifestPath}\` (${f.section})`);
  }
  if (notes.length > 0) {
    lines.push('', '### Notes');
    for (const n of notes) lines.push(`> ℹ️ ${n}`);
  }
  lines.push('', '### Checks before merge', 'No `[skip ci]` marker: these commits must trigger the normal');
  lines.push('deploy/build pipeline.');
  if (lockfiles.length > 0) {
    lines.push(
      '',
      `Lockfile(s) regenerated in-place together with the manifest changes: ${lockfiles.map((l) => `\`${l}\``).join(', ')}.`,
      'Manifest and lockfile are always changed in the same commit set — no pin lands',
      'without its regenerated lockfile.'
    );
  } else {
    lines.push('', 'No manifest change was applied, so no lockfile regeneration was needed.');
  }
  if (skipped.length > 0) {
    lines.push(
      '',
      `> ⚠️ ${skipped.length} pin candidate(s) NOT applied — the manifest was left untouched`,
      '> for these (lockfile regeneration failed, no covering lockfile, an override\n> that keeps another version installed, or peer',
      '> conflict without a matching version). Do **not** merge expecting them to be',
      '> pinned; fix the cause and let the next run produce a clean PR.'
    );
    lines.push('', '<details><summary>Skipped candidates</summary>', '');
    for (const s of skipped) lines.push(`- ${s}`);
    lines.push('', '</details>');
  }
  lines.push('', 'CI must be green. No auto-merge — human approval required.');
  return lines.join('\n');
}
