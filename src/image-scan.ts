// Image-Scan (v1.4.0): Dockerfile-/Compose-Datei-Scan nach Tarball-Entpacken.
// - Parse aller `FROM <image>` + `COPY/ADD --from=<image>` (BuildKit-Flags,
//   Stage-Namen, numerische Stage-Indizes ausgeschlossen) + compose-`image:`
//   -Felder, robust gegen Kommentare; `$VAR`-Refs → Skip mit Note.
// - Je dedupliziertem Image-Ref: trivy image scan ohne Docker-Daemon
//   (Registry-API direkt, gemeinsamer DB-Cache), HIGH/CRITICAL-Zählung;
//   private/404-Images graceful skip mit Note.
// - Freshness-Check via Registry-Tag-Liste (Docker Hub / GHCR / MCR, anonymous
//   token flow; MCR anonym ohne Auth-Header); latest / invalid Tags → Skip mit
//   Note. Digest-Pins (v1.8.2) laufen in einen eigenen Pfad: Tag-Freshness +
//   Tag-Mutation + CVE-Scan (Digest unveränderlich, aber nicht unbedenklich),
//   nur ohne Auto-PR.
// - Fix-PR-Policy (v1.5.0, AGENTS.md "Keine floating versions"):
//   a) EXAKT gepinnte Tags (x.y.z) mit neuerer Version im selben Major → PR-Bump
//      auf den neueren exakten Tag.
//   b) FLOATING Major-Tags (z. B. node:24-alpine, 24, 17.5) → NOCH ein PR:
//      floating → neuester EXAKTER Tag im selben Major (+ Variant-Fallback:
//      alpine → alpine3.24). Floating aktualisiert sich zwar beim Rebuild, aber
//      exakte Pins sind Pflicht (Volo Reproducibility + Digest-Audit-Sicherheit).
//   c) `latest` / tagless → report-only Note (kein PR — Major-Sprung-Risiko).

import { execFile } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { promisify } from 'node:util';

import semver from 'semver';

import { OWNER, TRIVY_BIN, TRIVY_CACHE_DIR, log } from './config.js';
import type { RepoInfo } from './inventory.js';
import { imageDigest, imagePublishedAt } from './publish-dates.js';
import { upstreamReleaseCheck } from './release-check.js';
import { ageInDays, matureOnDate, soakingMinAgeDays, updateEligibility, type Eligibility } from './soaking.js';
import { readFile, type ApplyResult, type FileDeps } from './update-branch.js';

const execFileP = promisify(execFile);

export type Registry = 'docker-hub' | 'ghcr' | 'mcr' | 'quay' | 'other';

export interface ImageFinding {
  /** Image-Ref wie im File geschrieben (z. B. "aquasec/trivy:0.76.1"). */
  image: string;
  /** Image-Name ohne Tag (ohne Registry-Prefix). */
  base: string;
  /** Tag-Teil des Refs ("latest" wenn Tag-less). */
  current: string;
  registry: Registry;
  /** Exakt gepinnt (x.y.z, Variant-Suffix erlaubt) → PR-Kandidat. */
  pinned: boolean;
  /** Number-Float (24-alpine, 17.5) → aktualisiert sich beim Rebuild. */
  floating: boolean;
  digestPinned: boolean;
  /** Repo-relative Files (Dockerfile/compose), in denen der Ref gefunden wurde. */
  sourceFiles: string[];
  vulns: { high: number; critical: number };
  /** Neuester gepinnter Tag im selben Major (incl. Variant-Fallback), sonst null. */
  newestSameMajor: string | null;
  /** Neuester EXAKTER (3-Komp) Tag im selben Major — floating→pin-Bump-Ziel. */
  exactPin: string | null;
  /** pinned && strictly-newer same-major bei der Registry verfügbar. */
  updateAvailable: boolean;
  /**
   * Variant-Drift (v1.6.0): semver-identischer, aber variant-differenter neuerer
   * Registry-Tag (z. B. aktuell `0.8.7-pg17`, neu `0.8.7-pg17-trixie` = anderer
   * OS-Basis-Token). REIN REPORT-ONLY: kein Bump-Plan, kein PR — Variant-/OS-
   * Wechsel ist ein Risiko, keine Update-Empfehlung. null = kein Drift.
   */
  variantDrift?: string | null;
  /**
   * v1.9.2: neuere Alpine-Minor desselben Tags (z. B. `26.15.0-alpine3.24` →
   * `26.15.0-alpine3.25`), null = gepinnte Alpine-Variante ist die neueste,
   * undefined = Tag hat keine Alpine-Variante. Report-only (kein Auto-PR).
   */
  alpineUpdate?: string | null;
  /** v1.9.2: Soaking-Status der Alpine-Variante (wie beim Versions-Update). */
  alpineEligibility?: Eligibility;
  alpineAgeDays?: number | null;
  /** Skip-/Hinweis-Grund (private, latest, Variable, 404 …). */
  note?: string;
  /** v1.6.0: Publish-Datum des Kandidaten (Soaking), null = unbekannt. */
  newestPublishedAt?: string | null;
  /** v1.6.0: Soaking-Entscheidung für den Kandidaten. */
  eligibility?: Eligibility;
  /** v1.6.0: Klartext-Status (z. B. "zu jung (2d)"). */
  eligibilityLabel?: string;
  /** v1.6.0: Alter des Kandidaten in Tagen. */
  ageDays?: number | null;
  /**
   * v1.9.6 Soaking-Fallback: der NEUESTE Tag war zu jung, `newestSameMajor` /
   * `exactPin` ist der neueste REIFE Tag dazwischen. Hier der übersprungene.
   */
  newerTooYoung?: { tag: string; ageDays: number | null; matureOn: string | null };
  /** v1.6.2: Manifest-Digest des aktuellen Tags (null = Lookup fehlgeschlagen). */
  digest?: string | null;
  /** v1.6.2: Digest-Stand aus dem letzten Lauf (null = erstes Mal gesehen). */
  previousDigest?: string | null;
  /**
   * v1.6.2: Tag ist BEWEGLICH — der Digest hat sich seit dem letzten Lauf
   * geändert. Nur dann zieht ein Rebuild einen neuen Stand; bei stabilem Tag
   * hilft nur ein neuer Tag (Empfehlung im Report/Telegram).
   */
  digestChanged?: boolean;
  /**
   * v1.6.3: neuestes stabiles GitHub-Release des Upstream-Repos
   * (z. B. "v0.0.84"), null = unbekannt/kein Upstream-Repo. Registry-Tags
   * sind NICHT die Release-Wahrheit (release-check.ts).
   */
  upstreamLatest?: string | null;
  /** v1.6.3: Klartext-Hinweis zum Release-Check (z. B. "… kein Image auf MCR (404)"). */
  upstreamNote?: string | null;
  /**
   * v1.8.2: Der Upstream-Release-Check hat einen ECHTEN neueren Release
   * gefunden (`newerThanTag === true`). Nur dann wird `upstreamLatest` gesetzt —
   * sonst entstand der False Positive "Release v0.76.2 existiert, kein Image
   * publiziert" für ein Image, dessen Tag GENAU dem Release entspricht.
   */
  upstreamNewerThanTag?: boolean;
  /**
   * v1.8.2: Registry-Probe war belastbar 404 → das Release hat wirklich kein
   * Image. NUR damit darf der Report "kein Image publiziert" behaupten.
   */
  upstreamReleaseWithoutImage?: boolean;
  /** v1.8.2: Digest, der in der Datei steht (`image:tag@sha256:…`). */
  pinnedDigest?: string | null;
  /**
   * v1.8.2: Derselbe Tag zeigt auf einen ANDEREN Digest als den gepinnten
   * (Tag-Mutation). Bei Digest-Pins das eigentliche Signal — der Digest ist
   * dann nicht mehr reproduzierbar, was er zu sein vorgibt.
   */
  tagMutated?: boolean;
  /** v1.8.2: Klartext zum Digest-Lookup bei Digest-Pins (nur intern/Report). */
  digestNote?: string | null;
}

/** Bump-Plan (je File): literal `${base}:${oldTag}` → `${base}:${newTag}`. */
export interface ImageBumpPlan {
  file: string;
  bumps: Array<{ from: string; to: string }>;
}

export interface ImageScanResult {
  findings: ImageFinding[];
  bumpPlan: ImageBumpPlan[]; // pinned+newer AND floating (→ exact pin)
}

const DOCKERFILE_RE = /^dockerfile(\.[^.]+)?$/i;
const COMPOSE_RE = /^(docker-)?compose\.ya?ml$/i;

function findManifestFiles(root: string): string[] {
  const out: string[] = [];
  const walk = (dir: string): void => {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, e.name);
      if (e.isDirectory()) {
        if (e.name === 'node_modules' || e.name === '.git' || e.name === '.next') continue;
        walk(full);
      } else if (e.isFile()) {
        if (DOCKERFILE_RE.test(e.name) || COMPOSE_RE.test(e.name)) out.push(full);
      }
    }
  };
  walk(root);
  return out;
}

interface TokResult {
  type: 'FROM' | 'COPY' | 'ADD';
  /** Image-/Stage-Ref (ggf. undefined bei nicht auflösbarem Token). */
  ref?: string;
  /** Copy/from-Flag gefunden (COPY/ADD) — auch SET wenn ref undef */
  isFromRef: boolean;
  reason?: string;
}

/** Whitespace-Tokens je Dockerfile-Zeile; null bei Kommentar/leer/anderer Instruction. */
function parseInstr(line: string): TokResult | null {
  const l = line.trim();
  if (!l || l.startsWith('#')) return null;
  const raw = l.split(/\s+/);
  const instr = raw[0]!.toUpperCase();
  if (instr !== 'FROM' && instr !== 'COPY' && instr !== 'ADD') return null;

  if (instr === 'FROM') {
    // erstes Nicht-Flag-Token nach FROM = Ref (BuildKit-Flags wie --platform=…)
    for (let j = 1; j < raw.length; j++) {
      const tok = raw[j]!;
      if (tok.startsWith('--')) continue;
      if (/^AS$/i.test(tok)) break; // "FROM AS x" malform
      if (tok.includes('$')) return { type: 'FROM', isFromRef: false, reason: `FROM-Ref ${tok} enthält Variable` };
      return { type: 'FROM', ref: tok, isFromRef: true };
    }
    return { type: 'FROM', isFromRef: false, reason: 'FROM ohne auflösbaren Ref' };
  }
  // COPY/ADD: Flags überspringen; --from=X extrahieren, erstes Nicht-Flag beendet Flags.
  for (let j = 1; j < raw.length; j++) {
    const tok = raw[j]!;
    if (tok.startsWith('--')) {
      const m = /^--from=(.+)$/.exec(tok);
      if (m) {
        const v = unquote(m[1]!);
        if (v.includes('$')) return { type: instr, isFromRef: true, reason: `--from ${v} enthält Variable` };
        return { type: instr, ref: v, isFromRef: true };
      }
      continue;
    }
    break; // Quellobjekt erreicht — kein --from in der Zeile
  }
  return null;
}

function unquote(s: string): string {
  const m = /^"(.*)"$/.exec(s) ?? /^'(.*)'$/.exec(s);
  return m ? m[1]! : s;
}

/** Dockerfile-Zeilen → Images (2 Pässe: Stage-Namen zuerst, dann FROM/COPY --from). */
function parseDockerfile(lines: string[]): { images: string[]; unresolved: string[] } {
  const stages = new Set<string>();
  const stageIndices = new Set<string>();
  let next = 0;
  const unresolved: string[] = [];
  for (const line of lines) {
    const t = parseInstr(line);
    if (t?.reason && t.type === 'FROM') unresolved.push(`FROM: ${t.reason}`);
    if (t?.type !== 'FROM') continue;
    // Malformed-Fälle ohne Ref zählen trotzdem als Stage-Index
    const m = /^\s*FROM\s+(?:--\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?\s*$/i;
    const mm = m.exec(line.trim());
    if (mm?.[2]) stages.add(mm[2]!);
    stageIndices.add(String(next++));
  }
  const images: string[] = [];
  for (const line of lines) {
    const t = parseInstr(line);
    if (!t) continue;
    if (t.reason) {
      unresolved.push(t.reason);
      continue;
    }
    if (t.type === 'FROM' && t.ref) {
      const ref = t.ref;
      if (ref.toLowerCase() === 'scratch') continue; // kein Image
      if (stages.has(ref) || stageIndices.has(ref)) continue; // Stage-Re-Base, kein Image
      images.push(ref);
    } else if ((t.type === 'COPY' || t.type === 'ADD') && t.ref) {
      const from = t.ref;
      if (stages.has(from) || stageIndices.has(from)) continue; // Stage-Referenz
      images.push(from);
    }
  }
  return { images, unresolved };
}

/** Compose-`image:`-Felder (Zeilen-Regex, robust vs. inline-Kommentare/Quotes). */
function parseCompose(lines: string[]): string[] {
  const out: string[] = [];
  for (const raw of lines) {
    const m = /^\s*image:\s*(["']?)(\S+?)\1\s*(#.*)?$/.exec(raw);
    if (m?.[2]) out.push(unquote(m[2]!));
  }
  return out;
}

/** Ref-Zerlegung (exportiert für Debug-/Live-Proben; keine Signaturänderung). */
export function splitRef(ref: string): { base: string; tag: string | null; digest: string | null; registry: Registry } {
  let rest = ref;
  let digest: string | null = null;
  const at = rest.indexOf('@');
  if (at !== -1) {
    digest = rest.slice(at + 1);
    rest = rest.slice(0, at);
  }
  let registry: Registry = 'docker-hub';
  let base = rest;
  const slash = rest.indexOf('/');
  const firstSeg = slash === -1 ? '' : rest.slice(0, slash);
  if (slash !== -1 && (firstSeg.includes('.') || firstSeg.includes(':') || firstSeg === 'localhost')) {
    // MCR (v1.6.2): Host case-insensitive, optionaler Port (`:443`) wird mit-
    // getroffen — `base` behält nur den Repository-Pfad (`playwright/mcp`).
    const host = firstSeg.replace(/:\d+$/, '').toLowerCase();
    if (host === 'ghcr.io') registry = 'ghcr';
    else if (/^(docker\.io|index\.docker\.io|registry-1\.docker\.io)$/.test(host)) registry = 'docker-hub';
    else if (host === 'mcr.microsoft.com') registry = 'mcr';
    // Quay (v1.7.2): Release-Check kann dort ebenfalls Manifeste prüfen.
    else if (host === 'quay.io') registry = 'quay';
    else registry = 'other';
    base = rest.slice(slash + 1);
  }
  let tag: string | null = null;
  const cIdx = base.lastIndexOf(':');
  const sIdx = base.lastIndexOf('/');
  if (cIdx > sIdx) {
    tag = base.slice(cIdx + 1);
    base = base.slice(0, cIdx);
  }
  return { base, tag, digest, registry };
}

interface TagSemantics {
  major: number | null;
  comps: number;
  variant: string; // Suffix nach der Nummer (ohne '+'/'-'), '' = keiner
  pinned: boolean; // x.y.z (+variants)
  floating: boolean; // 24 / 24.7 / 24-alpine / 17.5
  prerelease: boolean; // -alpha/-beta/-rc/-dev/…
  valid: boolean; // nutzbar für Freshness
}

/**
 * Tag-Semantik (exportiert für `image-freshness-test`, siehe src/index.ts).
 */
export function tagSemantics(tag: string): TagSemantics {
  const m = /^v?(\d+(?:\.\d+)*)([-+].*)?$/.exec(tag);
  const base: TagSemantics = {
    major: null,
    comps: 0,
    variant: '',
    pinned: false,
    floating: false,
    prerelease: false,
    valid: false,
  };
  if (!m) return { ...base, valid: false };
  const comps = (m[1] as string).split('.').map(Number);
  const suffix = (m[2] as string) ?? '';
  const variant = suffix ? suffix.slice(1) : '';
  const prerelease = /^-(alpha|beta|rc|dev|edge|snapshot|pre)/i.test(suffix) || suffix.startsWith('+rc');
  let pinned = comps.length >= 3 && !prerelease;
  let floating = comps.length < 3 && !prerelease;
  return {
    major: comps[0]!,
    comps: comps.length,
    variant,
    pinned,
    floating,
    prerelease,
    valid: true,
  };
}

/**
 * Bekannte OS-/Distro-Release-Token in Docker-Tags (v1.6.0). Extrafügen der
 * Kandidaten-Varianten um höchstens EINEN Token aus dieser Liste gelten als
 * "gleiche Variante, andere OS-Basis" (z. B. `alpine` → `alpine3.24`,
 * `slim` → `slim-trixie`) — NICHT als Versions-Update. Alles andere, was die
 * Tokens nicht als Präfix enthält, ist eine fremde Variante.
 * Erweitern nur mit belegten Tag-Repos (Bookworm/Bullseye/Buster/Noble/Jammy
 * sind die gängigen Debian/Ubuntu-Slugs bei library-Images).
 */
const OS_RELEASE_TOKENS: ReadonlySet<string> = new Set([
  'trixie',
  'bookworm',
  'bullseye',
  'buster',
  'stretch',
  'noble',
  'jammy',
  'focal',
  'slim',
  'nanoserver',
  'scratch',
]);
/** Token-zerlegte Variante (`slim-trixie` → ['slim','trixie'], '' → []). */
function variantTokens(variant: string): string[] {
  return variant ? variant.split('-').filter((t) => t.length > 0) : [];
}

/** OS-Release-Token-Form: bekannter Slug oder `alpine3.24` / `alpine3`. */
function isOsReleaseToken(tok: string): boolean {
  const l = tok.toLowerCase();
  if (OS_RELEASE_TOKENS.has(l)) return true;
  return /^alpine\d(\.\d+)?$/.test(l);
}

/**
 * Variant-Kompatibilität (v1.6.0, token-basiert): true, wenn die Tokens des
 * current-Tags Präfix der Kandidaten-Tokens sind und der Kandidat HÖCHSTENS
 * einen zusätzlichen Token hat, der ein bekanntes OS-Release ist.
 * Damit: `alpine` → `alpine3.24` ✓, `slim` → `slim-trixie` ✓,
 * `pg17` → `pg17-trixie` ✓ (OS-Basis-Wechsel, KEIN Versions-Bump → siehe
 * strictlyNewer), `pg17` → `pg17-trixie-foo` ✗, `pg17` → `bookworm` ✗.
 * Bewusste Restriktion: lieber kein "update verfügbar" als ein falscher Bump
 * (Variant-Wechsel = OS-Basis-/Risiko-Wechsel).
 */
function variantCompatible(curVariant: string, candVariant: string): boolean {
  const cur = variantTokens(curVariant);
  const cand = variantTokens(candVariant);
  if (cur.length > cand.length) return false;
  for (let i = 0; i < cur.length; i++) {
    if (cur[i]!.toLowerCase() !== cand[i]!.toLowerCase()) return false;
  }
  const extra = cand.slice(cur.length);
  if (extra.length === 0) return true; // exakt gleiche Tokens
  return extra.length === 1 && isOsReleaseToken(extra[0]!);
}

/** Variante ohne OS-Release-Token (`pg17-trixie` → `pg17`, `alpine3.24` → ``). */
function variantWithoutOsTokens(variant: string): string {
  return variantTokens(variant).filter((t) => !isOsReleaseToken(t)).join('-');
}

/**
 * Variante OHNE die OS-Basis (`slim-trixie` → `slim`, `pg17` → `pg17`,
 * `alpine3.24` → ``). Für OS-Basis-Vergleiche: gleiche Nicht-OS-Tokens ==
 * gleiche Linux-Distri-Familie, nur anderer Release-Slug.
 */
function variantDistro(variant: string): string {
  return variantTokens(variant)
    .filter((t) => !isOsReleaseToken(t))
    .join('-');
}

async function registryToken(base: string, registry: Registry): Promise<string | null> {
  if (registry === 'docker-hub') {
    const repo = base.includes('/') ? base : `library/${base}`;
    const res = await fetch(`https://auth.docker.io/token?service=registry.docker.io&scope=repository:${repo}:pull`);
    if (!res.ok) return null;
    const j = (await res.json()) as { token?: string };
    return j.token ?? '';
  }
  if (registry === 'ghcr') {
    const res = await fetch(`https://ghcr.io/token?scope=repository:${base}:pull`);
    if (!res.ok) return null;
    const j = (await res.json()) as { token?: string };
    return j.token ?? '';
  }
  // MCR (v1.6.2): öffentliche Images anonym lesbar — `GET /v2/<repo>/tags/list`
  // antwortet live mit 200 ohne Auth (kein `WWW-Authenticate`-Challenge).
  // Leerer String = gültig, aber ohne Authorization-Header (siehe Fetch unten);
  // null bleibt echte Fehler-Signatur.
  if (registry === 'mcr') return '';
  return null;
}

/**
 * Tags/list via Registry v2-API. 401/403 → null ('privat'), 404 → null.
 * Exportiert nur für `image-freshness-test`/Debug-Proben (keine Signaturänderung).
 */
export async function fetchRegistryTags(base: string, registry: Registry): Promise<{ tags: string[] | null; note?: string }> {
  if (registry === 'other') return { tags: null, note: 'Freshness nur Docker Hub/GHCR/MCR — übersprungen' };
  try {
    const token = await registryToken(base, registry);
    if (token === null) return { tags: null, note: 'Token-Fetch fehlgeschlagen' };
    const repo = registry === 'docker-hub' && !base.includes('/') ? `library/${base}` : base;
    // MCR ignoriert `n` (live geprüft 2026-11-07: `?n=1000`, `?n=5` und ohne
    // `n` liefern identisch alle Tags, kein Link-Header) — Query trotzdem
    // gesetzt, Paging-Loop bleibt für andere Endpoints harmlos.
    const url =
      registry === 'docker-hub'
        ? `https://registry-1.docker.io/v2/${repo}/tags/list?n=1000`
        : registry === 'mcr'
          ? `https://mcr.microsoft.com/v2/${base}/tags/list?n=1000`
          : `https://ghcr.io/v2/${base}/tags/list?n=1000`;
    const out: string[] = [];
    let u: string | null = url;
    let depth = 0;
    // Hub cappt n bei 100 + lexicographic Sortierung → zuverlässiger bis-Ende-Paging
    // (typisch ≤ ~20 Seiten): projekt-heat ok, nur je einmal je Image/Tag.
    while (u && depth < 25) {
      const res = await fetch(u, token ? { headers: { Authorization: `Bearer ${token}` } } : {});
      if (res.status === 401 || res.status === 403) return { tags: null, note: 'nicht öffentlich (401/403) — übersprungen' };
      if (res.status === 404) return { tags: null, note: 'unbekannt (404) — übersprungen' };
      if (!res.ok) return { tags: null, note: `tags/list ${res.status}` };
      const j = (await res.json()) as { tags?: string[] | null };
      if (Array.isArray(j.tags)) out.push(...j.tags.filter((t) => typeof t === 'string' && t.length > 0));
      const link = res.headers.get('link');
      const nextPath = link?.includes('rel="next"') ? /<([^>]+)>/.exec(link)?.[1] ?? null : null;
      // Registry liefert relative next-URLs (`/v2/...`) — absolu Badge bauen.
      u = nextPath ? (nextPath.startsWith('http') ? nextPath : new URL(nextPath, new URL(u)).toString()) : null;
      depth++;
    }
    return { tags: [...new Set(out)] };
  } catch (err) {
    return { tags: null, note: `Registry-Fehler: ${err instanceof Error ? err.message.slice(0, 120) : '?'}` };
  }
}

function stripVariant(tag: string): string {
  return tag.replace(/([-+].*)$/, '');
}

/** Registry-sortierbarer Semver-Wert eines Tags (Variant gestrippt). */
function coerceTag(tag: string): semver.SemVer {
  return semver.coerce(stripVariant(tag)) ?? new semver.SemVer('0.0.0');
}

/**
 * CVE-Ausnahme für Image-Bumps (v1.6.0, bewusst STRENG).
 *
 * Ein Base-Image-Bump (node:26.13 → 26.14) beweist KEINEN CVE-Fix — er kann
 * einen mitbringen, muss aber nicht (Review §6.3, Owner-Entscheidung "streng").
 * Einzige Ausnahme: Security-Werkzeuge, deren Releases per Definition
 * Vulnerability-/Signatur-Daten ausliefern — dort ist JEDES Update ein
 * Security-Release, die 3-Tage-Regen kontraproduktiv.
 *
 * Der belegbare Einzelfall-Fix (advisory.firstPatched == Zielversion) wird im
 * Paket-Scan ausgewertet, nicht hier.
 */
export function isSecurityToolBump(base: string): boolean {
  return /^aquasec\/trivy$/i.test(base) || /^anchore\/(grype|syft)$/i.test(base);
}

/**
 * Neuester gepinnter Tag im selben Major; Variant-Suffix wird token-basiert
 * gematcht (v1.6.0, siehe variantCompatible: `alpine` → `alpine3.24` ja,
 * `pg17` → `pg17-trixie` nur als OS-Basis-Drift, nie als Versions-Bump).
 * Pre-Releases aus, verglichen wird semver (strippte Variante).
 *
 * Invarianten (alle als Filter, damit `scored.at(-1)` nie blind gewinnt):
 * - Kandidat ist NIE semver-kleiner als currentTag (sonst kein Downgrade-Bump).
 * - pinned-current: nur 3-Komp-Kandidaten ("pinned never DOWN into floating").
 * - Variante: exakt gleiche Tokens zuerst; erst wenn kein semver-neuerer
 *   gleicher-Varianten-Tag existiert, dürfen OS-Basis-Varianten (genau ein
 *   zusätzlicher OS-Release-Token) als "newest"-Info dienen.
 */
export function newestSameMajorTag(currentTag: string, tags: string[]): string | null {
  const cur = tagSemantics(currentTag);
  if (!cur.valid || cur.major === null) return null;
  const curVer = coerceTag(currentTag);
  const cand = tags
    .map((t) => ({ tag: t, sem: tagSemantics(t), ver: coerceTag(t) }))
    .filter(
      (c) =>
        c.sem.valid && c.sem.major === cur.major && !c.sem.prerelease && !semver.lt(c.ver, curVer) &&
        (cur.pinned ? c.sem.pinned : true)
    );
  if (cand.length === 0) return null;

  const newestOf = (pool: typeof cand): string | null =>
    [...pool].sort((a, b) => semver.compare(a.ver, b.ver)).at(-1)?.tag ?? null;

  // 1) exakt gleiche Variant-Tokens (± Groß-/Kleinschreibung)
  const sameVariant = newestOf(cand.filter((c) => c.sem.variant === cur.variant));
  if (sameVariant !== null && (!cur.variant || strictlyNewer(currentTag, sameVariant))) return sameVariant;
  // 2) sonst OS-Basis-Kandidaten (gleiche Nicht-OS-Tokens, genau 1 Zusatz-Token):
  //    nur INFO ("andere Basis verfügbar") — strictlyNewer ist dort i. d. R. false.
  if (cur.variant) {
    const osDrift = cand.filter(
      (c) =>
        c.sem.variant !== cur.variant &&
        variantCompatible(cur.variant, c.sem.variant) &&
        variantWithoutOsTokens(c.sem.variant) === variantWithoutOsTokens(cur.variant)
    );
    const drift = newestOf(osDrift);
    if (drift !== null) return drift;
  }
  return sameVariant;
}

/**
 * Variant-Drift (v1.6.0): neuester Registry-Tag im selben Major, der semver-
 * GLEICH dem current-Tag ist, aber eine andere Variante (andere OS-Basis,
 * z. B. `pg17` → `pg17-trixie`, `slim` → `slim-trixie`) hat. Report-only —
 * kein Bump, kein PR. null, wenn kein solcher Tag existiert.
 */
export function alpineOf(tag: string): [number, number] | null {
  const m = /alpine(\d+)\.(\d+)/i.exec(tag);
  return m ? [Number(m[1]), Number(m[2])] : null;
}

function alpineCmp(a: [number, number], b: [number, number]): number {
  return a[0] - b[0] || a[1] - b[1];
}

/**
 * v1.9.2: neuere Alpine-Minor desselben Tags. Gleiche Nicht-Alpine-Variante
 * (`-alpine3.24` → `-alpine3.25`), Version >= current. Bevorzugt die höchste
 * Alpine, bei Gleichstand die höchste Version. null = keine neuere Alpine.
 */
export function newestAlpineVariant(currentTag: string, tags: string[]): string | null {
  const curAlpine = alpineOf(currentTag);
  const cur = tagSemantics(currentTag);
  if (!curAlpine || !cur.valid || cur.prerelease || cur.major === null) return null;
  const strip = (v: string): string => v.replace(/alpine\d+\.\d+/i, 'alpine');
  const curVer = coerceTag(currentTag);
  const cand = tags
    .map((t) => ({ tag: t, sem: tagSemantics(t), ver: coerceTag(t), al: alpineOf(t) }))
    .filter(
      (c) =>
        c.al !== null && alpineCmp(c.al, curAlpine) > 0 && c.sem.valid && !c.sem.prerelease &&
        c.sem.major === cur.major && c.sem.comps === cur.comps && !semver.lt(c.ver, curVer) &&
        strip(c.sem.variant) === strip(cur.variant)
    )
    .sort((a, b) => alpineCmp(a.al!, b.al!) || semver.compare(a.ver, b.ver));
  return cand.at(-1)?.tag ?? null;
}

export function variantDriftTag(currentTag: string, tags: string[]): string | null {
  const cur = tagSemantics(currentTag);
  if (!cur.valid || cur.prerelease || cur.major === null) return null;
  const curVer = coerceTag(currentTag);
  const drift = tags
    .map((t) => ({ tag: t, sem: tagSemantics(t), ver: coerceTag(t) }))
    .filter(
      (c) =>
        c.sem.valid && !c.sem.prerelease && c.sem.major === cur.major &&
        c.tag !== currentTag && c.sem.variant !== cur.variant &&
        // Der variantenlose Tag (z. B. `26.13.0`) ist KEIN Drift — das ist
        // derselbe Stand ohne OS-Suffix, kein alternatives Base-Image.
        c.sem.variant !== '' &&
        // v1.9.3: Alpine → Debian/andere Distro ist kein Update-Hinweis (Rauschen:
        // `alpine3.25` → `bookworm`); Drift gilt nur ohne Alpine im aktuellen Tag.
        !(alpineOf(currentTag) !== null && alpineOf(c.tag) === null) &&
        c.sem.comps === cur.comps && semver.eq(c.ver, curVer) &&
        // v1.9.2: eine ÄLTERE Alpine-Minor ist kein Drift (Pin alpine3.25 vs.
        // Tag alpine3.24 war irreführend) — nur gleich/neuer bzw. andere Distro.
        !((): boolean => { const a = alpineOf(c.tag); const b = alpineOf(currentTag); return a !== null && b !== null && alpineCmp(a, b) < 0; })()
    )
    .sort((a, b) => {
      // Stabil & relevant: gleiche Linux-Distri-Familie zuerst
      // (pg17 → pg17-trixie, slim → slim-trixie), dann alphabetisch.
      const da = Number(variantDistro(a.sem.variant) === variantDistro(cur.variant));
      const db = Number(variantDistro(b.sem.variant) === variantDistro(cur.variant));
      return db - da || a.tag.localeCompare(b.tag);
    });
  return drift[0]?.tag ?? null;
}

/**
 * Streng neuer (v1.6.0, Invariante dokumentiert): verglichen wird NUR der
 * Zahlen-Teil (Variant gestrippt). Ergebnis ist damit zwangsläufig `false`
 * bei semver-Gleichheit, auch wenn sich die Varianten unterscheiden — ein
 * Variant-/OS-Wechsel (`pg17` → `pg17-trixie`, `slim` → `slim-trixie`) ist
 * KEIN Update-Kandidat (eigene Kategorie `variantDrift`, report-only).
 */
export function strictlyNewer(currentTag: string, candidateTag: string): boolean {
  const a = semver.coerce(stripVariant(currentTag));
  const b = semver.coerce(stripVariant(candidateTag));
  if (!a || !b) return false;
  return semver.gt(b, a);
}

/**
 * Soaking-Fallback für Image-Tags (v1.9.6): der neueste Tag ist zu jung → den
 * neuesten REIFEN Tag derselben Variante/Major zurückgeben (pick = dieselbe
 * Auswahlregel wie für das Hauptziel, z. B. newestSameMajorTag), `accept` filtert
 * (z. B. strictlyNewer als current). Unbekanntes Alter ≠ reif. Fail-soft → null.
 */
export async function soakingFallbackTag(opts: {
  current: string;
  tags: string[];
  tooYoung: string;
  tooYoungPublishedAt?: string | null;
  pick: (current: string, tags: string[]) => string | null;
  accept?: (candidate: string) => boolean;
  publishedAt: (tag: string) => Promise<string | null>;
  minAgeDays?: number;
  now?: Date;
}): Promise<{ tag: string; publishedAt: string | null; newerTooYoung: NonNullable<ImageFinding['newerTooYoung']> } | null> {
  try {
    const minAge = opts.minAgeDays ?? soakingMinAgeDays();
    if (minAge === 0) return null;
    const curVariant = tagSemantics(opts.current).variant;
    let pool = opts.tags.filter((t) => t !== opts.tooYoung);
    for (let i = 0; i < 10; i++) {
      const cand = opts.pick(opts.current, pool);
      if (!cand || cand === opts.tooYoung) return null;
      if (opts.accept && !opts.accept(cand)) return null;
      pool = pool.filter((t) => t !== cand);
      // Variante muss exakt passen (kein OS-Basis-Wechsel durch den Fallback).
      if (tagSemantics(cand).variant !== curVariant) continue;
      if (!strictlyNewerOrEqualVersion(cand, opts.tooYoung)) continue;
      const pub = await opts.publishedAt(cand);
      const age = ageInDays(pub, opts.now);
      if (age === null || age < minAge) continue;
      return {
        tag: cand,
        publishedAt: pub,
        newerTooYoung: {
          tag: opts.tooYoung,
          ageDays: ageInDays(opts.tooYoungPublishedAt ?? null, opts.now),
          matureOn: matureOnDate(opts.tooYoungPublishedAt ?? null, minAge),
        },
      };
    }
    return null;
  } catch (err) {
    log(`Soaking-Fallback ${opts.current}: ${err instanceof Error ? err.message : '?'} — altes Verhalten.`);
    return null;
  }
}

/** candidate liegt nicht über dem zu jungen Tag (Fallback ist immer <= Ziel). */
function strictlyNewerOrEqualVersion(candidate: string, tooYoung: string): boolean {
  const a = semver.coerce(stripVariant(candidate));
  const b = semver.coerce(stripVariant(tooYoung));
  if (!a || !b) return false;
  return semver.lte(a, b);
}

/**
 * Floating→Pin-Bump-Ziel: neuester EXAKTER (3-Komp, non-prerelease) Tag im
 * selben Major. Variant des current-Tags wird token-basiert gematcht
 * (`alpine` → alpine3.x, `slim` → `slim-trixie`), sonst Fallback auf alle
 * 3-Komp-Tags — oder variant-frei, wenn current variant-los war. null, wenn
 * kein Pinned-Kandidat.
 */
export function newestExactTag(currentTag: string, tags: string[]): string | null {
  const cur = tagSemantics(currentTag);
  if (!cur.valid || cur.major === null || cur.prerelease) return null;
  const cand = tags
    .map((t) => ({ tag: t, sem: tagSemantics(t), ver: coerceTag(t) }))
    .filter((c) => c.sem.valid && c.sem.pinned && !c.sem.prerelease && c.sem.major === cur.major);
  if (cand.length === 0) return null;
  const sameVariant = cur.variant
    ? cand.filter((c) => variantCompatible(cur.variant, c.sem.variant))
    : cand.filter((c) => c.sem.variant === '');
  const pool = sameVariant.length > 0 ? sameVariant : cand;
  const scored = [...pool].sort((a, b) => semver.compare(a.ver, b.ver));
  return scored.at(-1)?.tag ?? null;
}

interface ImgTrivyResult {
  Results?: Array<{
    Vulnerabilities?: Array<{ VulnerabilityID: string; PkgName?: string; Severity?: string } | null> | null;
  }>;
}

async function trivyImageScan(
  image: string,
  outPath: string
): Promise<{ high: number; critical: number; error?: string }> {
  try {
    await execFileP(
      TRIVY_BIN,
      ['image', '--scanners', 'vuln', '--severity', 'HIGH,CRITICAL', '--format', 'json',
        '--cache-dir', TRIVY_CACHE_DIR, '--quiet', '--output', outPath, image],
      { timeout: 12 * 60_000, maxBuffer: 256 * 1024 * 1024 }
    );
  } catch (err) {
    const msg = err instanceof Error ? `${err.message} ${'stderr' in err ? String((err as { stderr?: string }).stderr) : ''}` : String(err);
    if (/401|403|unauthorized|forbidden/i.test(msg)) return { high: 0, critical: 0, error: 'private/nicht öffentlich — übersprungen' };
    if (/404|not found|does not exist/i.test(msg)) return { high: 0, critical: 0, error: 'unbekannt (404) — übersprungen' };
    if (/denied/i.test(msg)) return { high: 0, critical: 0, error: 'access denied — übersprungen' };
    return { high: 0, critical: 0, error: `trivy-Fehler: ${msg.slice(0, 200)}` };
  }
  let json: ImgTrivyResult;
  try {
    json = JSON.parse(fs.readFileSync(outPath, 'utf8')) as ImgTrivyResult;
  } catch (err) {
    return { high: 0, critical: 0, error: `trivy-JSON unparsable: ${err instanceof Error ? err.message.slice(0, 150) : '?'}` };
  }
  let high = 0;
  let critical = 0;
  const seen = new Set<string>();
  for (const r of json.Results ?? []) {
    for (const v of r.Vulnerabilities ?? []) {
      if (!v || (v.Severity !== 'HIGH' && v.Severity !== 'CRITICAL')) continue;
      const key = `${v.VulnerabilityID}|${v.PkgName ?? ''}`;
      if (seen.has(key)) continue;
      seen.add(key);
      if (v.Severity === 'HIGH') high++;
      else critical++;
    }
  }
  return { high, critical };
}

/**
 * Je Repo: Dockerfiles + Compose-Files parsen → Refs deduplizieren → trivy
 * image scan + Freshness je Ref (Konkurrenz 3). Bump-Plan nur für pinned
 * + strictly-newer same-major (PR-Kandidaten).
 *
 * v1.6.2: `digests` (Digest-Cache-Session, optional) liefert den Manifest-
 * Digest je Ref und erkennt einen beweglichen Tag (Digest-Wechsel seit dem
 * letzten Lauf). Ohne Session bleibt der Scan unverändert.
 * Kein trivy → kein Image-Scan.
 */
export async function scanRepoImages(
  repo: RepoInfo,
  repoDir: string,
  scanTmp: string,
  trivyAvailable: boolean,
  digests?: { lookup: (imageRef: string, digest: string | null) => { digestChanged: boolean; previousDigest: string | null; digest: string | null } }
): Promise<ImageScanResult> {
  const files = findManifestFiles(repoDir);
  if (files.length === 0 || !trivyAvailable) return { findings: [], bumpPlan: [] };

  const byKey = new Map<string, ImageFinding>();
  for (const file of files) {
    const rel = path.relative(repoDir, file);
    let lines: string[] = [];
    try {
      lines = fs.readFileSync(file, 'utf8').split(/\r?\n/);
    } catch (err) {
      log(`Image-Scan ${repo.name}: ${rel} unparsable — ${err instanceof Error ? err.message : String(err)}`);
      continue;
    }
    const isDockerfile = DOCKERFILE_RE.test(path.basename(file));
    const isCompose = COMPOSE_RE.test(path.basename(file));
    const refs = [
      ...(isDockerfile ? (() => {
        const { images, unresolved } = parseDockerfile(lines);
        for (const u of unresolved) log(`Image-Scan ${repo.name} ${rel}: ${u} — übersprungen.`);
        return images;
      })() : []),
      ...(isCompose ? parseCompose(lines) : []),
    ];
    for (const ref of refs) addRef(byKey, ref, rel);
  }

  const findings = [...byKey.values()];
  const bumpPlan: ImageBumpPlan[] = [];
  // trivy image sequential (DB-Download-LockContention vermeiden); frisch
  // installierte Container-DB ist gecacht, typisch ≤ 5 Images je Repo.
  for (const f of findings) {
    // v1.8.2: Digest-Pins NICHT mehr komplett überspringen. Der Tag wird auf
    // Freshness + Mutation geprüft (vorher verschwanden trivy/pgvector/python/
    // node-Digest-Pins lautlos aus dem Report) und das Image wird WEITER auf
    // CVEs gescannt: ein Digest ist zwar unveränderlich (stabile Treffer), aber
    // "unveränderlich" heißt nicht "unbedenklich" — der Trust-Root trivy darf
    // nicht aus der CVE-Sicht fallen, nur weil er digest-gepinnt ist.
    if (f.digestPinned) {
      const safe = f.image.replace(/[^A-Za-z0-9._\-/@:]/g, '_');
      const outPath = path.join(scanTmp, `${repo.name}.img-${safe.replace(/[/:@]/g, '_')}.trivy.json`);
      const vulns = await trivyImageScan(f.image, outPath);
      f.vulns.high = vulns.high;
      f.vulns.critical = vulns.critical;
      // Freshness/Mutation auch bei trivy-Fehler tracken (Registry-Aussage ist
      // unabhängig vom Scan); der Fehler landet additiv in der Note.
      await trackDigestPinnedFinding(f);
      if (vulns.error) f.note = f.note ? `${f.note} · ${vulns.error}` : vulns.error;
      continue;
    }
    const safe = f.image.replace(/[^A-Za-z0-9._\-/@:]/g, '_');
    if (f.note) continue; // latest/tagless/invalid → kein Scan, Note bleibt stehen
    const outPath = path.join(scanTmp, `${repo.name}.img-${safe.replace(/[/:@]/g, '_')}.trivy.json`);
    const vulns = await trivyImageScan(f.image, outPath);
    f.vulns.high = vulns.high;
    f.vulns.critical = vulns.critical;
    if (vulns.error) {
      f.note = vulns.error;
      continue;
    }
    // Digest-Vergleich (v1.6.2): belegt, ob der gepinnte Tag selbst BEWEGLICH
    // ist (Digest seit dem letzten Lauf geändert → Rebuild zieht neuen Stand)
    // oder ob nur ein neuer Tag hilft. Fehlt der Lookup → digest null, dann
    // bleibt die Empfehlung konservativ ("Pin auf neueren Tag erhöhen").
    if (digests) {
      const d = await imageDigest(f.base, f.current, f.registry);
      const t = digests.lookup(f.image, d.digest);
      f.digest = t.digest;
      f.previousDigest = t.previousDigest;
      f.digestChanged = t.digestChanged;
    }
    if (f.digestPinned) continue; // Freshness bewusst übersprungen (digest satt)
    const { tags, note } = await fetchRegistryTags(f.base, f.registry);
    if (!tags) {
      f.note = note ?? 'keine Tag-Liste';
      continue;
    }
    const newest = newestSameMajorTag(f.current, tags);
    const exact = newestExactTag(f.current, tags);
    f.newestSameMajor = newest ?? exact;
    f.exactPin = exact;
    // Variant-Drift (v1.6.0): semver-gleicher Tag mit anderer OS-/Variant-Basis
    // (z. B. pg17 → pg17-trixie) → report-only Marker, KEIN Bump, KEIN PR.
    f.variantDrift = variantDriftTag(f.current, tags);
  await applyAlpineInfo(f, tags);
    await applyAlpineInfo(f, tags);
    if (f.pinned && newest && strictlyNewer(f.current, newest)) {
      f.updateAvailable = true;
      // Soaking (v1.6.0): PR nur, wenn der Ziel-Tag die Mindest-Reife hat.
      // Ohne belegbaren CVE-Fix gilt der Streit-Wert UPDATE_MIN_AGE_DAYS.
      const cveFix = isSecurityToolBump(f.base);
      const age = await imagePublishedAt(f.base, newest, f.registry);
      const el = updateEligibility({
        variantChange: false,
        publishedAt: age.publishedAt,
        cveFix,
      });
      f.newestPublishedAt = age.publishedAt;
      f.eligibility = el.eligibility;
      f.eligibilityLabel = el.label;
      f.ageDays = el.ageDays;
      let target = newest;
      if (el.eligibility === 'too-young') {
        // v1.9.6 Soaking-Fallback: neuester REIFER Tag zwischen current und newest.
        const fb = await soakingFallbackTag({
          current: f.current,
          tags,
          tooYoung: newest,
          tooYoungPublishedAt: age.publishedAt,
          pick: newestSameMajorTag,
          accept: (c) => strictlyNewer(f.current, c),
          publishedAt: async (t) => (await imagePublishedAt(f.base, t, f.registry)).publishedAt,
        });
        if (!fb) continue; // Info ja, PR nein (altes Verhalten)
        target = fb.tag;
        f.newerTooYoung = fb.newerTooYoung;
        f.newestSameMajor = fb.tag;
        f.newestPublishedAt = fb.publishedAt;
        const fel = updateEligibility({ variantChange: false, publishedAt: fb.publishedAt, cveFix: false });
        f.eligibility = fel.eligibility;
        f.eligibilityLabel = fel.label;
        f.ageDays = fel.ageDays;
      }
      for (const file of f.sourceFiles) {
        const existing = bumpPlan.find((p) => p.file === file);
        const bump = { from: f.image, to: `${f.base}:${target}` };
        if (existing) existing.bumps.push(bump);
        else bumpPlan.push({ file, bumps: [bump] });
      }
      continue;
    }
    if (f.floating && exact) {
      // v1.5.0 Enforcement: floating Major-Tag → exakten Tag pinnen (PR), auch
      // wennś frisch ist (exact-Pin-Pflicht). updateAvailable = zusätzlich
      // neuer als die Auflösung hinter dem floating Tag.
      if (strictlyNewer(f.current, exact)) f.updateAvailable = true;
      // Soaking gilt auch für den Pin-Bump, aber ohne CVE-Bezug (nur Info-Zeile
      // bei zu jung): ein Floating-Tag ist kein Fix, sondern Hygiene.
      const age = await imagePublishedAt(f.base, exact, f.registry);
      const el = updateEligibility({
        variantChange: false,
        publishedAt: age.publishedAt,
        cveFix: false,
      });
      f.newestPublishedAt = age.publishedAt;
      f.eligibility = el.eligibility;
      f.eligibilityLabel = el.label;
      f.ageDays = el.ageDays;
      let pinTo = exact;
      if (el.eligibility === 'too-young') {
        // v1.9.6 Soaking-Fallback auch für den Exact-Pin (neuester reifer Tag).
        const fb = await soakingFallbackTag({
          current: f.current,
          tags,
          tooYoung: exact,
          tooYoungPublishedAt: age.publishedAt,
          pick: newestExactTag,
          publishedAt: async (t) => (await imagePublishedAt(f.base, t, f.registry)).publishedAt,
        });
        if (!fb) continue;
        pinTo = fb.tag;
        f.newerTooYoung = fb.newerTooYoung;
        f.exactPin = fb.tag;
        f.newestPublishedAt = fb.publishedAt;
        const fel = updateEligibility({ variantChange: false, publishedAt: fb.publishedAt, cveFix: false });
        f.eligibility = fel.eligibility;
        f.eligibilityLabel = fel.label;
        f.ageDays = fel.ageDays;
      }
      for (const file of f.sourceFiles) {
        const existing = bumpPlan.find((p) => p.file === file);
        const bump = { from: f.image, to: `${f.base}:${pinTo}` };
        if (existing) existing.bumps.push(bump);
        else bumpPlan.push({ file, bumps: [bump] });
      }
      continue;
    }
    // Upstream-Release-Check (v1.6.3) NUR hier: Registry und Upstream sind sich
    // im Zahlen-Stand einig — aber Registry-Tags sind nicht die Release-Wahrheit
    // (playwright-mcp v0.0.84 released, MCR-Tag fehlt → 404). Bei Bump-Kandidaten
    // oben ist der Check überflüssig und kostet nur API-Calls. Fehler brechen
    // den Lauf nie: Felder bleiben null, nur Log.
    //
    // v1.8.2: `upstreamLatest` wird NUR bei einem ECHT neueren Release gesetzt.
    // Vorher stand dort auch der Release-Tag, der dem Pin exakt entspricht
    // (trivy 0.76.2 vs Release v0.76.2) — der Report las daraus "kein Image
    // publiziert" (False Positive, täglich wiederholt).
    try {
      const rel = await upstreamReleaseCheck({ base: f.base, currentTag: f.current, registry: f.registry });
      if (rel.newerThanTag) {
        f.upstreamLatest = rel.latestRelease;
        f.upstreamNote = rel.note ?? null;
        f.upstreamNewerThanTag = true;
        f.upstreamReleaseWithoutImage = rel.releaseWithoutImage === true;
      }
    } catch (err) {
      log(
        `Upstream-Release-Check ${f.image} fehlgeschlagen: ${err instanceof Error ? err.message.slice(0, 120) : '?'}`
      );
    }
  }
  return { findings, bumpPlan };
}

/**
 * Digest-Pin-Verdict (v1.8.2) — reine Funktion, offline testbar.
 *
 * `mutated` nur, wenn BEIDE Digests bekannt sind und sich unterscheiden. Ein
 * fehlgeschlagener Lookup (`currentDigest === null`) ist ausdrücklich KEINE
 * Mutation: sonst würde jeder Registry-Hiccup einen falschen Alarm auslösen.
 */
export function digestPinVerdict(
  pinnedDigest: string | null | undefined,
  currentDigest: string | null | undefined
): { mutated: boolean; known: boolean } {
  const a = (pinnedDigest ?? '').trim().toLowerCase();
  const b = (currentDigest ?? '').trim().toLowerCase();
  if (!b) return { mutated: false, known: false };
  if (!a) return { mutated: false, known: true };
  return { mutated: a !== b, known: true };
}

/**
 * Digest-gepinnte Refs (v1.8.2): die Tag-Ebene wird weiter getrackt, obwohl
 * der Ref digest-gepinnt ist.
 *
 * 1. **Tag-Mutation**: derselbe Tag zeigt jetzt auf einen anderen Digest als
 *    den gepinnten. Das ist bei Digest-Pins das eigentliche Warnsignal — der
 *    Pin verspricht Reproduzierbarkeit und liefert sie nicht mehr (Registry
 *    hat den Tag neu gedreht, z. B. Base-Image-Rebuild).
 * 2. **Tag-Freshness**: gibt es im selben Major einen neueren Tag?
 *
 * Bewusst KEIN Auto-PR: ein Digest-Pin ist eine bewusste Reproduzierbarkeits-
 * Entscheidung, kein Veraltungs-Befund. Der Report nennt das Ziel, der Mensch
 * entscheidet (ein Bump bräuchte ohnehin einen neuen, verifizierten Digest).
 * Der CVE-Scan läuft vorher im Aufrufer (Digest unveränderlich, aber nicht
 * unbedenklich).
 */
/** v1.9.2: Alpine-Variantenupdate + Soaking (gleiche Regel wie Versions-Updates, report-only). */
async function applyAlpineInfo(f: ImageFinding, tags: string[]): Promise<void> {
  if (alpineOf(f.current) === null) return;
  const next = newestAlpineVariant(f.current, tags);
  f.alpineUpdate = next;
  if (next === null) return;
  const age = await imagePublishedAt(f.base, next, f.registry);
  const el = updateEligibility({ variantChange: false, publishedAt: age.publishedAt, cveFix: false });
  f.alpineEligibility = el.eligibility;
  f.alpineAgeDays = el.ageDays;
}

async function trackDigestPinnedFinding(f: ImageFinding): Promise<void> {
  const cur = await imageDigest(f.base, f.current, f.registry);
  f.digest = cur.digest;
  f.digestNote = cur.note ?? null;
  const verdict = digestPinVerdict(f.pinnedDigest, cur.digest);
  f.tagMutated = verdict.mutated;

  const { tags, note } = await fetchRegistryTags(f.base, f.registry);
  if (!tags) {
    f.note = note ?? 'keine Tag-Liste';
    return;
  }
  const newest = newestSameMajorTag(f.current, tags);
  const exact = newestExactTag(f.current, tags);
  f.newestSameMajor = newest ?? exact;
  f.exactPin = exact;
  f.variantDrift = variantDriftTag(f.current, tags);
  if (newest && strictlyNewer(f.current, newest)) {
    f.updateAvailable = true;
    const age = await imagePublishedAt(f.base, newest, f.registry);
    const el = updateEligibility({
      variantChange: false,
      publishedAt: age.publishedAt,
      cveFix: isSecurityToolBump(f.base),
    });
    f.newestPublishedAt = age.publishedAt;
    f.eligibility = el.eligibility;
    f.eligibilityLabel = el.label;
    f.ageDays = el.ageDays;
  }
}

/** Ref in den Dedupe-Index aufnehmen (sourceFiles mergen, once-Logik). */
function addRef(byKey: Map<string, ImageFinding>, ref: string, rel: string): void {
  if (byKey.has(ref)) {
    const f = byKey.get(ref)!;
    if (!f.sourceFiles.includes(rel)) f.sourceFiles.push(rel);
    return;
  }
  const { base, tag, digest, registry } = splitRef(ref);
  const sem = tagSemantics(tag ?? 'latest');
  if (!tag) {
    byKey.set(ref, mkFinding(ref, base, 'latest', sem, rel, false, 'kein Tag (latest implizit) — report-only: kein Pin'));
    return;
  }
  if (tag === 'latest') {
    byKey.set(ref, mkFinding(ref, base, tag, sem, rel, false, 'latest — report-only (Major-Sprung-Risiko), kein Pin-PR'));
    return;
  }
  if (digest) {
    // v1.8.2: KEINE Skip-Note mehr — Digest-Pins laufen in einen eigenen Pfad
    // (trackDigestPinnedFinding + CVE-Scan). `note` würde den Fund sonst aus
    // dem Report drücken (scan.ts rendert note-Zeilen als reine Info-Zeile).
    const f = mkFinding(ref, base, tag, sem, rel, true);
    f.pinnedDigest = digest;
    byKey.set(ref, f);
    return;
  }
  if (!sem.valid) {
    byKey.set(ref, mkFinding(ref, base, tag, sem, rel, false, `nicht-numerischer Tag (${tag}) — Freshness übersprungen`));
    return;
  }
  if (sem.prerelease) {
    byKey.set(ref, mkFinding(ref, base, tag, sem, rel, false, `Pre-Release-Tag (${tag}) — übersprungen`));
    return;
  }
  byKey.set(ref, mkFinding(ref, base, tag, sem, rel, false));
}

function mkFinding(
  image: string,
  base: string,
  current: string,
  sem: ReturnType<typeof tagSemantics>,
  rel: string,
  digestPinned: boolean,
  note?: string
): ImageFinding {
  return {
    image,
    base,
    current,
    registry: splitRef(image).registry,
    pinned: sem.pinned && !digestPinned,
    floating: sem.floating && !digestPinned,
    digestPinned,
    sourceFiles: [rel],
    vulns: { high: 0, critical: 0 },
    newestSameMajor: null,
    exactPin: null,
    updateAvailable: false,
    variantDrift: null,
    note,
  };
}

// ——————————————————————————————— Image-Bumps ———————————————————————————————

/**
 * Tag-Bumps als Commits auf `branch` schreiben (ohne LLM). Der Branch kann vom
 * Vortag schon einen Zwischenstand tragen (node:24.2 statt main-Stand 24.1) —
 * solche vom Scanner eingeführten Refs werden mit hochgezogen.
 */
export async function applyImageBumps(
  repo: RepoInfo,
  branch: string,
  bumpPlan: ImageBumpPlan[],
  deps: FileDeps
): Promise<ApplyResult> {
  const changes: string[] = [];
  const notes: string[] = [];
  for (const planFile of bumpPlan) {
    const file = await readFile(deps, repo.name, planFile.file, branch);
    if (!file) {
      notes.push(`${planFile.file} fehlt auf Branch — Image-Bump übersprungen`);
      continue;
    }
    const onDefault = (await readFile(deps, repo.name, planFile.file, repo.defaultBranch))?.text ?? '';
    let updated = file.text;
    const applied: string[] = [];
    for (const b of planFile.bumps) {
      const before = updated;
      for (const from of [b.from, ...scannerRefs(updated, onDefault, b.to)]) {
        updated = replaceTag(updated, from, b.to);
      }
      if (updated !== before) applied.push(`${planFile.file}: ${b.from} → ${b.to}`);
    }
    if (updated === file.text) continue;
    await deps.contentsPut(
      repo.name,
      planFile.file,
      branch,
      file.sha,
      updated,
      'chore(cve-audit): pin docker image tags to exact versions'
    );
    changes.push(...applied);
  }
  return { changes, notes, body: changes.length > 0 ? imagePrBody(repo.name, changes) : undefined };
}

/** Ältere Refs derselben Linie wie `to`, die NICHT aus dem Default-Branch stammen. */
function scannerRefs(content: string, onDefault: string, to: string): string[] {
  const { base, tag } = splitRef(to);
  if (!tag) return [];
  const esc = base.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const re = new RegExp(`(?<![A-Za-z0-9._/-])${esc}:([A-Za-z0-9._-]+)`, 'g');
  const refs = (text: string): string[] => [...text.matchAll(re)].map((m) => m[1]!);
  const known = new Set(refs(onDefault));
  return refs(content)
    .filter((old) => !known.has(old) && strictlyNewer(old, tag) && newestSameMajorTag(old, [tag]) === tag)
    .map((old) => `${base}:${old}`);
}

/**
 * Literal-Swap `from` → `to` mit Ref-Grenzen auf BEIDEN Seiten (v1.5.3, P1-Fix).
 * - links: kein Zeichen, das Teil eines Ref-Tokens sein könnte (sonst matcht
 *   `node:24` mitten in `my-node:24` oder `node:240`).
 * - rechts: kein Anhängsel aus Zahlen/Punkten UND kein `-`/`+`-Suffix — sonst
 *   wird `node:24` in `node:24-alpine` zu `node:24.12.0-alpine-alpine`.
 * Erlaubt bleiben: `@<digest>`, Whitespace, `AS`/` as `, Zeilenende, `/` (Pfad).
 */
export function replaceTag(content: string, from: string, to: string): string {
  const esc = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const re = new RegExp(`(?<![A-Za-z0-9._/-])${esc(from)}(?![A-Za-z0-9._-])`, 'g');
  return content.replace(re, to);
}

function imagePrBody(repo: string, bumps: string[]): string {
  return [
    'Automatically generated by the `audit-scanner` (image pin enforcement run).',
    '',
    '### Docker image tags pinned to exact versions',
    '',
    ...bumps.map((b) => `- ${b}`),
    '',
    '### Policy note',
    'Per repo policy ("Dependency-Pinning & Update-Pflicht"): **no floating',
    'versions**. Exactly pinned tags are bumped to the newest same-major exact',
    'tag; floating major tags (e.g. `node:24-alpine`) are pinned to the newest',
    'exact tag of the same major (with OS-variant fallback). `latest`/tagless',
    'refs are report-only (`latest` can introduce a major jump) — pin those',
    'manually first.',
    '',
    '### Checks before merge',
    'Rebuild the image after merging and verify the app starts healthy.',
    'CI must be green before merging. No auto-merge — human approval required.',
  ].join('\n');
}
