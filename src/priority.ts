// Priorisierung (v1.9.2): EINE Einstufung für Telegram und report.md.
//   🔴 Dringend mergen   — High/Critical-PR, offene CVE-Fix-PRs, Critical-Image mit
//                          neuerem Tag, Tag-Mutation (Supply-Chain), blockierte Branches
//   🟢 Nice to have      — fixbar, aber nicht eilig (Update-/Pins-PR, Beta, Renovate, Image-Updates)
//   ⚪ Low prio          — Renovate-Vorschläge (eigener Branch `renovate-audit-updates`)
//   ⏳ Noch nicht fixbar — aktuell keine Aktion möglich (kein neuerer Tag, Soaking, Release ohne Image)
// Rein deterministisch, keine IO. Identische Befunde über mehrere Repos werden
// zu EINER Gruppe zusammengefasst.
import type { ImageVulnFinding, Report } from './scan.js';
import { alpineNote, imageVulnTelegramAdvice, shortImageRef, upstreamNewerOnly } from './scan.js';
import { soakingMinAgeDays } from './soaking.js';
import { newerTooYoungNote } from './pinning.js';
import { isRenovatePrable } from './publish.js';
import { RENOVATE_BRANCH } from './update-branch.js';

export type Bucket = 'urgent' | 'nice' | 'low' | 'waiting';

export interface PriorityGroup {
  bucket: Bucket;
  /** Gruppierungsschlüssel (Text ohne Repo). */
  text: string;
  repos: string[];
  /** PR-Link — Gruppen mit Link werden nie über Repos zusammengelegt. */
  url?: string;
  /** v1.9.8: Unterzeilen (je Repo gebündelt: Payload ×9, Storybook ×4, Alpine …). */
  details?: string[];
}

export const PRIORITY_TELEGRAM_MAX_LINES = 15;
const REPO_NAMES_SHOWN = 4;

const TITLES: Record<Bucket, string> = {
  urgent: '🔴 Dringend mergen',
  nice: '🟢 Nice to have',
  low: '⚪ Low prio (Renovate, eigener Branch)',
  waiting: '⏳ Noch nicht fixbar (nichts zu tun, nur beobachten)',
};
const ORDER: Bucket[] = ['urgent', 'nice', 'low', 'waiting'];

function trimTo(s: string, max: number): string {
  return s.length > max ? `${s.slice(0, max - 1)}…` : s;
}

/** "reif ab YYYY-MM-DD" aus Alter + Soaking-Fenster. */
export function matureOn(generatedAt: string, ageDays: number | null | undefined, minAge = soakingMinAgeDays()): string | null {
  if (ageDays === null || ageDays === undefined) return null;
  const t = Date.parse(generatedAt);
  if (!Number.isFinite(t)) return null;
  const left = Math.max(1, minAge - ageDays);
  return new Date(t + left * 86_400_000).toISOString().slice(0, 10);
}

export function classifyPriority(
  report: Report,
  opts: { novelImageVulns?: ImageVulnFinding[] } = {}
): PriorityGroup[] {
  const out: PriorityGroup[] = [];
  const add = (bucket: Bucket, repo: string | null, text: string, url?: string): void => {
    const g = out.find((x) => x.bucket === bucket && x.text === text && x.url === url && (url === undefined));
    if (g) {
      if (repo && !g.repos.includes(repo)) g.repos.push(repo);
    } else {
      out.push({ bucket, text, repos: repo ? [repo] : [], url });
    }
  };
  const addDetail = (bucket: Bucket, repo: string, text: string): void => {
    let g = out.find((x) => x.bucket === bucket && x.repos.length === 1 && x.repos[0] === repo && x.text === '\u0000details');
    if (!g) {
      g = { bucket, text: '\u0000details', repos: [repo], details: [] };
      out.push(g);
    }
    g.details!.push(text);
  };
  const seenUrls = new Set<string>();
  const min = soakingMinAgeDays();
  // Mit führendem Leerzeichen; bei H0/C0 leer (kein Rauschen im Telegram).
  const vc = (h: number, c: number): string => (h === 0 && c === 0 ? '' : ` [H${h}/C${c}]`);
  const youngText = (what: string, tag: string | null | undefined, age: number | null | undefined): string => {
    const mature = matureOn(report.generatedAt, age, min);
    return `${what} → ${tag ?? '?'} zu jung (${age ?? '?'}d)${mature ? `, reif ab ${mature}` : ''}`;
  };

  const an = (i: Parameters<typeof alpineNote>[0] | undefined, confirm: boolean): string => {
    // v1.9.6: Alpine-Hinweis nur wenn reif (zu jung → nicht im Kurzreport/Telegram).
    const n = i && i.alpineEligibility !== 'too-young' ? alpineNote(i, confirm) : null;
    return n ? `, ${n}` : '';
  };

  // --- PRs ---
  for (const r of report.repos) {
    const hp = r.highPr;
    if (hp?.prUrl && ['created', 'updated', 'exists'].includes(hp.status) && !seenUrls.has(hp.prUrl)) {
      seenUrls.add(hp.prUrl);
      const st = hp.status === 'created' ? 'neu' : hp.status === 'updated' ? 'aktualisiert' : 'offen';
      add('urgent', r.name, `High/Critical-PR (${st})`, hp.prUrl);
    }
  }
  for (const rem of report.reminders) {
    if (seenUrls.has(rem.prUrl)) continue;
    seenUrls.add(rem.prUrl);
    const ids = rem.findings.slice(0, 3).map((f) => f.ghsaId ?? f.package).join(', ');
    add('urgent', rem.repo, `Fix-PR offen seit ${rem.ageDays}d, ${rem.findings.length} CVEs (${ids}${rem.findings.length > 3 ? ', …' : ''})`, rem.prUrl);
  }
  for (const r of report.repos) {
    for (const pr of [r.highPr, r.auditPr]) {
      if (pr?.status === 'failed') add('urgent', r.name, `Branch ${pr.branch ?? '?'} blockiert: ${trimTo(pr.note ?? '?', 70)}`);
    }
  }
  for (const r of report.repos) {
    const rp = r.renovatePr;
    if (rp?.prUrl && ['created', 'updated', 'exists'].includes(rp.status) && !seenUrls.has(rp.prUrl)) {
      seenUrls.add(rp.prUrl);
      const st = rp.status === 'created' ? 'neu' : rp.status === 'updated' ? 'aktualisiert' : 'offen';
      add('low', r.name, `Renovate-PR (${st}, ${rp.bumped?.length ?? '?'} Updates)`, rp.prUrl);
    }
  }
  for (const r of report.repos) {
    const ap = r.auditPr;
    if (ap?.prUrl && ['created', 'updated', 'exists'].includes(ap.status) && !seenUrls.has(ap.prUrl)) {
      seenUrls.add(ap.prUrl);
      const st = ap.status === 'created' ? 'neu' : ap.status === 'updated' ? 'aktualisiert' : 'offen';
      add('nice', r.name, `Update-PR (${st}, Pins/Image-Updates)`, ap.prUrl);
    }
  }
  for (const r of report.repos) {
    const ap = r.auditPr;
    if (ap?.status === 'skipped' && /Lockfile-Regen/.test(ap.note ?? '')) {
      add('nice', r.name, 'Update-PR blockiert (Lockfile-Regen fehlgeschlagen)');
    }
  }
  for (const rem of report.pinsReminders) {
    if (seenUrls.has(rem.prUrl)) continue;
    seenUrls.add(rem.prUrl);
    const rnv = rem.branch === RENOVATE_BRANCH;
    add(rnv ? 'low' : 'nice', rem.repo, `${rnv ? 'Renovate' : 'Pins'}-PR offen seit ${rem.ageDays}d`, rem.prUrl);
  }

  // --- Images ---
  const done = new Set<string>();
  const imgOf = (repo: string, image: string) =>
    report.repos.find((r) => r.name === repo)?.images?.find((i) => i.image === image);

  // Dringend aus ALLEN Image-Vulns (nicht Novel-gefiltert).
  for (const f of report.imageVulnFindings) {
    const img = imgOf(f.repo, f.image);
    const young = img?.eligibility === 'too-young';
    const label = `${shortImageRef(f.image)}${vc(f.high, f.critical)}`;
    if (f.tagMutated) {
      add('urgent', f.repo, `${label} Tag mutiert, Digest-Pin prüfen (Supply-Chain)`);
      done.add(`${f.repo}|${f.image}`);
    } else if (f.updateAvailable && !young && (f.critical > 0 || img?.eligibility === 'cve-exempt')) {
      add('urgent', f.repo, `${label} → Pin auf neueren Tag erhöhen${an(img, true)}`);
      done.add(`${f.repo}|${f.image}`);
    }
  }
  for (const r of report.repos) {
    for (const i of r.images ?? []) {
      if (i.digestPinned && i.tagMutated && !done.has(`${r.name}|${i.image}`)) {
        add('urgent', r.name, `${shortImageRef(i.image)} Tag mutiert, Digest-Pin prüfen (Supply-Chain)`);
        done.add(`${r.name}|${i.image}`);
      }
    }
  }
  // Rest der Image-Vulns: nur Novel (kein täglicher Spam).
  for (const f of opts.novelImageVulns ?? report.imageVulnFindings) {
    if (done.has(`${f.repo}|${f.image}`)) continue;
    const img = imgOf(f.repo, f.image);
    const label = `${shortImageRef(f.image)}${vc(f.high, f.critical)}`;
    if (f.updateAvailable && img?.eligibility === 'too-young') {
      // v1.9.6: zu junge Image-Tags nicht im Kurzreport/Telegram (Details: report.md-Tabelle).
    } else if (f.updateAvailable || f.digestChanged) {
      add('nice', f.repo, `${label} ${imageVulnTelegramAdvice(f)}${an(img, f.updateAvailable === true)}`);
    } else {
      add('waiting', f.repo, `${label} ${imageVulnTelegramAdvice(f)}`);
    }
    done.add(`${f.repo}|${f.image}`);
  }
  // Image-Updates/Pins ohne (novel) Vuln-Eintrag.
  for (const r of report.repos) {
    for (const i of r.images ?? []) {
      if (i.note || done.has(`${r.name}|${i.image}`)) continue;
      const label = `${shortImageRef(i.image)}${vc(i.vulns.high, i.vulns.critical)}`;
      if (i.updateAvailable && i.eligibility === 'too-young') {
        continue; // v1.9.6: zu jung → nicht im Kurzreport/Telegram
      } else if (i.updateAvailable && i.digestPinned) {
        add('nice', r.name, `${shortImageRef(i.image)} digest-pinned, neuer Tag ${i.newestSameMajor} (kein Auto-PR)`);
      } else if (i.updateAvailable) {
        add(i.eligibility === 'cve-exempt' ? 'urgent' : 'nice', r.name, `${label} → ${i.newestSameMajor}${i.eligibility === 'cve-exempt' ? ' (CVE-Fix)' : ''}${i.newerTooYoung ? ` (${i.newerTooYoung.tag} zu jung${i.newerTooYoung.matureOn ? `, reif ab ${i.newerTooYoung.matureOn}` : ''})` : ''}${an(i, true)}`);
      } else if (i.floating && i.exactPin) {
        if (i.eligibility !== 'too-young') add('nice', r.name, `${i.image} floating → pin ${i.exactPin}${i.newerTooYoung ? ` (${i.newerTooYoung.tag} zu jung${i.newerTooYoung.matureOn ? `, reif ab ${i.newerTooYoung.matureOn}` : ''})` : ''}`);
      } else if (upstreamNewerOnly(i)) {
        add('waiting', r.name, `${shortImageRef(i.image)} Release ${i.upstreamLatest} ohne Image, abwarten`);
      } else if (typeof i.alpineUpdate === 'string') {
        // v1.9.2: Version aktuell, aber neuere Alpine-Minor (report-only).
        const text = `${label} ${alpineNote(i, false)}`;
        if (i.alpineEligibility !== 'too-young') add('nice', r.name, text); // zu jung: nicht im Kurzreport
      }
    }
  }

  // --- Pins / Beta / Renovate ---
  // v1.9.8: je Repo gebündelt; Pakete derselben Familie (Payload, Storybook) mit gleichem
  // Sprung stehen in EINER Zeile (`Payload ×9: 4.0.0-beta.11 → 4.0.0-beta.13`).
  const familyOf = (pkg: string): string =>
    pkg === 'payload' || pkg.startsWith('@payloadcms/') ? 'Payload'
    : pkg === 'storybook' || pkg.startsWith('@storybook/') ? 'Storybook'
    : pkg;
  for (const r of report.repos) {
    const fam = new Map<string, { names: string[]; from: string; to: string; ty: string | null }>();
    for (const p of r.pins ?? []) {
      // v1.9.6: zu junge npm-Packages erscheinen NICHT im Kurzreport/Telegram
      // (Details bleiben in der Pinning-Tabelle). Soaking-Fallback: reifes
      // Zwischenziel wird als PR-fähig gezeigt, plus Hinweis auf die neuere.
      if (p.betaPin && p.pinTarget && p.eligibility === 'eligible') {
        const ty = newerTooYoungNote(p);
        const key = `${familyOf(p.pkg)}|${p.current}|${p.pinTarget}|${ty ?? ''}`;
        const g = fam.get(key) ?? { names: [], from: p.current, to: p.pinTarget, ty };
        g.names.push(p.pkg);
        fam.set(key, g);
      }
    }
    const ap0 = r.auditPr;
    const hasPr = !!ap0?.prUrl && ['created', 'updated', 'exists'].includes(ap0.status);
    const blockedAudit = ap0?.status === 'skipped' && /Lockfile-Regen/.test(ap0.note ?? '');
    if (!hasPr && !blockedAudit) continue; // v1.9.9: ohne PR keine Versprechen im Kurzreport
    for (const [key, g] of fam) {
      const label = g.names.length > 1 ? `${key.split('|')[0]} ×${g.names.length}` : g.names[0]!;
      addDetail('nice', r.name, `${label}: ${g.from} → ${g.to}${g.ty ? ` (${g.ty})` : ''}`);
    }
  }
  // Renovate (v1.9.3): je Repo sichtbar. PR-fähig = Minor/Patch (Major nur Report).
  for (const r of report.repos) {
    const rnv = (r.pins ?? []).filter((p) => p.source === 'renovate');
    if (rnv.length === 0) continue;
    // v1.9.8: nur Handlungsrelevantes. Major/Overrides/Engines/Compose (nur Report) und zu
    // junge Pakete stehen ausschließlich in den report.md-Tabellen.
    const ready = rnv.filter((p) => isRenovatePrable(p) && !p.majorOrBreaking && p.eligibility !== 'too-young').length;
    if (ready === 0) continue;
    if (r.renovatePr?.prUrl && ['created', 'updated', 'exists'].includes(r.renovatePr.status)) continue; // PR-Zeile zeigt es schon
    // v1.9.9: nur melden, wenn ein PR existiert (Zeile oben) oder die Anlage scheiterte.
    // „keine (anwendbaren) Updates“ = der Scanner konnte nichts schreiben → keine Zeile
    // (sonst verspricht Telegram eine Aktion, die es nicht gibt).
    const blocked = r.renovatePr?.status === 'skipped' && /Lockfile-Regen/.test(r.renovatePr.note ?? '');
    if (!blocked) continue;
    add('low', r.name, `Renovate: ${ready} Minor/Patch — PR blockiert (Lockfile-Regen fehlgeschlagen)`);
  }
  return bundlePerRepo(out);
}

/**
 * v1.9.8: 🟢/⚪ je Repo EIN Eintrag (alphabetisch): PR-/Status-Zeile oben, darunter die
 * Unterzeilen (Familien, Images, Alpine). Gruppen über mehrere Repos (identischer Befund)
 * bleiben unverändert stehen.
 */
function bundlePerRepo(groups: PriorityGroup[]): PriorityGroup[] {
  const res: PriorityGroup[] = [];
  for (const bucket of ORDER) {
    const inB = groups.filter((g) => g.bucket === bucket);
    if (bucket === 'urgent' || bucket === 'waiting') {
      res.push(...inB);
      continue;
    }
    const multi = inB.filter((g) => g.repos.length !== 1);
    const byRepo = new Map<string, PriorityGroup[]>();
    for (const g of inB.filter((x) => x.repos.length === 1)) {
      byRepo.set(g.repos[0]!, [...(byRepo.get(g.repos[0]!) ?? []), g]);
    }
    for (const repo of [...byRepo.keys()].sort()) {
      const gs = byRepo.get(repo)!;
      const head = gs.find((g) => g.url) ?? gs.find((g) => g.text !== '\u0000details');
      const rest: string[] = [];
      for (const g of gs) {
        if (g === head) continue;
        if (g.text !== '\u0000details') rest.push(g.text);
        rest.push(...(g.details ?? []));
      }
      if (head && head.text !== '\u0000details') {
        res.push({ bucket, text: head.text, repos: [repo], url: head.url, details: [...(head.details ?? []), ...rest] });
      } else {
        res.push({ bucket, text: bucket === 'low' ? 'Renovate' : 'Updates (kein PR)', repos: [repo], details: rest });
      }
    }
    res.push(...multi);
  }
  return res;
}

function reposText(repos: string[], md: boolean): string {
  const shown = repos.slice(0, REPO_NAMES_SHOWN).join(', ');
  const rest = repos.length - REPO_NAMES_SHOWN;
  return `${repos.length} Repos: ${shown}${rest > 0 ? ` +${rest}` : ''}${md ? '' : ''}`;
}

function groupLine(g: PriorityGroup, md: boolean): string {
  const star = md ? '' : '*';
  if (g.details && g.details.length > 0 && g.repos.length === 1) {
    const head = `• ${star}${g.repos[0]}${star}: ${g.text}${g.url ? ` → ${g.url}` : ''}`;
    return [head, ...g.details.map((d) => `    ↳ ${d}`)].join('\n');
  }
  if (g.repos.length === 0) return `• ${g.text}${g.url ? ` → ${g.url}` : ''}`;
  if (g.repos.length === 1) return `• ${star}${g.repos[0]}${star}: ${g.text}${g.url ? ` → ${g.url}` : ''}`;
  return `• ${g.text} — ${reposText(g.repos, md)}`;
}

/** Telegram-Blöcke 🔴/🟢/⏳ (leere weggelassen), je Block gekappt. */
export function priorityTelegramLines(groups: PriorityGroup[]): string[] {
  const lines: string[] = [];
  for (const b of ORDER) {
    const gs = groups.filter((g) => g.bucket === b);
    if (gs.length === 0) continue;
    lines.push(TITLES[b]);
    for (const g of gs.slice(0, PRIORITY_TELEGRAM_MAX_LINES)) {
      for (const l of groupLine(g, false).split('\n')) lines.push(`  ${trimTo(l, 200)}`);
    }
    if (gs.length > PRIORITY_TELEGRAM_MAX_LINES) lines.push(`  … +${gs.length - PRIORITY_TELEGRAM_MAX_LINES} weitere (Report)`);
    lines.push('');
  }
  while (lines.at(-1) === '') lines.pop();
  return lines;
}

/** report.md: Kurzübersicht mit derselben Einstufung. */
export function priorityMarkdownLines(groups: PriorityGroup[]): string[] {
  const lines: string[] = ['## Kurzübersicht (Priorität)', ''];
  if (groups.length === 0) {
    lines.push('✅ Nichts zu tun.', '');
    return lines;
  }
  for (const b of ORDER) {
    const gs = groups.filter((g) => g.bucket === b);
    if (gs.length === 0) continue;
    lines.push(`**${TITLES[b]}**`, '');
    for (const g of gs) {
      const [first, ...more] = groupLine(g, true).split('\n');
      lines.push(`- ${first!.slice(2)}`, ...more.map((m) => `  ${m.trim().replace(/^↳/, '-')}`));
    }
    lines.push('');
  }
  return lines;
}
