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
import { isNpmManifest } from './publish.js';
import { RENOVATE_BRANCH } from './update-branch.js';

export type Bucket = 'urgent' | 'nice' | 'low' | 'waiting';

export interface PriorityGroup {
  bucket: Bucket;
  /** Gruppierungsschlüssel (Text ohne Repo). */
  text: string;
  repos: string[];
  /** PR-Link — Gruppen mit Link werden nie über Repos zusammengelegt. */
  url?: string;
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
  for (const r of report.repos) {
    for (const p of r.pins ?? []) {
      // v1.9.6: zu junge npm-Packages erscheinen NICHT im Kurzreport/Telegram
      // (Details bleiben in der Pinning-Tabelle). Soaking-Fallback: reifes
      // Zwischenziel wird als PR-fähig gezeigt, plus Hinweis auf die neuere.
      if (p.betaPin && p.pinTarget && p.eligibility === 'eligible') {
        const ty = newerTooYoungNote(p);
        add('nice', r.name, `Beta: ${p.pkg} ${p.current} → ${p.pinTarget}${ty ? ` (${ty})` : ''}`);
      }
    }
  }
  // Renovate (v1.9.3): je Repo sichtbar. PR-fähig = Minor/Patch (Major nur Report).
  for (const r of report.repos) {
    const rnv = (r.pins ?? []).filter((p) => p.source === 'renovate');
    if (rnv.length === 0) continue;
    const other = rnv.filter((p) => !isNpmManifest(p.manifestPath));
    const npm = rnv.filter((p) => isNpmManifest(p.manifestPath));
    const majors = npm.filter((p) => p.majorOrBreaking);
    const rest = npm.filter((p) => !p.majorOrBreaking);
    // v1.9.6: zu junge Packages nicht zählen/zeigen; leere Zeile entfällt.
    const ready = rest.filter((p) => p.eligibility !== 'too-young').length;
    const parts: string[] = [];
    if (ready > 0) parts.push(`${ready} Minor/Patch`);
    if (majors.length > 0) parts.push(`${majors.length} Major (nur Report)`);
    if (other.length > 0) parts.push(`${other.length} Image/Compose/Workspace (nur Report)`);
    if (parts.length === 0) continue;
    add('low', r.name, `Renovate-Vorschläge: ${parts.join(', ')}`);
  }
  return out;
}

function reposText(repos: string[], md: boolean): string {
  const shown = repos.slice(0, REPO_NAMES_SHOWN).join(', ');
  const rest = repos.length - REPO_NAMES_SHOWN;
  return `${repos.length} Repos: ${shown}${rest > 0 ? ` +${rest}` : ''}${md ? '' : ''}`;
}

function groupLine(g: PriorityGroup, md: boolean): string {
  const star = md ? '' : '*';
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
    for (const g of gs.slice(0, PRIORITY_TELEGRAM_MAX_LINES)) lines.push(`  ${trimTo(groupLine(g, false), 200)}`);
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
    for (const g of gs) lines.push(`- ${groupLine(g, true).slice(2)}`);
    lines.push('');
  }
  return lines;
}
