// Feste Update-Branches (v1.9.0): je Repo höchstens ein Branch + ein offener PR
// für High/Critical-Fixes (`high-audit-updates`) und einer für den Rest
// (`audit-updates`). Die Branches leben weiter: offener PR → Default-Branch
// reinmergen und neue Updates als Commits obendrauf.

import { OWNER, log } from './config.js';
import { regenerateLockfile } from './fix-pr.js';
import { b64, decodeB64, ghFetch, ghJson, ghJsonOrNull } from './github.js';
import type { RepoInfo } from './inventory.js';

export const AUDIT_BRANCH = 'audit-updates';
export const HIGH_BRANCH = 'high-audit-updates';
/** Low-Prio: Renovate-Vorschläge (v1.9.3) — eigener Branch/PR, getrennt von Pins/Images. */
export const RENOVATE_BRANCH = 'renovate-audit-updates';
/** Datierte Branches der Versionen bis 1.8.x. */
export const LEGACY_BRANCH_RE = /^cve-audit\/(fixes|images|pins)-\d{4}-\d{2}-\d{2}$/;
/** Nur Commits mit diesem Präfix gelten als Scanner-Commits (dürfen verworfen werden). */
export const COMMIT_PREFIX = 'chore(cve-audit):';

export interface GhFile {
  sha: string;
  content: string;
}

export interface FileDeps {
  /** Repo-relativer Pfad unter `ref` → Datei oder null (404). */
  contentsGet: (repo: string, filePath: string, ref: string) => Promise<GhFile | null>;
  /** Datei schreiben (sha = Blob-SHA, undefined = neue Datei). */
  contentsPut: (
    repo: string,
    filePath: string,
    branch: string,
    blobSha: string | undefined,
    content: string,
    message: string
  ) => Promise<void>;
  /** Lockfile-Regen (tmp-Dir + npm/pnpm CLI). */
  regenerate: typeof regenerateLockfile;
}

export interface OpenPr {
  number: number;
  url: string;
  body: string;
}

export interface BranchDeps {
  findOpenPr: (repo: string, branch: string) => Promise<OpenPr | null>;
  /** Head-SHA des Branches oder null (existiert nicht). */
  branchSha: (repo: string, branch: string) => Promise<string | null>;
  createRef: (repo: string, branch: string, sha: string) => Promise<'created' | 'ref-exists'>;
  deleteRef: (repo: string, branch: string) => Promise<void>;
  /** `baseBranch` in `branch` mergen. */
  mergeBase: (repo: string, branch: string, baseBranch: string) => Promise<'merged' | 'up-to-date' | 'conflict'>;
  /** Commit-Messages, die `branch` dem Default-Branch voraus ist; null = unvollständig. */
  aheadCommits: (repo: string, defaultBranch: string, branch: string) => Promise<string[] | null>;
  /** Head-SHA des zuletzt GEMERGTEN PRs dieses Branches oder null. */
  mergedHeadSha: (repo: string, branch: string) => Promise<string | null>;
  /** Merge-Commit mit dem Tree von `baseSha` — Konfliktauflösung ohne Force-Push. */
  resetTreeTo: (repo: string, branch: string, branchSha: string, baseSha: string) => Promise<void>;
  createPr: (
    repo: string,
    opts: { title: string; head: string; base: string; body: string; draft: boolean }
  ) => Promise<{ number: number; url: string }>;
  updatePrBody: (repo: string, number: number, body: string) => Promise<void>;
  closePr: (repo: string, number: number) => Promise<void>;
  listOpenPrs: (repo: string) => Promise<Array<{ number: number; url: string; branch: string }>>;
}

export interface FixResult {
  /** `updated` = offener PR hat neue Commits, `exists` = offen, nichts Neues. */
  status: 'created' | 'updated' | 'exists' | 'skipped' | 'failed';
  prUrl?: string;
  prNumber?: number;
  branch?: string;
  bumped?: string[];
  note?: string;
}

export interface ApplyResult {
  /** Tatsächlich geschriebene Änderungen (leer = kein Commit). */
  changes: string[];
  notes: string[];
  /** Body für einen NEUEN PR. */
  body?: string;
  draft?: boolean;
}

export interface UpdatePlan {
  title: string;
  apply: () => Promise<ApplyResult>;
}

export function defaultFileDeps(): FileDeps {
  return {
    contentsGet: async (repo, filePath, ref) => {
      const file = await ghJsonOrNull<GhFile & { encoding?: string }>(
        `/repos/${OWNER}/${repo}/contents/${filePath}?ref=${encodeURIComponent(ref)}`
      );
      // Über 1 MB liefert die Contents-API leeren Inhalt (encoding "none") —
      // ein Lockfile-Regen auf "" würde alle Versionen neu auflösen.
      if (file?.encoding !== 'none') return file;
      const blob = await ghJsonOrNull<{ content: string }>(`/repos/${OWNER}/${repo}/git/blobs/${file.sha}`);
      if (!blob) throw new Error(`Blob zu ${filePath} nicht lesbar`);
      return { sha: file.sha, content: blob.content };
    },
    contentsPut: async (repo, filePath, branch, blobSha, content, message) => {
      const res = await ghFetch(`/repos/${OWNER}/${repo}/contents/${filePath}`, {
        method: 'PUT',
        body: JSON.stringify({ message, content: b64(content), sha: blobSha, branch }),
      });
      if (!res.ok) throw new Error(`contents-PUT ${filePath} ${res.status}: ${(await res.text()).slice(0, 250)}`);
    },
    regenerate: regenerateLockfile,
  };
}

export function defaultBranchDeps(): BranchDeps {
  const head = (branch: string): string => `${OWNER}:${encodeURIComponent(branch)}`;
  const send = async (path: string, method: string, body?: unknown): Promise<Response> => {
    const res = await ghFetch(path, { method, body: body === undefined ? undefined : JSON.stringify(body) });
    if (!res.ok) throw new Error(`${method} ${path} ${res.status}: ${(await res.text()).slice(0, 200)}`);
    return res;
  };
  return {
    findOpenPr: async (repo, branch) => {
      const prs = await ghJsonOrNull<Array<{ html_url: string; number: number; body: string | null }>>(
        `/repos/${OWNER}/${repo}/pulls?state=open&head=${head(branch)}`
      );
      const pr = prs?.[0];
      return pr ? { number: pr.number, url: pr.html_url, body: pr.body ?? '' } : null;
    },
    branchSha: async (repo, branch) => {
      const ref = await ghJsonOrNull<{ object: { sha: string } }>(`/repos/${OWNER}/${repo}/git/ref/heads/${branch}`);
      return ref?.object.sha ?? null;
    },
    createRef: async (repo, branch, sha) => {
      const res = await ghFetch(`/repos/${OWNER}/${repo}/git/refs`, {
        method: 'POST',
        body: JSON.stringify({ ref: `refs/heads/${branch}`, sha }),
      });
      if (res.ok) return 'created';
      const body = await res.text();
      if (res.status === 422 && /exists/i.test(body)) return 'ref-exists';
      throw new Error(`ref-create ${res.status}: ${body.slice(0, 200)}`);
    },
    deleteRef: async (repo, branch) => {
      const res = await ghFetch(`/repos/${OWNER}/${repo}/git/refs/heads/${branch}`, { method: 'DELETE' });
      // 404/422 "does not exist" = schon weg (idempotent).
      if (res.ok || res.status === 404) return;
      const body = await res.text();
      if (res.status === 422 && /does not exist/i.test(body)) return;
      throw new Error(`ref-delete ${res.status}: ${body.slice(0, 200)}`);
    },
    mergeBase: async (repo, branch, baseBranch) => {
      const res = await ghFetch(`/repos/${OWNER}/${repo}/merges`, {
        method: 'POST',
        body: JSON.stringify({
          base: branch,
          head: baseBranch,
          commit_message: `${COMMIT_PREFIX} merge ${baseBranch} into ${branch}`,
        }),
      });
      if (res.status === 201) return 'merged';
      if (res.status === 204) return 'up-to-date';
      if (res.status === 409) return 'conflict';
      throw new Error(`merge ${res.status}: ${(await res.text()).slice(0, 200)}`);
    },
    aheadCommits: async (repo, defaultBranch, branch) => {
      const cmp = await ghJson<{ total_commits: number; commits: Array<{ commit: { message: string } }> }>(
        `/repos/${OWNER}/${repo}/compare/${defaultBranch}...${branch}`
      );
      if (cmp.total_commits > cmp.commits.length) return null;
      return cmp.commits.map((c) => c.commit.message);
    },
    mergedHeadSha: async (repo, branch) => {
      const prs = await ghJson<Array<{ merged_at: string | null; head: { sha: string } }>>(
        `/repos/${OWNER}/${repo}/pulls?state=closed&sort=updated&direction=desc&head=${head(branch)}`
      );
      return prs.find((p) => p.merged_at)?.head.sha ?? null;
    },
    resetTreeTo: async (repo, branch, branchSha, baseSha) => {
      const base = await ghJson<{ tree: { sha: string } }>(`/repos/${OWNER}/${repo}/git/commits/${baseSha}`);
      const commit = (await (
        await send(`/repos/${OWNER}/${repo}/git/commits`, 'POST', {
          message: `${COMMIT_PREFIX} rebuild ${branch} on top of default branch (merge conflict)`,
          tree: base.tree.sha,
          parents: [branchSha, baseSha],
        })
      ).json()) as { sha: string };
      await send(`/repos/${OWNER}/${repo}/git/refs/heads/${branch}`, 'PATCH', { sha: commit.sha });
    },
    createPr: async (repo, o) => {
      const pr = (await (await send(`/repos/${OWNER}/${repo}/pulls`, 'POST', o)).json()) as {
        html_url: string;
        number: number;
      };
      return { number: pr.number, url: pr.html_url };
    },
    updatePrBody: async (repo, number, body) => {
      await send(`/repos/${OWNER}/${repo}/pulls/${number}`, 'PATCH', { body });
    },
    closePr: async (repo, number) => {
      await send(`/repos/${OWNER}/${repo}/pulls/${number}`, 'PATCH', { state: 'closed' });
    },
    listOpenPrs: async (repo) => {
      const prs = await ghJson<
        Array<{ html_url: string; number: number; head: { ref: string; repo: { full_name: string } | null } }>
      >(`/repos/${OWNER}/${repo}/pulls?state=open&per_page=100`);
      // Nur Branches im eigenen Repo (keine Fork-PRs).
      return prs
        .filter((p) => p.head.repo?.full_name === `${OWNER}/${repo}`)
        .map((p) => ({ number: p.number, url: p.html_url, branch: p.head.ref }));
    },
  };
}

/** true, wenn der Branch außer Scanner-Commits nichts Eigenes trägt. */
export async function onlyScannerCommits(repo: RepoInfo, branch: string, deps: BranchDeps): Promise<boolean> {
  const messages = await deps.aheadCommits(repo.name, repo.defaultBranch, branch);
  return messages !== null && messages.every((m) => m.startsWith(COMMIT_PREFIX));
}

const BODY_MAX = 60_000;

function appendUpdate(body: string, result: ApplyResult): string {
  const section = [
    `### Update ${new Date().toISOString().slice(0, 10)}`,
    ...result.changes.map((c) => `- ${c}`),
    ...result.notes.map((n) => `> ℹ️ ${n}`),
  ].join('\n');
  const next = `${body}\n\n${section}`;
  // GitHub kappt Bodies bei 65536 Zeichen → dann nur den neuesten Stand halten.
  return next.length > BODY_MAX ? (result.body ?? section) : next;
}

/**
 * Einen Update-Branch auf Stand bringen.
 * `plan = null` = heute keine neuen Updates (offener PR bekommt trotzdem main).
 */
export async function syncUpdatePr(
  repo: RepoInfo,
  branch: string,
  plan: UpdatePlan | null,
  deps: BranchDeps = defaultBranchDeps()
): Promise<FixResult> {
  // HARD GUARD: archivierte Repos bekommen nie PRs.
  if (repo.archived) return { status: 'skipped', note: 'Repo archived — kein PR (hard guard)' };
  try {
    const open = await deps.findOpenPr(repo.name, branch);
    if (!open && !plan) return { status: 'skipped', branch, note: 'keine Updates' };

    const headSha = await deps.branchSha(repo.name, repo.defaultBranch);
    if (!headSha) throw new Error(`Default-Branch ${repo.defaultBranch} nicht gefunden`);

    let rebuilt = false;
    if (open) {
      if ((await deps.mergeBase(repo.name, branch, repo.defaultBranch)) === 'conflict') {
        const branchSha = await deps.branchSha(repo.name, branch);
        if (!branchSha || !(await onlyScannerCommits(repo, branch, deps))) {
          return {
            status: 'failed',
            branch,
            prUrl: open.url,
            prNumber: open.number,
            note: `Merge-Konflikt mit ${repo.defaultBranch}, Branch hat fremde Commits — bitte manuell lösen`,
          };
        }
        log(`${repo.name}: Konflikt auf ${branch} — Stand wird auf ${repo.defaultBranch} neu aufgebaut.`);
        await deps.resetTreeTo(repo.name, branch, branchSha, headSha);
        rebuilt = true;
      }
    } else if ((await deps.createRef(repo.name, branch, headSha)) === 'ref-exists') {
      // Branch ohne offenen PR: gemergt, geschlossen oder Crash-Rest.
      const branchSha = await deps.branchSha(repo.name, branch);
      const merged = branchSha !== null && (await deps.mergedHeadSha(repo.name, branch)) === branchSha;
      if (!merged && !(await onlyScannerCommits(repo, branch, deps))) {
        return {
          status: 'failed',
          branch,
          note: `${branch} hat fremde Commits ohne offenen PR — bitte PR öffnen oder Branch löschen`,
        };
      }
      await deps.deleteRef(repo.name, branch);
      if ((await deps.createRef(repo.name, branch, headSha)) === 'ref-exists') {
        return { status: 'failed', branch, note: `Branch ${branch} ließ sich nicht neu aufsetzen` };
      }
    }

    const result: ApplyResult = plan ? await plan.apply() : { changes: [], notes: [] };
    const note = result.notes[0]?.slice(0, 280);

    if (!open) {
      if (result.changes.length === 0) {
        await deps.deleteRef(repo.name, branch);
        return { status: 'skipped', branch, note: note ?? 'keine anwendbaren Updates' };
      }
      const pr = await deps.createPr(repo.name, {
        title: plan!.title,
        head: branch,
        base: repo.defaultBranch,
        body: result.body ?? result.changes.map((c) => `- ${c}`).join('\n'),
        draft: result.draft ?? false,
      });
      return { status: 'created', branch, prUrl: pr.url, prNumber: pr.number, bumped: result.changes };
    }

    const pr = { branch, prUrl: open.url, prNumber: open.number };
    if (result.changes.length === 0) {
      // Nach Neuaufbau nichts mehr offen → alles ist bereits im Default-Branch.
      if (rebuilt && result.notes.length === 0) {
        await deps.closePr(repo.name, open.number);
        await deps.deleteRef(repo.name, branch);
        return { status: 'skipped', branch, note: 'PR überholt — geschlossen' };
      }
      return { ...pr, status: 'exists', note };
    }
    await deps.updatePrBody(
      repo.name,
      open.number,
      rebuilt && result.body ? result.body : appendUpdate(open.body, result)
    );
    return { ...pr, status: 'updated', bumped: result.changes };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    log(`WARN: Update-PR ${repo.name}/${branch} fehlgeschlagen: ${msg}`);
    return { status: 'failed', branch, note: msg.slice(0, 300) };
  }
}

/** Datei-Inhalt als Text (null = fehlt). */
export async function readFile(
  deps: FileDeps,
  repo: string,
  filePath: string,
  ref: string
): Promise<{ sha: string; text: string } | null> {
  const file = await deps.contentsGet(repo, filePath, ref);
  return file ? { sha: file.sha, text: decodeB64(file.content) } : null;
}
