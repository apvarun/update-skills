import { emitKeypressEvents } from 'node:readline';
import type { ReadStream, WriteStream } from 'node:tty';
import type { CheckReport, SecurityFinding, SkillInstallation } from './index.js';
import type { UpdatePlan } from './plan.js';

export interface ReviewRow { skill: SkillInstallation; candidate: CheckReport['skills'][number] | undefined; decision: 'selected' | 'blocked' | 'unknown'; fromCache?: boolean; reasons: string[]; findings: SecurityFinding[] }
const severityOrder = ['critical', 'high', 'medium', 'low', 'info', 'unknown'];
const safe = (text: string) => text.replace(/[\x00-\x08\x0b-\x1f\x7f-\x9f]/g, '');

/** State is separate from terminal rendering, so disabled rows cannot be selected. */
export class ReviewSelection {
  cursor = 0;
  readonly selected = new Set<string>();
  constructor(readonly rows: ReviewRow[]) {}
  move(delta: number): void { if (this.rows.length) this.cursor = (this.cursor + delta + this.rows.length) % this.rows.length; }
  toggle(): void { const row = this.rows[this.cursor]; if (!row || row.decision !== 'selected') return; if (this.selected.has(row.skill.id)) this.selected.delete(row.skill.id); else this.selected.add(row.skill.id); }
  all(): void { for (const row of this.rows) if (row.decision === 'selected') this.selected.add(row.skill.id); }
  none(): void { this.selected.clear(); }
}
export function buildReviewRows(inventory: SkillInstallation[], checked: CheckReport, plan: UpdatePlan): ReviewRow[] {
  return inventory.map(skill => {
    const candidate = checked.skills.find(item => item.skillId === skill.id);
    const item = plan.items.find(value => value.skillId === skill.id);
    return { skill, candidate, fromCache: item?.fromCache, decision: item?.decision === 'selected' ? 'selected' : item?.decision === 'blocked' ? 'blocked' : 'unknown', reasons: item?.reasons ?? [], findings: plan.findings.filter(finding => finding.skillId === skill.id) };
  });
}

/** Read keys until review or cancellation, restoring the terminal on every exit. */
export async function runReview(rows: ReviewRow[], showDiff: (row: ReviewRow) => Promise<string>, streams: { input: ReadStream; output: WriteStream } = { input: process.stdin, output: process.stdout }): Promise<string[] | null> {
  const { input, output } = streams; const selection = new ReviewSelection(rows);
  const wasRaw = input.isRaw; const wasPaused = input.isPaused();
  let detail: string | null = null; let busy = false; let message = '';
  const draw = () => {
    if (detail !== null) { output.write(`\x1b[2J\x1b[H${safe(detail)}\n\nPress any key to return\n`); return; }
    const height = Math.max(4, (output.rows || 24) - 8);
    const start = Math.max(0, Math.min(selection.cursor - Math.floor(height / 2), rows.length - height));
    const lines = ['update-skills — Update Review', `${rows.length} skills · ${rows.filter(row => row.candidate?.status === 'update_available').length} updates · ${rows.filter(row => row.decision === 'blocked').length} blocked`, '', '    SELECT  SKILL                     CHANGE             SECURITY  STATE'];
    rows.slice(start, start + height).forEach((row, offset) => {
      const finding = [...row.findings].sort((a, b) => severityOrder.indexOf(a.severity) - severityOrder.indexOf(b.severity))[0];
      const securityUnknown = row.reasons.some(reason => /security status is unknown|security scan failed/i.test(reason));
      const security = securityUnknown ? 'unknown' : finding?.severity ?? (row.decision !== 'selected' ? 'unknown' : 'none');
      const check = row.decision !== 'selected' ? '[-]' : selection.selected.has(row.skill.id) ? '[x]' : '[ ]';
      lines.push(`${start + offset === selection.cursor ? ' >' : '  '}  ${check}     ${safe(row.skill.name).slice(0, 24).padEnd(24)}  ${`${row.candidate?.status ?? 'unknown'}${row.fromCache ? '*' : ''}`.padEnd(17)}  ${security.padEnd(8)}  ${row.skill.state}`);
    });
    lines.push('', `${selection.selected.size} selected${message ? ` — ${safe(message)}` : ''}`, '↑/↓ Move  Space Select  D Diff  S Security  A Eligible  N None  Enter Review  Q Quit', ...(rows.some(row => row.fromCache) ? ['* Cached candidate; open Diff for its resolution time.'] : []));
    output.write(`\x1b[2J\x1b[H${lines.join('\n')}\n`);
  };
  emitKeypressEvents(input); input.setRawMode(true); input.resume();
  try {
    return await new Promise<string[] | null>((resolve, reject) => {
      const finish = (value: string[] | null) => { input.off('keypress', keypress); input.off('end', ended); resolve(value); };
      const ended = () => finish(null);
      const keypress = (value: string | undefined, key: { name?: string; ctrl?: boolean } = {}) => {
        if (busy) return;
        if (detail !== null) { detail = null; message = ''; draw(); return; }
        const name = key.name ?? value?.toLowerCase();
        if (name === 'q' || (name === 'c' && key.ctrl)) { finish(null); return; }
        if (name === 'up' || name === 'k') selection.move(-1);
        else if (name === 'down' || name === 'j') selection.move(1);
        else if (name === 'space') selection.toggle();
        else if (name === 'a') selection.all();
        else if (name === 'n') selection.none();
        else if (name === 'return' || name === 'enter') { if (selection.selected.size) { finish([...selection.selected]); return; } message = 'Select at least one eligible update.'; }
        else if (name === 's') {
          const row = rows[selection.cursor];
          detail = row ? `${row.skill.name} — security\n${row.findings.length ? JSON.stringify(row.findings, null, 2) : row.decision !== 'selected' ? 'Security status unknown.' : 'No findings from enabled scanners.'}${row.reasons.length ? `\n\n${row.reasons.join('\n')}` : ''}` : 'No skill selected.';
        } else if (name === 'd') {
          const row = rows[selection.cursor];
          if (row) { busy = true; message = 'Loading diff…'; draw(); void showDiff(row).then(result => { detail = result; }, error => { detail = `Diff unavailable: ${error instanceof Error ? error.message : 'unknown error'}`; }).finally(() => { busy = false; draw(); }); return; }
        }
        draw();
      };
      input.on('keypress', keypress); input.once('end', ended);
      try { draw(); } catch (error) { input.off('keypress', keypress); input.off('end', ended); reject(error); }
    });
  } finally { input.setRawMode(!!wasRaw); if (wasPaused) input.pause(); output.write('\x1b[0m\n'); }
}
