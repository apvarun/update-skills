#!/usr/bin/env node
import { Command, CommanderError } from 'commander';
import { list, check, audit, dedupe, diffSkill, createClient, type ListOptions, type Severity } from './index.js';
import { makeJsonReport } from './report.js';
import { toSarif } from './sarif.js';
import { doctor } from './doctor.js';
import { recover } from './recovery.js';
import { cleanup } from './cleanup.js';
import { reviewSourceTrust, acceptSourceTrust } from './trust.js';
import { screenPlan, selectPlan, type UpdatePlan } from './plan.js';
import { createSkillsBackend } from './skills-backend.js';
import { buildReviewRows, runReview } from './tui.js';
import { z } from 'zod';
import { toolVersion } from './version.js';
import { safeJson, safeLine, safeText } from './terminal.js';

const program = new Command();
program.name('update-skills').description('Review and audit installed agent skills').version(toolVersion).showHelpAfterError().exitOverride();
function common(command: Command) { return command.option('--project', 'project scope only').option('--global', 'global scope only').option('--json', 'JSON output'); }
function meetsThreshold(severity: Severity, threshold: Severity): boolean {
  const ranked: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];
  if (severity === 'unknown' || threshold === 'unknown') return severity === threshold;
  return ranked.indexOf(severity) <= ranked.indexOf(threshold);
}
function opts(o: { project?: boolean; global?: boolean; offline?: boolean }): ListOptions { return { ...(o.offline ? { offline: true } : {}), ...(o.project ? { project: true } : {}), ...(o.global ? { global: true } : {}) }; }
function print(command: string, data: unknown, json: boolean, errors: string[] = [], inventory: Awaited<ReturnType<typeof list>> = []) {
  if (json) console.log(safeJson(makeJsonReport(command, data, errors, inventory)));
  else console.log(typeof data === 'string' ? safeText(data) : safeJson(data));
}
common(program.command('list').description('List installed skills')).action(async o => {
  const skills = await list(opts(o));
  print('list', o.json ? skills : skills.length ? ['NAME\tAGENTS\tSCOPE\tSOURCE\tSTATE\tINSTALLED', ...skills.map(s => [s.name, s.agents.join(','), s.scope, s.source.uri ?? 'unknown', s.state, s.canonicalPath].map(safeLine).join('\t'))].join('\n') : 'No skills found.', !!o.json);
});
common(program.command('check').description('Check for upstream changes').option('--all', 'check every discovered skill (the default)').option('--offline').option('--fail-on <severity>')).action(async o => {
  if (o.failOn) z.enum(['critical','high','medium','low','info','unknown']).parse(o.failOn);
  const report = await check({ ...opts(o), offline: o.offline });
  const scan = o.failOn ? await audit({ ...opts(o), changed: true, offline: o.offline }) : undefined;
  const errors = [...report.errors, ...(scan?.errors ?? [])];
  print('check', scan ? { ...report, findings: scan.findings, scannerStatus: scan.scannerStatus } : report, !!o.json, errors, o.json ? await list(opts(o)) : []);
  if (report.skills.some(skill => skill.status === 'unknown') || scan?.scannerStatus === 'unknown') process.exitCode = 3;
  else if (report.skills.some(skill => skill.status === 'unsupported')) process.exitCode = 6;
  else if (o.failOn && scan?.findings.some(finding => meetsThreshold(finding.severity, o.failOn))) process.exitCode = 1;
});
common(program.command('audit').description('Inspect skill content without executing it').option('--changed').option('--scanner <scanner>', 'builtin or snyk (Snyk uploads skill content)').option('--offline').option('--format <format>', 'text or sarif', 'text').option('--fail-on <severity>')).action(async o => {
  if (o.failOn) z.enum(['critical','high','medium','low','info','unknown']).parse(o.failOn);
  if (!['text', 'sarif'].includes(o.format) || (o.json && o.format === 'sarif')) throw new Error('Choose --json or --format sarif.');
  const report = await audit({ ...opts(o), scanner: o.scanner, changed: !!o.changed, offline: o.offline }); if (o.format === 'sarif') console.log(safeJson(toSarif(report, await list(opts(o)), { changed: !!o.changed })));
  else print('audit', report, !!o.json, report.errors, o.json ? await list(opts(o)) : []);
  if (report.scannerStatus === 'unknown') process.exitCode = report.scannerFailure === 'unsupported' ? 6 : 3;
  else if (o.failOn && report.findings.some(f => meetsThreshold(f.severity, o.failOn))) process.exitCode = 1;
});
common(program.command('dedupe').description('Report exact duplicate skills').option('--exact').option('--similar')).action(async o => {
  const report = await dedupe({ ...opts(o), exact: !!o.exact, similar: !!o.similar }); print('dedupe', report, !!o.json, report.errors, o.json ? await list(opts(o)) : []); if (report.errors.length) process.exitCode = 6;
});
common(program.command('doctor').description('Check local prerequisites')).action(async o => {
  const report = await doctor(opts(o)); print('doctor', report, !!o.json, report.errors);
  if (!report.backend.supported || !report.node.supported) process.exitCode = 6;
  else if (!report.git.available || report.errors.length) process.exitCode = 3;
});
common(program.command('update').description('Review and apply selected updates').option('--only <names>').option('--all').option('--yes').option('--dry-run').option('--offline')).action(async o => {
  const interactive = !!process.stdin.isTTY && !!process.stdout.isTTY && !o.json;
  if (o.only && o.all) throw new Error('Choose either --only or --all.');
  if (!interactive && (!(o.only || o.all) || !(o.yes || o.dryRun))) {
    const errors = ['Non-interactive updates require --only or --all, plus --yes to apply.'];
    print('update', null, !!o.json, errors); if (!o.json) console.error(errors[0]); process.exitCode = 2; return;
  }
  const discovery = opts(o); const inventory = await list(discovery); const checked = await check(discovery); const client = createClient(discovery); const backend = createSkillsBackend(discovery);
  let ids: string[]; let reviewedPlan: UpdatePlan | undefined;
  if (o.only) {
    ids = o.only.split(',').map((name: string) => name.trim()).filter(Boolean);
    if (!ids.length) throw new Error('--only requires at least one skill name or ID.');
  } else if (o.all) {
    ids = checked.skills.filter(skill => skill.status === 'update_available').map(skill => skill.skillId);
  } else {
    const available = inventory.filter(skill => checked.skills.some(candidate => candidate.skillId === skill.id && candidate.status === 'update_available'));
    if (!available.length) { print('update', { results: [], message: 'No resolvable updates available.' }, !!o.json); if (checked.skills.some(candidate => candidate.status === 'unknown')) process.exitCode = 3; return; }
    reviewedPlan = await screenPlan(await client.plan(available.map(skill => skill.id)), inventory, backend);
    const rows = buildReviewRows(inventory, checked, reviewedPlan);
    const selected = await runReview(rows, async row => {
      const item = reviewedPlan!.items.find(value => value.skillId === row.skill.id);
      if (!item?.source.commit) throw new Error('No reviewed candidate is available.');
      const diff = await diffSkill(row.skill.id, discovery);
      if (diff.commit !== item.source.commit || diff.candidateDigest !== item.candidateDigest) throw new Error('Candidate changed since review; restart the update.');
      const lines = (diff.patch || 'No textual changes.').split('\n');
      return `${row.skill.name} — ${item.source.commit}${item.fromCache ? ` (cached ${item.resolvedAt})` : ''}\n${lines.slice(0, 200).join('\n')}${lines.length > 200 ? '\n[Diff view truncated; use the diff command for more.]' : ''}`;
    });
    if (!selected) { console.log('Update cancelled.'); return; }
    ids = selected;
  }
  const unknown = o.all ? checked.skills.filter(skill => skill.status === 'unknown').map(skill => `${skill.skillId}: ${skill.reason ?? 'Source resolution failed.'}`) : [];
  if (!ids.length) { print('update', { results: [], message: 'No resolvable updates available.' }, !!o.json, unknown); if (unknown.length) process.exitCode = 3; return; }
  const review = reviewedPlan ? selectPlan(reviewedPlan, ids) : await screenPlan(await client.plan(ids), inventory, backend);
  const details = await Promise.all(review.items.map(async item => {
    const skill = inventory.find(value => value.id === item.skillId);
    let changedFiles = checked.skills.find(value => value.skillId === item.skillId && value.candidateCommit === item.source.commit && value.candidateDigest === item.candidateDigest)?.changedFiles ?? [];
    if (item.decision === 'selected') {
      const current = await diffSkill(item.skillId, { ...discovery, stat: true });
      if (current.commit !== item.source.commit || current.candidateDigest !== item.candidateDigest) throw new Error('Candidate changed since review; restart the update.');
      changedFiles = current.changes;
    }
    return { ...item, name: skill?.name, path: skill?.canonicalPath, changedFiles, warnings: review.findings.filter(finding => finding.skillId === item.skillId) };
  }));
  if (o.dryRun) { const errors = [...unknown, ...review.items.filter(item => item.decision === 'blocked').map(item => `${item.skillId}: ${item.reasons.join(' ')}`)]; print('update', { dryRun: true, plan: review, details }, !!o.json, errors, inventory); if (review.items.some(item => item.decision === 'blocked')) process.exitCode = 5; else if (unknown.length) process.exitCode = 3; return; }
  if (interactive && !o.yes) {
    console.log(safeJson({ planId: review.planId, details, backup: 'Backups are retained in local update-skills state; recovery is best effort.' }));
    const { createInterface } = await import('node:readline/promises');
    const prompt = createInterface({ input: process.stdin, output: process.stdout });
    let answer: string;
    try { answer = await prompt.question('Apply selected updates? Type yes to confirm: '); } finally { prompt.close(); }
    if (answer.trim().toLowerCase() !== 'yes') { console.log('Update cancelled.'); return; }
  }
  const results = await client.apply(review);
  const errors = [...unknown, ...results.filter(result => result.interrupted || result.status === 'failed' || result.status === 'rolled_back' || result.status === 'blocked').map(result => `${result.skillId}: ${result.error ?? result.status}`)];
  print('update', { planId: review.planId, results, findings: review.findings }, !!o.json, errors, inventory);
  if (results.some(result => result.status === 'failed' || result.status === 'rolled_back')) process.exitCode = 4;
  else if (results.some(result => result.interrupted)) process.exitCode = 130;
  else if (results.some(result => result.status === 'blocked')) process.exitCode = 5;
  else if (unknown.length) process.exitCode = 3;
});
common(program.command('trust-source').argument('<skill>').description('Review and accept an intentional source change').option('--yes').option('--dry-run')).action(async (skill, o) => {
  const interactive = !!process.stdin.isTTY && !!process.stdout.isTTY && !o.json;
  if (!o.dryRun && !o.yes && !interactive) { const errors = ['Non-interactive source trust requires --yes.']; print('trust-source', null, !!o.json, errors); if (!o.json) console.error(errors[0]); process.exitCode = 2; return; }
  const review = await reviewSourceTrust(skill, opts(o));
  if (o.dryRun) { print('trust-source', { dryRun: true, review }, !!o.json); return; }
  if (interactive && !o.yes) {
    console.log(safeJson(review));
    const { createInterface } = await import('node:readline/promises'); const prompt = createInterface({ input: process.stdin, output: process.stdout });
    let answer: string; try { answer = await prompt.question('Accept this source change? Type yes to confirm: '); } finally { prompt.close(); }
    if (answer.trim().toLowerCase() !== 'yes') { console.log('Source change not accepted.'); return; }
  }
  const result = await acceptSourceTrust(review, opts(o)); print('trust-source', result, !!o.json);
});
common(program.command('recover').argument('<operation-id>').argument('<skill-id>').description('Restore a verified retained backup').option('--replace-incomplete', 'after an interrupted update, move the incomplete installation aside and restore the backup')).action(async (operationId, skillId, o) => {
  try { const result = await recover(operationId, skillId, { ...opts(o), replaceIncomplete: !!o.replaceIncomplete }); print('recover', result, !!o.json); }
  catch (error) { const message = error instanceof Error ? error.message : 'Recovery failed.'; print('recover', null, !!o.json, [message]); if (!o.json) console.error(safeText(message)); process.exitCode = /changed|overwrite|later update/i.test(message) ? 5 : 4; }
});
program.command('cleanup').description('List folders retained by earlier updates and remove unchanged ones').option('--yes', 'remove the folders reported as removable').option('--json', 'JSON output').action(async o => {
  print('cleanup', await cleanup({ apply: !!o.yes }), !!o.json);
});
common(program.command('diff').argument('<skill>').description('Show candidate changes').option('--stat').option('--offline').option('--format <format>', 'unified', 'unified')).action(async (skill, o) => {
  if (o.format !== 'unified') throw new Error('Only unified diff format is supported.');
  const result = await diffSkill(skill, { ...opts(o), stat: !!o.stat });
  const summary = result.changes.map(change => `${change.type}\t${safeLine(change.path)}${change.isBinary ? ' (binary)' : ''}`).join('\n');
  print('diff', o.json ? result : o.stat ? summary || 'No changes.' : result.patch || 'No changes.', !!o.json, [], o.json ? await list(opts(o)) : []);
});
try { await program.parseAsync(process.argv); }
catch (error) {
  if (error instanceof CommanderError) { if (error.code !== 'commander.helpDisplayed' && error.code !== 'commander.version') { if (process.argv.includes('--json')) print('error', null, true, [error.message]); process.exitCode = 2; } }
  else { const message = error instanceof Error ? error.message : String(error); if (process.argv.includes('--json')) print('error', null, true, [message]); else console.error(safeText(message)); process.exitCode = /(?:fetch failed|source resolution|unavailable offline|timed out)/i.test(message) ? 3 : 2; }
}
