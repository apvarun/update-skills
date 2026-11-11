#!/usr/bin/env node
import { Command, CommanderError } from 'commander';
import { list, check, audit, dedupe, diffSkill, type ListOptions, type Severity } from './index.js';
import { execFileSync } from 'node:child_process';
import { z } from 'zod';

const program = new Command();
program.name('update-skills').description('Review and audit installed agent skills').version('0.1.0').showHelpAfterError().exitOverride();
function common(command: Command) { return command.option('--project', 'project scope only').option('--global', 'global scope only').option('--json', 'JSON output'); }
function opts(o: { project?: boolean; global?: boolean }): ListOptions { return { ...(o.project ? { project: true } : {}), ...(o.global ? { global: true } : {}) }; }
function print(command: string, data: unknown, json: boolean, errors: string[] = []) {
  if (json) console.log(JSON.stringify({ schemaVersion: 1, generatedAt: new Date().toISOString(), tool: { name: 'update-skills', version: '0.1.0' }, status: errors.length ? 'unknown' : 'success', command, data, errors }, null, 2));
  else console.log(typeof data === 'string' ? data : JSON.stringify(data, null, 2));
}
common(program.command('list').description('List installed skills')).action(async o => {
  const skills = await list(opts(o));
  print('list', o.json ? skills : skills.length ? skills.map(s => `${s.name}\t${s.agents.join(',')}\t${s.scope}\t${s.source.uri ?? 'unknown'}\t${s.state}\t${s.canonicalPath}`).join('\n') : 'No skills found.', !!o.json);
});
common(program.command('check').description('Check for upstream changes').option('--all').option('--offline').option('--fail-on <severity>')).action(async o => {
  if (o.failOn) z.enum(['critical','high','medium','low','info','unknown']).parse(o.failOn);
  const report = await check({ ...opts(o), offline: !!o.offline }); print('check', report, !!o.json, report.errors);
  if (report.skills.some(skill => skill.status === 'unknown')) process.exitCode = 3;
});
common(program.command('audit').description('Inspect skill content without executing it').option('--changed').option('--scanner <scanner>', 'builtin or snyk', 'builtin').option('--fail-on <severity>')).action(async o => {
  const levels: Severity[] = ['critical', 'high', 'medium', 'low', 'info', 'unknown'];
  if (o.failOn) z.enum(['critical','high','medium','low','info','unknown']).parse(o.failOn);
  const report = await audit({ ...opts(o), scanner: o.scanner, changed: !!o.changed }); print('audit', report, !!o.json, report.errors);
  if (report.scannerStatus === 'unknown') process.exitCode = 6;
  else if (o.failOn && report.findings.some(f => levels.indexOf(f.severity) <= levels.indexOf(o.failOn))) process.exitCode = 1;
});
common(program.command('dedupe').description('Report exact duplicate skills').option('--exact').option('--similar')).action(async o => {
  const report = await dedupe({ ...opts(o), exact: !!o.exact, similar: !!o.similar }); print('dedupe', report, !!o.json, report.errors); if (report.errors.length) process.exitCode = 6;
});
common(program.command('doctor').description('Check local prerequisites')).action(o => {
  let git = 'unavailable'; try { git = execFileSync('git', ['--version'], { encoding: 'utf8', timeout: 3000 }).trim(); } catch { /* unavailable */ }
  print('doctor', { node: process.version, git, backend: 'unsupported: compatibility has not been verified', scanner: 'builtin' }, !!o.json);
});
common(program.command('update').description('Update selected skills').option('--only <names>').option('--all').option('--yes').option('--dry-run')).action(o => {
  const errors = [!process.stdin.isTTY && !o.only && !(o.all && o.yes) ? 'Non-interactive updates require --only or --all --yes.' : 'Updates are unavailable until provenance, backend compatibility, verification and recovery are implemented.'];
  print('update', { results: [] }, !!o.json, errors); if (!o.json) console.error(errors[0]); process.exitCode = !process.stdin.isTTY && !o.only && !(o.all && o.yes) ? 2 : 6;
});
common(program.command('diff').argument('<skill>').description('Show candidate changes').option('--stat').option('--format <format>', 'unified', 'unified')).action(async (skill, o) => {
  if (o.format !== 'unified') throw new Error('Only unified diff format is supported.');
  const result = await diffSkill(skill, { ...opts(o), stat: !!o.stat });
  const summary = result.changes.map(change => `${change.type}\t${change.path}${change.isBinary ? ' (binary)' : ''}`).join('\n');
  print('diff', o.json ? result : o.stat ? summary || 'No changes.' : result.patch || 'No changes.', !!o.json);
});
try { await program.parseAsync(process.argv); }
catch (error) {
  if (error instanceof CommanderError) { if (error.code !== 'commander.helpDisplayed' && error.code !== 'commander.version') process.exitCode = 2; }
  else { const message = error instanceof Error ? error.message : String(error); if (process.argv.includes('--json')) print('error', null, true, [message]); else console.error(message); process.exitCode = 2; }
}
