import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash, randomUUID } from 'node:crypto';
import type { SourceRef } from './index.js';
import { z } from 'zod';

const Digest = z.string().regex(/^sha256:[a-f0-9]{64}$/);
const SourceIdentitySchema = z.object({ provider: z.enum(['github', 'git', 'local', 'unknown']), uri: z.string().nullable(), ref: z.string().nullable(), relativePath: z.string().nullable() }).strict();
const StateSchema = z.object({ schemaVersion: z.literal(1), baselines: z.record(z.string(), z.object({ configuredDigest: Digest, installedDigest: Digest }).strict()), provenance: z.record(z.string().regex(/^[a-f0-9]{64}$/), z.object({ skillId: z.string().regex(/^skill:[a-f0-9]{24}$/), source: SourceIdentitySchema, configuredDigest: Digest }).strict()).default({}) }).strict();
export function physicalKey(canonicalPath: string): string { const normalized = process.platform === 'win32' ? canonicalPath.toLowerCase() : canonicalPath; return createHash('sha256').update(normalized).digest('hex'); }
export function sourceIdentity(source: SourceRef) { return { provider: source.provider, uri: source.uri, ref: source.ref, relativePath: source.relativePath }; }
export function sameProvenance(left: { source: ReturnType<typeof sourceIdentity>; configuredDigest: string }, right: { source: ReturnType<typeof sourceIdentity>; configuredDigest: string }): boolean { return JSON.stringify(left) === JSON.stringify(right); }
export function provenanceDigest(source: SourceRef, configuredDigest: string): string { return `sha256:${createHash('sha256').update(JSON.stringify({ source: sourceIdentity(source), configuredDigest })).digest('hex')}`; }
type State = z.infer<typeof StateSchema>;
async function readStateFile(file: string): Promise<State> {
  try { return StateSchema.parse(JSON.parse(await fs.readFile(file, 'utf8'))); }
  catch (error) { if ((error as NodeJS.ErrnoException).code === 'ENOENT') return { schemaVersion: 1, baselines: {}, provenance: {} }; throw new Error('Update-skills baseline state is invalid or unreadable.'); }
}
async function writeState(root: string, state: State): Promise<void> {
  const data = JSON.stringify(StateSchema.parse(state), null, 2) + '\n';
  const temp = path.join(root, `.baselines-${randomUUID()}.tmp`);
  try { await fs.writeFile(temp, data, { flag: 'wx', mode: 0o600 }); await fs.rename(temp, path.join(root, 'baselines.json')); }
  finally { await fs.rm(temp, { force: true }).catch(() => {}); }
}
export function defaultStateDir(home = os.homedir()): string {
  return process.env.XDG_STATE_HOME ? path.join(process.env.XDG_STATE_HOME, 'update-skills') : process.platform === 'win32' && process.env.LOCALAPPDATA ? path.join(process.env.LOCALAPPDATA, 'update-skills') : path.join(home, '.local', 'state', 'update-skills');
}
export async function readState(root: string): Promise<State> { return readStateFile(path.join(root, 'baselines.json')); }
/** Called while the update write lock is held. */
export async function recordBaseline(root: string, skillId: string, configuredDigest: string, installedDigest: string, canonicalPath: string, source: SourceRef): Promise<void> {
  const state = await readState(root); state.baselines[skillId] = { configuredDigest, installedDigest };
  state.provenance[physicalKey(canonicalPath)] = { skillId, source: sourceIdentity(source), configuredDigest };
  await writeState(root, state);
}
export async function readSnapshotBaseline(snapshotFile: string, skillId: string): Promise<State['baselines'][string] | undefined> { return (await readStateFile(snapshotFile)).baselines[skillId]; }
/** Restore only this installation's prior baseline, preserving unrelated updates. */
export async function restoreBaseline(root: string, skillId: string, snapshotFile: string, canonicalPath: string): Promise<void> {
  const state = await readState(root); const previous = await readStateFile(snapshotFile);
  if (previous.baselines[skillId]) state.baselines[skillId] = previous.baselines[skillId];
  else delete state.baselines[skillId];
  const key = physicalKey(canonicalPath);
  if (previous.provenance[key]) state.provenance[key] = previous.provenance[key]; else delete state.provenance[key];
  await writeState(root, state);
}

export interface OperationEvent {
  schemaVersion: 1;
  operationId: string;
  skillId: string;
  timestamp: string;
  phase: 'started' | 'updated' | 'rolled_back' | 'failed' | 'recovered' | 'source_trust_started' | 'source_trusted';
  canonicalPath: string;
  backupPath: string;
  beforeDigest: string;
  candidateDigest: string;
  previousProvenanceDigest?: string;
  provenanceDigest?: string;
  retainedPath?: string;
  displacedPath?: string;
  retainedMetadataPaths?: string[];
  metadata?: { path: string; backupPath: string; beforeDigest: string; afterDigest: string; mode: number }[];
}
/** Append one local event under the write-session lock; no skill contents are logged. */
export async function appendOperation(root: string, event: OperationEvent): Promise<void> {
  const { constants } = await import('node:fs');
  const flags = constants.O_WRONLY | constants.O_CREAT | constants.O_APPEND | (constants.O_NOFOLLOW ?? 0);
  const handle = await fs.open(path.join(root, 'operations.jsonl'), flags, 0o600);
  try { await handle.writeFile(`${JSON.stringify(event)}\n`); await handle.sync(); }
  finally { await handle.close(); }
}

const EventSchema = z.object({ schemaVersion: z.literal(1), operationId: z.uuid(), skillId: z.string().regex(/^skill:[a-f0-9]{24}$/), timestamp: z.iso.datetime(), phase: z.enum(['started', 'updated', 'rolled_back', 'failed', 'recovered', 'source_trust_started', 'source_trusted']), canonicalPath: z.string(), backupPath: z.string(), beforeDigest: Digest, candidateDigest: Digest, previousProvenanceDigest: Digest.optional(), provenanceDigest: Digest.optional(), retainedPath: z.string().optional(), displacedPath: z.string().optional(), retainedMetadataPaths: z.array(z.string()).optional(), metadata: z.array(z.object({ path: z.string(), backupPath: z.string(), beforeDigest: Digest, afterDigest: Digest, mode: z.number().int().min(0).max(0o777) }).strict()).optional() }).strict();
/** Updates that never recorded a final outcome and may need recovery. */
export async function unfinishedUpdates(root: string): Promise<OperationEvent[]> {
  let events: OperationEvent[];
  try { events = await readOperations(root); }
  catch (error) { if ((error as NodeJS.ErrnoException).code === 'ENOENT') return []; throw error; }
  const latest = new Map(events.filter(event => event.phase === 'started').map(event => [event.skillId, event]));
  return [...latest.values()].filter(start => !events.some(event => event.operationId === start.operationId && event.skillId === start.skillId && ['updated', 'rolled_back', 'recovered'].includes(event.phase)));
}
export async function readOperations(root: string): Promise<OperationEvent[]> {
  const file = path.join(root, 'operations.jsonl');
  const stat = await fs.stat(file); if (stat.size > 10_000_000) throw new Error('Operation log exceeds the recovery limit.');
  const content = await fs.readFile(file, 'utf8');
  try { return content.split('\n').filter(Boolean).map(line => EventSchema.parse(JSON.parse(line))); }
  catch { throw new Error('Operation log is invalid or incomplete.'); }
}
