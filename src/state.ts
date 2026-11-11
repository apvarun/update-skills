import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import { z } from 'zod';

const Digest = z.string().regex(/^sha256:[a-f0-9]{64}$/);
const StateSchema = z.object({ schemaVersion: z.literal(1), baselines: z.record(z.string(), z.object({ configuredDigest: Digest, installedDigest: Digest }).strict()) }).strict();
type State = z.infer<typeof StateSchema>;
export function defaultStateDir(home = os.homedir()): string {
  return process.env.XDG_STATE_HOME ? path.join(process.env.XDG_STATE_HOME, 'update-skills') : process.platform === 'win32' && process.env.LOCALAPPDATA ? path.join(process.env.LOCALAPPDATA, 'update-skills') : path.join(home, '.local', 'state', 'update-skills');
}
export async function readState(root: string): Promise<State> {
  try { return StateSchema.parse(JSON.parse(await fs.readFile(path.join(root, 'baselines.json'), 'utf8'))); }
  catch (error) { if ((error as NodeJS.ErrnoException).code === 'ENOENT') return { schemaVersion: 1, baselines: {} }; throw new Error('Update-skills baseline state is invalid or unreadable.'); }
}
/** Called while the update write lock is held. */
export async function recordBaseline(root: string, skillId: string, configuredDigest: string, installedDigest: string): Promise<void> {
  const state = await readState(root);
  state.baselines[skillId] = { configuredDigest, installedDigest };
  const data = JSON.stringify(StateSchema.parse(state), null, 2) + '\n';
  const temp = path.join(root, `.baselines-${randomUUID()}.tmp`);
  try { await fs.writeFile(temp, data, { flag: 'wx', mode: 0o600 }); await fs.rename(temp, path.join(root, 'baselines.json')); }
  finally { await fs.rm(temp, { force: true }).catch(() => {}); }
}

export interface OperationEvent {
  schemaVersion: 1;
  operationId: string;
  skillId: string;
  timestamp: string;
  phase: 'started' | 'updated' | 'rolled_back' | 'failed';
  canonicalPath: string;
  backupPath: string;
  beforeDigest: string;
  candidateDigest: string;
}
/** Append one local event under the write-session lock; no skill contents are logged. */
export async function appendOperation(root: string, event: OperationEvent): Promise<void> {
  const { constants } = await import('node:fs');
  const flags = constants.O_WRONLY | constants.O_CREAT | constants.O_APPEND | (constants.O_NOFOLLOW ?? 0);
  const handle = await fs.open(path.join(root, 'operations.jsonl'), flags, 0o600);
  try { await handle.writeFile(`${JSON.stringify(event)}\n`); await handle.sync(); }
  finally { await handle.close(); }
}
