import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';

const ownerName = 'owner.json';
const signals: NodeJS.Signals[] = ['SIGINT', 'SIGTERM', 'SIGHUP'];
/** Releases the locks. `interrupted` reports a termination signal deferred while they were held. */
export interface ReleaseLocks { (): Promise<void>; interrupted(): boolean }

async function describeOwner(lock: string): Promise<string> {
  try {
    const { pid, host, startedAt } = JSON.parse(await fs.readFile(path.join(lock, ownerName), 'utf8')) as Record<string, unknown>;
    if (!Number.isInteger(pid) || (pid as number) <= 0 || typeof host !== 'string' || typeof startedAt !== 'string') return '';
    let stopped = false;
    if (host === os.hostname()) try { process.kill(pid as number, 0); } catch (error) { stopped = (error as NodeJS.ErrnoException).code === 'ESRCH'; }
    return ` (process ${pid} on ${host}, started ${startedAt}${stopped ? '; that process is no longer running' : ''})`;
  } catch { return ''; }
}
async function removeLock(lock: string): Promise<void> {
  await fs.rm(path.join(lock, ownerName), { force: true }).catch(() => {});
  await fs.rmdir(lock).catch(() => {});
}
/** A lock is never taken over automatically: the message tells the user how to clear a stale one. */
async function createLock(lock: string, kind: 'write' | 'installation'): Promise<void> {
  try { await fs.mkdir(lock, { mode: 0o700 }); }
  catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error;
    throw new Error(`Another update session holds the ${kind} lock at ${lock}${await describeOwner(lock)}. If no update-skills process is running, delete that directory and retry.`);
  }
  try { await fs.writeFile(path.join(lock, ownerName), JSON.stringify({ pid: process.pid, host: os.hostname(), startedAt: new Date().toISOString() }), { flag: 'wx', mode: 0o600 }); }
  catch (error) { await removeLock(lock); throw error; }
}

/** Acquire the state-session and canonical-installation locks in a stable order. */
export async function acquireWriteLocks(root: string, installations: string[]): Promise<ReleaseLocks> {
  await fs.mkdir(root, { recursive: true, mode: 0o700 });
  const locks: string[] = [];
  let interrupted = false;
  // Stopping between two writes would leave a skill half replaced and the locks behind.
  const defer = (signal: NodeJS.Signals) => { interrupted = true; process.stderr.write(`\n${signal} received; finishing the current step before stopping.\n`); };
  for (const signal of signals) process.on(signal, defer);
  const release = Object.assign(async () => {
    for (const lock of locks.splice(0).reverse()) await removeLock(lock);
    for (const signal of signals) process.off(signal, defer);
  }, { interrupted: () => interrupted });
  try {
    const stateLock = path.join(root, 'write.lock');
    await createLock(stateLock, 'write'); locks.push(stateLock);
    for (const installation of [...new Set(installations)].sort()) {
      const normalized = process.platform === 'win32' ? installation.toLowerCase() : installation;
      const token = createHash('sha256').update(normalized).digest('hex').slice(0, 24);
      const lock = path.join(path.dirname(installation), `.update-skills-lock-${token}`);
      await createLock(lock, 'installation'); locks.push(lock);
    }
    return release;
  } catch (error) { await release(); throw error; }
}
