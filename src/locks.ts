import { promises as fs } from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';

/** Acquire the state-session and canonical-installation locks in a stable order. */
export async function acquireWriteLocks(root: string, installations: string[]): Promise<() => Promise<void>> {
  await fs.mkdir(root, { recursive: true, mode: 0o700 });
  const stateLock = path.join(root, 'write.lock');
  try { await fs.mkdir(stateLock, { mode: 0o700 }); }
  catch (error) { if ((error as NodeJS.ErrnoException).code === 'EEXIST') throw new Error('Another update session holds the write lock.'); throw error; }
  const locks: string[] = [];
  const release = async () => {
    for (const lock of locks.reverse()) await fs.rmdir(lock).catch(() => {});
    await fs.rmdir(stateLock).catch(() => {});
  };
  try {
    for (const installation of [...new Set(installations)].sort()) {
      const normalized = process.platform === 'win32' ? installation.toLowerCase() : installation;
      const token = createHash('sha256').update(normalized).digest('hex').slice(0, 24);
      const lock = path.join(path.dirname(installation), `.update-skills-lock-${token}`);
      try { await fs.mkdir(lock, { mode: 0o700 }); }
      catch (error) { if ((error as NodeJS.ErrnoException).code === 'EEXIST') throw new Error('Another update session holds the installation lock.'); throw error; }
      locks.push(lock);
    }
    return release;
  } catch (error) { await release(); throw error; }
}
