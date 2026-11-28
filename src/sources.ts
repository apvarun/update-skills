import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { manifest, parseSkillMetadata, type SkillInstallation } from './index.js';
import { defaultCacheDir, readCandidateCache, writeCandidateCache } from './cache.js';
import { isBinaryContent } from './content.js';

const exec = promisify(execFile);
const sha = (data: string | Buffer) => createHash('sha256').update(data).digest('hex');
const cmp = (a: string, b: string) => a < b ? -1 : a > b ? 1 : 0;
function gitEnvironment(remote: boolean): NodeJS.ProcessEnv {
  const env = Object.fromEntries(Object.entries(process.env).filter(([key]) => !key.toUpperCase().startsWith('GIT_')));
  return { ...env, GIT_TERMINAL_PROMPT: '0', GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: process.platform === 'win32' ? 'NUL' : '/dev/null', GIT_ALLOW_PROTOCOL: remote ? 'https:http:ssh' : '', GIT_NO_LAZY_FETCH: '1', GIT_NO_REPLACE_OBJECTS: '1', GIT_ASKPASS: '', SSH_ASKPASS: '' };
}
export class UnsafeCandidateError extends Error { constructor(public readonly file: string) { super('Unsafe candidate path or symlink'); this.name = 'UnsafeCandidateError'; } }
export interface FileChange { path: string; type: 'added' | 'modified' | 'deleted'; beforeDigest?: string; afterDigest?: string; isBinary: boolean; beforeExecutable?: boolean; afterExecutable?: boolean }
export interface ResolvedCandidate { skillId: string; commit: string; candidateDigest: string; changedFiles: FileChange[]; files: Map<string, Buffer>; executableFiles: string[]; resolvedAt: string; fromCache: boolean }

/** Resolve a local Git repository using only immutable objects; no checkout or scripts. */
export async function resolveLocalGit(skill: SkillInstallation, timeout = 15000, verifyObjects = false): Promise<ResolvedCandidate> {
  const { uri, ref, relativePath } = skill.source;
  if (!uri || !ref || !relativePath) throw new Error('Source URI, ref and relative path are required');
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(uri) || /^[^/]+@[^:]+:/.test(uri)) throw new Error('Remote Git resolution is not implemented');
  const repositoryRoot = relativePath === '.';
  if (!repositoryRoot && (relativePath.startsWith('/') || relativePath.split(/[\\/]/).some(p => !p || p === '.' || p === '..') || relativePath.includes('\\'))) throw new Error('Unsafe source path');
  const deadline = Date.now() + timeout;
  const git = async (args: string[], maxBuffer = 50_000_000) => {
    const remaining = deadline - Date.now();
    if (remaining <= 0) throw new Error('Git resolution timed out');
    return (await exec('git', ['-C', path.resolve(uri), ...args], { encoding: 'buffer', timeout: remaining, maxBuffer, env: gitEnvironment(false) })).stdout;
  };
  const commit = (await git(['rev-parse', '--verify', '--end-of-options', `${ref}^{commit}`], 1024)).toString().trim();
  if (!/^[a-f0-9]{40,64}$/.test(commit)) throw new Error('Invalid resolved commit');
  if (verifyObjects) await git(['fsck', '--no-reflogs', '--strict', commit], 1_000_000);
  const tree = (await git(['ls-tree', '-rz', '--full-tree', commit, ...(repositoryRoot ? [] : ['--', relativePath])], 5_000_000)).toString('utf8');
  const entries = tree.split('\0').filter(Boolean);
  if (entries.length > 5000) throw new Error('Candidate exceeds file count limit');
  const files = new Map<string, Buffer>(); const executableFiles: string[] = []; const folded = new Map<string, string>(); let total = 0;
  for (const entry of entries) {
    const match = /^(\d+) (\w+) ([a-f0-9]+)\t([\s\S]+)$/.exec(entry);
    if (!match) throw new Error('Invalid Git tree entry');
    const sourcePath = match[4] ?? '';
    if (!repositoryRoot && !sourcePath.startsWith(`${relativePath}/`)) throw new UnsafeCandidateError(sourcePath);
    const name = repositoryRoot ? sourcePath : sourcePath.slice(relativePath.length + 1);
    if (!name || name.split('/').some(p => !p || p === '.' || p === '..' || p === '.git' || p.includes('\\'))) throw new UnsafeCandidateError(name || '(root)');
    if (match[2] !== 'blob' || !['100644', '100755'].includes(match[1] ?? '')) throw new UnsafeCandidateError(name);
    if (name.split('/').some(part => ['.git', '.hg', '.svn', 'node_modules', '.cache'].includes(part))) continue;
    const parts = name.split('/');
    for (let index = 0; index < parts.length; index++) {
      const part = parts[index]!;
      if (/[<>:"|?*\x00-\x1f]/.test(part) || /[. ]$/.test(part) || /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(part)) throw new UnsafeCandidateError(name);
      const prefix = parts.slice(0, index + 1).join('/');
      const normalized = prefix.normalize('NFC').toLowerCase();
      const previous = folded.get(normalized);
      if (previous && previous !== prefix) throw new UnsafeCandidateError(name);
      folded.set(normalized, prefix);
    }
    const data = await git(['cat-file', 'blob', match[3] ?? ''], 10_000_001);
    total += data.length; if (data.length > 10_000_000 || total > 50_000_000) throw new Error('Candidate exceeds size limit');
    files.set(name, data);
    if (match[1] === '100755') executableFiles.push(name);
  }
  const skillFile = files.get('SKILL.md');
  if (!skillFile || skillFile.length > 1_000_000) throw new Error('Candidate is missing a bounded SKILL.md');
  const metadata = parseSkillMetadata(skillFile.toString('utf8'));
  if (!metadata || metadata.name !== skill.name) throw new Error('Candidate metadata is invalid or the skill name changed');
  const candidateEntries = [...files].sort(([a], [b]) => cmp(a, b)).map(([name, data]) => [name, executableFiles.includes(name) ? 'executable' : 'file', sha(data)]);
  const candidateDigest = `sha256:${sha(JSON.stringify(candidateEntries))}`;
  const installed = new Map((await manifest(skill.canonicalPath)).map(f => [f.path, f]));
  const changedFiles: FileChange[] = [];
  for (const name of [...new Set([...installed.keys(), ...files.keys()])].sort(cmp)) {
    const prior = installed.get(name); const before = prior?.digest; const data = files.get(name); const after = data ? sha(data) : undefined;
    const afterExecutable = data ? executableFiles.includes(name) : undefined;
    if (before === after && prior?.executable === afterExecutable) continue;
    changedFiles.push({ path: name, type: before ? after ? 'modified' : 'deleted' : 'added', ...(before ? { beforeDigest: before, beforeExecutable: prior?.executable } : {}), ...(after ? { afterDigest: after, afterExecutable } : {}), isBinary: data ? isBinaryContent(name, data) : false });
  }
  return { skillId: skill.id, commit, candidateDigest, changedFiles, files, executableFiles, resolvedAt: new Date().toISOString(), fromCache: false };
}

export interface ResolveOptions { offline?: boolean; timeoutMs?: number; cacheDir?: string }
const remotePattern = /^(https?|ssh):\/\//i;
const scpPattern = /^(?:[A-Za-z0-9._-]+@)?[A-Za-z0-9._-]+:[^\\]/;

/** Fetch into a disposable bare repository and resolve the immutable FETCH_HEAD. */
export async function resolveCandidate(skill: SkillInstallation, options: ResolveOptions = {}): Promise<ResolvedCandidate> {
  const { uri, ref } = skill.source;
  if (!uri || !ref) throw new Error('Source URI and ref are required');
  const remote = remotePattern.test(uri) || (!/^[A-Za-z]:[\\/]/.test(uri) && scpPattern.test(uri));
  if (!remote) {
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(uri)) throw new Error('Unsupported Git transport');
    return resolveLocalGit(skill, options.timeoutMs);
  }
  if (remotePattern.test(uri)) {
    const url = new URL(uri);
    if ((url.protocol !== 'ssh:' && url.username) || url.password || url.search || url.hash) throw new Error('Remote URLs must not contain credentials, query parameters, or fragments');
  }
  if (!/^[A-Za-z0-9][A-Za-z0-9._/-]*$/.test(ref) || ref.includes('..') || ref.endsWith('/') || ref.endsWith('.') || ref.includes('//') || ref.endsWith('.lock')) throw new Error('Invalid Git reference');
  const cacheDir = path.resolve(options.cacheDir ?? defaultCacheDir());
  if (options.offline) {
    try {
      const cached = await readCandidateCache(cacheDir, skill.source);
      const candidate = await resolveLocalGit({ ...skill, source: { ...skill.source, uri: cached.repo, ref: cached.index.commit } }, options.timeoutMs, true);
      if (candidate.commit !== cached.index.commit || candidate.candidateDigest !== cached.index.candidateDigest) throw new Error('Cached candidate digest mismatch.');
      return { ...candidate, resolvedAt: cached.index.resolvedAt, fromCache: true };
    } catch { throw new Error('Remote candidate is unavailable offline.'); }
  }
  const [{ promises: fs }, os] = await Promise.all([import('node:fs'), import('node:os')]);
  const tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'update-skills-source-'));
  const timeout = options.timeoutMs ?? 15000;
  // Disable user-controlled URL rewrites and external helpers; never persist credentials.
  const env = gitEnvironment(true);
  const start = Date.now();
  try {
    await exec('git', ['init', '--bare', '--quiet', tmp], { timeout, maxBuffer: 100_000, env });
    const controller = new AbortController();
    let overLimit = false;
    let scan: Promise<void> | undefined;
    async function diskSize(dir: string): Promise<number> {
      let total = 0;
      try {
        for (const item of await fs.readdir(dir, { withFileTypes: true })) {
          const file = path.join(dir, item.name);
          try { if (item.isDirectory()) total += await diskSize(file); else if (item.isFile()) total += (await fs.stat(file)).size; }
          catch (error) { if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error; }
          if (total > 100_000_000) return total;
        }
      } catch (error) { if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error; }
      return total;
    }
    const monitor = setInterval(() => {
      if (scan) return;
      scan = diskSize(tmp).then(size => { if (size > 100_000_000) { overLimit = true; controller.abort(); } }).catch(() => { controller.abort(); }).finally(() => { scan = undefined; });
    }, 100);
    try {
      await exec('git', ['-C', tmp, '-c', 'core.hooksPath=/dev/null', 'fetch', '--no-tags', '--depth=1', '--', uri, ref], { timeout: Math.max(1, timeout - (Date.now() - start)), maxBuffer: 100_000, env, signal: controller.signal });
      if (await diskSize(tmp) > 100_000_000) overLimit = true;
      if (overLimit) throw new Error('Remote repository exceeds size limit');
    } catch {
      throw new Error(overLimit ? 'Remote repository exceeds size limit' : 'Remote fetch failed or timed out');
    } finally { clearInterval(monitor); await scan; }
    const remaining = timeout - (Date.now() - start);
    if (remaining <= 0) throw new Error('Remote resolution timed out');
    const candidate = await resolveLocalGit({ ...skill, source: { ...skill.source, uri: tmp, ref: 'FETCH_HEAD' } }, remaining);
    // Cache failures never turn a successful online resolution into a false failure.
    try { await writeCandidateCache(cacheDir, skill.source, tmp, candidate.commit, candidate.candidateDigest, candidate.resolvedAt); } catch { /* optional cache */ }
    return candidate;
  } finally { await fs.rm(tmp, { recursive: true, force: true }); }
}
