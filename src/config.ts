import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { z } from 'zod';

const SourceSchema = z.object({
  path: z.string().min(1),
  uri: z.string().min(1).refine(value => { try { if (!/^(https?|ssh):\/\//i.test(value)) return true; const url = new URL(value); return !(url.protocol !== 'ssh:' && url.username) && !url.password && !url.search && !url.hash; } catch { return false; } }, 'Source URI must not contain credentials, query parameters, or fragments'),
  ref: z.string().min(1),
  relativePath: z.string().min(1),
  baselineDigest: z.string().regex(/^sha256:[a-f0-9]{64}$/)
}).strict();
export const ConfigSchema = z.object({
  schemaVersion: z.literal(1).default(1),
  discovery: z.object({ project: z.boolean().optional(), global: z.boolean().optional(), extraPaths: z.array(z.string()).optional() }).strict().optional(),
  updates: z.object({ backend: z.literal('skills-cli').optional(), protectModified: z.literal(true, { error: "protectModified cannot be disabled" }).optional(), requireCandidateVerification: z.literal(true, { error: "requireCandidateVerification cannot be disabled" }).optional(), backupBeforeApply: z.literal(true, { error: "backupBeforeApply cannot be disabled" }).optional() }).strict().optional(),
  security: z.object({ builtin: z.boolean().optional(), externalScanners: z.array(z.enum(['snyk'])).refine(values => new Set(values).size === values.length, 'Duplicate scanners are not allowed').optional(), blockNewHighConfidenceHigh: z.boolean().optional(), blockUnknownProvenance: z.literal(true, { error: "blockUnknownProvenance cannot be disabled" }).optional() }).strict().optional(),
  network: z.object({ offline: z.boolean().optional(), timeoutMs: z.number().int().min(100).max(300000).optional(), maxConcurrentFetches: z.number().int().min(1).max(16).optional() }).strict().optional(),
  dedupe: z.object({ enableSimilarity: z.boolean().optional(), similarityThreshold: z.number().min(0).max(1).optional() }).strict().optional(),
  sources: z.array(SourceSchema).optional()
}).strict();
export type Config = z.infer<typeof ConfigSchema>;
export type SourceConfig = z.infer<typeof SourceSchema>;
const defaults: Config = {
  schemaVersion: 1,
  discovery: { project: true, global: true, extraPaths: [] },
  updates: { backend: 'skills-cli', protectModified: true, requireCandidateVerification: true, backupBeforeApply: true },
  security: { builtin: true, externalScanners: [], blockNewHighConfidenceHigh: true, blockUnknownProvenance: true },
  network: { offline: false, timeoutMs: 15000, maxConcurrentFetches: 4 },
  dedupe: { enableSimilarity: true, similarityThreshold: 0.9 },
  sources: []
};
function merge(a: Config, b: Config): Config {
  return { ...a, ...b, discovery: { ...a.discovery, ...b.discovery }, updates: { ...a.updates, ...b.updates }, security: { ...a.security, ...b.security }, network: { ...a.network, ...b.network }, dedupe: { ...a.dedupe, ...b.dedupe }, sources: b.sources ?? a.sources };
}
async function readConfig(file: string): Promise<Config | undefined> {
  let raw: string;
  try { raw = await fs.readFile(file, 'utf8'); }
  catch (error) { if ((error as NodeJS.ErrnoException).code === 'ENOENT') return undefined; throw error; }
  try { return ConfigSchema.parse(JSON.parse(raw)); }
  catch (error) { throw new Error(`Invalid configuration at ${file}: ${error instanceof Error ? error.message : String(error)}`); }
}
function boolEnv(value: string | undefined, name: string): boolean | undefined {
  if (value === undefined) return undefined;
  if (value === 'true' || value === '1') return true;
  if (value === 'false' || value === '0') return false;
  throw new Error(`${name} must be true, false, 1, or 0`);
}
/** Load defaults, global config, project config, environment, then explicit overrides. */
export async function loadConfig(options: { cwd?: string; home?: string; env?: NodeJS.ProcessEnv; overrides?: Config } = {}): Promise<Config> {
  const env = options.env ?? process.env;
  const cwd = path.resolve(options.cwd ?? process.cwd());
  const home = path.resolve(options.home ?? os.homedir());
  const configRoot = env.XDG_CONFIG_HOME ? path.resolve(env.XDG_CONFIG_HOME) : process.platform === 'win32' && env.APPDATA ? path.resolve(env.APPDATA) : path.join(home, '.config');
  let config = defaults;
  for (const file of [path.join(configRoot, 'update-skills', 'config.json'), path.join(cwd, '.update-skills.json')]) {
    const parsed = await readConfig(file);
    if (parsed) config = merge(config, parsed);
  }
  const offline = boolEnv(env.UPDATE_SKILLS_OFFLINE, 'UPDATE_SKILLS_OFFLINE');
  const project = boolEnv(env.UPDATE_SKILLS_PROJECT, 'UPDATE_SKILLS_PROJECT');
  const global = boolEnv(env.UPDATE_SKILLS_GLOBAL, 'UPDATE_SKILLS_GLOBAL');
  config = merge(config, { schemaVersion: 1, ...(offline === undefined ? {} : { network: { offline } }), ...((project === undefined && global === undefined) ? {} : { discovery: { ...(project === undefined ? {} : { project }), ...(global === undefined ? {} : { global }) } }) });
  if (options.overrides) config = merge(config, ConfigSchema.parse(options.overrides));
  return ConfigSchema.parse(config);
}

/** Resolve configured paths once, preserving duplicate records for conflict detection. */
export async function sourceInstallations(config: Config, cwd: string): Promise<Map<string, SourceConfig[]>> {
  const byPath = new Map<string, SourceConfig[]>();
  for (const source of config.sources ?? []) {
    try {
      const canonical = await fs.realpath(path.resolve(cwd, source.path));
      byPath.set(canonical, [...(byPath.get(canonical) ?? []), source]);
    } catch (error) { if (!['ENOENT', 'ENOTDIR'].includes((error as NodeJS.ErrnoException).code ?? '')) throw error; }
  }
  return byPath;
}
export function sourceForPath(sources: Map<string, SourceConfig[]>, canonicalPath: string): SourceConfig | undefined {
  const matches = sources.get(canonicalPath) ?? [];
  if (matches.length > 1) throw new Error('Multiple source records refer to the same installation.');
  return matches[0];
}
export async function sourceForInstallation(config: Config, cwd: string, canonicalPath: string): Promise<SourceConfig | undefined> {
  return sourceForPath(await sourceInstallations(config, cwd), canonicalPath);
}
