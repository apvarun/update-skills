import path from 'node:path';
import { randomUUID } from 'node:crypto';
import { z } from 'zod';
import { list, SourceRefSchema, type ListOptions } from './index.js';
import { selectSkill } from './diff.js';
import { acquireWriteLocks } from './locks.js';
import { appendOperation, defaultStateDir, physicalKey, provenanceDigest, readState, recordBaseline, sameProvenance, sourceIdentity, type OperationEvent } from './state.js';

export const SourceTrustReviewSchema = z.object({
  schemaVersion: z.literal(1), skillId: z.string().regex(/^skill:[a-f0-9]{24}$/), canonicalPath: z.string(),
  installedDigest: z.string().regex(/^sha256:[a-f0-9]{64}$/), source: z.lazy(() => SourceRefSchema), configuredDigest: z.string().regex(/^sha256:[a-f0-9]{64}$/),
  previousSkillId: z.string().regex(/^skill:[a-f0-9]{24}$/), previousSource: z.lazy(() => SourceRefSchema), previousConfiguredDigest: z.string().regex(/^sha256:[a-f0-9]{64}$/)
}).strict();
export type SourceTrustReview = z.infer<typeof SourceTrustReviewSchema>;
/** Prepare a read-only review; local modifications cannot become a new baseline. */
export async function reviewSourceTrust(idOrName: string, options: ListOptions = {}): Promise<SourceTrustReview> {
  const root = path.resolve(options.stateDir ?? defaultStateDir(options.home));
  const skill = selectSkill(await list({ ...options, stateDir: root }), idOrName);
  if (!skill.provenanceChanged || !skill.previousSource || !skill.previousConfiguredDigest || !skill.configuredBaselineDigest || !skill.source.uri || !skill.source.ref || !skill.source.relativePath) throw new Error('No complete source change is available for review.');
  const state = await readState(root); const prior = state.provenance[physicalKey(skill.canonicalPath)];
  if (!prior || !sameProvenance({ source: prior.source, configuredDigest: prior.configuredDigest }, { source: sourceIdentity(skill.previousSource), configuredDigest: skill.previousConfiguredDigest })) throw new Error('Previous provenance cannot be verified.');
  const baseline = state.baselines[prior.skillId];
  if (!baseline || baseline.installedDigest !== skill.installedDigest) throw new Error('Installation has local modifications; source trust cannot replace its baseline.');
  return Object.freeze(SourceTrustReviewSchema.parse({ schemaVersion: 1, skillId: skill.id, canonicalPath: skill.canonicalPath, installedDigest: skill.installedDigest, source: skill.source, configuredDigest: skill.configuredBaselineDigest, previousSkillId: prior.skillId, previousSource: skill.previousSource, previousConfiguredDigest: skill.previousConfiguredDigest }));
}
/** Accept exactly the reviewed change after rechecking it while holding both locks. */
export async function acceptSourceTrust(input: SourceTrustReview, options: ListOptions = {}): Promise<{ skillId: string; status: 'trusted' }> {
  const review = SourceTrustReviewSchema.parse(input); const root = path.resolve(options.stateDir ?? defaultStateDir(options.home));
  const before = await reviewSourceTrust(review.skillId, { ...options, stateDir: root });
  if (JSON.stringify(before) !== JSON.stringify(review)) throw new Error('Source review changed; review it again.');
  const release = await acquireWriteLocks(root, [review.canonicalPath]);
  try {
    const current = await reviewSourceTrust(review.skillId, { ...options, stateDir: root });
    if (JSON.stringify(current) !== JSON.stringify(review)) throw new Error('Source review changed; review it again.');
    const operationId = randomUUID();
    const event = (phase: OperationEvent['phase']): OperationEvent => ({ schemaVersion: 1, operationId, skillId: review.skillId, timestamp: new Date().toISOString(), phase, canonicalPath: review.canonicalPath, backupPath: '', beforeDigest: review.installedDigest, candidateDigest: review.installedDigest, previousProvenanceDigest: provenanceDigest(review.previousSource, review.previousConfiguredDigest), provenanceDigest: provenanceDigest(review.source, review.configuredDigest) });
    await appendOperation(root, event('source_trust_started'));
    await recordBaseline(root, review.skillId, review.configuredDigest, review.installedDigest, review.canonicalPath, review.source);
    try { await appendOperation(root, event('source_trusted')); }
    catch { throw new Error('Source was accepted, but recording the outcome failed.'); }
    return { skillId: review.skillId, status: 'trusted' };
  } finally { await release(); }
}
