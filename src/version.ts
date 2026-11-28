import { createRequire } from 'node:module';

/** The published package manifest is the only place the version is declared. */
export const toolVersion = (createRequire(import.meta.url)('../package.json') as { version: string }).version;
