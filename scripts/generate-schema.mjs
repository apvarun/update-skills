import { writeFile } from 'node:fs/promises';
import { z } from 'zod';
import { JsonReportSchema } from '../dist/report.js';
const schema = z.toJSONSchema(JsonReportSchema, { target: 'draft-2020-12' });
schema.$id = 'https://update-skills.dev/schemas/report-v1.schema.json';
schema.title = 'update-skills JSON report v1';
await writeFile(new URL('../schemas/report-v1.schema.json', import.meta.url), `${JSON.stringify(schema, null, 2)}\n`);
