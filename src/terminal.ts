// Skill names, paths, sources and file contents are untrusted. Control and
// bidirectional characters can erase, disguise or reorder what a reviewer sees.
const invisible = '\\x7f-\\x9f\\u061c\\u200e\\u200f\\u2028\\u2029\\u202a-\\u202e\\u2066-\\u2069';
const controls = new RegExp(`[\\x00-\\x1f${invisible}]`, 'g');
const unescapedByJson = new RegExp(`[${invisible}]`, 'g');
const hex = (char: string, width: number) => char.charCodeAt(0).toString(16).padStart(width, '0');
const visible = (char: string) => char.charCodeAt(0) < 256 ? `\\x${hex(char, 2)}` : `\\u${hex(char, 4)}`;

/** One field: nothing may move the cursor or start a new line or column. */
export const safeLine = (text: string): string => text.replace(controls, visible);
/** Multi-line text: keep newlines and tabs and show every other control character. */
export const safeText = (text: string): string => text.replace(/\r\n/g, '\n').replace(controls, char => char === '\n' || char === '\t' ? char : visible(char));
/** JSON.stringify leaves some of these raw; escape them without changing the value. */
export const safeJson = (value: unknown): string => JSON.stringify(value, null, 2).replace(unescapedByJson, char => `\\u${hex(char, 4)}`);
