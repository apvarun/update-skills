import { isUtf8 } from 'node:buffer';

const textName = /\.(?:md|mdx|txt|json|ya?ml|toml|ini|cfg|sh|bash|zsh|fish|ps1|bat|cmd|py|rb|pl|js|mjs|cjs|ts|tsx|jsx|html|xml|css|env)$/i;

/** A NUL byte alone does not make instructions or scripts binary: they stay readable and runnable. */
export function isBinaryContent(file: string, bytes: Buffer): boolean {
  return bytes.includes(0) && !textName.test(file) && bytes.subarray(0, 2).toString() !== '#!'
    && (!isUtf8(bytes) || bytes.some(byte => (byte > 0 && byte < 9) || (byte > 13 && byte < 27)));
}

/** Lines as the rules see them. Shells and readers skip NUL bytes, so a NUL must not hide a line. */
export function scannableLines(bytes: Buffer): string[] {
  return bytes.toString('utf8').replace(/\0/g, '').split(/\r?\n/);
}
