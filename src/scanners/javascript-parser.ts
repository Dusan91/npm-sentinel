import { parse } from 'acorn';
import type { Program } from 'acorn';

export type JavaScriptSourceType = 'script' | 'module';

export function parseJavaScript(
  source: string,
  sourceType: JavaScriptSourceType = 'module',
): Program {
  return parse(source, {
    ecmaVersion: 'latest',
    sourceType,
    locations: true,
  });
}
