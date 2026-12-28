import { describe, expect, it } from 'vitest';
import { parseJavaScript } from '../src/scanners/javascript-parser.js';

describe('parseJavaScript', () => {
  it('T01 — parses valid JavaScript into a Program with a VariableDeclaration', () => {
    const ast = parseJavaScript('const x = 10;');
    const firstStatement = ast.body[0];

    expect(ast.type).toBe('Program');
    expect(firstStatement?.type).toBe('VariableDeclaration');
  });

  it('T02 — returns an empty Program for empty source', () => {
    const ast = parseJavaScript('');

    expect(ast.type).toBe('Program');
    expect(ast.body).toHaveLength(0);
  });

  it('T03 — returns an empty Program for whitespace-only source', () => {
    const ast = parseJavaScript(' \n\t  ');

    expect(ast.type).toBe('Program');
    expect(ast.body).toHaveLength(0);
  });

  it('T04 — defaults to module source type', () => {
    const ast = parseJavaScript('const x = 10;');

    expect(ast.sourceType).toBe('module');
  });

  it('T05 — parses explicit script mode with script source type', () => {
    const ast = parseJavaScript('const x = 10;', 'script');

    expect(ast.sourceType).toBe('script');
  });

  it('T06 — parses an ES module import declaration', () => {
    const ast = parseJavaScript("import value from 'module-name';");
    const firstStatement = ast.body[0];

    expect(firstStatement?.type).toBe('ImportDeclaration');
  });

  it('T07 — parses an ES module export declaration', () => {
    const ast = parseJavaScript('export const value = 1;');
    const firstStatement = ast.body[0];

    expect(firstStatement?.type).toBe('ExportNamedDeclaration');
  });

  it('T08 — rejects an ES module import in script mode', () => {
    expect(() => parseJavaScript("import value from 'module-name';", 'script')).toThrow(SyntaxError);
  });

  it('T09 — throws SyntaxError for invalid JavaScript syntax', () => {
    expect(() => parseJavaScript('const = ;')).toThrow(SyntaxError);
  });

  it('T10 — reports one-based lines and zero-based columns', () => {
    const ast = parseJavaScript('const first = 1;\nconst second = 2;');
    const secondStatement = ast.body[1];

    expect(secondStatement?.loc?.start?.line).toBe(2);
    expect(secondStatement?.loc?.start?.column).toBe(0);
  });

  it('T11 — exposes exact source offsets for extracting the original source fragment', () => {
    const source = 'const value = 42;';
    const ast = parseJavaScript(source);
    const firstStatement = ast.body[0];

    expect(firstStatement).toBeDefined();
    if (firstStatement !== undefined) {
      expect(source.slice(firstStatement.start, firstStatement.end)).toBe('const value = 42;');
    }
  });

  it('T12 — produces an empty Program body for comment-only source', () => {
    const ast = parseJavaScript('// only a comment\n/* and another */');

    expect(ast.body).toHaveLength(0);
  });

  it('T13 — parses a throw statement without executing its source', () => {
    const ast = parseJavaScript('throw new Error("Execution detected");');

    expect(ast.body[0]?.type).toBe('ThrowStatement');
  });

  it('T14 — produces structurally equal ASTs for identical source', () => {
    const source = 'const value = 42;';
    const firstAst = parseJavaScript(source);
    const secondAst = parseJavaScript(source);

    expect(firstAst).toEqual(secondAst);
  });
});
