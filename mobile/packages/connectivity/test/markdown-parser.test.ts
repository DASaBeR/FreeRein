import {describe, expect, it} from 'vitest';
import {parseMarkdownBlocks, parseMarkdownInlines} from '../src/index';

describe('Zero-dependency Markdown parser for agent chat mirroring', () => {
  it('parses headings, lists, blockquotes with alerts, tables, fenced code blocks, and horizontal rules', () => {
    const md = [
      '# Phase 3 Summary',
      '',
      'Here is **bold**, *italic*, ~~old~~, `inlineCode()`, and [README.md](file:///d:/FreeRein/README.md).',
      '',
      '> [!IMPORTANT]',
      '> Always verify the 6-digit SAS code.',
      '',
      '- First item',
      '  - Nested child',
      '- Second item',
      '',
      '1. Step one',
      '2. Step two',
      '',
      '```typescript',
      'const ok = true;',
      'console.log("hello");',
      '```',
      '',
      '| Agent | Status |',
      '|---|---|',
      '| **Antigravity** | Live |',
      '| Claude Code | Phase 4 |',
      '',
      '---',
    ].join('\n');

    const blocks = parseMarkdownBlocks(md);
    expect(blocks.map(b => b.type)).toEqual([
      'heading',
      'paragraph',
      'blockquote',
      'list',
      'list',
      'code_block',
      'table',
      'hr',
    ]);

    const h = blocks[0]!;
    expect(h.type === 'heading' && h.level).toBe(1);

    const q = blocks[2]!;
    expect(q.type === 'blockquote' && q.alertKind).toBe('IMPORTANT');

    const ul = blocks[3]!;
    expect(ul.type === 'list' && ul.ordered).toBe(false);
    expect(ul.type === 'list' && ul.items[1]!.indent).toBe(1);

    const ol = blocks[4]!;
    expect(ol.type === 'list' && ol.ordered).toBe(true);
    expect(ol.type === 'list' && ol.items[0]!.marker).toBe('1.');

    const code = blocks[5]!;
    expect(code.type === 'code_block' && code.language).toBe('typescript');
    expect(code.type === 'code_block' && code.code).toContain('const ok = true;');

    const tbl = blocks[6]!;
    expect(tbl.type === 'table' && tbl.headers.length).toBe(2);
    expect(tbl.type === 'table' && tbl.rows.length).toBe(2);
  });

  it('parses inline formatting cleanly without breaking unclosed markers', () => {
    const spans = parseMarkdownInlines('Run `dotnet test` in **FreeRein** with *zero* errors and [docs](https://example.com)');
    expect(spans.some(s => s.type === 'code' && s.text === 'dotnet test')).toBe(true);
    expect(spans.some(s => s.type === 'bold')).toBe(true);
    expect(spans.some(s => s.type === 'italic')).toBe(true);
    expect(spans.some(s => s.type === 'link' && s.url === 'https://example.com')).toBe(true);

    const plain = parseMarkdownInlines('Unclosed *star and `tick stay literal');
    expect(plain.every(s => s.type === 'text')).toBe(true);
  });
});

