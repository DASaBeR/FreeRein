/**
 * Zero-dependency, fast Markdown block & inline parser for AI agent chat mirroring (Phase 3).
 * Supports headings, paragraphs, bold/italic/strikethrough, inline code, links, fenced code blocks,
 * bullet & numbered lists, blockquotes (including GitHub alert callouts), tables, and horizontal rules.
 */

export type MarkdownInline =
  | {readonly type: 'text'; readonly text: string}
  | {readonly type: 'code'; readonly text: string}
  | {readonly type: 'bold'; readonly children: readonly MarkdownInline[]}
  | {readonly type: 'italic'; readonly children: readonly MarkdownInline[]}
  | {readonly type: 'strike'; readonly children: readonly MarkdownInline[]}
  | {readonly type: 'link'; readonly label: string; readonly url: string};

export type AlertKind = 'NOTE' | 'TIP' | 'IMPORTANT' | 'WARNING' | 'CAUTION';

export interface MarkdownListItem {
  readonly marker: string;
  readonly indent: number;
  readonly inlines: readonly MarkdownInline[];
}

export type MarkdownBlock =
  | {readonly type: 'heading'; readonly level: 1 | 2 | 3 | 4 | 5 | 6; readonly inlines: readonly MarkdownInline[]}
  | {readonly type: 'paragraph'; readonly inlines: readonly MarkdownInline[]}
  | {readonly type: 'code_block'; readonly language: string; readonly code: string}
  | {readonly type: 'list'; readonly ordered: boolean; readonly items: readonly MarkdownListItem[]}
  | {readonly type: 'blockquote'; readonly alertKind?: AlertKind; readonly inlines: readonly MarkdownInline[]}
  | {readonly type: 'table'; readonly headers: readonly (readonly MarkdownInline[])[]; readonly rows: readonly (readonly (readonly MarkdownInline[])[])[]}
  | {readonly type: 'hr'};

const HEADING_RE = /^(#{1,6})\s+(.*)$/;
const FENCE_OPEN_RE = /^(\s*)(`{3,}|~{3,})([^\s`~]*)\s*$/;
const HR_RE = /^\s*(?:---+|\*\*\*+|___+)\s*$/;
const UNORDERED_RE = /^(\s*)[-*+]\s+(.*)$/;
const ORDERED_RE = /^(\s*)(\d+)[.)]\s+(.*)$/;
const TABLE_SEP_RE = /^\s*\|?(?:\s*:?-+:?\s*\|)+\s*:?-+:?\s*\|?\s*$/;
const ALERT_RE = /^\[!(NOTE|TIP|IMPORTANT|WARNING|CAUTION)\]\s*(.*)$/i;

/** Parses Markdown text into structured block AST nodes for native rendering. */
export function parseMarkdownBlocks(input: string): MarkdownBlock[] {
  if (!input) {
    return [];
  }

  const lines = input.replace(/\r\n/g, '\n').replace(/\r/g, '\n').split('\n');
  const blocks: MarkdownBlock[] = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i]!;

    if (line.trim() === '') {
      i++;
      continue;
    }

    // 1. Fenced code block (``` or ~~~)
    const fenceMatch = FENCE_OPEN_RE.exec(line);
    if (fenceMatch) {
      const fenceChars = fenceMatch[2]!;
      const fenceChar = fenceChars[0]!;
      const fenceLen = fenceChars.length;
      const language = (fenceMatch[3] ?? '').trim();
      const codeLines: string[] = [];
      i++;
      while (i < lines.length) {
        const curr = lines[i]!;
        const trimmed = curr.trim();
        if (
          trimmed.length >= fenceLen &&
          trimmed.startsWith(fenceChar.repeat(fenceLen)) &&
          trimmed.split('').every(ch => ch === fenceChar)
        ) {
          i++;
          break;
        }
        codeLines.push(curr);
        i++;
      }
      blocks.push({type: 'code_block', language, code: codeLines.join('\n')});
      continue;
    }

    // 2. Horizontal rule
    if (HR_RE.test(line)) {
      blocks.push({type: 'hr'});
      i++;
      continue;
    }

    // 3. Heading
    const headingMatch = HEADING_RE.exec(line.trim());
    if (headingMatch) {
      const level = Math.min(6, Math.max(1, headingMatch[1]!.length)) as 1 | 2 | 3 | 4 | 5 | 6;
      const text = headingMatch[2]!.replace(/\s+#+\s*$/, '').trim();
      blocks.push({type: 'heading', level, inlines: parseMarkdownInlines(text)});
      i++;
      continue;
    }

    // 4. Markdown Table (header row + separator row)
    if (line.includes('|') && i + 1 < lines.length && TABLE_SEP_RE.test(lines[i + 1]!)) {
      const headerCells = splitTableRow(line).map(cell => parseMarkdownInlines(cell));
      i += 2;
      const rows: (readonly MarkdownInline[])[][] = [];
      while (i < lines.length && lines[i]!.trim() !== '' && lines[i]!.includes('|')) {
        const cells = splitTableRow(lines[i]!).map(cell => parseMarkdownInlines(cell));
        rows.push(cells);
        i++;
      }
      blocks.push({type: 'table', headers: headerCells, rows});
      continue;
    }

    // 5. Blockquote (including GitHub alerts)
    if (line.trimStart().startsWith('>')) {
      const quoteLines: string[] = [];
      while (i < lines.length && lines[i]!.trimStart().startsWith('>')) {
        quoteLines.push(lines[i]!.replace(/^\s*>\s?/, ''));
        i++;
      }
      let alertKind: AlertKind | undefined;
      if (quoteLines.length > 0) {
        const alertMatch = ALERT_RE.exec(quoteLines[0]!.trim());
        if (alertMatch) {
          alertKind = alertMatch[1]!.toUpperCase() as AlertKind;
          const rest = alertMatch[2]!.trim();
          if (rest) {
            quoteLines[0] = rest;
          } else {
            quoteLines.shift();
          }
        }
      }
      blocks.push({
        type: 'blockquote',
        ...(alertKind ? {alertKind} : {}),
        inlines: parseMarkdownInlines(quoteLines.join('\n').trim()),
      });
      continue;
    }

    // 6. Unordered or Ordered List
    const uMatch = UNORDERED_RE.exec(line);
    const oMatch = ORDERED_RE.exec(line);
    if (uMatch || oMatch) {
      const ordered = Boolean(oMatch);
      const items: MarkdownListItem[] = [];
      while (i < lines.length) {
        const curr = lines[i]!;
        const um = UNORDERED_RE.exec(curr);
        const om = ORDERED_RE.exec(curr);
        if (!ordered && um) {
          items.push({
            marker: '•',
            indent: Math.min(3, Math.floor(um[1]!.length / 2)),
            inlines: parseMarkdownInlines(um[2]!.trim()),
          });
          i++;
        } else if (ordered && om) {
          items.push({
            marker: `${om[2]!}.`,
            indent: Math.min(3, Math.floor(om[1]!.length / 2)),
            inlines: parseMarkdownInlines(om[3]!.trim()),
          });
          i++;
        } else if (curr.startsWith('  ') && items.length > 0 && curr.trim() !== '') {
          // Continuation line inside current list item
          const prev = items[items.length - 1]!;
          items[items.length - 1] = {
            ...prev,
            inlines: [...prev.inlines, {type: 'text', text: ' '}, ...parseMarkdownInlines(curr.trim())],
          };
          i++;
        } else {
          break;
        }
      }
      blocks.push({type: 'list', ordered, items});
      continue;
    }

    // 7. Paragraph (consume consecutive non-special lines)
    const paraLines: string[] = [line];
    i++;
    while (i < lines.length) {
      const next = lines[i]!;
      if (
        next.trim() === '' ||
        FENCE_OPEN_RE.test(next) ||
        HR_RE.test(next) ||
        HEADING_RE.test(next.trim()) ||
        next.trimStart().startsWith('>') ||
        UNORDERED_RE.test(next) ||
        ORDERED_RE.test(next) ||
        (next.includes('|') && i + 1 < lines.length && TABLE_SEP_RE.test(lines[i + 1]!))
      ) {
        break;
      }
      paraLines.push(next);
      i++;
    }
    blocks.push({type: 'paragraph', inlines: parseMarkdownInlines(paraLines.join('\n'))});
  }

  return blocks;
}

/** Parses inline Markdown spans (inline code, links, bold, italic, strikethrough). */
export function parseMarkdownInlines(text: string): MarkdownInline[] {
  if (!text) {
    return [];
  }

  const out: MarkdownInline[] = [];
  let buf = '';
  let i = 0;

  const flushText = () => {
    if (buf.length > 0) {
      out.push({type: 'text', text: buf});
      buf = '';
    }
  };

  while (i < text.length) {
    const ch = text[i]!;

    // Escaped character
    if (ch === '\\' && i + 1 < text.length) {
      const next = text[i + 1]!;
      if ('\\`*_{}[]()#+-.!~|$'.includes(next)) {
        buf += next;
        i += 2;
        continue;
      }
    }

    // Inline code (`...`)
    if (ch === '`') {
      const end = text.indexOf('`', i + 1);
      if (end > i + 1) {
        flushText();
        out.push({type: 'code', text: text.slice(i + 1, end)});
        i = end + 1;
        continue;
      }
    }

    // Markdown link [label](url)
    if (ch === '[') {
      const closeBracket = text.indexOf(']', i + 1);
      if (closeBracket > i + 1 && text[closeBracket + 1] === '(') {
        const closeParen = findClosingParen(text, closeBracket + 2);
        if (closeParen > closeBracket + 2) {
          const label = text.slice(i + 1, closeBracket);
          const url = text.slice(closeBracket + 2, closeParen).trim();
          flushText();
          out.push({type: 'link', label, url});
          i = closeParen + 1;
          continue;
        }
      }
    }

    // Bold (**...** or __...__)
    if ((ch === '*' && text[i + 1] === '*') || (ch === '_' && text[i + 1] === '_')) {
      const delim = text.slice(i, i + 2);
      const end = text.indexOf(delim, i + 2);
      if (end > i + 2) {
        flushText();
        out.push({type: 'bold', children: parseMarkdownInlines(text.slice(i + 2, end))});
        i = end + 2;
        continue;
      }
    }

    // Strikethrough (~~...~~)
    if (ch === '~' && text[i + 1] === '~') {
      const end = text.indexOf('~~', i + 2);
      if (end > i + 2) {
        flushText();
        out.push({type: 'strike', children: parseMarkdownInlines(text.slice(i + 2, end))});
        i = end + 2;
        continue;
      }
    }

    // Italic (*...*)
    if (ch === '*' && text[i + 1] !== '*' && text[i + 1] !== ' ') {
      const end = text.indexOf('*', i + 1);
      if (end > i + 1 && text[end - 1] !== ' ') {
        flushText();
        out.push({type: 'italic', children: parseMarkdownInlines(text.slice(i + 1, end))});
        i = end + 1;
        continue;
      }
    }

    buf += ch;
    i++;
  }

  flushText();
  return out;
}

function splitTableRow(row: string): string[] {
  let trimmed = row.trim();
  if (trimmed.startsWith('|')) trimmed = trimmed.slice(1);
  if (trimmed.endsWith('|')) trimmed = trimmed.slice(0, -1);
  return trimmed.split('|').map(cell => cell.trim());
}

function findClosingParen(text: string, startIdx: number): number {
  let depth = 0;
  for (let i = startIdx; i < text.length; i++) {
    const ch = text[i]!;
    if (ch === '(') depth++;
    else if (ch === ')') {
      if (depth === 0) return i;
      depth--;
    } else if (ch === '\n') {
      return -1;
    }
  }
  return -1;
}

