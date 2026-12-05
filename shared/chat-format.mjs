// Parse a bounded, HTML-free subset of Discord Markdown. Never interpret HTML.
function mentionAt(text, mentions, start, offset) {
  const span = mentions?.get(offset + start);
  const end = span?.end;
  if (end > offset + start && end <= offset + text.length) {
    return { type: 'mention', text: text.slice(start, end - offset), ...(span.color && { color: span.color }) };
  }
}

function literalText(text, mentions, offset) {
  if (!mentions?.size) return [text];
  const nodes = [];
  let pending = 0;
  for (let i = 0; i < text.length;) {
    const mention = mentionAt(text, mentions, i, offset);
    if (!mention) { i++; continue; }
    if (pending < i) nodes.push(text.slice(pending, i));
    nodes.push(mention);
    i += mention.text.length;
    pending = i;
  }
  if (pending < text.length) nodes.push(text.slice(pending));
  return nodes;
}

export function inlineMarkdown(text, depth = 0, mentions, offset = 0, reportSpoiler) {
  if (depth > 12) return [text];
  const nodes = [];
  const add = value => { if (typeof value === 'string' && typeof nodes.at(-1) === 'string') nodes[nodes.length - 1] += value; else nodes.push(value); };
  const marks = [['***', 'boldItalic'], ['**', 'bold'], ['__', 'underline'], ['~~', 'strike'], ['||', 'spoiler'], ['*', 'italic'], ['_', 'italic']];
  for (let i = 0; i < text.length;) {
    const mention = mentionAt(text, mentions, i, offset);
    if (mention) { add(mention); i += mention.text.length; continue; }
    if (text[i] === '\\' && /[\\*_~|`\[\]()]/.test(text[i + 1] ?? '')) { add(text[i + 1]); i += 2; continue; }
    if (text[i] === '`') {
      const mark = text.startsWith('``', i) ? '``' : '`';
      const end = text.indexOf(mark, i + mark.length);
      if (end > i + mark.length) { add({ type: 'code', text: text.slice(i + mark.length, end) }); i = end + mark.length; continue; }
    }
    const link = text.slice(i).match(/^\[([^\]\n]+)\]\((https?:\/\/[^\s<>\u0000-\u001f)]+)\)/)
      ?? text.slice(i).match(/^(https?:\/\/[^\s<>\u0000-\u001f]+)/);
    if (link) {
      const url = link[2] ?? link[1];
      try { const parsed = new URL(url); if (['http:', 'https:'].includes(parsed.protocol) && !parsed.username && !parsed.password) {
        const label = link[2] ? link[1] : url;
        add({ type: 'link', url, children: literalText(label, mentions, offset + i + (link[2] ? 1 : 0)) });
        i += link[0].length; continue;
      } } catch { /* Render malformed URLs as ordinary text. */ }
    }
    let matched = false;
    for (const [mark, type] of marks) {
      if (!text.startsWith(mark, i)) continue;
      let end = text.indexOf(mark, i + mark.length);
      while (end >= 0 && text[end - 1] === '\\') end = text.indexOf(mark, end + mark.length);
      if (end <= i + mark.length) continue;
      if (mark === '**' || mark === '__') while (text[end + mark.length] === mark[0]) end++;
      if (type === 'spoiler') reportSpoiler?.(offset + i, offset + end + mark.length);
      add({ type, children: inlineMarkdown(text.slice(i + mark.length, end), depth + 1, mentions, offset + i + mark.length,
        type === 'spoiler' ? undefined : reportSpoiler) });
      i = end + mark.length; matched = true; break;
    }
    if (!matched) add(text[i++]);
  }
  return nodes;
}

export function messageMarkdown(text, verifiedMentions, reportSpoiler) {
  const lines = text.split('\n'), nodes = [];
  const mentions = verifiedMentions?.length ? new Map(verifiedMentions.map(span => [span.start, span])) : undefined;
  let cursor = 0;
  const offsets = lines.map(line => {
    const offset = cursor;
    cursor += line.length + 1;
    return offset;
  });
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line.startsWith('```')) {
      const body = []; let end = i + 1;
      while (end < lines.length && !lines[end].startsWith('```')) body.push(lines[end++]);
      if (end < lines.length) { nodes.push({ type: 'pre', text: body.join('\n') }); i = end; continue; }
    }
    if (/^\s*(?:-{3,}|\*{3,}|_{3,})\s*$/.test(line)) { nodes.push({type:'rule'}); continue; }
    if (line.includes('|') && i+1<lines.length && lines[i+1].trim().replace(/^\||\|$/g,'').split('|').every(cell=>/^\s*:?-{3,}:?\s*$/.test(cell))) {
      const cells = (row, rowOffset) => {
        const trimmed = row.trim();
        let cellOffset = rowOffset + row.length - row.trimStart().length + Number(trimmed.startsWith('|'));
        return trimmed.replace(/^\||\|$/g, '').split('|').map(cell => {
          const children = inlineMarkdown(cell.trim(), 0, mentions, cellOffset + cell.length - cell.trimStart().length, reportSpoiler);
          cellOffset += cell.length + 1;
          return { type: 'cell', children };
        });
      };
      const rows = [{ type: 'header', children: cells(line, offsets[i]) }];
      i++;
      while (i + 1 < lines.length && lines[i + 1].includes('|')) {
        i++;
        rows.push({ type: 'row', children: cells(lines[i], offsets[i]) });
      }
      nodes.push({type:'table',children:rows});continue;
    }
    const heading = line.match(/^(#{1,6})\s+(.+)$/);
    const quote = line.match(/^>\s?(.*)$/);
    const list = line.match(/^([-*]|\d+\.)\s+(.+)$/);
    const body = heading?.[2] ?? quote?.[1] ?? list?.[2] ?? line;
    nodes.push({ type: heading ? 'heading' : quote ? 'quote' : list ? 'item' : 'line', level: heading?.[1].length, marker: list?.[1],
      children: inlineMarkdown(body, 0, mentions, offsets[i] + line.length - body.length, reportSpoiler) });
  }
  return nodes;
}

// Notifications have no Markdown renderer. Use the same parse tree as the chat
// so escaped punctuation and literal code survive while formatting marks do not.
export function messagePreview(text, spoiler = '•••') {
  const flatten = nodes => nodes.map(node => typeof node === 'string' ? node :
    node.type === 'spoiler' ? spoiler : node.children ? flatten(node.children) : node.text || '').join('');
  return messageMarkdown(text).map(node => flatten([node])).join(' ').replace(/[\u0000-\u001f\u007f-\u009f]/g, ' ').replace(/\s+/g, ' ').trim();
}

function maskSpoilersInExcerpt(text, from, to, replaceSpoiler) {
  if (!text.includes('||')) return text.slice(from, to);
  let cursor = from;
  let excerpt = '';
  messageMarkdown(text, undefined, (start, end) => {
    if (end <= from || start >= to) return;
    if (start > cursor) excerpt += text.slice(cursor, start);
    excerpt += replaceSpoiler(Math.max(start, from), Math.min(end, to));
    cursor = end;
  });
  return excerpt + (cursor < to ? text.slice(cursor, to) : '');
}

// Project the selected source span without revealing spoilers that cross its edges.
export function messageExcerpt(text, from, to) {
  return maskSpoilersInExcerpt(text, from, to, () => '•••');
}

export function messageQuotePreview(text, literal = false) {
  const preview = Array.from(text.slice(0, 480)).slice(0, 240).join('');
  if (literal) return preview;
  // Keep the existing Markdown spoiler affordance where it fits in the
  // clipped range. Even a one-character overlap must omit the hidden text.
  return maskSpoilersInExcerpt(text, 0, preview.length, (from, to) =>
    Array.from(text.slice(from, to)).length >= 5 ? '||…||' : '…');
}
