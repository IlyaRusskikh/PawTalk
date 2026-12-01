import { messageMarkdown } from './chat-format.mjs';
import { isPublicDNSName } from './public-dns-name.mjs';

const draftLimit = 4096;
const titleLimit = 256;
const urlLimit = 2048;
const utf8 = new TextEncoder();

function previewURL(href) {
  if (typeof href !== 'string' || href.length > urlLimit || !/^https:\/\//i.test(href) ||
      /[^\x21-\x7e]|[\\()<>]/.test(href)) return null;
  try {
    const url = new URL(href);
    if (url.protocol !== 'https:' || url.username || url.password || url.port) return null;
    if (/^[\d.]+$/.test(url.hostname) || url.hostname.startsWith('[') || !isPublicDNSName(url.hostname)) return null;
    url.hash = '';
    return url.href.length <= urlLimit ? url : null;
  } catch {
    return null;
  }
}

function collectLinks(nodes, links) {
  for (const node of nodes) {
    if (typeof node === 'string' || node.type === 'spoiler') continue;
    if (node.type === 'link') {
      const url = previewURL(node.url);
      if (url && !links.has(url.href)) links.set(url.href, node.url);
    } else if (node.children) collectLinks(node.children, links);
  }
}

function isAppendedPreview(block, links) {
  if (block?.type !== 'quote' || block.children.length !== 1) return false;
  const [link] = block.children;
  if (link.type !== 'link' || link.children.length !== 1 || typeof link.children[0] !== 'string') return false;
  const url = previewURL(link.url);
  return Boolean(url && links.has(url.href) && link.children[0].endsWith(' — ' + url.hostname));
}

export function listFriendsDraftPreviewLinks(draft) {
  if (typeof draft !== 'string' || draft.length > draftLimit || readFriendsDraftPreviewSuffix(draft)) return [];
  const links = new Map();
  collectLinks(messageMarkdown(draft.trimEnd()), links);
  return [...links.values()];
}

export function readFriendsDraftPreviewSuffix(draft) {
  if (typeof draft !== 'string' || draft.length > draftLimit) return undefined;
  const start = draft.lastIndexOf('\n\n> [');
  if (start < 0 || /[\r\n]/.test(draft.slice(start + 2))) return undefined;
  const original = new Map();
  collectLinks(messageMarkdown(draft.slice(0, start)), original);
  const [quote] = messageMarkdown(draft.slice(start + 2));
  return isAppendedPreview(quote, original) ? draft.slice(start) : undefined;
}

export function appendFriendsDraftLinkPreview(draft, selected, preview) {
  const links = listFriendsDraftPreviewLinks(draft);
  if (links.length !== 1 || links[0] !== selected) return null;
  const url = previewURL(selected);
  if (!url || preview?.href !== url.href || typeof preview.title !== 'string' || preview.title.length > titleLimit) return null;
  const title = preview.title.normalize('NFC').replace(/[\p{C}\p{Z}]/gu, ' ').replace(/\s+/gu, ' ').trim()
    .replaceAll('[', '［').replaceAll(']', '］');
  if (!title || utf8.encode(title).byteLength > titleLimit) return null;
  const text = draft + '\n\n> [' + title + ' — ' + url.hostname + '](' + url.href + ')';
  return text.length <= draftLimit ? text : null;
}
