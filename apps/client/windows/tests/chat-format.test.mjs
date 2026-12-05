import { test } from 'node:test';
import assert from 'node:assert/strict';
import { trimMessage } from '../src/trimMessage.ts';
import { inlineMarkdown, messageExcerpt, messageMarkdown, messagePreview, messageQuotePreview } from '../../../../shared/chat-format.mjs';
import { appendFriendsDraftLinkPreview, listFriendsDraftPreviewLinks, readFriendsDraftPreviewSuffix } from '../../../../shared/friends-link-preview.mjs';

test('Friends link preview appends a single literal ordinary Markdown link without changing the existing draft', () => {
  const href = 'https://preview-fixture.pawtalk.com/article#private-fragment';
  const draft = 'Start with **formatting** and [read](' + href + ')';
  assert.deepEqual(listFriendsDraftPreviewLinks(draft), [href]);
  const next = appendFriendsDraftLinkPreview(draft, href, {
    href: 'https://preview-fixture.pawtalk.com/article', title: 'Title [brackets] <markup> *literal*\nsecond line',
  });
  assert.ok(next.startsWith(draft + '\n\n> '));
  assert.deepEqual(messageMarkdown(next).at(-1).children, [{
    type: 'link', url: 'https://preview-fixture.pawtalk.com/article',
    children: ['Title ［brackets］ <markup> *literal* second line — preview-fixture.pawtalk.com'],
  }]);
  assert.deepEqual(listFriendsDraftPreviewLinks(next), [], 'reopening a stored preview cannot add a duplicate');
  assert.equal(readFriendsDraftPreviewSuffix(next), next.slice(draft.length));
  assert.equal(readFriendsDraftPreviewSuffix('Unrelated text' + next.slice(draft.length)), undefined);
  assert.equal(appendFriendsDraftLinkPreview(draft, href, { href: 'https://other.test/', title: 'Wrong URL' }), null);
});

test('Friends preview selection omits hidden, code, and unsupported links and honors the explicit draft URL', () => {
  const href = 'https://preview-fixture.pawtalk.com/page';
  assert.deepEqual(listFriendsDraftPreviewLinks('||' + href + '||\n`' + href + '`\n```\n' + href + '\n```'), []);
  assert.deepEqual(listFriendsDraftPreviewLinks('http://fixture.pawtalk.com/page https://fixture.pawtalk.com:444/page'), []);
  assert.deepEqual(listFriendsDraftPreviewLinks('https://localhost/a https://127.0.0.1/a https://[::1]/a https://node.internal/a https://example.com'), []);
  const second = 'https://other-fixture.pawtalk.com/page';
  const draft = href + ' ' + second;
  assert.deepEqual(listFriendsDraftPreviewLinks(draft), [href, second]);
  assert.equal(appendFriendsDraftLinkPreview(draft, second, { href: second, title: 'Selected' }),
    draft + '\n\n> [Selected — other-fixture.pawtalk.com](' + second + ')');
  assert.equal(appendFriendsDraftLinkPreview(draft, second, { href, title: 'Wrong URL' }), null);
});

test('outgoing messages trim outer whitespace and keep at most three consecutive line breaks', () => {
  const source = '\n й\n\n\n\n@First\n\n\n\n\n@Second\n ';
  const mentions = ['@First', '@Second'].map(label => ({label, start: source.indexOf(label), end: source.indexOf(label) + label.length}));
  const result = trimMessage(source, mentions);
  assert.equal(result.text, 'й\n\n\n@First\n\n\n@Second');
  assert.deepEqual(result.mentions.map(({start, end}) => result.text.slice(start, end)), ['@First', '@Second']);
  assert.equal(trimMessage('x\n\ny\n\n\nz').text, 'x\n\ny\n\n\nz');
});

test('numbered markers survive independently of bullets; tables and rules stay HTML-free',()=>{
  assert.deepEqual(messageMarkdown('1. first\n2. second\n- third').map(node=>node.marker),['1.','2.','-']);
  const nodes=messageMarkdown('###### Heading\n---\n| Name | Value |\n| --- | --- |\n| **bold** | <script> |');
  assert.deepEqual(nodes.map(node=>node.type),['heading','rule','table']);
  assert.equal(nodes[0].level,6);
  assert.deepEqual(nodes[2].children[1].children[1].children,['<script>']);
});

test('notification previews remove formatting, preserve literals and hide spoilers',()=>{
  assert.equal(messagePreview('**bold** __under__ *italic* ~~gone~~ [label](https://example.test)'),'bold under italic gone label');
  assert.equal(messagePreview('\\*literal\\* `**code**`'),'*literal* **code**');
  assert.equal(messagePreview('before ||secret|| after','[spoiler]'),'before [spoiler] after');
  assert.equal(messagePreview('# Heading\n> Quote\n- Item\n```js\nconst x = 1;\n```'),'Heading Quote Item const x = 1;');
});

test('a source excerpt hides spoilers across its boundaries and retains literal code and escapes', () => {
  const text = '# **before ||private 🐈|| after**\n`||inline||` \\||escaped\\||\n```\n||fenced||\n```';
  const from = text.indexOf('private');
  const to = text.indexOf('after') + 'after'.length;
  assert.equal(messageExcerpt(text, from, to), '••• after');
  assert.equal(messageExcerpt(text, 0, from + 1), '# **before •••');
  assert.equal(messageExcerpt(text, 0, text.length), text.replace('||private 🐈||', '•••'));
});

test('bounded quote previews hide full or clipped spoilers and preserve literal attachment names', () => {
  const beginning = '🦊'.repeat(232);
  const clipped = beginning + ' ||private' + ' value'.repeat(100) + '|| after';
  assert.equal(messageQuotePreview(clipped), beginning + ' ||…||');
  assert.equal(messagePreview(messageQuotePreview(clipped), '[spoiler]'), beginning + ' [spoiler]');
  const boundary = 'x'.repeat(239) + '||private||';
  assert.equal(messageQuotePreview(boundary), 'x'.repeat(239) + '…');
  assert.equal(Array.from(messageQuotePreview(boundary)).length, 240);
  assert.equal(messageQuotePreview('||Literal||.zip', true), '||Literal||.zip');
  assert.equal(messageQuotePreview('😀'.repeat(250)), '😀'.repeat(240));
  assert.equal(messageQuotePreview('**hello** ||private|| `||code||`'), '**hello** ||…|| `||code||`');
});

test('Discord-style formatting preserves nested emphasis, escapes and literal code', () => {
  assert.deepEqual(inlineMarkdown('**bold *italic***'), [{type:'bold',children:['bold ',{type:'italic',children:['italic']}]}]);
  assert.deepEqual(inlineMarkdown('\\*literal\\* `**code**`'), ['*literal* ',{type:'code',text:'**code**'}]);
  assert.deepEqual(inlineMarkdown('__u__ ~~s~~ ||secret||').filter(x=>typeof x!=='string').map(x=>x.type), ['underline','strike','spoiler']);
});
test('HTML and unsafe links remain inert text; code fences suppress formatting', () => {
  assert.deepEqual(inlineMarkdown('<img src=x onerror=alert(1)> [x](javascript:alert(1))'), ['<img src=x onerror=alert(1)> [x](javascript:alert(1))']);
  assert.deepEqual(inlineMarkdown('[site](https://example.com)'), [{type:'link',url:'https://example.com',children:['site']}]);
  assert.deepEqual(messageMarkdown('```js\n**raw**\n```'), [{type:'pre',text:'**raw**'}]);
  assert.deepEqual(messageMarkdown('# Heading\n> Quote\n- item').map(x=>x.type), ['heading','quote','item']);
});

test('verified mention offsets survive rich text without styling duplicates or changing a link target', () => {
  const text = '# @Friend **@Friend**\n| [@Friend](https://example.test/@Friend) | Col |\n| --- | --- |';
  const boldMention = text.indexOf('@Friend', text.indexOf('**'));
  const linkMention = text.indexOf('@Friend', text.indexOf('['));
  const [heading, table] = messageMarkdown(text, [
    { start: boldMention, end: boldMention + 7, color: '#5a89bc' },
    { start: linkMention, end: linkMention + 7 },
  ]);
  assert.deepEqual(heading.children, ['@Friend ', { type: 'bold', children: [{ type: 'mention', text: '@Friend', color: '#5a89bc' }] }]);
  assert.deepEqual(table.children[0].children[0].children,
    [{ type: 'link', url: 'https://example.test/@Friend', children: [{ type: 'mention', text: '@Friend' }] }]);
});
