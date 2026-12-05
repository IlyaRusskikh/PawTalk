export type MarkdownNode = string | { type: string; text?: string; url?: string; level?: number; marker?: string; color?: string; children?: MarkdownNode[] };
export function inlineMarkdown(text: string, depth?: number): MarkdownNode[];
export function messageMarkdown(text: string, verifiedMentions?: readonly { start: number; end: number; color?: string }[]): MarkdownNode[];
export function messagePreview(text: string, spoiler?: string): string;
export function messageExcerpt(text: string, from: number, to: number): string;
export function messageQuotePreview(text: string, literal?: boolean): string;
