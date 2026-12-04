import { useCallback, useLayoutEffect, useRef, useState } from 'react';
import { inspectImage } from '../../../../shared/image.mjs';
import type { FriendsReplyTarget } from './FriendsDraftEditor';

type Preview = NonNullable<NonNullable<Window['desktop']>['previewFriendsAttachment']>;
type Thumbnail = { src: string; width: number; height: number };
type Row = FriendsReplyTarget & { key: string };
type Scope = {
  id: string;
  peerId: string;
  preview: Preview;
  rows: Map<string, Row>;
  attempted: Set<string>;
  paused: boolean;
  pauseEpoch: number;
};
const thumbnailBytes = 384 * 1024;
const receivedJPEGBytes = 12 * 1024;
const thumbnailEdge = 288;

function readThumbnail(bytes: Uint8Array<ArrayBuffer> & { toBase64?(): string }, mediaType: string): Thumbnail | null {
  if (mediaType === 'image/jpeg') {
    if (bytes.byteLength > receivedJPEGBytes || bytes.at(-2) !== 0xff || bytes.at(-1) !== 0xd9 ||
        typeof bytes.toBase64 !== 'function') return null;
    const image = inspectImage(bytes);
    return image?.mime === mediaType && image.width <= thumbnailEdge && image.height <= thumbnailEdge
      ? { src: `data:image/jpeg;base64,${bytes.toBase64()}`, width: image.width, height: image.height } : null;
  }
  if (mediaType !== 'image/png') return null;
  if (bytes.byteLength < 24 || bytes.byteLength > thumbnailBytes || typeof bytes.toBase64 !== 'function') return null;
  const header = new DataView(bytes.buffer, bytes.byteOffset);
  if (header.getUint32(0) !== 0x89504e47 || header.getUint32(4) !== 0x0d0a1a0a ||
      header.getUint32(8) !== 13 || header.getUint32(12) !== 0x49484452) return null;
  const width = header.getUint32(16);
  const height = header.getUint32(20);
  return width > 0 && height > 0 && width <= thumbnailEdge && height <= thumbnailEdge
    ? { src: `data:image/png;base64,${bytes.toBase64()}`, width, height } : null;
}

export function useFriendsAttachmentThumbnails({ peerId, viewToken, rows, preview, enabled, paused }: {
  peerId?: string;
  viewToken?: string;
  rows: readonly Row[];
  preview?: Preview;
  enabled: boolean;
  paused: boolean;
}) {
  const scope = useRef<Scope | null>(null);
  const inFlight = useRef(false);
  const images = useRef(new Set<HTMLImageElement>());
  const [sources, setSources] = useState<ReadonlyMap<string, Thumbnail>>(new Map());

  const clear = useCallback(() => {
    scope.current = null;
    for (const image of images.current) image.removeAttribute('src');
    setSources(current => current.size ? new Map() : current);
  }, []);

  const bindImage = useCallback((image: HTMLImageElement, attached: boolean) => {
    if (attached) images.current.add(image);
    else images.current.delete(image);
  }, []);

  useLayoutEffect(() => () => {
    scope.current = null;
    for (const image of images.current) image.removeAttribute('src');
    images.current.clear();
  }, []);

  useLayoutEffect(() => {
    if (!peerId || !preview || !enabled || document.hidden || !document.hasFocus()) {
      clear();
      return;
    }
    const id = JSON.stringify([peerId, viewToken]);
    if (scope.current?.id !== id || scope.current.preview !== preview) {
      clear();
      scope.current = { id, peerId, preview, rows: new Map(), attempted: new Set(), paused, pauseEpoch: 0 };
    }
    const current = scope.current;
    current.rows = new Map(rows.map(row => [row.key, current.rows.get(row.key) ?? row]));
    if (paused && !current.paused) current.pauseEpoch++;
    current.paused = paused;
    for (const key of current.attempted) if (!current.rows.has(key)) current.attempted.delete(key);
    setSources(previous => previous.size && [...previous.keys()].some(key => !current.rows.has(key))
      ? new Map([...previous].filter(([key]) => current.rows.has(key))) : previous);
    if (inFlight.current || paused) return;
    inFlight.current = true;
    void (async () => {
      try {
        while (scope.current && !scope.current.paused && !document.hidden && document.hasFocus()) {
          const owning = scope.current;
          const row = [...owning.rows.values()].find(candidate => !owning.attempted.has(candidate.key));
          if (!row) return;
          owning.attempted.add(row.key);
          const pauseEpoch = owning.pauseEpoch;
          const interrupted = () => owning.pauseEpoch !== pauseEpoch;
          let bytes: Uint8Array<ArrayBuffer> | undefined;
          try {
            const result = await owning.preview({ peerId: owning.peerId, messageId: row.messageId,
              ...(row.direction === 'outgoing' && { direction: 'outgoing' as const }), thumbnail: true });
            if (result.status === 'locked' && scope.current === owning) {
              clear();
              return;
            }
            if (result.status !== 'ready' || !(result.bytes instanceof ArrayBuffer)) continue;
            bytes = new Uint8Array(result.bytes);
            if (scope.current !== owning || interrupted() || owning.rows.get(row.key) !== row ||
                document.hidden || !document.hasFocus()) continue;
            const thumbnail = readThumbnail(bytes, result.mediaType);
            if (thumbnail) setSources(previous => new Map(previous).set(row.key, thumbnail));
          } catch {
            // A missing local copy or a retired request leaves the file action available.
          } finally {
            bytes?.fill(0);
            // Manual preview can supersede an in-flight automatic request.
            if (interrupted() && scope.current === owning && owning.rows.get(row.key) === row) {
              owning.attempted.delete(row.key);
            }
          }
        }
      } finally {
        inFlight.current = false;
      }
    })();
  }, [peerId, viewToken, rows, preview, enabled, paused, clear]);

  return { sources, clear, bindImage };
}

export function FriendsAttachmentThumbnail({ thumbnail, bindImage }: {
  thumbnail: Thumbnail;
  bindImage(image: HTMLImageElement, attached: boolean): void;
}) {
  const current = useRef<HTMLImageElement | null>(null);
  const setImage = useCallback((image: HTMLImageElement | null) => {
    if (current.current) {
      current.current.removeAttribute('src');
      bindImage(current.current, false);
    }
    current.current = image;
    if (image) bindImage(image, true);
  }, [bindImage]);
  return <img ref={setImage} className="friends-attachment-thumbnail" src={thumbnail.src} alt=""
    width={thumbnail.width} height={thumbnail.height} decoding="async" draggable={false}
    onError={event => { event.currentTarget.hidden = true; event.currentTarget.removeAttribute('src'); }}/>;
}
