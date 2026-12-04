'use strict';

const { thumbnailReceivedFriendsFile } = require('./friends-received-file-store.cjs');
const { createFriendsVideoThumbnail } = require('./friends-video-thumbnail.cjs');
const { maxDMFilePreviewJPEGBytes } = require('./dm-file-preview-envelope.cjs');

async function encodeFriendsOutgoingFilePreview({ nativeImage, BrowserWindow, directory, address, manifest, signal, requireCurrent }) {
  const signals = [signal, AbortSignal.timeout(6_000)].filter(Boolean);
  const budget = AbortSignal.any(signals);
  const current = () => !budget.aborted && requireCurrent() === true;
  const thumbnail = await thumbnailReceivedFriendsFile({ directory, address, manifest, direction: 'outgoing',
    signal: budget, requireCurrent: current }, nativeImage, input => createFriendsVideoThumbnail({ BrowserWindow, ...input }));
  if (!thumbnail) return null;
  const raster = Buffer.from(thumbnail.bytes);
  try {
    if (!current()) return null;
    const image = nativeImage.createFromBuffer(raster);
    if (image.isEmpty()) return null;
    for (const quality of [75, 60, 45, 30]) {
      if (!current()) return null;
      const jpeg = image.toJPEG(quality);
      if (current() && jpeg.length > 0 && jpeg.length <= maxDMFilePreviewJPEGBytes) return jpeg;
      jpeg.fill(0);
    }
    return null;
  } finally {
    raster.fill(0);
  }
}

module.exports = { encodeFriendsOutgoingFilePreview };
