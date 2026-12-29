'use strict';

function shouldLoadPawHello(packaged, metadata) {
  return packaged !== true || metadata?.pawtalkPawLockNativeQualified === true;
}

module.exports = { shouldLoadPawHello };
