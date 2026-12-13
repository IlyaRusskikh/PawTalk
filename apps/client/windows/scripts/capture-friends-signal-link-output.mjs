import { spawn } from 'node:child_process';
import { closeSync, openSync, writeSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

// QA-only bounded capture. Stop the Windows process tree when the combined
// stdout/stderr limit is reached, keeping even a failed upload bounded.
async function capture(maxBytes, output, command, args) {
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 1 || maxBytes > 128 * 1024 * 1024 ||
      !path.isAbsolute(output) || !command) {
    throw new Error('Expected a bounded byte limit, absolute output and command');
  }
  const fd = openSync(output, 'wx');
  let written = 0;
  let overflow = false;
  let processError;
  try {
    const child = spawn(command, args, { stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true });
    const consume = chunk => {
      if (overflow) return;
      const available = maxBytes - written;
      if (available > 0) {
        const portion = chunk.subarray(0, available);
        for (let at = 0; at < portion.length;) {
          at += writeSync(fd, portion, at, portion.length - at);
        }
        written += portion.length;
      }
      if (chunk.length > available) {
        overflow = true;
        if (process.platform === 'win32' && child.pid) {
          spawn('taskkill', ['/PID', String(child.pid), '/T', '/F'],
            { stdio: 'ignore', windowsHide: true }).unref();
        } else {
          child.kill('SIGKILL');
        }
      }
    };
    child.stdout.on('data', consume);
    child.stderr.on('data', consume);
    child.on('error', error => { processError = error; });
    const code = await new Promise(resolve => child.on('close', resolve));
    if (processError) throw processError;
    if (overflow) throw new Error(`Captured output exceeded ${maxBytes} bytes`);
    if (code !== 0) throw new Error(`${command} exited ${code}; see ${output}`);
    return written;
  } finally {
    closeSync(fd);
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const [, , max, output, command, ...args] = process.argv;
    await capture(Number(max), output, command, args);
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}

export { capture };
