// A dump that makes, drops or switches databases would act on OTHER databases than the one it is imported into. The whole file is looked
// through, packed (.sql.gz, .zip) or not, as a stream: a dump of many gigabytes is never held in memory. It is a check against accidents
// (what mysqldump --databases writes), not against somebody who hides a statement.
import { createReadStream } from 'node:fs';
import { createGunzip } from 'node:zlib';
import { pipeline } from 'node:stream';
import { UserError } from './util.js';
import { zipEntryStreams } from './zip.js';

const LINE_START = 512; // only the beginning of a line matters, and the data lines of a dump can be megabytes long
const OTHER_DATABASE = /^(?:\xef\xbb\xbf)?\s*(?:\/\*!\d*\s*)?(?:(?:CREATE|DROP)\s+(?:DATABASE|SCHEMA)\b|USE\s+(?:`[^`]+`|[\w$-]+)\s*(?:;|$))/i;

/** Does a line of this stream name another database? */
async function findsOther(stream) {
  let line = '';
  for await (const chunk of stream) {
    const text = chunk.toString('latin1');
    for (let from = 0; ; ) {
      const end = text.indexOf('\n', from);
      if (line.length < LINE_START) line += text.slice(from, Math.min(end < 0 ? text.length : end, from + LINE_START - line.length));
      if (end < 0) break;
      if (OTHER_DATABASE.test(line)) return true;
      line = '';
      from = end + 1;
    }
  }
  return OTHER_DATABASE.test(line);
}

/** Refuses a .sql, .sql.gz or .zip dump with CREATE DATABASE / DROP DATABASE / USE lines. */
export async function assertOneDatabase(file) {
  let found = false;
  if (/\.zip$/i.test(file)) {
    for await (const e of zipEntryStreams(file)) {
      found = await findsOther(e.stream);
      if (found) break;
    }
  } else {
    const src = createReadStream(file);
    found = await findsOther(/\.gz$/i.test(file) ? pipeline(src, createGunzip(), () => {}) : src);
  }
  if (found) throw new UserError('The dump contains CREATE DATABASE / DROP DATABASE / USE lines, which would act on other databases than the chosen one. Remove them and try again.');
}
