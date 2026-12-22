// trash_list / trash_empty: look into, and empty, the trash of a hosting account (added 23/11/2026, owner's request).
//   DirectAdmin  GET /api/filemanager/trash                (list)       DELETE /api/filemanager-actions/trash   (empty; "Permanently delete all trashed files and directories")
//                both from the panel's own swagger.json (docs.directadmin.com/developer/api). Entries: { id, originalDir, trashed, file:{name, sizeBytes, unixMode, ...} }.
//   Plesk        the subscription's trash is the folder /.trash (what files_delete trash:true fills): emptied by deleting what is inside it for good.
//   Older DirectAdmin: no trash at all (a removal there is final), so there is nothing to look at or empty.
// Emptying is final: whatever the trash holds (including a backup that backup_delete or delete trash:true put there) can no longer be brought back.
// So it needs the user's clear yes (confirm:true) for what trash_list showed (its `contents` value), and it only ever touches the trash.
import { createHash } from 'node:crypto';
import { normEntry } from './fm.js';
import { UserError } from './util.js';

const SHOWN = 100;
const mb = (n) => `${(n / 1048576).toFixed(n >= 10485760 ? 0 : 1)} MB`;

export function trashTools(h) {
  const { schema, S, B, READ, DESTRUCTIVE, optString } = h;
  /** What the trash holds, as a short value: another item, or one that changed, gives another value. */
  const contentsOf = (items) => createHash('sha256').update(JSON.stringify(items.map((i) => [i.id, i.name, i.size, i.trashed]).sort())).digest('hex').slice(0, 16);
  const DOMAIN = S('Plesk accounts only: the subscription (domain name), when the login has more than one.');
  const domainOf = (args) => optString(args, 'domain', { max: 253 });

  // ---- DirectAdmin ----
  async function daItems(da) {
    const { body } = await da.get('/api/filemanager/trash');
    const rows = Array.isArray(body) ? body : [];
    return rows.map((e) => {
      const f = e.file ? normEntry(e.file) : {};
      return { id: String(e.id), name: f.name ?? '', type: f.type ?? 'file', size: Number(f.size) || 0, original_dir: e.originalDir ?? '', trashed: e.trashed ?? '' };
    });
  }

  // ---- Plesk ----
  async function pleskItems(files) {
    try {
      const { entries } = await files.list('/.trash');
      return entries.map((e) => ({ id: e.name, name: e.name, type: e.type, size: e.size || 0, trashed: e.modified ?? '' }));
    } catch (err) {
      if (err?.code === 'NOT_FOUND') return [];
      throw err;
    }
  }

  async function load(session, args) {
    if (session.panel === 'plesk') {
      const { pleskContext } = await import('./tools-plesk-db.js');
      const { files } = await pleskContext(session, domainOf(args));
      return { kind: 'plesk', files, items: await pleskItems(files) };
    }
    const da = await session.da();
    if (da.fileApi === 'legacy') return { kind: 'none', items: [] };
    return { kind: 'da', da, items: await daItems(da) };
  }

  const summary = (items, kind) => {
    const bytes = items.reduce((n, i) => n + i.size, 0);
    return {
      count: items.length,
      ...(kind === 'plesk' ? { note_size: 'Plesk does not show folder sizes, so the size of folders in the trash is not counted.' } : {}),
      size_bytes: bytes,
      size: mb(bytes),
    };
  };

  return [
    {
      name: 'trash_list',
      title: 'Look into the trash of the account',
      description: 'Shows what is in the trash of the account (files and folders removed with trash:true, backups removed with backup_delete): how many items, how much space, the biggest ones, and `contents`, the value trash_empty asks for. Use it before trash_empty so the user knows what would go. Plesk (/.trash, which counts against the disk quota) and DirectAdmin; an older DirectAdmin has no trash.',
      inputSchema: schema({ domain: DOMAIN }),
      annotations: READ,
      async handler(args, { session }) {
        const t = await load(session, args);
        if (t.kind === 'none') return { count: 0, note: 'This hosting panel (an older DirectAdmin) has no trash: a deletion there is final.' };
        const sorted = [...t.items].sort((a, b) => b.size - a.size);
        return { ...summary(t.items, t.kind), contents: contentsOf(t.items), showing: Math.min(SHOWN, sorted.length), items: sorted.slice(0, SHOWN) };
      },
    },
    {
      name: 'trash_empty',
      title: 'Empty the trash of the account',
      description: 'Empties the trash of the account FOR GOOD: nothing in it can be brought back, also not a backup or safety copy that went there. Only the trash is touched. First call trash_list, tell the user how many items and how much space, get a clear yes, then call with confirm:true and the `contents` value of that trash_list. If the trash has changed since, nothing is deleted. Plesk and DirectAdmin.',
      inputSchema: schema({ confirm: B('Must be true, after the user agreed to delete what is in the trash for good.'), contents: S('The `contents` value of the trash_list answer that the user agreed to.'), domain: DOMAIN }, ['confirm']),
      annotations: DESTRUCTIVE,
      exclusive: true, // never while a deploy, restore or backup_delete runs: they put things into the trash
      async handler(args, { session }) {
        const t = await load(session, args);
        if (t.kind === 'none') return { emptied: 0, note: 'This hosting panel (an older DirectAdmin) has no trash: nothing to empty.' };
        if (t.items.length === 0) return { emptied: 0, note: 'The trash is already empty.' };
        const s = summary(t.items, t.kind);
        if (args.confirm !== true) {
          throw new UserError(`The trash holds ${s.count} item(s), ${s.size}. Emptying it deletes them for good, nothing can be brought back afterwards. Nothing was deleted. Call trash_list, tell the user, and only after a clear yes call trash_empty again with confirm:true and the contents value of that trash_list.`, 'CONFIRM');
        }
        if (optString(args, 'contents', { max: 64 }) !== contentsOf(t.items)) {
          throw new UserError(`${args.contents ? 'The trash has changed since that trash_list' : 'The contents value of trash_list is missing'}: it now holds ${s.count} item(s), ${s.size}. Nothing was deleted. Call trash_list, tell the user what is in it now, and after their yes call trash_empty with confirm:true and contents=<the value it gave>.`, 'CONFIRM');
        }
        if (t.kind === 'da') {
          await t.da.request('DELETE', '/api/filemanager-actions/trash');
          const left = await daItems(t.da);
          if (left.length) throw new UserError(`DirectAdmin said the trash was emptied, but ${left.length} item(s) are still in it.`, 'TRASH_NOT_EMPTY');
        } else {
          await t.files.remove(t.items.map((i) => `/.trash/${i.name}`), { permanent: true });
          const left = await pleskItems(t.files);
          if (left.length) throw new UserError(`Plesk said the trash was emptied, but ${left.length} item(s) are still in it.`, 'TRASH_NOT_EMPTY');
        }
        return { emptied: s.count, freed: s.size, freed_bytes: s.size_bytes, note: 'The trash is empty. These items cannot be brought back.' };
      },
    },
  ];
}
