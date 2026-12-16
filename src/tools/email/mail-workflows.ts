import { randomUUID, createHash } from 'node:crypto';
import { z } from 'zod';
import type { SendMailOptions } from 'nodemailer';
import type { FetchMessageObject } from 'imapflow';
import type { ToolInput, ToolProperty } from '../../types';

export const address = z.string().max(254).regex(/^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/);
export const MAX_ATTACHMENT_BYTES = 512 * 1024;
export const MAX_ATTACHMENTS = 4;
export const MAX_REFERENCES = 50;

export function messageId(value: unknown): string | undefined {
  if (typeof value !== 'string' || value.length > 254 || /[\s\x00-\x1f\x7f]/.test(value)) return undefined;
  const id = value.startsWith('<') && value.endsWith('>') ? value : '<' + value + '>';
  if (!/^<[!-~]+@[!-~]+>$/.test(id)) return undefined;
  const inner = id.slice(1, -1);
  if (inner.split('@').length !== 2 || /[<>"\\]/.test(inner)) return undefined;
  return id;
}

export function messageIds(value: unknown): string[] {
  if (typeof value !== 'string') return [];
  return [...new Set((value.match(/<[^<>\s]+>/g) ?? []).map(messageId).filter((id): id is string => !!id))].slice(0, MAX_REFERENCES);
}

const attachmentSchema = z.object({
  filename: z.string().min(1).max(180).refine(n => !/[\\/\r\n\0]/.test(n) && n !== '.' && n !== '..'),
  content_base64: z.string().min(4).max(Math.ceil(MAX_ATTACHMENT_BYTES / 3) * 4),
  content_type: z.string().max(100).regex(/^[A-Za-z0-9.+-]+\/[A-Za-z0-9.+-]+$/).optional(),
}).strict();

const validation = z.object({
  from: address,
  to: z.array(address).min(1).max(5),
  subject: z.string().min(1).max(250).refine(s => !!s.trim() && !/[\r\n\0]/.test(s)),
  body: z.string().min(1).max(20000).refine(s => !!s.trim() && !s.includes('\0')),
  attachments: z.array(attachmentSchema).max(MAX_ATTACHMENTS).optional(),
  reply_to_message_id: z.string().optional(),
  in_reply_to: z.string().optional(),
  references: z.array(z.string()).max(MAX_REFERENCES).optional(),
  idempotency_key: z.string().regex(/^[A-Za-z0-9._:-]{1,128}$/).optional(),
}).strict();

export type PreparedMessage = { options: SendMailOptions; from: string; to: string[]; id: string; key?: string; fingerprint: string };

export function prepareMessage(input: ToolInput, senders: readonly string[]): PreparedMessage {
  const parsed = validation.safeParse(input);
  if (!parsed.success) throw new Error('Invalid message fields or attachment metadata. Check sender, recipients, subject, body and attachment limits.');
  const v = parsed.data;
  if (!senders.includes(v.from)) throw new Error('Sender is not allowed.');
  let total = 0;
  const attachments = (v.attachments ?? []).map(a => {
    // Buffer.from() otherwise silently discards invalid characters.
    if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(a.content_base64)) {
      throw new Error('Attachment must be canonical Base64 without whitespace.');
    }
    const content = Buffer.from(a.content_base64, 'base64');
    if (!content.length || content.toString('base64') !== a.content_base64) throw new Error('Invalid Base64 attachment.');
    total += content.length;
    if (total > MAX_ATTACHMENT_BYTES) throw new Error('Total attachments exceed 512 KiB.');
    return { filename: a.filename, content, ...(a.content_type ? { contentType: a.content_type } : {}) };
  });
  const explicitParent = v.in_reply_to === undefined ? undefined : messageId(v.in_reply_to);
  const aliasParent = v.reply_to_message_id === undefined ? undefined : messageId(v.reply_to_message_id);
  if ((v.in_reply_to !== undefined && !explicitParent) || (v.reply_to_message_id !== undefined && !aliasParent) ||
      (explicitParent && aliasParent && explicitParent !== aliasParent)) throw new Error('Invalid or conflicting reply message IDs.');
  const parent = explicitParent ?? aliasParent;
  const refs = (v.references ?? []).map(messageId);
  if (refs.some(id => !id)) throw new Error('Invalid message ID in references.');
  const references = [...new Set([...refs.filter((id): id is string => !!id), ...(parent ? [parent] : [])])].slice(-MAX_REFERENCES);
  const to = [...new Set(v.to)];
  const id = '<' + randomUUID() + '@' + v.from.slice(v.from.lastIndexOf('@') + 1) + '>';
  return {
    from: v.from, to, id, key:v.idempotency_key,
    fingerprint:createHash('sha256').update(JSON.stringify({from:v.from,to,subject:v.subject,body:v.body,parent,references,
      attachments:attachments.map(a=>({filename:a.filename,contentType:a.contentType,hash:createHash('sha256').update(a.content).digest('hex')}))})).digest('hex'),
    options: { from: v.from, to, subject: v.subject, text: v.body, messageId: id, date: new Date(),
      envelope: { from: v.from, to }, ...(parent ? { inReplyTo: parent } : {}),
      ...(references.length ? { references } : {}), ...(attachments.length ? { attachments } : {}),
      disableFileAccess: true, disableUrlAccess: true },
  };
}

export const attachmentProperty: ToolProperty = {
  type: 'array',
  description: 'Up to four inline attachments, total decoded size 512 KiB. Base64 bytes only; never paths or URLs.',
  items: { type: 'object', properties: {
    filename: { type: 'string', description: 'Filename, without directory components' },
    content_base64: { type: 'string', description: 'Canonical Base64 file bytes' },
    content_type: { type: 'string', description: 'Optional MIME media type' },
  } },
};

export const threadingProperties: Record<string, ToolProperty> = {
  reply_to_message_id: { type: 'string', description: 'Alias for in_reply_to, the parent RFC Message-ID' },
  in_reply_to: { type: 'string', description: 'Parent RFC Message-ID' },
  references: { type: 'array', items: { type: 'string' }, description: 'Ancestor RFC Message-IDs, oldest to newest' },
};

export function referenceHeaders(message: FetchMessageObject): { messageId?: string; inReplyTo?: string; references: string[] } {
  const raw = message.headers?.toString('utf8').replace(/\r?\n[ \t]+/g, ' ') ?? '';
  const refs = /^references:[ \t]*([^\r\n]*)/im.exec(raw)?.[1];
  const parent = messageId(message.envelope?.inReplyTo) ?? messageIds(/^in-reply-to:[ \t]*([^\r\n]*)/im.exec(raw)?.[1])[0];
  return { messageId: messageId(message.envelope?.messageId), inReplyTo: parent, references: messageIds(refs) };
}

export interface ThreadRecord {
  folder: string;
  uid_validity: string;
  uid: number;
  messageId?: string;
  inReplyTo?: string;
  references: string[];
  date?: Date;
  subject?: string;
}

export function recordKey(r: ThreadRecord): string {
  return r.folder + ':' + r.uid_validity + ':' + r.uid;
}

/** Union messages using exact RFC message IDs, including absent ancestors. Never merge on subject. */
export function groupThreads<T extends ThreadRecord>(records: T[]): T[][] {
  const parent = new Map<string, string>();
  function find(key: string): string {
    if (!parent.has(key)) parent.set(key, key);
    let root = key;
    while (parent.get(root) !== root) root = parent.get(root)!;
    while (parent.get(key) !== key) {
      const next = parent.get(key)!;
      parent.set(key, root);
      key = next;
    }
    return root;
  }
  for (const record of records) {
    const key = 'record:' + recordKey(record);
    find(key);
    for (const id of [record.messageId, record.inReplyTo, ...record.references]) {
      if (id) parent.set(find('id:' + id), find(key));
    }
  }
  const groups = new Map<string, T[]>();
  for (const record of records) {
    const root = find('record:' + recordKey(record));
    const group = groups.get(root) ?? [];
    group.push(record);
    groups.set(root, group);
  }
  return [...groups.values()].map(group => group.sort((a,b) => (a.date?.getTime() ?? 0) - (b.date?.getTime() ?? 0) || a.uid - b.uid));
}


