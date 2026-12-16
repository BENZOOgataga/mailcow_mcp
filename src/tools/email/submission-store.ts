import { createHash, randomBytes } from 'node:crypto';
import { closeSync, existsSync, fsyncSync, lstatSync, openSync, readFileSync, readdirSync, renameSync, unlinkSync, writeFileSync } from 'node:fs';
import { isAbsolute, join } from 'node:path';
import { z } from 'zod';
import type { PreparedMessage } from './mail-workflows';

const idPattern = /^[a-f0-9]{64}$/;
const MAX_RECORDS = 5000;
const MAX_SPOOL_BYTES = 256 * 1024 * 1024;
const MAX_RAW_BYTES = 1024 * 1024;
const recordSchema = z.object({
  version:z.literal(1),
  submission_id:z.string().regex(idPattern), fingerprint:z.string().regex(idPattern),
  mime_sha256:z.string().regex(idPattern), message_id:z.string(),
  from:z.string(),to:z.array(z.string()), created_at:z.string(),updated_at:z.string(),
  smtp:z.enum(['prepared','submitting','smtp_accepted','smtp_rejected','smtp_unknown']),
  archive:z.enum(['pending','appending','saved','unknown','disabled']),
  accepted:z.array(z.string()).optional(),rejected:z.array(z.string()).optional(),queue_id:z.string().optional(),
  acceptance_evidence:z.enum(['smtp_response','postfix_queue']).optional(),
  sent_folder:z.string().optional(),sent_uid:z.number().optional(),sent_uid_validity:z.string().optional(),
}).strict();
export type Submission = z.infer<typeof recordSchema>;

const digest = (value: string | Buffer) => createHash('sha256').update(value).digest('hex');

/** Private, single-process durable outbox. Unknown SMTP attempts are never retried. */
export class SubmissionStore {
  constructor(private readonly directory: string) {
    const stat = lstatSync(directory);
    if (!isAbsolute(directory) || !stat.isDirectory() ||
        (process.platform !== 'win32' && ((stat.mode & 0o077) || stat.uid !== process.getuid?.()))) {
      throw new Error('MCP_MAIL_SUBMISSION_STORE must be an absolute private directory owned by the server user.');
    }
  }

  id(message: PreparedMessage): string {
    return digest(message.key ? 'explicit:' + message.key : 'payload:' + message.fingerprint);
  }

  private path(id: string, suffix: '.json' | '.eml'): string {
    if (!idPattern.test(id)) throw new Error('Invalid submission ID.');
    return join(this.directory,id+suffix);
  }

  private syncDirectory(): void {
    if (process.platform === 'win32') return;
    const fd=openSync(this.directory,'r');
    try { fsyncSync(fd); } finally { closeSync(fd); }
  }

  private atomic(path: string, value: Buffer | string): void {
    const temp=path+'.'+randomBytes(12).toString('hex')+'.tmp';
    let fd: number | undefined;
    try {
      fd=openSync(temp,'wx',0o600);
      writeFileSync(fd,value);
      fsyncSync(fd);
      closeSync(fd);fd=undefined;
      renameSync(temp,path);
      this.syncDirectory();
    } finally {
      if (fd!==undefined) closeSync(fd);
      if (existsSync(temp)) unlinkSync(temp);
    }
  }

  get(id: string): Submission | undefined {
    const path=this.path(id,'.json');
    if (!existsSync(path)) return undefined;
    const stat=lstatSync(path);
    if (!stat.isFile() || stat.size>65536 || (process.platform!=='win32' && (stat.mode&0o077))) throw new Error('Invalid submission state file.');
    const record=recordSchema.parse(JSON.parse(readFileSync(path,'utf8')));
    if (record.submission_id!==id) throw new Error('Submission state ID mismatch.');
    return record;
  }

  lookup(key: string): Submission | undefined {
    if (!/^[A-Za-z0-9._:-]{1,128}$/.test(key)) throw new Error('Invalid idempotency key.');
    return this.get(digest('explicit:'+key));
  }

  begin(message:PreparedMessage,raw:Buffer,archive:boolean):Submission {
    const id=this.id(message);
    const previous=this.get(id);
    if (previous) {
      if (previous.fingerprint!==message.fingerprint) throw new Error('Idempotency key reused for different content.');
      return previous;
    }
    if (!raw.length || raw.length>MAX_RAW_BYTES) throw new Error('Invalid MIME size.');
    const files=readdirSync(this.directory);
    const records=files.filter(n=>/^[a-f0-9]{64}\.json$/.test(n));
    const bytes=files.filter(n=>/^[a-f0-9]{64}\.eml$/.test(n)).reduce((sum,n)=>sum+lstatSync(join(this.directory,n)).size,0);
    if (records.length>=MAX_RECORDS || bytes+raw.length>MAX_SPOOL_BYTES) throw new Error('Submission journal capacity reached. No email was sent.');
    const now=new Date().toISOString();
    const record:Submission={version:1,submission_id:id,fingerprint:message.fingerprint,mime_sha256:digest(raw),
      message_id:message.id,from:message.from,to:message.to,created_at:now,updated_at:now,
      smtp:'prepared',archive:archive?'pending':'disabled'};
    // A crash before the JSON commit can only leave an orphan MIME, never an SMTP attempt.
    this.atomic(this.path(id,'.eml'),raw);
    return this.save(record);
  }

  raw(record:Submission):Buffer {
    const path=this.path(record.submission_id,'.eml');
    const stat=lstatSync(path);
    if (!stat.isFile() || stat.size>MAX_RAW_BYTES || (process.platform!=='win32' && (stat.mode&0o077))) throw new Error('Invalid stored MIME.');
    const raw=readFileSync(path);
    if (digest(raw)!==record.mime_sha256) throw new Error('Stored MIME integrity check failed.');
    return raw;
  }

  save(record:Submission):Submission {
    const next=recordSchema.parse({...record,updated_at:new Date().toISOString()});
    this.atomic(this.path(next.submission_id,'.json'),JSON.stringify(next));
    return next;
  }

  /** Keep MIME until the exact copy is verified. Keep the idempotency record afterwards. */
  discardArchivedMIME(record:Submission):void {
    if (record.smtp!=='smtp_accepted' || record.archive!=='saved') return;
    const file=this.path(record.submission_id,'.eml');
    if (existsSync(file)) {unlinkSync(file);this.syncDirectory();}
  }
}

