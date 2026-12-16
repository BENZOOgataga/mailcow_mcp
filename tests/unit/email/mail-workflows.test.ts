import { groupThreads, messageId, prepareMessage } from '../../../src/tools/email/mail-workflows';
import nodemailer from 'nodemailer';
import { simpleParser } from 'mailparser';
import { SubmissionStore } from '../../../src/tools/email/submission-store';
import { mkdtempSync, readdirSync, unlinkSync, rmdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const from='owner@example.com';
const base={from,to:['client@example.com'],subject:'Quote',body:'See attached.',idempotency_key:'quote-001'};

test('constructs actual MIME with attachment and conversation headers',async()=>{
  const prepared=prepareMessage({...base,attachments:[{filename:'quote.pdf',content_type:'application/pdf',content_base64:Buffer.from('%PDF-test').toString('base64')}],
    in_reply_to:'<parent@example.com>',references:['<root@example.com>']},[from]);
  const stream=nodemailer.createTransport({streamTransport:true,buffer:true,newline:'windows'});
  const info=await stream.sendMail(prepared.options);
  const parsed=await simpleParser(info.message);
  expect(parsed.messageId).toBe(prepared.id);
  expect(parsed.inReplyTo).toBe('<parent@example.com>');
  expect(parsed.references).toEqual(['<root@example.com>','<parent@example.com>']);
  expect(parsed.attachments[0].filename).toBe('quote.pdf');
  expect(parsed.attachments[0].content.toString()).toBe('%PDF-test');
});

test('rejects file paths, malformed Base64, excess size, conflicting or injected IDs',()=>{
  expect(()=>prepareMessage({...base,attachments:[{filename:'x.pdf',path:'/etc/passwd'}]},[from])).toThrow();
  expect(()=>prepareMessage({...base,attachments:[{filename:'x.pdf',content_base64:'!!!='}]},[from])).toThrow();
  expect(()=>prepareMessage({...base,attachments:[{filename:'../x.pdf',content_base64:'dGVzdA=='}]},[from])).toThrow();
  expect(()=>prepareMessage({...base,attachments:[{filename:'x',content_base64:Buffer.alloc(400000).toString('base64')},{filename:'y',content_base64:Buffer.alloc(200000).toString('base64')}]},[from])).toThrow();
  expect(()=>prepareMessage({...base,in_reply_to:'<parent@example.com>\r\nBcc: other@example.com'},[from])).toThrow();
  expect(()=>prepareMessage({...base,in_reply_to:'<parent@example.com>',reply_to_message_id:'other@example.com'},[from])).toThrow();
  expect(messageId('id@example.com')).toBe('<id@example.com>');
});

test('groups transitive references across folders, never unrelated matching subjects',()=>{
  const records=[
    {folder:'INBOX',uid:1,uid_validity:'1',subject:'Quote',messageId:'<root@example.com>',references:[]},
    {folder:'Sent',uid:2,uid_validity:'2',subject:'Re: Quote',messageId:'<response@example.com>',inReplyTo:'<root@example.com>',references:['<root@example.com>']},
    {folder:'INBOX',uid:3,uid_validity:'1',subject:'Re: Quote',messageId:'<follow@example.com>',references:['<response@example.com>']},
    {folder:'INBOX',uid:4,uid_validity:'1',subject:'Quote',messageId:'<unrelated@example.com>',references:[]},
  ];
  expect(groupThreads(records).map(g=>g.map(r=>r.uid))).toEqual([[1,2,3],[4]]);
});

test('journal retains MIME and idempotency state across process reconstruction',()=>{
  const dir=mkdtempSync(join(tmpdir(),'mailcow-submission-test-'));
  try {
    const message=prepareMessage(base,[from]);
    let store=new SubmissionStore(dir);
    const record=store.begin(message,Buffer.from('mime bytes'),true);
    expect(store.raw(record).toString()).toBe('mime bytes');
    store.save({...record,smtp:'submitting'});
    store=new SubmissionStore(dir);
    const duplicate=prepareMessage(base,[from]);
    expect(store.id(duplicate)).toBe(record.submission_id);
    expect(store.begin(duplicate,Buffer.from('different render'),true).smtp).toBe('submitting');
    expect(()=>store.begin(prepareMessage({...base,body:'Different content'},[from]),Buffer.from('other'),true)).toThrow('Idempotency');
    expect(store.lookup('quote-001')?.message_id).toBe(record.message_id);
    const accepted=store.save({...record,smtp:'smtp_accepted',archive:'saved'});
    store.discardArchivedMIME(accepted);
    expect(()=>store.raw(accepted)).toThrow();
    expect(store.get(record.submission_id)?.archive).toBe('saved');
  }finally{for(const f of readdirSync(dir))unlinkSync(join(dir,f));rmdirSync(dir);}
});
