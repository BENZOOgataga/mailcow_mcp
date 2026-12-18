import { mkdtempSync, readdirSync, unlinkSync, rmdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { EventEmitter } from 'node:events';
import nodemailer from 'nodemailer';
import { ImapFlow } from 'imapflow';
import { MailboxAccess, MailboxAccessConfig } from '../../../src/tools/email/mailbox-access';
import { MCPErrorCode, ToolContext } from '../../../src/types';

jest.mock('nodemailer');
jest.mock('imapflow');

const ctx: ToolContext = { requestId: 'test', timestamp: new Date(), permissions: ['read', 'write'], accessLevel: 'read-write' };
const config: MailboxAccessConfig = {
  username: 'owner@example.com', senders: ['owner@example.com', 'contact@example.com'],
  folders: ['INBOX'], tlsServerName: 'mail.example.com',
  smtp: {host:'smtp',port:465,password:'test-submit'},
  imap: {host:'imap',port:993,password:'test-read'},
};

describe('scoped mailbox access', () => {
  beforeEach(() => jest.resetAllMocks());

  test('unconfigured send fails, no mock success', async () => {
    const service = new MailboxAccess();
    expect((await service.send({from:'owner@example.com',to:['a@example.com'],subject:'Test',body:'Test'},ctx)).success).toBe(false);
    expect(nodemailer.createTransport).not.toHaveBeenCalled();
  });

  test('rejects any sender not in the configured allowlist', async () => {
    const service = new MailboxAccess(config);
    expect((await service.send({from:'other@example.com',to:['a@example.com'],subject:'Test',body:'Test'},ctx)).success).toBe(false);
    expect(nodemailer.createTransport).not.toHaveBeenCalled();
  });

  test('real SMTP submission uses the selected sender in headers and envelope', async () => {
    const sendMail = jest.fn().mockResolvedValue({ accepted: ['a@example.com'], rejected: [], messageId: '<test@example.com>', response: '250 2.0.0 queued as ABC123' });
    (nodemailer.createTransport as jest.Mock).mockReturnValue({sendMail,close:jest.fn()});
    const service = new MailboxAccess(config);
    const result = await service.send({from:'contact@example.com',to:['a@example.com'],subject:'Test',body:'Test'},ctx);
    expect(result.success).toBe(true);
    expect(sendMail).toHaveBeenCalledWith(expect.objectContaining({from:'contact@example.com',envelope:{from:'contact@example.com',to:['a@example.com']}}));
    expect(result.result?.content[0]).toEqual(expect.objectContaining({text:expect.stringContaining('ABC123')}));
    expect(nodemailer.createTransport).toHaveBeenCalledWith(expect.objectContaining({secure:true,tls:{servername:'mail.example.com',rejectUnauthorized:true},auth:{user:'owner@example.com',pass:'test-submit'}}));
  });

  test('unapproved folder never opens an IMAP connection', async () => {
    const service = new MailboxAccess(config);
    expect((await service.list({folder:'shared/other'},ctx)).success).toBe(false);
    expect(ImapFlow).not.toHaveBeenCalled();
  });

  test('IMAP uses EXAMINE and does not mutate message flags', async () => {
    const release = jest.fn();
    const getMailboxLock = jest.fn().mockResolvedValue({release});
    const fetch = jest.fn().mockReturnValue((async function*(){yield {uid:4,flags:new Set(),size:10,envelope:{subject:'test'}};})());
    (ImapFlow as unknown as jest.Mock).mockImplementation(() => ({
      on:jest.fn(), connect:jest.fn(), logout:jest.fn(), close:jest.fn(), getMailboxLock,
      mailbox:{readOnly:true,uidValidity:123n}, search:jest.fn().mockResolvedValue([4]),fetch,
    }));
    const result = await new MailboxAccess(config).list({},ctx);
    expect(result.success).toBe(true);
    expect(getMailboxLock).toHaveBeenCalledWith('INBOX',{readOnly:true});
    expect(fetch).toHaveBeenCalledWith([4],{uid:true,envelope:true,flags:true,size:true},{uid:true});
    expect(release).toHaveBeenCalled();
  });

  test('concurrent reads wait in FIFO order and never overlap IMAP connections', async () => {
    let active = 0, peak = 0;
    const folders: string[] = [];
    let unblock!: () => void;
    const blocked = new Promise<void>(resolve => { unblock = resolve; });
    const firstSearch = jest.fn().mockImplementation(async () => { await blocked; return []; });
    const nextSearch = jest.fn().mockResolvedValue([]);
    (ImapFlow as unknown as jest.Mock).mockImplementation(() => ({
      on: jest.fn(), connect: jest.fn().mockImplementation(async () => { active++; peak = Math.max(peak, active); }),
      logout: jest.fn().mockImplementation(async () => { active--; }), close: jest.fn(),
      getMailboxLock: jest.fn().mockImplementation(async (folder: string) => {
        folders.push(folder); return { release: jest.fn() };
      }),
      mailbox: { readOnly: true, uidValidity: 123n },
      search: folders.length === 0 ? firstSearch : nextSearch,
    }));
    const access = new MailboxAccess({...config, folders: ['INBOX', 'Sent', 'Drafts']});
    const reads = [access.list({folder:'INBOX'},ctx), access.list({folder:'Sent'},ctx), access.list({folder:'Drafts'},ctx)];
    await Promise.resolve();
    expect(ImapFlow).toHaveBeenCalledTimes(1);
    unblock();
    expect((await Promise.all(reads)).every(r => r.success)).toBe(true);
    expect(folders).toEqual(['INBOX', 'Sent', 'Drafts']);
    expect(peak).toBe(1);
    expect(active).toBe(0);
  });

  test('bounds the waiting queue and expires waiting requests before opening connections', async () => {
    jest.useFakeTimers();
    try {
      let unblock!: () => void;
      const blocked = new Promise<void>(resolve => { unblock = resolve; });
      (ImapFlow as unknown as jest.Mock).mockImplementation(() => ({
        on: jest.fn(), connect: jest.fn(), logout: jest.fn(), close: jest.fn(),
        getMailboxLock: jest.fn().mockResolvedValue({release:jest.fn()}),
        mailbox:{readOnly:true,uidValidity:123n},
        search: jest.fn().mockImplementation(async () => { await blocked; return []; }),
      }));
      const access = new MailboxAccess(config);
      const active = access.list({},ctx);
      const waiting = Array.from({length:8},() => access.list({},ctx));
      const overflow = await access.list({},ctx);
      expect(overflow.error?.code).toBe(MCPErrorCode.RATE_LIMIT_ERROR);
      await jest.advanceTimersByTimeAsync(15_000);
      for (const result of await Promise.all(waiting)) expect(result.error?.code).toBe(MCPErrorCode.RATE_LIMIT_ERROR);
      expect(ImapFlow).toHaveBeenCalledTimes(1);
      unblock();
      expect((await active).success).toBe(true);
      expect((await access.list({},ctx)).success).toBe(true);
      expect(ImapFlow).toHaveBeenCalledTimes(2);
    } finally { jest.useRealTimers(); }
  });

  test('a failed connection constructor releases the next queued request', async () => {
    const ctor = ImapFlow as unknown as jest.Mock;
    ctor.mockImplementationOnce(() => { throw Error('constructor failed'); });
    ctor.mockImplementation(() => ({
      on:jest.fn(),connect:jest.fn(),logout:jest.fn(),close:jest.fn(),
      getMailboxLock:jest.fn().mockResolvedValue({release:jest.fn()}),
      mailbox:{readOnly:true,uidValidity:123n},search:jest.fn().mockResolvedValue([]),
    }));
    const access = new MailboxAccess(config);
    const [failed, next] = await Promise.all([access.list({},ctx),access.list({},ctx)]);
    expect(failed.success).toBe(false);
    expect(next.success).toBe(true);
    expect(ctor).toHaveBeenCalledTimes(2);
  });

  test('matches complete subject references locally while preserving other IMAP filters', async () => {
    const getMailboxLock = jest.fn().mockResolvedValue({release:jest.fn()});
    const search = jest.fn().mockResolvedValue([9,8,7]);
    const fetch = jest.fn().mockReturnValue((async function*(){
      yield {uid:9,flags:new Set(),size:10,envelope:{subject:'Invoice REF-2026-12 #013'}};
      yield {uid:8,flags:new Set(),size:10,envelope:{subject:'Unrelated email'}};
      yield {uid:7,flags:new Set(),size:10,envelope:{subject:'Re: Invoice REF-2026-12 #013'}};
    })());
    (ImapFlow as unknown as jest.Mock).mockImplementation(() => ({
      on:jest.fn(), connect:jest.fn(), logout:jest.fn(), close:jest.fn(), getMailboxLock,
      mailbox:{readOnly:true,uidValidity:123n}, search,fetch,
    }));
    const result = await new MailboxAccess(config).list({
      subject:'INVOICE REF-2026-12 #013', from:'client@example.com', to:'owner@example.com', limit:1,
    },ctx);
    expect(result.success).toBe(true);
    expect(search).toHaveBeenCalledWith({from:'client@example.com',to:'owner@example.com'},{uid:true});
    const content = result.result?.content[0];
    expect(content?.type).toBe('text');
    if(content?.type !== 'text') throw new Error('Expected text result');
    const data = JSON.parse(content.text);
    expect(data.total_matches).toBe(2);
    expect(data.search_exhaustive).toBe(true);
    expect(data.messages.map((m: {uid:number}) => m.uid)).toEqual([9]);
  });

  test('reports incomplete subject searches when the candidate cap is reached', async () => {
    const getMailboxLock = jest.fn().mockResolvedValue({release:jest.fn()});
    const search = jest.fn().mockResolvedValue(Array.from({length:1001},(_,i)=>i+1));
    const fetch = jest.fn().mockImplementation(()=>(async function*(){yield {uid:1001,flags:new Set(),size:10,envelope:{subject:'Example'}};})());
    (ImapFlow as unknown as jest.Mock).mockImplementation(() => ({
      on:jest.fn(), connect:jest.fn(), logout:jest.fn(), close:jest.fn(), getMailboxLock,
      mailbox:{readOnly:true,uidValidity:123n}, search,fetch,
    }));
    const result = await new MailboxAccess(config).list({subject:'Not present'},ctx);
    expect(result.success).toBe(true);
    const content = result.result?.content[0];
    if(content?.type !== 'text') throw new Error('Expected text result');
    const data = JSON.parse(content.text);
    expect(data.candidate_count).toBe(1001);
    expect(data.candidates_scanned).toBe(1000);
    expect(data.search_exhaustive).toBe(false);
    expect(fetch).toHaveBeenCalledTimes(10);
  });

  test('asynchronous IMAP socket errors fail the tool without an uncaught exception', async () => {
    const client = new EventEmitter();
    const close = jest.fn();
    const connect = jest.fn().mockImplementation(async () => {
      expect(client.listenerCount('error')).toBe(1);
    });
    const search = jest.fn().mockImplementation(() => new Promise((_resolve, reject) => {
      queueMicrotask(() => {
        client.emit('error', new Error('Socket reset'));
        reject(new Error('Command interrupted'));
      });
    }));
    Object.assign(client, {
      connect, close, logout:jest.fn(),
      getMailboxLock:jest.fn().mockResolvedValue({release:jest.fn()}),
      mailbox:{readOnly:true,uidValidity:123n}, search,
    });
    (ImapFlow as unknown as jest.Mock).mockReturnValue(client);
    const result = await new MailboxAccess(config).list({},ctx);
    expect(result.success).toBe(false);
    expect(result.error?.message).toBe('Read-only IMAP search failed. Check server connectivity and mailbox access.');
    expect(close).toHaveBeenCalled();
  });
});



describe('commercial mailbox workflows',()=>{
  beforeEach(()=>jest.resetAllMocks());
  const extended={...config,folders:['INBOX','Sent','Drafts'],sentFolder:'Sent',draftFolder:'Drafts'};
  const request={from:'owner@example.com',to:['client@example.com'],subject:'Commercial test',body:'Test only',idempotency_key:'commercial-001'};
  function data(r:Awaited<ReturnType<MailboxAccess['send']>>) {
    const c=r.result?.content[0];
    if(!r.success||c?.type!=='text')throw new Error(r.error?.message??'Tool returned no result');
    return JSON.parse(c.text);
  }

  test('repairs an uncertain APPEND without repeating SMTP or appending a duplicate',async()=>{
    const dir=mkdtempSync(join(tmpdir(),'mailcow-archive-test-'));
    try{
      let mime=Buffer.alloc(0), id='', copied=false;
      const smtp=jest.fn().mockImplementation(async()=>({accepted:['client@example.com'],rejected:[],messageId:id,response:'250 queued as A123'}));
      const render=jest.fn().mockImplementation(async(options)=>{
        id=options.messageId;mime=Buffer.from('Message-ID: '+id+'\r\n\r\nTest only\r\n');return {message:mime};
      });
      (nodemailer.createTransport as jest.Mock).mockImplementation(options=>({sendMail:options.streamTransport?render:smtp,close:jest.fn()}));
      const append=jest.fn().mockImplementation(async()=>{copied=true;throw new Error('connection closed after APPEND');});
      (ImapFlow as unknown as jest.Mock).mockImplementation(()=>({
        on:jest.fn(),connect:jest.fn(),logout:jest.fn(),close:jest.fn(),
        list:jest.fn().mockResolvedValue([{path:'Sent',specialUse:'\\Sent',flags:new Set(['\\Sent'])}]),
        getMailboxLock:jest.fn().mockResolvedValue({release:jest.fn()}),
        mailbox:{readOnly:true,uidValidity:77n},
        search:jest.fn().mockImplementation(async()=>copied?[9]:[]),
        fetch:jest.fn().mockImplementation(()=>(async function*(){if(copied)yield {uid:9,envelope:{messageId:id}};})()),
        fetchOne:jest.fn().mockImplementation(async(_uid,fields)=>fields.source?{source:mime}:{uid:9,size:mime.length,envelope:{messageId:id}}),
        append,
      }));
      const access=new MailboxAccess(extended,dir);
      const sent=data(await access.send(request,ctx));
      expect(sent.status).toBe('smtp_accepted');expect(sent.archive_status).toBe('unknown');
      const duplicate=data(await new MailboxAccess(extended,dir).send(request,ctx));
      expect(duplicate.idempotency_reused).toBe(true);expect(smtp).toHaveBeenCalledTimes(1);
      const repaired=data(await access.repair({submission_id:sent.submission_id},ctx));
      expect(repaired.sent_copy).toBe('saved');expect(repaired.sent_locator.uid).toBe(9);
      expect(append).toHaveBeenCalledTimes(1);expect(smtp).toHaveBeenCalledTimes(1);
      expect(data(await access.submissionStatus({idempotency_key:'commercial-001'},ctx)).delivery).toBe('unknown');
    }finally{for(const f of readdirSync(dir))unlinkSync(join(dir,f));rmdirSync(dir);}
  });

  test('never retransmits an SMTP submission whose acceptance is ambiguous',async()=>{
    const dir=mkdtempSync(join(tmpdir(),'mailcow-smtp-test-'));
    try{
      const smtp=jest.fn().mockRejectedValue(new Error('timeout'));
      (nodemailer.createTransport as jest.Mock).mockImplementation(options=>({
        sendMail: options.streamTransport?jest.fn().mockResolvedValue({message:Buffer.from('MIME')}):smtp,close:jest.fn(),
      }));
      const initial=data(await new MailboxAccess(config,dir).send(request,ctx));
      expect(initial.status).toBe('smtp_unknown');
      const second=data(await new MailboxAccess(config,dir).send(request,ctx));
      expect(second.status).toBe('smtp_unknown');
      expect(second.idempotency_reused).toBe(true);expect(smtp).toHaveBeenCalledTimes(1);
      const conflict=await new MailboxAccess(config,dir).send({...request,body:'other'},ctx);
      expect(conflict.success).toBe(false);expect(smtp).toHaveBeenCalledTimes(1);
      const repaired=data(await new MailboxAccess(config,dir).repair({submission_id:initial.submission_id},ctx));
      expect(repaired.status).toBe('smtp_unknown');expect(smtp).toHaveBeenCalledTimes(1);
    }finally{for(const f of readdirSync(dir))unlinkSync(join(dir,f));rmdirSync(dir);}
  });

  test('creates a real draft via IMAP APPEND without calling SMTP transport',async()=>{
    const raw=Buffer.from('draft MIME');
    const append=jest.fn().mockResolvedValue({uid:6,uidValidity:42n});
    (nodemailer.createTransport as jest.Mock).mockReturnValue({sendMail:jest.fn().mockResolvedValue({message:raw}),close:jest.fn()});
    (ImapFlow as unknown as jest.Mock).mockReturnValue({on:jest.fn(),connect:jest.fn(),logout:jest.fn(),close:jest.fn(),append});
    const {idempotency_key:_,...draft}=request;
    const result=data(await new MailboxAccess(extended).draft(draft,ctx));
    expect(result.status).toBe('draft_saved');expect(result.uid).toBe(6);
    expect(append).toHaveBeenCalledWith('Drafts',raw,['\\Draft','\\Seen']);
    expect(nodemailer.createTransport).toHaveBeenCalledTimes(1);
    expect(nodemailer.createTransport).toHaveBeenCalledWith(expect.objectContaining({streamTransport:true}));
  });

  test('reply resolves the exact expected recipient and preserves RFC threading headers',async()=>{
    const smtp=jest.fn().mockResolvedValue({accepted:['reply@example.com'],rejected:[],messageId:'<out@example.com>',response:'250 queued as A123'});
    (nodemailer.createTransport as jest.Mock).mockReturnValue({sendMail:smtp,close:jest.fn()});
    (ImapFlow as unknown as jest.Mock).mockReturnValue({
      on:jest.fn(),connect:jest.fn(),logout:jest.fn(),close:jest.fn(),
      getMailboxLock:jest.fn().mockResolvedValue({release:jest.fn()}),mailbox:{readOnly:true,uidValidity:42n},
      fetchOne:jest.fn().mockResolvedValue({uid:7,envelope:{subject:'Quote',messageId:'<parent@example.com>',from:[{address:'origin@example.com'}],replyTo:[{address:'reply@example.com'}]},
        headers:Buffer.from('References: <root@example.com>\r\n')}),
    });
    const access=new MailboxAccess(config);
    const input={message_uid:7,uid_validity:'42',from:'owner@example.com',to:'reply@example.com',body:'Reply text'};
    expect((await access.reply({...input,to:'wrong@example.com'},ctx)).success).toBe(false);
    expect(smtp).not.toHaveBeenCalled();
    expect((await access.reply(input,ctx)).success).toBe(true);
    expect(smtp).toHaveBeenCalledWith(expect.objectContaining({subject:'Re: Quote',inReplyTo:'<parent@example.com>',
      references:['<root@example.com>','<parent@example.com>'],to:['reply@example.com']}));
  });

  test('reads an attachment by its message locator without modifying flags',async()=>{
    const source=Buffer.from('Content-Type: multipart/mixed; boundary="b"\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nTest\r\n--b\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename="quote.pdf"\r\nContent-Transfer-Encoding: base64\r\n\r\nJVBERi10ZXN0\r\n--b--\r\n');
    const lock=jest.fn().mockResolvedValue({release:jest.fn()});
    (ImapFlow as unknown as jest.Mock).mockReturnValue({on:jest.fn(),connect:jest.fn(),logout:jest.fn(),close:jest.fn(),
      getMailboxLock:lock,mailbox:{readOnly:true,uidValidity:42n},
      fetchOne:jest.fn().mockImplementation(async(_uid,fields)=>fields.source?{source}:{size:source.length}),
    });
    const result=data(await new MailboxAccess(config).attachment({uid:7,uid_validity:'42',attachment_index:1},ctx));
    expect(result.filename).toBe('quote.pdf');expect(Buffer.from(result.content_base64,'base64').toString()).toBe('%PDF-test');
    expect(lock).toHaveBeenCalledWith('INBOX',{readOnly:true});
  });
});

test('reconciles an uncertain SMTP attempt only from exact queue evidence and never resends',async()=>{
 const dir=mkdtempSync(join(tmpdir(),'mailcow-reconcile-test-'));
 try{
  const smtp=jest.fn().mockRejectedValue(new Error('timeout'));
  (nodemailer.createTransport as jest.Mock).mockImplementation(options=>({
    sendMail: options.streamTransport?jest.fn().mockResolvedValue({message:Buffer.from('MIME')}):smtp,close:jest.fn(),
  }));
  const req={from:'owner@example.com',to:['client@example.com'],subject:'Quote',body:'Example',idempotency_key:'reconcile-001'};
  const initial=await new MailboxAccess(config,dir).send(req,ctx);
  if(initial.result?.content[0]?.type!=='text')throw new Error('Expected submission result');
  const state=JSON.parse(initial.result.content[0].text);
  expect(state.status).toBe('smtp_unknown');
  const time=Math.floor(Date.now()/1000);
  const logs=jest.fn().mockResolvedValue([
    {program:'postfix/cleanup',message:'ABCDE12345: message-id='+state.message_id,time},
    {program:'postfix/qmgr',message:'ABCDE12345: from=<owner@example.com>, size=42, nrcpt=1 (queue active)',time},
  ]);
  const r=await new MailboxAccess(config,dir,logs).reconcile({submission_id:state.submission_id},ctx);
  if(r.result?.content[0]?.type!=='text')throw new Error('Expected reconciliation result');
  const after=JSON.parse(r.result.content[0].text);
  expect(after.status).toBe('smtp_accepted');expect(after.acceptance_evidence).toBe('postfix_queue');
  expect(after.queue_id).toBe('ABCDE12345');expect(after.delivery).toBe('unknown');
  expect(smtp).toHaveBeenCalledTimes(1);
 }finally{for(const f of readdirSync(dir))unlinkSync(join(dir,f));rmdirSync(dir);}
});

test('thread retrieval crosses Inbox and Sent and excludes unrelated matching subjects',async()=>{
 const messages:Record<string,Array<{uid:number;envelope:Record<string,unknown>;headers:Buffer}>>={
   INBOX:[
     {uid:1,envelope:{subject:'Quote',messageId:'<root@example.com>',date:new Date('2026-12-15T08:00:00Z')},headers:Buffer.alloc(0)},
     {uid:2,envelope:{subject:'Quote',messageId:'<unrelated@example.com>',date:new Date('2026-12-15T08:05:00Z')},headers:Buffer.alloc(0)},
   ],
   Sent:[{uid:8,envelope:{subject:'Re: Quote',messageId:'<reply@example.com>',inReplyTo:'<root@example.com>',date:new Date('2026-12-15T09:00:00Z')},headers:Buffer.from('References: <root@example.com>\r\n')}],
 };
 (ImapFlow as unknown as jest.Mock).mockImplementation(()=>{
   let folder='INBOX';
   const client={
     on:jest.fn(),connect:jest.fn(),logout:jest.fn(),close:jest.fn(),
     mailbox:{readOnly:true,uidValidity:100n},
     getMailboxLock:jest.fn().mockImplementation(async f=>{folder=f;client.mailbox.uidValidity=f==='INBOX'?100n:200n;return {release:jest.fn()}}),
     search:jest.fn().mockImplementation(async()=>messages[folder].map(m=>m.uid)),
     fetchOne:jest.fn().mockImplementation(async uid=>messages[folder].find(m=>m.uid===Number(uid))),
     fetch:jest.fn().mockImplementation(uids=>(async function*(){for(const m of messages[folder])if(uids.includes(m.uid))yield m;})()),
   };
   return client;
 });
 const access=new MailboxAccess({...config,folders:['INBOX','Sent']});
 const r=await access.thread({folder:'INBOX',message_uid:1,uid_validity:'100',include_bodies:false},ctx);
 expect(r.success).toBe(true);
 const c=r.result?.content[0];
 if(c?.type!=='text')throw new Error('Expected thread');
 const d=JSON.parse(c.text);expect(d.total_messages).toBe(2);
 expect(d.messages.map((m:{uid:number;folder:string})=>[m.folder,m.uid])).toEqual([['INBOX',1],['Sent',8]]);
 const search=await access.threads({subject:'Quote'},ctx);
 const sc=search.result?.content[0];
 if(sc?.type!=='text')throw new Error('Expected thread search result');
 expect(JSON.parse(sc.text).total_threads).toBe(2);
});
