import { EventEmitter } from 'node:events';
import nodemailer from 'nodemailer';
import { ImapFlow } from 'imapflow';
import { MailboxAccess, MailboxAccessConfig } from '../../../src/tools/email/mailbox-access';
import { ToolContext } from '../../../src/types';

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


