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
      connect:jest.fn(), logout:jest.fn(), close:jest.fn(), getMailboxLock,
      mailbox:{readOnly:true,uidValidity:123n}, search:jest.fn().mockResolvedValue([4]),fetch,
    }));
    const result = await new MailboxAccess(config).list({},ctx);
    expect(result.success).toBe(true);
    expect(getMailboxLock).toHaveBeenCalledWith('INBOX',{readOnly:true});
    expect(fetch).toHaveBeenCalledWith([4],{uid:true,envelope:true,flags:true,size:true},{uid:true});
    expect(release).toHaveBeenCalled();
  });
});
