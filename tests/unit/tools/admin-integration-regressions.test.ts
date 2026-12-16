import { createServer, Server } from 'node:http';
import { APIClient, APIRequestError } from '../../../src/api/client';
import { DomainAPI } from '../../../src/api/domains';
import { JobsAPI } from '../../../src/api/syncjobs';
import { MailboxAPI } from '../../../src/api/mailboxes';
import { DomainTools } from '../../../src/tools/domains';
import { MailboxTools } from '../../../src/tools/mailboxes';
import { UserTools } from '../../../src/tools/users';
import { DKIMTools } from '../../../src/tools/dkim';
import { SyncJobTools } from '../../../src/tools/jobs';
import { QueueTools } from '../../../src/tools/queues';
import { LogTools } from '../../../src/tools/logs';
import { EmailTools } from '../../../src/tools/email';
import { DOMAIN_PATTERN, EMAIL_PATTERN } from '../../../src/tools/patterns';
import { ToolRegistry } from '../../../src/tools/registry';
import { toolErrorResult } from '../../../src/tools/errors';
import { MCPErrorCode, ToolContext, ToolHandlerResult } from '../../../src/types';
import { Logger } from '../../../src/utils';

const logger = new Logger({ level: 'error' }, { write: jest.fn() });
const domain = 'altitude-interactive.com';
const ctx: ToolContext = {
  userId: 'operator', requestId: 'test', timestamp: new Date(), accessLevel: 'read-only',
  permissions: ['execute', 'read', 'domains:read', 'mailboxes:read', 'syncjobs:read',
    'queues:read', 'logs:read', 'email:read'],
};
function data(result: ToolHandlerResult) {
  expect(result.success).toBe(true);
  const content = result.result?.content[0];
  if (content?.type !== 'text') throw new Error('missing tool result');
  return JSON.parse(content.text);
}
function fakeClient(get: jest.Mock) { return { get } as unknown as APIClient; }

test('domain lookup accepts actual Mailcow response and rejects an absent domain', async () => {
  const get = jest.fn().mockResolvedValue({ domain_name: domain, active: 1, max_quota_for_domain: 1073741824 });
  const tool = new DomainTools.GetDomainTool(logger, new DomainAPI(fakeClient(get)));
  expect(data(await tool.execute({ domain }, ctx))).toMatchObject({ domain, status: 'Active' });
  expect(get).toHaveBeenCalledWith('/api/v1/get/domain/' + domain);
  get.mockResolvedValue({});
  expect((await tool.execute({ domain }, ctx)).error?.code).toBe(MCPErrorCode.RESOURCE_NOT_FOUND);
});

test('mailbox filtering uses the actual regex validation, domain and limit', async () => {
  const get = jest.fn().mockResolvedValue([
    ...Array.from({ length: 6 }, (_, i) => ({ username: i + '@' + domain, local_part: String(i), domain, active: 1 })),
    { username: 'other@example.com', domain: 'example.com', active: 1 },
  ]);
  const tool = new MailboxTools.ListMailboxesTool(logger, new MailboxAPI(fakeClient(get)));
  const result = data(await tool.execute({ domain, limit: 5 }, ctx));
  expect(result.mailboxes).toHaveLength(5);
  expect(result.mailboxes.every((m: { domain: string }) => m.domain === domain)).toBe(true);
  expect((await tool.execute({ domain: 'bad/route' }, ctx)).error?.code).toBe(MCPErrorCode.INVALID_PARAMS);
});

test('sync-job listing handles the actual empty response and numeric string fields', async () => {
  const get = jest.fn().mockResolvedValue({});
  const api = new JobsAPI(fakeClient(get));
  const tool = new SyncJobTools.ListSyncJobsTool(logger, api);
  expect(data(await tool.execute({ limit: 5 }, ctx))).toMatchObject({ total_jobs: 0, sync_jobs: [] });
  expect(get).toHaveBeenCalledWith('/api/v1/get/syncjobs/all/no_log');
  get.mockResolvedValue([
    { id: '1', user2: 'a@'+domain, host1: 'imap.example.com', port1: '993', user1: 'source', enc1: 'SSL', active: '0' },
    { id: '2', user2: 'b@'+domain, host1: 'imap.example.com', port1: '993', user1: 'source', enc1: 'SSL', active: '1' },
  ]);
  expect(data(await tool.execute({ active_only: true, encryption: 'ssl', limit: 1 }, ctx)).sync_jobs)
    .toMatchObject([{ id: 2, active: true, encryption: 'ssl' }]);
  expect(data(await tool.execute({ limit: 1, offset: 1 }, ctx)).sync_jobs[0].id).toBe(2);
  expect(await api.getSyncJobDetails(1)).toMatchObject({ id: 1, active: false, username: 'a@'+domain });
  get.mockResolvedValue({ type: 'danger', msg: 'error' });
  expect((await tool.execute({}, ctx)).error?.code).toBe(MCPErrorCode.UPSTREAM_API_ERROR);
});

test('all declared admin schema regexes compile and round-trip through JSON', () => {
  const groups = [DomainTools, MailboxTools, UserTools, DKIMTools, SyncJobTools, QueueTools, LogTools, EmailTools];
  let domainPatterns = 0, emailPatterns = 0;
  for (const group of groups) for (const Ctor of Object.values(group)) {
    const tool = new (Ctor as any)(logger, {}, {});
    const schema = JSON.parse(JSON.stringify(tool.inputSchema));
    for (const p of Object.values(schema.properties) as { pattern?: string }[]) {
      if (!p.pattern) continue;
      const regex = new RegExp(p.pattern);
      expect(p.pattern).not.toContain('\\\\');
      if (p.pattern === DOMAIN_PATTERN) {
        domainPatterns++;
        expect(regex.test(domain)).toBe(true);
        expect(regex.test('a.example.com')).toBe(true);
        expect(regex.test('-bad.example.com')).toBe(false);
      } else if (p.pattern === EMAIL_PATTERN) {
        emailPatterns++;
        expect(regex.test('a+b@'+domain)).toBe(true);
        expect(regex.test('a@invalid')).toBe(false);
      }
    }
  }
  expect(domainPatterns).toBe(13);
  expect(emailPatterns).toBe(11);
});

test('permission checks are unchanged and missing permissions are explicit', async () => {
  const get = jest.fn();
  for (const [Tool, missing] of [
    [UserTools.ListUsersTool, 'users:read'],
    [DKIMTools.ListDKIMKeysTool, 'dkim:read'],
    [QueueTools.ListQueueItemsTool, 'system:read'],
    [LogTools.GetLogsTool, 'system:read'],
    [EmailTools.GetEmailTemplatesTool, 'templates:read'],
  ] as const) {
    const tool = new (Tool as any)(logger, fakeClient(get));
    const r = await tool.execute({}, ctx);
    expect(r.error?.code).toBe(MCPErrorCode.AUTHORIZATION_ERROR);
    expect(r.error?.message).toContain(missing);
  }
  expect(get).not.toHaveBeenCalled();
});

test('registry and MCP error result distinguish invalid input and denied access', async () => {
  const tool = new MailboxTools.ListMailboxesTool(logger, new MailboxAPI(fakeClient(jest.fn())));
  const registry = new ToolRegistry(logger);
  registry.register(tool);
  registry.registerHandler(tool.name, tool.execute.bind(tool), tool.getMetadata());
  const invalid = await registry.execute(tool.name, { domain: 'bad/domain' }, ctx);
  expect(invalid.error?.code).toBe(MCPErrorCode.INVALID_PARAMS);
  expect(toolErrorResult(invalid.error!).structuredContent.error.category).toBe('INVALID_PARAMS');
  const denied = await registry.execute(tool.name, {}, { ...ctx, permissions: [] });
  expect(denied.error?.code).toBe(MCPErrorCode.AUTHORIZATION_ERROR);
  expect(toolErrorResult(denied.error!).structuredContent.error.category).toBe('AUTHORIZATION_ERROR');
});

describe('upstream HTTP error serialization', () => {
  let server: Server, client: APIClient;
  beforeAll(async () => {
    server = createServer((req, res) => {
      const status = Number(req.url?.split('/').pop()) || 404;
      res.writeHead(status, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ type: 'danger', msg: ['route unavailable', { message: 'diagnostic' }], password: 'hidden' }));
    });
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
    const address = server.address();
    if (!address || typeof address === 'string') throw new Error('no test HTTP address');
    client = new APIClient({ url: 'http://127.0.0.1:' + address.port, key: 'test-key', timeout: 1000, accessType: 'read-only' } as any);
  });
  afterAll(async () => { await new Promise<void>(resolve => server.close(() => resolve())); });
  test.each([[401,MCPErrorCode.AUTHENTICATION_ERROR],[403,MCPErrorCode.AUTHORIZATION_ERROR],
    [404,MCPErrorCode.UPSTREAM_API_ERROR],[429,MCPErrorCode.RATE_LIMIT_ERROR],[500,MCPErrorCode.UPSTREAM_API_ERROR],
    [200,MCPErrorCode.UPSTREAM_API_ERROR]])(
    'HTTP %i retains its category and status', async (status, expected) => {
      const tool = new DomainTools.GetDomainTool(logger,
        { getDomainDetails: () => client.get('/' + status) } as unknown as DomainAPI);
      const result = await tool.execute({ domain }, ctx);
      const wire = toolErrorResult(result.error!);
      expect(result.error?.code).toBe(expected);
      expect(wire.structuredContent.error).toMatchObject({ source: 'mailcow_api', upstream_status: status });
      expect(result.error?.message).toContain('route unavailable; diagnostic');
      expect(result.error?.message).not.toMatch(/\[object Object\]|hidden/);
      await expect(client.get('/' + status)).rejects.toBeInstanceOf(APIRequestError);
    });
});
