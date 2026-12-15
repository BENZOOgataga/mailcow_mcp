import { MailboxAPI } from '../../../src/api/mailboxes';
import { APIClient } from '../../../src/api/client';

describe('MailboxAPI.getMailboxDetails', () => {
  test('uses the supported mailbox list endpoint and returns the requested mailbox', async () => {
    const get = jest.fn().mockResolvedValue([{ username: 'one@example.com' }, { username: 'owner@example.com' }]);
    const api = new MailboxAPI({get} as unknown as APIClient);
    await expect(api.getMailboxDetails('owner@example.com')).resolves.toEqual({username:'owner@example.com'});
    expect(get).toHaveBeenCalledWith('/api/v1/get/mailbox/all', { params: undefined });
  });
});
