import { APIClient, APIRequestError } from '../client';
import { 
  MailcowSyncJob, 
  ListSyncJobsParams, 
  CreateSyncJobRequest, 
  UpdateSyncJobRequest 
} from '../../types';
import { APIAction } from '../../types/api';
import { buildSyncJobEndpoint } from '../endpoints';

function normalizeJobs(response: unknown): MailcowSyncJob[] {
  // Mailcow returns {} when no jobs exist, and an array of imapsync rows otherwise.
  if (response && typeof response === 'object' && !Array.isArray(response) &&
      Object.keys(response).length === 0) return [];
  if (!Array.isArray(response)) throw new APIRequestError('Unexpected Mailcow sync-job response', 200);
  return response.map((row: Record<string, unknown>) => {
    if (!row || typeof row !== 'object') throw new APIRequestError('Invalid Mailcow sync-job record', 200);
    const id = Number(row.id);
    const username = row.user2 ?? row.username;
    const host = row.host1 ?? row.host;
    const user = row.user1 ?? row.user;
    const port = Number(row.port1 ?? row.port);
    const encryption = String(row.enc1 ?? row.encryption ?? '').toLowerCase();
    const active = row.active;
    if (!Number.isSafeInteger(id) || id < 1 || typeof username !== 'string' ||
        typeof host !== 'string' || typeof user !== 'string' || !Number.isInteger(port) ||
        ![true, false, 1, 0, '1', '0'].includes(active as string | number | boolean)) {
      throw new APIRequestError('Invalid Mailcow sync-job record', 200);
    }
    const numberOrUndefined = (value: unknown) =>
      value !== undefined && value !== null && value !== '' && Number.isFinite(Number(value)) ? Number(value) : undefined;
    return {
      id, username, host, user, port,
      encryption: encryption === 'tls' || encryption === 'ssl' || encryption === 'plain' ? encryption : undefined,
      active: active === true || active === 1 || active === '1',
      maxage: numberOrUndefined(row.maxage),
      maxbytespersecond: numberOrUndefined(row.maxbytespersecond),
      timeout: numberOrUndefined(row.timeout1 ?? row.timeout),
      created: typeof row.created === 'string' ? row.created : undefined,
      modified: typeof row.modified === 'string' ? row.modified : undefined,
    };
  });
}

export class JobsAPI {
  constructor(private client: APIClient) {}

  async listSyncJobs(_params?: ListSyncJobsParams): Promise<MailcowSyncJob[]> {
    return normalizeJobs(await this.client.get<unknown>(buildSyncJobEndpoint(APIAction.LIST)));
  }

  async createSyncJob(job: CreateSyncJobRequest): Promise<MailcowSyncJob> {
    return this.client.post<MailcowSyncJob>(
      buildSyncJobEndpoint(APIAction.CREATE),
      job
    );
  }

  async updateSyncJob(jobId: number, updates: UpdateSyncJobRequest): Promise<MailcowSyncJob> {
    const payload = { ...updates, id: jobId };
    return this.client.post<MailcowSyncJob>(
      buildSyncJobEndpoint(APIAction.UPDATE),
      payload
    );
  }

  async deleteSyncJob(jobId: number): Promise<void> {
    await this.client.post<void>(
      buildSyncJobEndpoint(APIAction.DELETE),
      { id: jobId }
    );
  }

  async getSyncJobDetails(jobId: number): Promise<MailcowSyncJob> {
    const jobs = normalizeJobs(await this.client.get<unknown>(buildSyncJobEndpoint(APIAction.GET)));
    const job = jobs.find((j) => j.id === jobId);
    if (!job) {
      throw new APIRequestError(`Sync job not found: ${jobId}`, 404, 'resource');
    }
    return job;
  }

  async activateSyncJob(jobId: number): Promise<MailcowSyncJob> {
    return this.updateSyncJob(jobId, { active: true });
  }

  async deactivateSyncJob(jobId: number): Promise<MailcowSyncJob> {
    return this.updateSyncJob(jobId, { active: false });
  }
} 