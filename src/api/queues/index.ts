import { APIClient } from '../client';
import { MailcowQueueItem, ListQueueParams, APIAction } from '../../types';
import { buildQueueEndpoint } from '../endpoints';

/** Fields actually available from Mailcow's postqueue JSON. */
export interface QueueStatusItem {
  sender?: string;
  recipient?: string;
  recipients?: string[];
  subject?: string;
  size?: number;
  timestamp?: Date | string | number;
  status?: string;
  attempts?: number;
  next_attempt?: Date;
  error_message?: string;
}

export class QueuesAPI {
  constructor(private client: APIClient) {}

  async listQueueItems(params?: ListQueueParams): Promise<MailcowQueueItem[]> {
    return this.client.get<MailcowQueueItem[]>(
      buildQueueEndpoint(APIAction.LIST),
      { params }
    );
  }

  async flushQueue(): Promise<void> {
    await this.client.post<void>(buildQueueEndpoint(APIAction.FLUSH), {});
  }

  async deleteQueueItems(itemIds: string[]): Promise<void> {
    await this.client.post<void>(buildQueueEndpoint(APIAction.DELETE), {
      items: itemIds,
    });
  }

  async getQueueItemDetails(itemId: string): Promise<MailcowQueueItem> {
    const items = await this.client.get<MailcowQueueItem[]>(
      buildQueueEndpoint(APIAction.GET)
    );
    const item = items.find((i) => i.id === itemId);
    if (!item) {
      throw new Error(`Queue item not found: ${itemId}`);
    }
    return item;
  }

  async getQueueItemForStatus(itemId: string): Promise<QueueStatusItem | undefined> {
    const items = await this.client.get<Array<MailcowQueueItem & {
      queue_id?: string; queue_name?: string; arrival_time?: number;
      message_size?: number; recipients?: string[];
    }>>(buildQueueEndpoint(APIAction.GET));
    const item = items.find(i => (i.queue_id ?? i.id) === itemId);
    if (!item) return undefined;
    return {
      sender: item.sender,
      recipient: item.recipient,
      recipients: item.recipients,
      subject: item.subject,
      size: item.message_size ?? item.size,
      timestamp: item.arrival_time ?? item.timestamp,
      status: item.queue_name ?? item.status,
      attempts: item.attempts,
      next_attempt: item.next_attempt,
      error_message: item.error_message,
    };
  }

  async retryQueueItem(itemId: string): Promise<void> {
    // This would typically be handled by the queue system
    // For now, we'll delete and potentially recreate the item
    await this.deleteQueueItems([itemId]);
  }

  async holdQueueItem(itemId: string): Promise<void> {
    // This would require a specific endpoint for holding items
    // For now, we'll use the general update mechanism
    await this.client.post<void>(buildQueueEndpoint(APIAction.HOLD), {
      action: 'hold',
      items: [itemId],
    });
  }

  async releaseQueueItem(itemId: string): Promise<void> {
    // This would require a specific endpoint for releasing items
    await this.client.post<void>(buildQueueEndpoint(APIAction.RELEASE), {
      action: 'release',
      items: [itemId],
    });
  }
} 