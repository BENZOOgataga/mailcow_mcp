/**
 * Email Management Tools
 * MCP tools for composing and sending emails through Mailcow's queue system
 */

import { BaseTool, ToolUtils } from '../base';
import { QueuesAPI, QueueStatusItem } from '../../api/queues';
import { LogsAPI } from '../../api/logs';
import {
  ToolInput,
  ToolContext,
  ToolHandlerResult,
  ToolCategory,
  MCPErrorCode,
} from '../../types';
import { Logger } from '../../utils';
import { messageId } from './mail-workflows';
import { hasCorrelatedMessageId } from './delivery-evidence';

export class CheckEmailStatusTool extends BaseTool {
  readonly name = 'check_email_status';
  readonly description = 'Check the delivery status of an email using its queue ID';
  readonly inputSchema = {
    type: 'object' as const,
    properties: {
      queue_id: {
        type: 'string' as const,
        description: 'Queue ID of the email to check',
        pattern: '^[A-Za-z0-9]{5,32}$',
      },
      message_id: { type: 'string' as const, description: 'Optional RFC Message-ID to confirm queue/log correlation' },
    },
    required: ['queue_id'],
    additionalProperties: false,
  };

  // @ts-ignore - APIs reserved for future direct queue/log integration
  constructor(logger: Logger, private queuesAPI: QueuesAPI, private logsAPI: LogsAPI) {
    super(logger, {
      category: ToolCategory.MAILBOX,
      version: '1.0.0',
      requiresAuth: true,
      rateLimited: true,
    });
  }

  async execute(input: ToolInput, context: ToolContext): Promise<ToolHandlerResult> {
    try {
      this.logExecution(input, context, true);

      // Validate permissions
      if (!this.validatePermissions(context, ['email:read', 'queues:read', 'read'])) {
        return {
          success: false,
          error: {
            code: MCPErrorCode.AUTHORIZATION_ERROR,
            message: 'Permission denied: requires email:read permission',
          },
        };
      }

      // Validate input
      const validation = this.validateInput(input);
      if (!validation.valid) {
        return {
          success: false,
          error: {
            code: MCPErrorCode.INVALID_PARAMS,
            message: `Input validation failed: ${validation.errors.map(e => e.message).join(', ')}`,
          },
        };
      }

      const { queue_id } = input;

      if (typeof queue_id !== 'string') {
        return {
          success: false,
          error: {
            code: MCPErrorCode.INVALID_PARAMS,
            message: 'Queue ID must be a string',
          },
        };
      }

      const expected = input.message_id===undefined ? undefined : messageId(input.message_id);
      if(input.message_id!==undefined && !expected) return {success:false,error:{code:MCPErrorCode.INVALID_PARAMS,message:'Invalid Message-ID.'}};
      const prefix=queue_id+':';
      const unknown=(note:string):ToolHandlerResult=>({success:true,result:ToolUtils.createJsonResult({
        status:'unknown',queue_id,delivery_confirmed:false,note,
      })});
      let queueItem:QueueStatusItem|undefined;
      try {
        queueItem = await this.queuesAPI.getQueueItemForStatus(queue_id);
      } catch {
        // Queue lookup failed; recent logs may still contain delivery evidence.
      }
      if (queueItem) {
          if(expected){
            try {
              const rows=(await this.logsAPI.getPostfixLogs()).filter(row=>row.message.startsWith(prefix));
              if(queueItem.timestamp===undefined||!hasCorrelatedMessageId(rows,expected,queueItem.timestamp)){
                return unknown('The requested Message-ID could not be correlated with the current queue item.');
              }
            } catch {
              return unknown('Recent Postfix logs are unavailable. The current queue item cannot be correlated.');
            }
          }
          // Email is still in queue
          const result = {
            status: 'queued',
            queue_id: queue_id,
            correlation: expected?'message_id':'queue_id_only',
            delivery_confirmed: false,
            queue_details: {
              sender: queueItem.sender,
              recipient: queueItem.recipient,
              recipients: queueItem.recipients,
              subject: queueItem.subject,
              size_bytes: queueItem.size,
              status: queueItem.status,
              attempts: queueItem.attempts,
              queued_at: queueItem.timestamp,
              next_attempt: queueItem.next_attempt,
              error_message: queueItem.error_message,
            },
            delivery_status: this.getDeliveryStatusMessage(queueItem.status, queueItem.attempts, queueItem.error_message),
          };

          return {
            success: true,
            result: ToolUtils.createJsonResult(result),
          };
      }

      // SMTP acceptance by the next hop is not proof of final inbox delivery.
      try {
        const recent=await this.logsAPI.getPostfixLogs();
        const rows=recent.filter(row=>row.message.startsWith(prefix));
        const correlated=!!expected && hasCorrelatedMessageId(rows,expected);
        if(expected && !correlated) return {success:true,result:ToolUtils.createJsonResult({
          status:'unknown',queue_id,delivery_confirmed:false,note:'The requested Message-ID could not be correlated in recent logs. No delivery conclusion is possible.',
        })};
        const outcomes=new Map<string,{recipient:string;state:string;dsn?:string;time?:string|number}>();
        // Mailcow returns newest first. Only consume an exact status field
        // from a Postfix delivery process and retain the latest per recipient.
        for(const row of rows) {
          if(!/^(?:postfix\/(?:smtp|lmtp|local|virtual)|enforced-tls-smtp\/smtp)(?:\[\d+\])?$/.test(row.program??'')) continue;
          const rcpt=/(?:^|\s)to=<([^<>\r\n]+)>/.exec(row.message)?.[1];
          const status=/(?:^|,\s*)status=(sent|bounced|deferred)(?:\s|\(|$)/.exec(row.message)?.[1];
          const dsn=/(?:^|,\s*)dsn=(\d\.\d+\.\d+)/.exec(row.message)?.[1];
          if(!rcpt||!status||outcomes.has(rcpt)) continue;
          if((status==='sent'&&!dsn?.startsWith('2.'))||(status==='bounced'&&!dsn?.startsWith('5.'))||(status==='deferred'&&!dsn?.startsWith('4.'))) continue;
          const state=status==='sent'?
            ((row.program??'').startsWith('postfix/lmtp') && /\bSaved\b/.test(row.message)?'delivered_local':'next_hop_accepted'):
            status==='bounced'?'bounced':'deferred';
          outcomes.set(rcpt,{recipient:rcpt,state,dsn,time:row.time});
        }
        const recipients=[...outcomes.values()];
        const states=[...new Set(recipients.map(x=>x.state))];
        return {success:true,result:ToolUtils.createJsonResult({
          status:states.length===1?states[0]:states.length>1?'mixed':'unknown',queue_id,
          correlation:correlated?'message_id':'queue_id_only',
          delivery_confirmed:false,
          local_delivery_observed:recipients.some(x=>x.state==='delivered_local'),
          recipients,note:recipients.length?
            'Per-recipient events are reported; the complete recipient set and external inbox delivery are not confirmed.':
            'No exact delivery evidence was found in the bounded recent logs; delivery remains unknown.',
        })};
      } catch {
        return {success:true,result:ToolUtils.createJsonResult({
          status:'unknown',queue_id,delivery_confirmed:false,note:'Recent Postfix logs are unavailable. No delivery conclusion is possible.',
        })};
      }    } catch (error) {
      return this.handleError(error as Error, context);
    }
  }

  private getDeliveryStatusMessage(status?: string, attempts?: number, errorMessage?: string): string {
    switch (status) {
      case 'active':
        return !attempts ?
          'Email is being processed for delivery' : 
          `Email is being retried (attempt ${attempts + 1})`;
      case 'deferred':
        return `Email delivery deferred${errorMessage ? `: ${errorMessage}` : '. Will retry automatically.'}`;
      case 'hold':
        return 'Email is on hold and will not be delivered until released';
      default:
        return `Email status: ${status ?? 'queued'}${attempts && attempts > 0 ? ` (${attempts} attempts)` : ''}`;
    }
  }
}

/**
 * Get email templates
 */
export class GetEmailTemplatesTool extends BaseTool {
  readonly name = 'get_email_templates';
  readonly description = 'Get predefined email templates for common use cases';
  readonly inputSchema = {
    type: 'object' as const,
    properties: {
      category: {
        type: 'string' as const,
        description: 'Filter templates by category',
        enum: ['welcome', 'notification', 'alert', 'maintenance', 'general'],
      },
      format: {
        type: 'string' as const,
        description: 'Template format preference',
        enum: ['plain', 'html', 'both'],
      },
    },
    additionalProperties: false,
  };

  constructor(logger: Logger) {
    super(logger, {
      category: ToolCategory.MAILBOX,
      version: '1.0.0',
      requiresAuth: true,
      rateLimited: false,
    });
  }

  async execute(input: ToolInput, context: ToolContext): Promise<ToolHandlerResult> {
    try {
      this.logExecution(input, context, true);

      // Validate permissions
      if (!this.validatePermissions(context, ['email:read', 'templates:read', 'read'])) {
        return {
          success: false,
          error: {
            code: MCPErrorCode.AUTHORIZATION_ERROR,
            message: 'Permission denied: requires email:read permission',
          },
        };
      }

      const {
        category,
        format = 'both',
      } = input;

      // Define email templates
      const allTemplates = this.getEmailTemplates();
      
      // Filter by category if specified
      let filteredTemplates = allTemplates;
      if (typeof category === 'string') {
        filteredTemplates = allTemplates.filter(template => template.category === category);
      }

      // Format templates according to preference
      const formattedTemplates = filteredTemplates.map(template => {
        const formatted: any = {
          id: template.id,
          name: template.name,
          category: template.category,
          description: template.description,
          variables: template.variables,
        };

        if (format === 'plain' || format === 'both') {
          formatted.plain_body = template.plain_body;
        }

        if (format === 'html' || format === 'both') {
          formatted.html_body = template.html_body;
        }

        return formatted;
      });

      const result = {
        total_templates: allTemplates.length,
        filtered_templates: filteredTemplates.length,
        categories_available: [...new Set(allTemplates.map(t => t.category))],
        format_returned: format,
        templates: formattedTemplates,
        usage_note: 'Use these templates as starting points for your emails. Replace {{variables}} with actual values.',
      };

      return {
        success: true,
        result: ToolUtils.createJsonResult(result),
      };
    } catch (error) {
      return this.handleError(error as Error, context);
    }
  }

  private getEmailTemplates() {
    return [
      {
        id: 'welcome-user',
        name: 'Welcome New User',
        category: 'welcome',
        description: 'Welcome email for new user accounts',
        variables: ['{{username}}', '{{domain}}', '{{login_url}}'],
        plain_body: `Welcome to {{domain}}!

Your new email account has been created successfully.

Username: {{username}}
Login URL: {{login_url}}

Please keep your login credentials secure and contact support if you need assistance.

Best regards,
The {{domain}} Team`,
        html_body: `<h2>Welcome to {{domain}}!</h2>

<p>Your new email account has been created successfully.</p>

<p><strong>Account Details:</strong></p>
<ul>
<li>Username: <code>{{username}}</code></li>
<li>Login URL: <a href="{{login_url}}">{{login_url}}</a></li>
</ul>

<p>Please keep your login credentials secure and contact support if you need assistance.</p>

<p>Best regards,<br>
The {{domain}} Team</p>`,
      },
      {
        id: 'system-alert',
        name: 'System Alert',
        category: 'alert',
        description: 'Critical system alert notification',
        variables: ['{{alert_type}}', '{{alert_message}}', '{{timestamp}}', '{{severity}}'],
        plain_body: `SYSTEM ALERT - {{severity}}

Alert Type: {{alert_type}}
Timestamp: {{timestamp}}

{{alert_message}}

Please investigate immediately if this is a critical alert.

System Administrator`,
        html_body: `<div style="border: 2px solid #ff0000; padding: 20px; background-color: #fff5f5;">
<h2 style="color: #d63031;">?? SYSTEM ALERT - {{severity}}</h2>

<p><strong>Alert Type:</strong> {{alert_type}}<br>
<strong>Timestamp:</strong> {{timestamp}}</p>

<div style="background-color: #ffffff; padding: 15px; border-left: 4px solid #ff0000; margin: 15px 0;">
{{alert_message}}
</div>

<p><em>Please investigate immediately if this is a critical alert.</em></p>

<p>System Administrator</p>
</div>`,
      },
      {
        id: 'maintenance-notice',
        name: 'Maintenance Notice',
        category: 'maintenance',
        description: 'Scheduled maintenance notification',
        variables: ['{{maintenance_date}}', '{{start_time}}', '{{end_time}}', '{{services_affected}}', '{{contact_info}}'],
        plain_body: `Scheduled Maintenance Notice

Date: {{maintenance_date}}
Time: {{start_time}} - {{end_time}}

Services Affected: {{services_affected}}

During this time, some services may be temporarily unavailable. We apologize for any inconvenience.

Contact: {{contact_info}}

Technical Team`,
        html_body: `<h2>?? Scheduled Maintenance Notice</h2>

<p><strong>Maintenance Window:</strong></p>
<ul>
<li><strong>Date:</strong> {{maintenance_date}}</li>
<li><strong>Time:</strong> {{start_time}} - {{end_time}}</li>
<li><strong>Services Affected:</strong> {{services_affected}}</li>
</ul>

<div style="background-color: #fff3cd; border: 1px solid #ffeaa7; padding: 15px; border-radius: 5px;">
<p><strong>?? Notice:</strong> During this time, some services may be temporarily unavailable. We apologize for any inconvenience.</p>
</div>

<p><strong>Contact:</strong> {{contact_info}}</p>

<p>Technical Team</p>`,
      },
      {
        id: 'password-reset',
        name: 'Password Reset',
        category: 'notification',
        description: 'Password reset confirmation email',
        variables: ['{{username}}', '{{reset_link}}', '{{expiry_time}}'],
        plain_body: `Password Reset Request

Hello {{username}},

You have requested a password reset for your account. Click the link below to reset your password:

{{reset_link}}

This link will expire in {{expiry_time}}.

If you did not request this reset, please ignore this email.

Security Team`,
        html_body: `<h2>?? Password Reset Request</h2>

<p>Hello <strong>{{username}}</strong>,</p>

<p>You have requested a password reset for your account.</p>

<div style="text-align: center; margin: 30px 0;">
<a href="{{reset_link}}" style="background-color: #0984e3; color: white; padding: 12px 24px; text-decoration: none; border-radius: 5px;">Reset Password</a>
</div>

<p><small>This link will expire in {{expiry_time}}.</small></p>

<div style="background-color: #fff3cd; border-left: 4px solid #ffc107; padding: 15px; margin: 20px 0;">
<strong>?? Security Notice:</strong> If you did not request this reset, please ignore this email.
</div>

<p>Security Team</p>`,
      },
      {
        id: 'quota-warning',
        name: 'Quota Warning',
        category: 'notification',
        description: 'Mailbox quota warning notification',
        variables: ['{{username}}', '{{current_usage}}', '{{quota_limit}}', '{{percentage}}'],
        plain_body: `Mailbox Quota Warning

Hello {{username}},

Your mailbox is currently using {{current_usage}} of your {{quota_limit}} quota limit ({{percentage}}% full).

Please consider cleaning up old emails or contact your administrator to increase your quota limit.

System Administrator`,
        html_body: `<h2>?? Mailbox Quota Warning</h2>

<p>Hello <strong>{{username}}</strong>,</p>

<div style="background-color: #fff3cd; border: 1px solid #ffc107; padding: 20px; border-radius: 5px;">
<p>Your mailbox is currently using <strong>{{current_usage}}</strong> of your <strong>{{quota_limit}}</strong> quota limit (<strong>{{percentage}}%</strong> full).</p>
</div>

<p><strong>Recommended Actions:</strong></p>
<ul>
<li>Delete old or unnecessary emails</li>
<li>Empty your trash and spam folders</li>
<li>Contact your administrator to increase your quota limit</li>
</ul>

<p>System Administrator</p>`,
      },
    ];
  }
}

// Export all email tools
export const EmailTools = {

  CheckEmailStatusTool,
  GetEmailTemplatesTool,
};



