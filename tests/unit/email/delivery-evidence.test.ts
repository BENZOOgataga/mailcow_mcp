import { findEnqueueEvidence } from '../../../src/tools/email/delivery-evidence';
import { CheckEmailStatusTool } from '../../../src/tools/email';
import type { QueuesAPI } from '../../../src/api/queues';
import type { LogsAPI } from '../../../src/api/logs';
import { Logger } from '../../../src/utils';
import type { ToolContext } from '../../../src/types';

const id='<uuid@example.com>',queue='ABCDE12345',from='owner@example.com';
const epoch=Math.floor(Date.now()/1000);
const created=new Date(epoch*1000).toISOString();
const logs=[
 {program:'postfix/cleanup',message:queue+': message-id='+id,time:epoch},
 {program:'postfix/qmgr',message:queue+': from=<'+from+'>, size=1000, nrcpt=1 (queue active)',time:epoch+1},
];
const ctx:ToolContext={requestId:'test',timestamp:new Date(),permissions:['read','email:read','queues:read'],accessLevel:'read-only'};
function make(rows:unknown[]) {
 const queues={getQueueItemDetails:jest.fn().mockRejectedValue(new Error('not queued'))} as unknown as QueuesAPI;
 const api={getPostfixLogs:jest.fn().mockResolvedValue(rows)} as unknown as LogsAPI;
 return new CheckEmailStatusTool(new Logger({level:'error'},{write:jest.fn()}),queues,api);
}

test('reconciliation requires exact Message-ID and nearby enqueue from the expected sender',()=>{
 expect(findEnqueueEvidence(logs,id,from,created)?.queue_id).toBe(queue);
 expect(findEnqueueEvidence(logs,'<other@example.com>',from,created)).toBeUndefined();
 expect(findEnqueueEvidence(logs,id,'other@example.com',created)).toBeUndefined();
 expect(findEnqueueEvidence([logs[0]],id,from,created)).toBeUndefined();
 expect(findEnqueueEvidence([logs[0],{...logs[1],time:epoch+1000}],id,from,created)).toBeUndefined();
});

test('Postfix status distinguishes next-hop acceptance from local delivery',async()=>{
 const row={program:'postfix/smtp',message:queue+': to=<client@example.com>, relay=mx.example.com, dsn=2.0.0, status=sent (250 accepted)',time:epoch+2};
 const r=await make([...logs,row]).execute({queue_id:queue,message_id:id},ctx);
 expect(r.success).toBe(true);
 const c=r.result?.content[0];
 if(c?.type!=='text')throw new Error('Missing result');
 const d=JSON.parse(c.text);
 expect(d.status).toBe('next_hop_accepted');
 expect(d.delivery_confirmed).toBe(false);
 const relay=await make([...logs,{...row,program:'enforced-tls-smtp/smtp'}]).execute({queue_id:queue,message_id:id},ctx);
 const rc=relay.result?.content[0];
 if(rc?.type!=='text')throw new Error('Missing result');
 expect(JSON.parse(rc.text).status).toBe('next_hop_accepted');
 const local=await make([...logs,{...row,program:'postfix/lmtp',message:queue+': to=<owner@example.com>, dsn=2.0.0, status=sent (250 2.0.0 Saved)'}]).execute({queue_id:queue,message_id:id},ctx);
 const lc=local.result?.content[0];
 if(lc?.type!=='text')throw new Error('Missing result');
 expect(JSON.parse(lc.text).local_delivery_observed).toBe(true);
});

test('a missing identifier, unrelated queue or non-delivery log cannot prove delivery',async()=>{
 const r=await make([{program:'postfix/qmgr',message:queue+': removed',time:epoch}]).execute({queue_id:queue,message_id:id},ctx);
 expect(r.success).toBe(true);
 const c=r.result?.content[0];
 if(c?.type!=='text')throw new Error('Missing result');
 expect(JSON.parse(c.text).status).toBe('unknown');
});


