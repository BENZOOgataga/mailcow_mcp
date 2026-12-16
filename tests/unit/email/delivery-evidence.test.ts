import { findEnqueueEvidence } from '../../../src/tools/email/delivery-evidence';
import { CheckEmailStatusTool } from '../../../src/tools/email';
import { QueuesAPI, QueueStatusItem } from '../../../src/api/queues';
import type { APIClient } from '../../../src/api/client';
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
function make(rows:unknown[],item?:QueueStatusItem,logsUnavailable=false) {
 const queues={getQueueItemForStatus:jest.fn().mockResolvedValue(item)} as unknown as QueuesAPI;
 const api={getPostfixLogs:logsUnavailable?jest.fn().mockRejectedValue(new Error('unavailable')):jest.fn().mockResolvedValue(rows)} as unknown as LogsAPI;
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

function statusData(r:Awaited<ReturnType<CheckEmailStatusTool['execute']>>) {
 expect(r.success).toBe(true);
 const c=r.result?.content[0];
 if(c?.type!=='text')throw new Error('Missing result');
 return JSON.parse(c.text);
}

const liveItem={sender:from,recipients:['client@example.com'],size:1000,timestamp:epoch,status:'deferred'};

test('live queue details require a valid and correlated Message-ID if supplied',async()=>{
 const matching=statusData(await make(logs,liveItem).execute({queue_id:queue,message_id:id},ctx));
 expect(matching).toMatchObject({status:'queued',correlation:'message_id',delivery_confirmed:false,queue_details:{sender:from}});
 const invalid=await make(logs,liveItem).execute({queue_id:queue,message_id:'invalid'},ctx);
 expect(invalid.success).toBe(false);
 for(const rows of [logs,[],[{program:'postfix/smtp',message:queue+': message-id='+id,time:epoch}]]){
  const mismatch=statusData(await make(rows,liveItem).execute({queue_id:queue,message_id:'<wrong@example.com>'},ctx));
  expect(mismatch.status).toBe('unknown');
  expect(mismatch.queue_details).toBeUndefined();
 }
 const unverified=statusData(await make(logs,{...liveItem,timestamp:undefined}).execute({queue_id:queue,message_id:id},ctx));
 expect(unverified.status).toBe('unknown');
 const spoofed=statusData(await make([{program:'postfix/smtp',message:queue+': message-id='+id,time:epoch}],liveItem).execute({queue_id:queue,message_id:id},ctx));
 expect(spoofed.status).toBe('unknown');
 const unavailable=statusData(await make(logs,liveItem,true).execute({queue_id:queue,message_id:id},ctx));
 expect(unavailable.status).toBe('unknown');
 const queueOnly=statusData(await make([],liveItem,true).execute({queue_id:queue},ctx));
 expect(queueOnly).toMatchObject({status:'queued',correlation:'queue_id_only'});
});

test('stale and reused queue IDs cannot disclose the current queue item or historical status',async()=>{
 const reused=[...logs,{...logs[0],message:queue+': message-id=<another@example.com>',time:epoch+100}];
 for(const rows of [reused,[{...logs[0],time:epoch-3600}], [...logs,{program:'postfix/qmgr',message:queue+': removed',time:epoch+1}]]){
  const data=statusData(await make(rows,liveItem).execute({queue_id:queue,message_id:id},ctx));
  expect(data.status).toBe('unknown');
  expect(data.queue_details).toBeUndefined();
 }
 const historical=statusData(await make(reused).execute({queue_id:queue,message_id:id},ctx));
 expect(historical.status).toBe('unknown');
});

test('Mailcow raw postqueue JSON supplies queue ID and arrival time without inventing missing fields',async()=>{
 const get=jest.fn().mockResolvedValue([{queue_id:queue,queue_name:'deferred',arrival_time:epoch,message_size:1000,sender:from,recipients:['client@example.com']}]);
 const queues=new QueuesAPI({get} as unknown as APIClient);
 const item=await queues.getQueueItemForStatus(queue);
 expect(get).toHaveBeenCalledWith('/api/v1/get/mailq');
 expect(item).toMatchObject(liveItem);
 expect(item?.attempts).toBeUndefined();
 expect(item?.subject).toBeUndefined();
 expect(await queues.getQueueItemForStatus('other')).toBeUndefined();
});


