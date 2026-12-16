import { messageId } from './mail-workflows';

export interface PostfixLog {
  message:string;
  program?:string;
  time?:string|number;
}

function epochMillis(value:unknown):number | undefined {
  const n=typeof value==='number'?value:typeof value==='string'&&/^\d+(?:\.\d+)?$/.test(value)?Number(value):NaN;
  if(!Number.isFinite(n)||n<=0) return undefined;
  return n<1e12?n*1000:n;
}

/** Require a unique cleanup Message-ID and an exact queue-manager enqueue line. */
export function findEnqueueEvidence(rows:PostfixLog[],id:string,from:string,createdAt:string) {
  const created=Date.parse(createdAt);
  if(!Number.isFinite(created))return undefined;
  const matches=[];
  for(const row of rows){
    if(!/^postfix\/cleanup(?:\[\d+\])?$/.test(row.program??''))continue;
    const m=/^([A-Za-z0-9]{5,32}):\s+message-id=(<[^<>\s]+>)/i.exec(row.message);
    const time=epochMillis(row.time);
    if(!m||messageId(m[2])!==id||time===undefined||time<created-60_000)continue;
    const queue=m[1];
    const enqueued=rows.some(q=>{
      if(!/^postfix\/qmgr(?:\[\d+\])?$/.test(q.program??'')||!q.message.startsWith(queue+':'))return false;
      const qtime=epochMillis(q.time);
      const sender=/(?:^|\s)from=<([^<>\r\n]+)>/.exec(q.message)?.[1];
      return qtime!==undefined&&Math.abs(qtime-time)<=5*60_000&&sender?.toLowerCase()===from.toLowerCase()&&/\bnrcpt=\d+\b/.test(q.message);
    });
    if(enqueued)matches.push(queue);
  }
  const unique=[...new Set(matches)];
  return unique.length===1?{queue_id:unique[0],source:'postfix_queue' as const}:undefined;
}
