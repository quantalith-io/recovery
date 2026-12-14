import {createHash} from 'node:crypto'
// Device-only, prevalidated QA/5 program + genesis domain. Never pass words to a provider.
import {solanaGuardianQA} from './seed24-solana.mjs'
import {getAddressDecoder,getProgramDerivedAddress} from '@solana/kit'
const check=x=>{if(!x)throw Error('SOL_SEED24_SNAPSHOT')}
const key=x=>x instanceof Uint8Array&&x.length===32&&x.some(Boolean)
const address=x=>getAddressDecoder().decode(x)
export function guardianScope({domain,program,vault},generation){
 check([domain,program,vault].every(key)&&Number.isInteger(generation)&&generation>=0&&generation<=65535)
 const n=Buffer.alloc(2)
 n.writeUInt16LE(generation)
 return {program,vault,domain:generation?createHash('sha256').update('quantalith/solana/qa5/guardian').update(domain).update(n).digest():domain}
}
export async function discoverGuardiansQA5(words,{domain,program,rows}){
 check(key(domain)&&key(program)&&Array.isArray(rows)&&rows.length<=4096)
 const entries=new Map()
 for(const {vault,owner,data,executable} of rows){
  check(key(vault)&&key(owner)&&executable===false&&address(owner)===address(program))
  check(data instanceof Uint8Array&&data.length===4104)
  const b=Buffer.from(data),account=address(vault)
  check(!entries.has(account))
  if(!b.subarray(32,64).equals(domain)||b[2034]!==2)continue
  check([2035,2036,2037,2038].every(i=>b[i]<=1))
  const locked=b[2038]===1
  const target=locked?address(b.subarray(4040,4072)):null
  if(locked){
   const [route]=await getProgramDerivedAddress({programAddress:address(program),seeds:[Buffer.from('vault'),b.subarray(4040,4072)]})
   check(route===address(b.subarray(4072,4104)))
  }
  const generation=b.readUInt16LE(2032)
  const id=!locked&&b[2036]===1&&solanaGuardianQA(words,guardianScope({domain,program,vault},generation))
  entries.set(account,{account,target,generation,matched:!!id&&b.subarray(2048,2080).equals(id.guardian)&&b.subarray(2080,4032).equals(id.pqPublicKey),
   busy:!!(b[2035]||b[2037]),nonce:String(b.readBigUInt64LE(2016)),sequence:String(b.readBigUInt64LE(4032))})
 }
 const candidates=[]
 for(const row of entries.values()){
  const seen=new Set()
  let tip=row,busy=row.busy
  while(tip.target){
   check(!seen.has(tip.account))
   seen.add(tip.account)
   tip=entries.get(tip.target)
   check(tip)
   busy ||= tip.busy
  }
  if(tip.matched)candidates.push({...row,endpoint:tip.account,status:busy?'RECONCILE_FIRST':
    seen.size>1?'INTERMEDIATE_AUTHORITY_REQUIRED':row.target?'ROUTED_DESTINATION_ONLY':'GUARDIAN_MATCH'})
 }
 return {candidates,authorizesSigning:false,production:false}
}
