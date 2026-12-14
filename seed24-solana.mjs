// Device-only, offline QA/4 guardian identity. No transaction or signing interface.
import {createPrivateKey,createPublicKey,hkdfSync,timingSafeEqual} from 'node:crypto'
import {ml_dsa65} from '@noble/post-quantum/ml-dsa.js'
import {withSeed} from './seed-words.mjs'

const bytes32=b=>b instanceof Uint8Array&&b.length===32&&b.some(Boolean)
export function solanaGuardianQA(words,{domain,program,vault}){
 if(![domain,program,vault].every(bytes32))throw Error('SEED24_SOL_CONTEXT')
 const scope=[domain,program,vault].map(b=>Buffer.from(b).toString('hex')).join('/')
 return withSeed(words,24,seed=>{
  const derive=alg=>Buffer.from(hkdfSync('sha256',seed,'quantalith/seed24/v1',
   'solana/qa4/recovery/'+scope+'/'+alg,32))
  const der=Buffer.alloc(48)
  let ed,xi,pq
  try{
   ed=derive('ed25519')
   der.write('302e020100300506032b657004220420','hex')
   ed.copy(der,16)
   const key=createPrivateKey({key:der,type:'pkcs8',format:'der'})
   const guardian=Buffer.from(createPublicKey(key).export({format:'jwk'}).x,'base64url')
   xi=derive('ml-dsa-65')
   pq=ml_dsa65.keygen(xi)
   return {guardian,pqPublicKey:pq.publicKey}
  }finally{der.fill(0);ed?.fill(0);xi?.fill(0);pq?.secretKey.fill(0)}
 })
}
// Only after independent program/owner checks. Never treat a match as permission.
export function matchGuardianQA(words,scope,data){
 if(!(data instanceof Uint8Array)||data.length!==4104)throw Error('SEED24_SOL_LAYOUT')
 const same=(offset,bytes)=>timingSafeEqual(data.subarray(offset,offset+bytes.length),bytes)
 if(!bytes32(scope.domain)||!same(32,scope.domain)||data[2034]!==2||data[2036]!==1||data[2038]!==0)return false
 const id=solanaGuardianQA(words,scope)
 return same(2048,id.guardian)&&same(2080,id.pqPublicKey)
}
