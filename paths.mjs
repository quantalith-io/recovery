import {createHmac,createPrivateKey,createPublicKey} from 'node:crypto'
import {HDKey} from '@scure/bip32'
const H=2**31
const check=(x,code='PATH')=>{if(!x)throw Error('SEED12_'+code)}
function index(n){check(Number.isSafeInteger(n)&&n>=0&&n<H);return n}

// SLIP-0010 Ed25519 hardened only. HMAC and PKCS#8 processing use Node/OpenSSL.
function edKey(seed,indices){
 let state=createHmac('sha512','ed25519 seed').update(seed).digest()
 const child=Buffer.alloc(37),der=Buffer.alloc(48)
 try{
  for(const n of indices){
   child.writeUInt32BE(H+index(n),33)
   state.copy(child,1,0,32)
   const next=createHmac('sha512',state.subarray(32)).update(child).digest()
   state.fill(0)
   state=next
  }
  der.write('302e020100300506032b657004220420','hex')
  state.copy(der,16,0,32)
  return createPrivateKey({key:der,type:'pkcs8',format:'der'})
 }finally{state.fill(0);child.fill(0);der.fill(0)}
}
const edPublic=key=>Buffer.from(createPublicKey(key).export({format:'jwk'}).x,'base64url')
export function checkSlip10Vector(){
 const seed=Buffer.from(Array.from({length:16},(_,i)=>i))
 try{return edPublic(edKey(seed,[0,1,2,2,1000000000])).toString('hex')===
  '3c24da049451555d51a7014a37337aa4e12d41e485abccfa46b47dfb2af54b7a'
 }finally{seed.fill(0)}
}

function secp(seed,path,fn){
 let node=HDKey.fromMasterSeed(seed),key
 try{
  for(const i of path){
   const next=node.deriveChild(i)
   node.wipePrivateData()
   node=next
   check(node.index===i,'CHILD')
  }
  key=node.privateKey
  return fn(key)
 }finally{node.wipePrivateData();key?.fill(0)}
}
function btc(seed,coin,a,b,i,fn){
 check(b===0||b===1)
 return secp(seed,[84+H,coin+H,index(a)+H,b,index(i)],fn)
}

export {edPublic,edKey,secp,btc}
