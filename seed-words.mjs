// Device signer only. Never expose through RPC, IPC, logging or telemetry.
import {randomBytes,timingSafeEqual} from 'node:crypto'
import {entropyToMnemonic,mnemonicToSeedSync,validateMnemonic} from '@scure/bip39'
import {wordlist} from '@scure/bip39/wordlists/english.js'
function length(mode){
 if(mode!==12&&mode!==24)throw Error('SEED_PROFILE')
 return mode===12?16:32
}
export function checkedWords(words,mode){
 length(mode)
 if(typeof words!=='string'||words.length>512)throw Error('SEED_INVALID')
 const normalized=words.normalize('NFKD').trim().replace(/\s+/gu,' ')
 if(normalized.split(' ').length!==mode||!validateMnemonic(normalized,wordlist))throw Error('SEED_INVALID')
 return normalized
}
export function generateWords(mode){
 const size=length(mode)
 let entropy
 try{
  entropy=randomBytes(size)
  return checkedWords(entropyToMnemonic(entropy,wordlist),mode)
 }catch{throw Error('SEED_CREATION_FAILED')}
 finally{entropy?.fill(0)}
}
export function confirmWords(original,reentered,mode){
 const a=Buffer.from(checkedWords(original,mode))
 let b
 try{
  b=Buffer.from(checkedWords(reentered,mode))
  if(a.length!==b.length||!timingSafeEqual(a,b))throw Error('SEED_DIFFERENT')
  return true
 }finally{a.fill(0);b?.fill(0)}
}
// Internal synchronous use. Callers must never return the seed.
export function withSeed(words,mode,fn){
 const seed=mnemonicToSeedSync(checkedWords(words,mode),'')
 try{return fn(seed)}finally{seed.fill(0)}
}
