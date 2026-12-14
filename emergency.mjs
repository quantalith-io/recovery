import {hkdfSync} from 'node:crypto'
import {getAddress,zeroAddress,keccak256} from 'viem'
import {privateKeyToAddress} from 'viem/accounts'
import {ml_dsa65} from '@noble/post-quantum/ml-dsa.js'
import {withSeed} from './seed-words.mjs'
import {publicKeyToBlob65} from './encoding.mjs'
function recoveryKitIdentity(owner,pqPublicKey){
 return {owner,keyHash:keccak256(publicKeyToBlob65(pqPublicKey)),pqPublicKey}
}
const salt='quantalith/seed24/v1'
function derive(seed,chainId,activeOwner,fn){
 if(![31337,1,8453,137,42161].includes(chainId))throw Error('SEED24_NETWORK')
 if(typeof activeOwner!=='string'||!/^0x[0-9a-fA-F]{40}$/.test(activeOwner)||activeOwner===zeroAddress||
  ![activeOwner.toLowerCase(),getAddress(activeOwner)].includes(activeOwner))throw Error('SEED24_ACTIVE')
 const prefix='evm/'+chainId+'/recovery/'+activeOwner.toLowerCase()+'/'
 const bytes=profile=>new Uint8Array(hkdfSync('sha256',seed,salt,prefix+profile,32))
 let scalar,xi,pair
 try{
  scalar=bytes('ecdsa-secp256k1')
  // Invalid scalars must fail, never reduce modulo the order or change profile.
  const owner=privateKeyToAddress('0x'+Buffer.from(scalar).toString('hex'))
  xi=bytes('ml-dsa-65')
  pair=ml_dsa65.keygen(xi)
  const identity=recoveryKitIdentity(owner,pair.publicKey)
  if(identity.owner===getAddress(activeOwner))throw Error('SEED24_ROLE')
  return fn(identity)
 }finally{scalar?.fill(0);xi?.fill(0);pair?.secretKey.fill(0)}
}
// Restore locally, return only the public identity. No backup of a daily key.
export function emergencyIdentity(words,chainId,activeOwner){
 return withSeed(words,24,seed=>derive(seed,chainId,activeOwner,id=>id))
}
