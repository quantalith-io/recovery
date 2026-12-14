import {readFileSync} from 'node:fs'
import {createHash} from 'node:crypto'
import {entropyToMnemonic} from '@scure/bip39'
import {wordlist} from '@scure/bip39/wordlists/english.js'
import {p2wpkh} from '@scure/btc-signer'
import {pubECDSA} from '@scure/btc-signer/utils.js'
import {getAddressDecoder} from '@solana/kit'
import {privateKeyToAddress} from 'viem/accounts'
import {toHex} from 'viem'
import {edKey,edPublic,checkSlip10Vector,secp,btc} from './paths.mjs'
import {withSeed,checkedWords} from './seed-words.mjs'
import {emergencyIdentity} from './emergency.mjs'
import {solanaGuardianQA} from './seed24-solana.mjs'
import {guardianScope,discoverGuardiansQA5} from './seed5-discovery.mjs'
import assert from 'node:assert/strict'
const v=JSON.parse(readFileSync('vectors.json'))
assert(v.testOnly&&v.neverFund&&checkSlip10Vector())
const words=n=>entropyToMnemonic(new Uint8Array(n),wordlist)
assert.throws(()=>checkedWords(words(16),24))
assert.throws(()=>checkedWords(Array(12).fill(wordlist[0]).join(' '),12))
const H=2**31
const got=withSeed(words(16),12,seed=>[
 secp(seed,[44+H,60+H,H,0,0],k=>privateKeyToAddress(toHex(k))),
 ...[0,1].map(b=>btc(seed,0,0,b,0,k=>p2wpkh(pubECDSA(k)).address)),
 getAddressDecoder().decode(edPublic(edKey(seed,[44,501,0,0])))
])
assert.deepEqual(got,v.conventional.map(x=>x.address))
for(const row of v.emergency){
 const id=emergencyIdentity(words(32),row.chainId,v.activeOwner)
 assert.equal(id.owner,row.owner)
 assert.equal(id.keyHash,row.keyHash)
 assert.equal(createHash('sha256').update(id.pqPublicKey).digest('hex'),row.publicKeySha256)
}
const domain=Buffer.alloc(32,1),program=Buffer.alloc(32,2),vault=Buffer.alloc(32,3)
const key=solanaGuardianQA(words(32),guardianScope({domain,program,vault},1))
const data=Buffer.alloc(4104)
data.set(domain,32)
data.writeUInt16LE(1,2032)
data[2034]=2
data[2036]=1
data.set(key.guardian,2048)
data.set(key.pqPublicKey,2080)
const scan=()=>discoverGuardiansQA5(words(32),{domain,program,rows:[{vault,data,owner:program,executable:false}]})
assert.equal((await scan()).candidates[0].status,'GUARDIAN_MATCH')
assert.equal((await scan()).authorizesSigning,false)
data[2032]=0
assert.equal((await scan()).candidates.length,0)
console.log('PASS four conventional paths, five EVM scopes, synthetic Solana generation and stale mismatch')
