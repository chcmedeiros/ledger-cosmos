#!/usr/bin/env node
/*
 * try2.mjs — Sign 3 different transactions sequentially over BLE to verify
 * the new FSM resets cleanly between txs.
 *
 * Run:  node try2.mjs
 */

import bleModule from '@ledgerhq/hw-transport-node-ble'
import { createHash } from 'node:crypto'
import secp256k1 from 'secp256k1'

const TransportNodeBle = bleModule.default ?? bleModule

const CLA = 0x55
const INS_GET_ADDR_SECP256K1 = 0x04
const INS_SIGN_SECP256K1 = 0x02
const P1_INIT = 0x00
const P1_ADD = 0x01
const P1_LAST = 0x02
const P2_JSON = 0x00
const CHUNK_SIZE = 250

const HARDENED = 0x80000000
const PATH = "m/44'/118'/0'/0/0"
const HRP = 'cosmos'

const TX1 = {
  account_number: '108',
  chain_id: 'cosmoshub-4',
  fee: { amount: [{ amount: '600', denom: 'uatom' }], gas: '200000' },
  memo: '',
  msgs: [
    {
      type: 'cosmos-sdk/MsgWithdrawDelegationReward',
      value: {
        delegator_address: 'cosmos1w34k53py5v5xyluazqpq65agyajavep2rflq6h',
        validator_address: 'cosmosvaloper1kn3wugetjuy4zetlq6wadchfhvu3x740ae6z6x',
      },
    },
  ],
  sequence: '106',
}

const TX2 = {
  account_number: '108',
  chain_id: 'cosmoshub-4',
  fee: { amount: [{ amount: '700', denom: 'uatom' }], gas: '200000' },
  memo: 'second',
  msgs: [
    {
      type: 'cosmos-sdk/MsgSend',
      value: {
        amount: [{ amount: '12345', denom: 'uatom' }],
        from_address: 'cosmos1w34k53py5v5xyluazqpq65agyajavep2rflq6h',
        to_address: 'cosmos1kn3wugetjuy4zetlq6wadchfhvu3x740zyhsnp',
      },
    },
  ],
  sequence: '107',
}

const TX3 = {
  account_number: '108',
  chain_id: 'cosmoshub-4',
  fee: { amount: [{ amount: '800', denom: 'uatom' }], gas: '250000' },
  memo: 'third',
  msgs: [
    {
      type: 'cosmos-sdk/MsgDelegate',
      value: {
        amount: { amount: '5000000', denom: 'uatom' },
        delegator_address: 'cosmos1w34k53py5v5xyluazqpq65agyajavep2rflq6h',
        validator_address: 'cosmosvaloper1sjllsnramtg3ewxqwwrwjxfgc4n4ef9u2lcnj0',
      },
    },
  ],
  sequence: '108',
}

const TXS = [
  { name: 'TX1 (withdraw)', body: Buffer.from(JSON.stringify(TX1), 'utf-8') },
  { name: 'TX2 (send)',     body: Buffer.from(JSON.stringify(TX2), 'utf-8') },
  { name: 'TX3 (delegate)', body: Buffer.from(JSON.stringify(TX3), 'utf-8') },
]

function serializePath(path) {
  const parts = path.split('/').slice(1)
  const buf = Buffer.alloc(parts.length * 4)
  parts.forEach((p, i) => {
    let v = 0
    if (p.endsWith("'")) {
      v += HARDENED
      p = p.slice(0, -1)
    }
    v += parseInt(p, 10)
    buf.writeUInt32LE(v >>> 0, i * 4)
  })
  return buf
}

function serializeHrp(hrp) {
  const out = Buffer.alloc(1 + hrp.length)
  out.writeUInt8(hrp.length, 0)
  out.write(hrp, 1)
  return out
}

function sha256(b) {
  return createHash('sha256').update(b).digest()
}

function chunkify(buf, size) {
  const out = []
  for (let i = 0; i < buf.length; i += size) {
    out.push(buf.subarray(i, Math.min(i + size, buf.length)))
  }
  return out
}

const ts = (() => {
  const t0 = Date.now()
  return () => `[+${((Date.now() - t0) / 1000).toFixed(2)}s]`
})()

async function signOnce(transport, label, tx, compressedPk) {
  const initData = Buffer.concat([serializePath(PATH), serializeHrp(HRP)])
  const chunks = chunkify(tx, CHUNK_SIZE)
  console.log(`\n${ts()} === ${label}: ${tx.length} B → ${chunks.length} chunk(s) ===`)

  console.log(`${ts()} -> SIGN INIT`)
  const initResp = await transport.send(CLA, INS_SIGN_SECP256K1, P1_INIT, P2_JSON, initData)
  const initSw = initResp.readUInt16BE(initResp.length - 2)
  if (initSw !== 0x9000) throw new Error(`${label} INIT SW=0x${initSw.toString(16)}`)

  for (let i = 0; i < chunks.length - 1; i++) {
    console.log(`${ts()} -> SIGN ADD ${i + 1}/${chunks.length}`)
    const r = await transport.send(CLA, INS_SIGN_SECP256K1, P1_ADD, P2_JSON, chunks[i])
    const s = r.readUInt16BE(r.length - 2)
    if (s !== 0x9000) throw new Error(`${label} ADD ${i + 1} SW=0x${s.toString(16)}`)
  }

  console.log(`${ts()} -> SIGN LAST — >>> APPROVE ${label} on the device <<<`)
  const lastResp = await transport.send(
    CLA, INS_SIGN_SECP256K1, P1_LAST, P2_JSON,
    chunks[chunks.length - 1],
  )
  const lastSw = lastResp.readUInt16BE(lastResp.length - 2)
  if (lastSw !== 0x9000) throw new Error(`${label} LAST SW=0x${lastSw.toString(16)}`)

  const sig = lastResp.subarray(0, lastResp.length - 2)
  const ok = secp256k1.ecdsaVerify(secp256k1.signatureImport(sig), sha256(tx), compressedPk)
  console.log(`${ts()} ${label} sig valid: ${ok ? '✅' : '❌'}`)
  if (!ok) throw new Error(`${label} signature did not verify`)
  return sig
}

async function main() {
  console.log('Connecting over BLE...\n')
  const transport = await TransportNodeBle.create(60_000, 60_000)
  transport.setExchangeTimeout(180_000)
  console.log(`${ts()} BLE connected.`)

  try {
    const addrData = Buffer.concat([serializeHrp(HRP), serializePath(PATH)])
    const addrResp = await transport.send(CLA, INS_GET_ADDR_SECP256K1, 0x00, 0x00, addrData)
    const compressedPk = addrResp.subarray(0, 33)
    console.log(`${ts()} pubkey: ${compressedPk.toString('hex')}`)

    for (const { name, body } of TXS) {
      await signOnce(transport, name, body, compressedPk)
    }

    console.log(`\n${ts()} ✅ all 3 transactions signed and verified — FSM resets cleanly.`)
  } finally {
    await transport.close().catch(() => {})
  }
}

main().catch((e) => {
  console.error(e)
  process.exit(1)
})
