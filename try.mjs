#!/usr/bin/env node
/*
 * try.mjs — Real-device BLE TOCTOU verification for the Cosmos Ledger app.
 *
 * Scenario:
 *   1. Sign TX_A normally — INIT, ADDs, LAST. The LAST is fired but NOT
 *      awaited; the device shows the review screen.
 *   2. While the user is reviewing TX_A, fire a fresh SIGN_INIT (for what
 *      would be TX_B). The device must reject it with 0x6986
 *      (APDU_CODE_COMMAND_NOT_ALLOWED).
 *   3. Operator approves TX_A on the device. The returned signature must
 *      be valid for TX_A.
 *
 * Note on transport queueing:
 *   Ledger transports serialize exchanges via an internal mutex, so the
 *   "second INIT" fired in step 2 may queue behind the in-flight LAST and
 *   only land after the user approves. We log timestamps + use a 5 s race
 *   timeout to detect that. If queued, the second INIT will return 0x9000
 *   (because review_pending is cleared by the time it fires) — that is NOT
 *   a vulnerability, just a transport-side limitation of this test harness.
 *
 * Run:  node try.mjs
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

// Same TX as the working single-tx run — pubkey + signed bytes are stable.
const example_tx_str_basic = {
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
    {
      type: 'cosmos-sdk/MsgWithdrawDelegationReward',
      value: {
        delegator_address: 'cosmos1w34k53py5v5xyluazqpq65agyajavep2rflq6h',
        validator_address: 'cosmosvaloper1sjllsnramtg3ewxqwwrwjxfgc4n4ef9u2lcnj0',
      },
    },
  ],
  sequence: '106',
}
const TX_A = Buffer.from(JSON.stringify(example_tx_str_basic), 'utf-8')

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

async function main() {
  console.log('Connecting over BLE...\n')
  const transport = await TransportNodeBle.create(60_000, 60_000)
  transport.setExchangeTimeout(180_000)
  console.log(`${ts()} BLE connected.`)

  try {
    // 1. Pubkey for verification.
    const addrData = Buffer.concat([serializeHrp(HRP), serializePath(PATH)])
    const addrResp = await transport.send(CLA, INS_GET_ADDR_SECP256K1, 0x00, 0x00, addrData)
    const compressedPk = addrResp.subarray(0, 33)
    console.log(`${ts()} pubkey: ${compressedPk.toString('hex')}\n`)

    // 2. Send INIT and all ADD chunks for TX_A — the device buffers tx data.
    const initData = Buffer.concat([serializePath(PATH), serializeHrp(HRP)])
    const txChunks = chunkify(TX_A, CHUNK_SIZE)
    console.log(`TX_A ${TX_A.length} bytes → ${txChunks.length} chunks`)

    console.log(`${ts()} -> SIGN INIT (TX_A)`)
    await transport.send(CLA, INS_SIGN_SECP256K1, P1_INIT, P2_JSON, initData)

    for (let i = 0; i < txChunks.length - 1; i++) {
      console.log(`${ts()} -> SIGN ADD ${i + 1}/${txChunks.length}`)
      await transport.send(CLA, INS_SIGN_SECP256K1, P1_ADD, P2_JSON, txChunks[i])
    }

    // 3. Fire LAST for TX_A — do NOT await. Device will show review screen.
    const lastChunk = txChunks[txChunks.length - 1]
    console.log(`${ts()} -> SIGN LAST (TX_A) — fire without await; review will appear`)
    const lastPromise = transport.send(CLA, INS_SIGN_SECP256K1, P1_LAST, P2_JSON, lastChunk)

    // 4. Give the review screen a moment to render.
    await new Promise((r) => setTimeout(r, 2000))

    // 5. ATTACK: try to send a fresh SIGN_INIT during review.
    console.log(`${ts()} -> ATTACK: SIGN_INIT during review`)
    const attackPromise = transport.send(CLA, INS_SIGN_SECP256K1, P1_INIT, P2_JSON, initData)

    // Race against a 5 s timeout to detect transport-queue blocking.
    const attackResult = await Promise.race([
      attackPromise.then(
        (r) => ({ kind: 'sw', sw: r.readUInt16BE(r.length - 2) }),
        (e) => ({ kind: 'err', err: e }),
      ),
      new Promise((r) => setTimeout(() => r({ kind: 'timeout' }), 5000)),
    ])

    if (attackResult.kind === 'timeout') {
      console.log(
        `${ts()} ⚠ second INIT did not return within 5 s — it is queued behind the in-flight LAST.`,
      )
      console.log(
        '          Approve TX_A on the device; the queued INIT will run after.\n',
      )
    } else if (attackResult.kind === 'err') {
      console.log(`${ts()} attack returned error: ${attackResult.err.message}`)
    } else {
      const sw = attackResult.sw
      console.log(`${ts()} attack SW = 0x${sw.toString(16).padStart(4, '0')}`)
      if (sw === 0x6986) {
        console.log('          ✅ rejected with COMMAND_NOT_ALLOWED while review pending.')
      } else if (sw === 0x9000) {
        console.log('          ❌ second INIT was ACCEPTED during review!')
      } else {
        console.log('          ⚠ unexpected SW.')
      }
    }

    // 6. Operator approves TX_A.
    console.log(`\n${ts()} >>> APPROVE TX_A on the device now <<<\n`)
    const lastResp = await lastPromise
    const sig = lastResp.subarray(0, lastResp.length - 2)
    console.log(`${ts()} TX_A signature: ${sig.toString('hex')}`)

    // 7. After approval, drain the queued attack result if it was waiting.
    if (attackResult.kind === 'timeout') {
      try {
        const post = await attackPromise
        const postSw = post.readUInt16BE(post.length - 2)
        console.log(
          `${ts()} (queued INIT ran after approval) SW = 0x${postSw.toString(16).padStart(4, '0')}`,
        )
        if (postSw === 0x9000) {
          console.log(
            '          this is expected — review_pending is cleared after approval; ' +
              'cannot prove the during-review path through a queued transport.',
          )
        }
      } catch (e) {
        console.log(`${ts()} queued INIT errored: ${e.message}`)
      }
    }

    // 8. Verify signature is over TX_A.
    const ok = secp256k1.ecdsaVerify(secp256k1.signatureImport(sig), sha256(TX_A), compressedPk)
    console.log(`\nsignature valid over TX_A: ${ok}`)
    console.log(ok ? '✅ device signed TX_A as reviewed.' : '❌ signature did NOT verify against TX_A.')
  } finally {
    await transport.close().catch(() => {})
  }
}

main().catch((e) => {
  console.error(e)
  process.exit(1)
})
