import assert from "node:assert/strict";
import { test } from "node:test";
import { base64ToBytes, hexToBytes } from "../dist/bytes.js";
import {
  buildPQV8TxHash,
  pqKeypairFromSeed,
  pqSeedFromMaterial,
  verifyPQMessage,
} from "../dist/pq.js";
import {
  buildPQInceptionTxn,
  buildPQSpendTxn,
  fetchPQWalletBalance,
  fetchPQWalletHistory,
  parsePQKelLog,
  resolvePQWalletState,
} from "../dist/pqWallet.js";

const MNEMONIC =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const SECOND_FACTOR = "test-second-factor";

test("PQ key derivation, address and tx hash match node vectors", () => {
  const seed = pqSeedFromMaterial("yada pq test mnemonic", "1234");
  assert.equal(
    Buffer.from(seed).toString("hex"),
    "8c06ee4bc939e523fc4de0ea63d1dc928a54cee406e5602ca02c7c31a7956ea3"
  );
  const key = pqKeypairFromSeed(seed);
  assert.equal(key.publicKeyHex.slice(0, 20), "98c5f49d86a609a6c2a6");
  assert.equal(
    key.address,
    "yada1qye9hk9jm7kevwxyplwyy8dla8gh5zm6n5qfhnh68rypneqwguryxd6p5v6"
  );
  const hash = buildPQV8TxHash({
    publicKey: key.publicKeyHex,
    time: 1234567890,
    inputs: [{ id: "b" }, { id: "a" }],
    outputs: [{ to: key.address, value: 1.25 }],
    version: 8,
  });
  assert.equal(
    hash,
    "f280b01881acb58a88ea0fa6ef185477bb12750a096cbccc4671838d65255a3b"
  );
});

test("inception builds fused v8 KEL with verifying PQ signatures", () => {
  const txn = buildPQInceptionTxn({
    mnemonic: MNEMONIC,
    secondFactor: SECOND_FACTOR,
    time: 1700000000,
  });
  assert.equal(txn.version, 8);
  assert.equal(txn.inputs.length, 0);
  assert.equal(txn.public_key.length, 3904);
  assert.equal(txn.confirming_public_key.length, 3904);
  assert.notEqual(txn.public_key_hash, txn.confirming_public_key_hash);
  assert.equal(txn.prev_public_key_hash, "");
  assert.equal(txn.confirming_prev_public_key_hash, txn.public_key_hash);
  assert.equal(txn.prerotated_key_hash, txn.confirming_public_key_hash);
  assert.equal(txn.confirming_prerotated_key_hash, txn.twice_prerotated_key_hash);
  assert.ok(txn.confirming_twice_prerotated_key_hash.startsWith("yada1"));
  assert.ok(txn.inception_public_key_hash.startsWith("yada1"));
  assert.equal(
    verifyPQMessage(txn.id, txn.hash, hexToBytes(txn.public_key)),
    true
  );
  assert.equal(
    verifyPQMessage(
      txn.confirming_signature,
      txn.hash,
      hexToBytes(txn.confirming_public_key)
    ),
    true
  );
});

test("wallet state resolves KEL tip and builds a verifiable spend", async () => {
  const inception = buildPQInceptionTxn({
    mnemonic: MNEMONIC,
    secondFactor: SECOND_FACTOR,
    time: 1700000000,
  });
  const mockFetch = async (url) => {
    const u = String(url);
    if (u.includes("/key-event-log")) {
      return new Response(
        JSON.stringify({
          status: true,
          key_event_log: [{ ...inception, mempool: false }],
        }),
        { status: 200 }
      );
    }
    throw new Error(`unexpected fetch ${u}`);
  };
  const state = await resolvePQWalletState({
    baseUrl: "https://node.test",
    mnemonic: MNEMONIC,
    secondFactor: SECOND_FACTOR,
    fetchImpl: mockFetch,
  });
  assert.equal(state.incepted, true);
  assert.equal(state.signerIndex, 2);
  assert.equal(state.receiveAddress, inception.confirming_prerotated_key_hash);
  assert.equal(state.tip?.publicKeyHash, inception.confirming_public_key_hash);
  assert.equal(state.nextCounter, 4);

  const recipient =
    "yada1qye9hk9jm7kevwxyplwyy8dla8gh5zm6n5qfhnh68rypneqwguryxd6p5v6";
  const built = buildPQSpendTxn({
    mnemonic: MNEMONIC,
    secondFactor: SECOND_FACTOR,
    state,
    utxos: [{ id: "a".repeat(64), outputs: [{ to: state.receiveAddress, value: 5 }] }],
    to: recipient,
    amount: 4,
    fee: 0,
    time: 1700000001,
  });
  const txn = built.txn;
  assert.equal(txn.version, 8);
  assert.equal(txn.inputs[0].id, "a".repeat(64));
  assert.equal(txn.outputs[0].to, txn.confirming_public_key_hash);
  assert.equal(txn.outputs[0].value, 1);
  assert.equal(txn.outputs[1].to, recipient);
  assert.equal(txn.outputs[1].value, 4);
  assert.equal(txn.public_key_hash, inception.confirming_prerotated_key_hash);
  assert.equal(txn.prev_public_key_hash, inception.confirming_public_key_hash);
  assert.equal(txn.counter, 4);
  assert.equal(
    verifyPQMessage(txn.id, txn.hash, hexToBytes(txn.public_key)),
    true
  );
  assert.equal(
    verifyPQMessage(
      txn.confirming_signature,
      txn.hash,
      hexToBytes(txn.confirming_public_key)
    ),
    true
  );
});

test("wallet balance and history responses are normalized", async () => {
  const mockFetch = async (url) => {
    const u = String(url);
    if (u.includes("/get-graph-wallet")) {
      return new Response(
        JSON.stringify({
          balance: "12.00000000",
          pending_balance: "1.00000000",
          max_transferable_value: "12.00000000",
          unspent_transactions: [{ id: "u1", outputs: [] }],
        }),
        { status: 200 }
      );
    }
    if (u.includes("/get-kel-wallet-history")) {
      return new Response(
        JSON.stringify({
          status: true,
          address: "yada1abc",
          kel_addresses: ["yada1abc"],
          transactions: [
            {
              id: "t1",
              time: 1700000000,
              direction: "received",
              amount: "2.50000000",
              confirmed: true,
              outputs: [{ to: "yada1abc", value: 2.5 }],
            },
          ],
          total: 1,
          limit: 50,
          page: 1,
          has_more: false,
        }),
        { status: 200 }
      );
    }
    throw new Error(`unexpected fetch ${u}`);
  };
  const balance = await fetchPQWalletBalance({
    baseUrl: "https://node.test",
    address: "yada1abc",
    fetchImpl: mockFetch,
  });
  assert.equal(balance.balance, "12.00000000");
  assert.equal(balance.pendingBalance, "1.00000000");
  assert.equal(balance.unspentTransactions.length, 1);
  const history = await fetchPQWalletHistory({
    baseUrl: "https://node.test",
    address: "yada1abc",
    fetchImpl: mockFetch,
  });
  assert.equal(history.transactions[0].id, "t1");
  assert.equal(history.transactions[0].direction, "received");
  assert.equal(history.transactions[0].amount, "2.50000000");
});

test("parsePQKelLog flattens fused v8 entries", () => {
  const txn = buildPQInceptionTxn({
    mnemonic: MNEMONIC,
    secondFactor: SECOND_FACTOR,
    time: 1700000000,
  });
  const events = parsePQKelLog([txn]);
  assert.equal(events.length, 2);
  assert.equal(events[0].publicKeyHash, txn.public_key_hash);
  assert.equal(events[0].eventCount, 2);
  assert.equal(events[1].publicKeyHash, txn.confirming_public_key_hash);
  assert.equal(events[1].prevPublicKeyHash, txn.public_key_hash);
});
