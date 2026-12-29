import { bytesToHex } from "./bytes.js";
import {
  buildAndSignPQV8Txn,
  isPQAddress,
  pqKelKey,
  pqSeedFromMaterial,
  type PQKeyMaterial,
  type SignedPQV8Txn,
} from "./pq.js";

export interface PQKelRotation {
  publicKeyHash: string;
  prevPublicKeyHash: string;
  prerotatedKeyHash: string;
  twicePrerotatedKeyHash: string;
  publicKey: string;
  signature: string;
}

export interface PQKelEvent extends PQKelRotation {
  txnId: string;
  time: number;
  version: number;
  mempool: boolean;
  eventIndex: number;
  eventCount: number;
  rawCounter: number | null;
  counter: number | null;
}

export interface PQWalletState {
  masterSeed: Uint8Array;
  pq0: PQKeyMaterial;
  incepted: boolean;
  log: Record<string, unknown>[];
  events: PQKelEvent[];
  tip: PQKelEvent | null;
  signerIndex: number | null;
  receiveAddress: string;
  inceptionAddress: string;
  kelAddresses: string[];
  nextCounter: number | null;
  maxDerivedIndex: number;
}

export interface PQWalletBalance {
  balance: string;
  pendingBalance: string;
  maxTransferableValue: string;
  unspentTransactions: PQWalletUtxo[];
  raw: Record<string, unknown>;
}

export interface PQWalletUtxo {
  id: string;
  outputs?: Array<{ to: string; value: number | string }>;
  [key: string]: unknown;
}

export interface PQWalletHistoryItem {
  id: string;
  hash: string;
  time: number;
  version: number | null;
  confirmed: boolean;
  pending: boolean;
  blockIndex: number | null;
  direction: "sent" | "received" | "self" | "rotation" | string;
  amount: string;
  netAmount: string;
  receivedAmount: string;
  sentAmount: string;
  fee: string;
  inputs: string[];
  outputs: Array<{ to: string; value: number }>;
  publicKeyHash: string;
  confirmingPublicKeyHash: string;
}

export interface PQWalletHistory {
  address: string;
  kelAddresses: string[];
  transactions: PQWalletHistoryItem[];
  total: number;
  limit: number;
  page: number;
  hasMore: boolean;
}

interface FetchLike {
  (input: string, init?: RequestInit): Promise<Response>;
}

export interface PQWalletRequestOptions {
  baseUrl: string;
  fetchImpl?: FetchLike;
}

const keyCache = new Map<string, PQKeyMaterial>();

function normalizeBaseUrl(baseUrl: string): string {
  return (baseUrl || "").trim().replace(/\/+$/, "");
}

function cachedKey(
  masterSeed: Uint8Array,
  secondFactor: string,
  index: number
): PQKeyMaterial {
  const cacheKey = `${bytesToHex(masterSeed)}:${secondFactor}:${index}`;
  const cached = keyCache.get(cacheKey);
  if (cached) return cached;
  const key = pqKelKey(masterSeed, secondFactor, index);
  keyCache.set(cacheKey, key);
  return key;
}

async function fetchJson(
  url: string,
  init: RequestInit | undefined,
  fetchImpl?: FetchLike
): Promise<any> {
  const doFetch = fetchImpl ?? (globalThis.fetch as unknown as FetchLike);
  if (!doFetch) throw new Error("fetch is not available in this environment");
  const res = await doFetch(url, init);
  const text = await res.text();
  let data: any = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = null;
    }
  }
  if (!res.ok) {
    const message =
      (data && (data.message || data.error)) || text || `HTTP ${res.status}`;
    throw new Error(String(message));
  }
  if (data && data.status === false) {
    throw new Error(String(data.message || data.error || "request failed"));
  }
  return data;
}

function textField(
  obj: Record<string, unknown>,
  snake: string,
  camel?: string
): string {
  const value = obj[snake] ?? (camel ? obj[camel] : undefined);
  return typeof value === "string" ? value : value == null ? "" : String(value);
}

function numberField(
  obj: Record<string, unknown>,
  snake: string
): number | null {
  const value = obj[snake];
  if (value === null || value === undefined || value === "") return null;
  const num = Number(value);
  return Number.isFinite(num) ? num : null;
}

function rotationFromObject(obj: Record<string, unknown>): PQKelRotation {
  return {
    publicKeyHash: textField(obj, "public_key_hash", "publicKeyHash"),
    prevPublicKeyHash: textField(
      obj,
      "prev_public_key_hash",
      "prevPublicKeyHash"
    ),
    prerotatedKeyHash: textField(
      obj,
      "prerotated_key_hash",
      "prerotatedKeyHash"
    ),
    twicePrerotatedKeyHash: textField(
      obj,
      "twice_prerotated_key_hash",
      "twicePrerotatedKeyHash"
    ),
    publicKey: textField(obj, "public_key", "publicKey"),
    signature: textField(obj, "signature"),
  };
}

/** Flatten a /key-event-log response into ordered per-rotation events. */
export function parsePQKelLog(log: Record<string, unknown>[]): PQKelEvent[] {
  const events: PQKelEvent[] = [];
  for (const raw of log || []) {
    if (!raw || typeof raw !== "object") continue;
    const txnId = textField(raw, "id", "transaction_signature");
    const time = Number(raw.time ?? 0) || 0;
    const version = Number(raw.version ?? 0) || 0;
    const mempool = Boolean(raw.mempool);
    const rawCounter = numberField(raw, "counter");
    const rotations: PQKelRotation[] = [];
    if (Array.isArray(raw.rotations) && raw.rotations.length) {
      for (const element of raw.rotations) {
        if (element && typeof element === "object") {
          rotations.push(rotationFromObject(element as Record<string, unknown>));
        }
      }
    } else {
      rotations.push(rotationFromObject(raw));
      const hasConfirming =
        textField(raw, "confirming_public_key_hash") ||
        textField(raw, "confirming_public_key") ||
        textField(raw, "confirming_signature");
      if (hasConfirming) {
        rotations.push({
          publicKeyHash: textField(raw, "confirming_public_key_hash"),
          prevPublicKeyHash:
            textField(raw, "confirming_prev_public_key_hash") ||
            rotations[0]?.publicKeyHash ||
            "",
          prerotatedKeyHash: textField(raw, "confirming_prerotated_key_hash"),
          twicePrerotatedKeyHash: textField(
            raw,
            "confirming_twice_prerotated_key_hash"
          ),
          publicKey: textField(raw, "confirming_public_key"),
          signature: textField(raw, "confirming_signature"),
        });
      }
    }
    let previous = rotations[0]?.prevPublicKeyHash || "";
    rotations.forEach((rotation, index) => {
      if (!rotation.publicKeyHash) {
        previous = rotation.publicKeyHash;
        return;
      }
      if (!rotation.prevPublicKeyHash) {
        rotation.prevPublicKeyHash = previous;
      }
      events.push({
        ...rotation,
        txnId,
        time,
        version,
        mempool,
        eventIndex: index,
        eventCount: rotations.length,
        rawCounter,
        counter:
          rawCounter !== null ? rawCounter + index : null,
      });
      previous = rotation.publicKeyHash;
    });
  }
  return events;
}

function collectEventAddresses(
  events: PQKelEvent[],
  target: Set<string>
): void {
  for (const event of events) {
    for (const value of [
      event.publicKeyHash,
      event.prevPublicKeyHash,
      event.prerotatedKeyHash,
      event.twicePrerotatedKeyHash,
    ]) {
      if (value) target.add(value);
    }
  }
}

function findSignerIndex(
  masterSeed: Uint8Array,
  secondFactor: string,
  address: string,
  maxIndex = 1024
): number | null {
  if (!address) return null;
  for (let index = 0; index <= maxIndex; index++) {
    const key = cachedKey(masterSeed, secondFactor, index);
    if (key.address === address) return index;
  }
  return null;
}

export async function resolvePQWalletState(opts: {
  baseUrl: string;
  mnemonic: string;
  secondFactor: string;
  fetchImpl?: FetchLike;
  maxIndex?: number;
}): Promise<PQWalletState> {
  const baseUrl = normalizeBaseUrl(opts.baseUrl);
  if (!baseUrl) throw new Error("Node URL is required");
  if (!opts.mnemonic) throw new Error("Vault mnemonic is required");
  if (!opts.secondFactor) throw new Error("Vault second factor is required");
  const masterSeed = pqSeedFromMaterial(opts.mnemonic, opts.secondFactor);
  const pq0 = cachedKey(masterSeed, opts.secondFactor, 0);
  const response = await fetchJson(
    `${baseUrl}/key-event-log?public_key=${encodeURIComponent(
      pq0.publicKeyHex
    )}`,
    undefined,
    opts.fetchImpl
  );
  const log = Array.isArray(response?.key_event_log)
    ? (response.key_event_log as Record<string, unknown>[])
    : [];
  const events = parsePQKelLog(log);
  const incepted = events.length > 0;
  const tip = incepted ? events[events.length - 1]! : null;
  const maxIndex = opts.maxIndex ?? 1024;
  let signerIndex: number | null = null;
  let receiveAddress = pq0.address;
  if (tip) {
    if (!tip.prerotatedKeyHash) {
      throw new Error("PQ KEL tip is missing its prerotated key commitment");
    }
    signerIndex = findSignerIndex(
      masterSeed,
      opts.secondFactor,
      tip.prerotatedKeyHash,
      maxIndex
    );
    if (signerIndex === null) {
      throw new Error(
        "This vault does not own the next signer key for the on-chain PQ KEL"
      );
    }
    receiveAddress = tip.prerotatedKeyHash;
  }
  const kelAddresses = new Set<string>([pq0.address]);
  collectEventAddresses(events, kelAddresses);
  const deriveTo = signerIndex !== null ? signerIndex + 3 : 3;
  for (let index = 0; index <= Math.max(0, deriveTo); index++) {
    kelAddresses.add(cachedKey(masterSeed, opts.secondFactor, index).address);
  }
  return {
    masterSeed,
    pq0,
    incepted,
    log,
    events,
    tip,
    signerIndex,
    receiveAddress,
    inceptionAddress: pq0.address,
    kelAddresses: [...kelAddresses],
    nextCounter: signerIndex !== null ? signerIndex + 2 : 2,
    maxDerivedIndex: Math.max(0, deriveTo),
  };
}

export async function fetchPQWalletBalance(
  opts: PQWalletRequestOptions & { address: string }
): Promise<PQWalletBalance> {
  const baseUrl = normalizeBaseUrl(opts.baseUrl);
  const res = await fetchJson(
    `${baseUrl}/get-graph-wallet?address=${encodeURIComponent(
      opts.address
    )}&method=new`,
    undefined,
    opts.fetchImpl
  );
  const unspent = Array.isArray(res?.unspent_transactions)
    ? (res.unspent_transactions as PQWalletUtxo[])
    : [];
  return {
    balance: String(res?.balance ?? "0.00000000"),
    pendingBalance: String(res?.pending_balance ?? "0.00000000"),
    maxTransferableValue: String(
      res?.max_transferable_value ?? res?.balance ?? "0.00000000"
    ),
    unspentTransactions: unspent,
    raw: res || {},
  };
}

export async function fetchPQWalletHistory(
  opts: PQWalletRequestOptions & {
    address: string;
    limit?: number;
    page?: number;
    includeRotations?: boolean;
  }
): Promise<PQWalletHistory> {
  const baseUrl = normalizeBaseUrl(opts.baseUrl);
  const params = new URLSearchParams({
    address: opts.address,
    limit: String(opts.limit ?? 50),
    page: String(opts.page ?? 1),
  });
  if (opts.includeRotations) params.set("include_rotations", "1");
  const res = await fetchJson(
    `${baseUrl}/get-kel-wallet-history?${params.toString()}`,
    undefined,
    opts.fetchImpl
  );
  const transactions: PQWalletHistoryItem[] = (
    Array.isArray(res?.transactions) ? res.transactions : []
  ).map((txn: Record<string, unknown>) => ({
    id: String(txn.id ?? ""),
    hash: String(txn.hash ?? txn.id ?? ""),
    time: Number(txn.time ?? 0) || 0,
    version: txn.version == null ? null : Number(txn.version),
    confirmed: Boolean(txn.confirmed),
    pending: Boolean(txn.pending),
    blockIndex: txn.block_index == null ? null : Number(txn.block_index),
    direction: String(txn.direction ?? "received"),
    amount: String(txn.amount ?? "0.00000000"),
    netAmount: String(txn.net_amount ?? "0.00000000"),
    receivedAmount: String(txn.received_amount ?? "0.00000000"),
    sentAmount: String(txn.sent_amount ?? "0.00000000"),
    fee: String(txn.fee ?? "0.00000000"),
    inputs: Array.isArray(txn.inputs) ? txn.inputs.map(String) : [],
    outputs: Array.isArray(txn.outputs)
      ? (txn.outputs as Array<Record<string, unknown>>).map((out) => ({
          to: String(out.to ?? ""),
          value: Number(out.value ?? 0) || 0,
        }))
      : [],
    publicKeyHash: String(txn.public_key_hash ?? ""),
    confirmingPublicKeyHash: String(txn.confirming_public_key_hash ?? ""),
  }));
  return {
    address: String(res?.address ?? opts.address),
    kelAddresses: Array.isArray(res?.kel_addresses)
      ? res.kel_addresses.map(String)
      : [],
    transactions,
    total: Number(res?.total ?? transactions.length) || 0,
    limit: Number(res?.limit ?? opts.limit ?? 50) || 50,
    page: Number(res?.page ?? opts.page ?? 1) || 1,
    hasMore: Boolean(res?.has_more),
  };
}

const UNITS = 100_000_000n;

export function amountToUnits(value: number | string): bigint {
  const raw =
    typeof value === "number"
      ? value.toFixed(8)
      : String(value ?? "")
          .trim()
          .replace(/,/g, "");
  if (!raw) return 0n;
  if (raw.startsWith("-")) {
    return -amountToUnits(raw.slice(1));
  }
  const match = /^(\d+)(?:\.(\d+))?$/.exec(raw);
  if (!match) throw new Error(`Invalid amount: ${value}`);
  const whole = BigInt(match[1]!);
  let fraction = match[2] || "";
  if (fraction.length > 8) {
    if (/[^0]/.test(fraction.slice(8))) {
      throw new Error(`Amount has more than 8 decimal places: ${value}`);
    }
    fraction = fraction.slice(0, 8);
  }
  fraction = fraction.padEnd(8, "0");
  return whole * UNITS + BigInt(fraction || "0");
}

export function unitsToAmount(units: bigint): number {
  const negative = units < 0n;
  const abs = negative ? -units : units;
  const whole = abs / UNITS;
  const fraction = (abs % UNITS).toString().padStart(8, "0");
  return Number(`${negative ? "-" : ""}${whole}.${fraction}`);
}

function utxoOwnedUnits(
  utxo: PQWalletUtxo,
  ownedAddresses: Set<string>
): bigint {
  const outputs = Array.isArray(utxo.outputs) ? utxo.outputs : [];
  let matched = 0n;
  let all = 0n;
  for (const output of outputs) {
    if (!output || typeof output !== "object") continue;
    let value = 0n;
    try {
      value = amountToUnits(output.value as number | string);
    } catch {
      value = 0n;
    }
    all += value;
    if (output.to && ownedAddresses.has(String(output.to))) {
      matched += value;
    }
  }
  return matched > 0n ? matched : all;
}

export interface BuildPQSpendOptions {
  mnemonic: string;
  secondFactor: string;
  state: PQWalletState;
  utxos: PQWalletUtxo[];
  to: string;
  amount: number | string;
  fee?: number | string;
  masternodeFee?: number | string;
  time?: number;
}

export interface BuiltPQSpend {
  txn: SignedPQV8Txn;
  selectedInputs: string[];
  totalInput: number;
  change: number;
}

export function buildPQSpendTxn(opts: BuildPQSpendOptions): BuiltPQSpend {
  const { state } = opts;
  if (!state.incepted || !state.tip || state.signerIndex === null) {
    throw new Error("Activate the PQ wallet before sending funds");
  }
  const to = String(opts.to || "").trim();
  if (!to) throw new Error("Recipient address is required");
  if (!isPQAddress(to)) {
    throw new Error("Recipient must be a valid yada1 PQ address");
  }
  const amountUnits = amountToUnits(opts.amount);
  if (amountUnits <= 0n) throw new Error("Amount must be greater than zero");
  const feeUnits = amountToUnits(opts.fee ?? 0);
  const masternodeFeeUnits = amountToUnits(opts.masternodeFee ?? 0);
  if (feeUnits < 0n || masternodeFeeUnits < 0n) {
    throw new Error("Fee cannot be negative");
  }
  const paymentUnits = amountUnits + feeUnits + masternodeFeeUnits;

  const ownedAddresses = new Set(state.kelAddresses);
  const ranked = (opts.utxos || [])
    .map((utxo) => ({
      utxo,
      owned: utxoOwnedUnits(utxo, ownedAddresses),
    }))
    .filter((entry) => entry.utxo && entry.utxo.id && entry.owned > 0n)
    .sort((a, b) => (a.owned === b.owned ? 0 : a.owned > b.owned ? -1 : 1));

  const selected: typeof ranked = [];
  let totalInputUnits = 0n;
  for (const entry of ranked) {
    selected.push(entry);
    totalInputUnits += entry.owned;
    if (totalInputUnits >= paymentUnits) break;
  }
  if (totalInputUnits < paymentUnits) {
    throw new Error("Insufficient balance for this payment and fee");
  }
  const changeUnits = totalInputUnits - paymentUnits;
  const index = state.signerIndex;
  const keys = [
    cachedKey(state.masterSeed, opts.secondFactor, index),
    cachedKey(state.masterSeed, opts.secondFactor, index + 1),
    cachedKey(state.masterSeed, opts.secondFactor, index + 2),
    cachedKey(state.masterSeed, opts.secondFactor, index + 3),
  ];
  const signer = keys[0]!;
  const confirming = keys[1]!;
  if (signer.address !== state.tip.prerotatedKeyHash) {
    throw new Error("Derived signer key does not match the on-chain KEL tip");
  }
  const outputs: Array<{ to: string; value: number }> = [];
  if (changeUnits > 0n) {
    outputs.push({ to: confirming.address, value: unitsToAmount(changeUnits) });
  }
  outputs.push({ to, value: unitsToAmount(amountUnits) });

  const txn = buildAndSignPQV8Txn(
    signer,
    {
      publicKey: signer.publicKeyHex,
      time: opts.time ?? Math.floor(Date.now() / 1000),
      relationship: "",
      relationshipHash: "",
      fee: unitsToAmount(feeUnits),
      masternodeFee: unitsToAmount(masternodeFeeUnits),
      inputs: selected.map((entry) => ({ id: String(entry.utxo.id) })),
      outputs,
      version: 8,
      publicKeyHash: keys[0]!.address,
      prevPublicKeyHash: state.tip.publicKeyHash,
      prerotatedKeyHash: keys[1]!.address,
      twicePrerotatedKeyHash: keys[2]!.address,
      confirmingPrevPublicKeyHash: keys[0]!.address,
      confirmingPublicKeyHash: keys[1]!.address,
      confirmingPrerotatedKeyHash: keys[2]!.address,
      confirmingTwicePrerotatedKeyHash: keys[3]!.address,
      confirmingPublicKey: keys[1]!.publicKeyHex,
      counter: index + 2,
      inceptionPublicKeyHash: state.inceptionAddress,
    },
    confirming
  );
  return {
    txn,
    selectedInputs: selected.map((entry) => String(entry.utxo.id)),
    totalInput: unitsToAmount(totalInputUnits),
    change: unitsToAmount(changeUnits),
  };
}

export function buildPQInceptionTxn(opts: {
  mnemonic: string;
  secondFactor: string;
  time?: number;
  outputs?: Array<{ to: string; value: number }>;
}): SignedPQV8Txn {
  if (!opts.mnemonic) throw new Error("Vault mnemonic is required");
  if (!opts.secondFactor) throw new Error("Vault second factor is required");
  const masterSeed = pqSeedFromMaterial(opts.mnemonic, opts.secondFactor);
  const keys = [0, 1, 2, 3].map((index) =>
    cachedKey(masterSeed, opts.secondFactor, index)
  );
  const [k0, k1, k2, k3] = keys;
  return buildAndSignPQV8Txn(
    k0!,
    {
      publicKey: k0!.publicKeyHex,
      time: opts.time ?? Math.floor(Date.now() / 1000),
      relationship: "",
      relationshipHash: "",
      fee: 0,
      masternodeFee: 0,
      inputs: [],
      outputs: opts.outputs ?? [{ to: k1!.address, value: 0 }],
      version: 8,
      publicKeyHash: k0!.address,
      prevPublicKeyHash: "",
      prerotatedKeyHash: k1!.address,
      twicePrerotatedKeyHash: k2!.address,
      confirmingPrevPublicKeyHash: k0!.address,
      confirmingPublicKeyHash: k1!.address,
      confirmingPrerotatedKeyHash: k2!.address,
      confirmingTwicePrerotatedKeyHash: k3!.address,
      confirmingPublicKey: k1!.publicKeyHex,
      counter: 0,
      inceptionPublicKeyHash: k0!.address,
    },
    k1!
  );
}

export async function broadcastSignedPQTxn(
  opts: PQWalletRequestOptions & {
    txn: SignedPQV8Txn;
    usernameSignature?: string;
  }
): Promise<any> {
  const baseUrl = normalizeBaseUrl(opts.baseUrl);
  const usernameSignature = opts.usernameSignature || "1";
  return fetchJson(
    `${baseUrl}/transaction?username_signature=${encodeURIComponent(
      usernameSignature
    )}`,
    {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      body: JSON.stringify([opts.txn]),
    },
    opts.fetchImpl
  );
}

export async function activatePQWallet(opts: {
  baseUrl: string;
  mnemonic: string;
  secondFactor: string;
  fetchImpl?: FetchLike;
  time?: number;
}): Promise<{
  state: PQWalletState;
  txn: SignedPQV8Txn | null;
  result: unknown;
}> {
  const state = await resolvePQWalletState(opts);
  if (state.incepted) {
    return { state, txn: null, result: null };
  }
  const txn = buildPQInceptionTxn({
    mnemonic: opts.mnemonic,
    secondFactor: opts.secondFactor,
    time: opts.time,
  });
  const result = await broadcastSignedPQTxn({
    baseUrl: opts.baseUrl,
    txn,
    fetchImpl: opts.fetchImpl,
  });
  return { state, txn, result };
}

export async function sendPQPayment(opts: {
  baseUrl: string;
  mnemonic: string;
  secondFactor: string;
  state?: PQWalletState;
  to: string;
  amount: number | string;
  fee?: number | string;
  masternodeFee?: number | string;
  time?: number;
  usernameSignature?: string;
  fetchImpl?: FetchLike;
}): Promise<{
  state: PQWalletState;
  balance: PQWalletBalance;
  txn: SignedPQV8Txn;
  result: unknown;
}> {
  const state =
    opts.state ??
    (await resolvePQWalletState({
      baseUrl: opts.baseUrl,
      mnemonic: opts.mnemonic,
      secondFactor: opts.secondFactor,
      fetchImpl: opts.fetchImpl,
    }));
  if (!state.incepted || !state.tip || state.signerIndex === null) {
    throw new Error("Activate the PQ wallet before sending funds");
  }
  const balance = await fetchPQWalletBalance({
    baseUrl: opts.baseUrl,
    address: state.receiveAddress,
    fetchImpl: opts.fetchImpl,
  });
  const built = buildPQSpendTxn({
    mnemonic: opts.mnemonic,
    secondFactor: opts.secondFactor,
    state,
    utxos: balance.unspentTransactions,
    to: opts.to,
    amount: opts.amount,
    fee: opts.fee,
    masternodeFee: opts.masternodeFee,
    time: opts.time,
  });
  const result = await broadcastSignedPQTxn({
    baseUrl: opts.baseUrl,
    txn: built.txn,
    usernameSignature: opts.usernameSignature,
    fetchImpl: opts.fetchImpl,
  });
  return { state, balance, txn: built.txn, result };
}
