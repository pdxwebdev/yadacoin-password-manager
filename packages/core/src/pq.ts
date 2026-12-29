import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { hmac } from "@noble/hashes/hmac";
import { sha256 } from "@noble/hashes/sha256";
import { base64ToBytes, bytesToBase64, bytesToHex, hexToBytes } from "./bytes.js";

export const PQ_ADDRESS_HRP = "yada";
export const PQ_ADDRESS_VERSION = 1;
export const PQ_PUBLIC_KEY_SIZE = 1952;
export const PQ_KEL_SALT = "yadacoin-pq-kel-v1";
export const PQ_KEL_INFO = "yadacoin/pq-kel/v1";
const PQ_ADDRESS_DOMAIN = "yadacoin/pq-address/v1";
const PQ_MASTER_SALT = "yadacoin-pq-v1";
const PQ_MASTER_INFO = "yadacoin/mldsa-65/v1";

export interface PQKeyMaterial {
  privateKey: Uint8Array;
  publicKey: Uint8Array;
  publicKeyHex: string;
  address: string;
}

export interface PQTxInput {
  id: string;
}

export interface PQTxOutput {
  to: string;
  value: number;
}

export interface PQV8TxFields {
  publicKey: string;
  time: number;
  dhPublicKey?: string;
  rid?: string;
  relationship?: unknown;
  relationshipHash?: string;
  fee?: number;
  masternodeFee?: number;
  requesterRid?: string;
  requestedRid?: string;
  inputs?: PQTxInput[];
  outputs: PQTxOutput[];
  version?: number;
  prevPublicKeyHash?: string;
  publicKeyHash?: string;
  prerotatedKeyHash?: string;
  twicePrerotatedKeyHash?: string;
  confirmingPrevPublicKeyHash?: string;
  confirmingPublicKeyHash?: string;
  confirmingPrerotatedKeyHash?: string;
  confirmingTwicePrerotatedKeyHash?: string;
  confirmingPublicKey?: string;
  confirmingSignature?: string;
  counter?: number;
  inceptionPublicKeyHash?: string;
}

export interface SignedPQV8Txn {
  time: number;
  rid: string;
  id: string;
  relationship: unknown;
  relationship_hash: string;
  public_key: string;
  dh_public_key: string;
  fee: number;
  masternode_fee: number;
  hash: string;
  inputs: PQTxInput[];
  outputs: PQTxOutput[];
  version: number;
  private: boolean;
  never_expire: boolean;
  prev_public_key_hash: string;
  public_key_hash: string;
  prerotated_key_hash: string;
  twice_prerotated_key_hash: string;
  confirming_prev_public_key_hash: string;
  confirming_public_key_hash: string;
  confirming_prerotated_key_hash: string;
  confirming_twice_prerotated_key_hash: string;
  confirming_public_key: string;
  confirming_signature: string;
  counter?: number;
  inception_public_key_hash?: string;
}

const BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32M_CONST = 0x2bc830a3;
const BECH32_GENERATOR = [
  0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3,
];

function polymod(values: number[]): number {
  let checksum = 1;
  for (const value of values) {
    const top = checksum >> 25;
    checksum = ((checksum & 0x1ffffff) << 5) ^ value;
    for (let i = 0; i < 5; i++) {
      if ((top >> i) & 1) checksum ^= BECH32_GENERATOR[i]!;
    }
  }
  return checksum;
}

function hrpExpand(hrp: string): number[] {
  const out: number[] = [];
  for (const ch of hrp) out.push(ch.charCodeAt(0) >> 5);
  out.push(0);
  for (const ch of hrp) out.push(ch.charCodeAt(0) & 31);
  return out;
}

function convertBits(
  data: ArrayLike<number>,
  fromBits: number,
  toBits: number,
  pad: boolean
): number[] {
  let accumulator = 0;
  let bits = 0;
  const result: number[] = [];
  const maxValue = (1 << toBits) - 1;
  const maxAccumulator = (1 << (fromBits + toBits - 1)) - 1;
  for (let i = 0; i < data.length; i++) {
    const value = data[i]!;
    if (value < 0 || value >> fromBits) throw new Error("invalid data value");
    accumulator = ((accumulator << fromBits) | value) & maxAccumulator;
    bits += fromBits;
    while (bits >= toBits) {
      bits -= toBits;
      result.push((accumulator >> bits) & maxValue);
    }
  }
  if (pad) {
    if (bits) result.push((accumulator << (toBits - bits)) & maxValue);
  } else if (bits >= fromBits || ((accumulator << (toBits - bits)) & maxValue)) {
    throw new Error("invalid padding");
  }
  return result;
}

function bech32mEncode(hrp: string, data: number[]): string {
  const values = hrpExpand(hrp).concat(data, [0, 0, 0, 0, 0, 0]);
  const mod = polymod(values) ^ BECH32M_CONST;
  const checksum: number[] = [];
  for (let i = 0; i < 6; i++) checksum.push((mod >> (5 * (5 - i))) & 31);
  return (
    hrp +
    "1" +
    data
      .concat(checksum)
      .map((value) => BECH32_CHARSET[value]!)
      .join("")
  );
}

function bech32mDecode(address: string): { hrp: string; payload: Uint8Array } {
  if (typeof address !== "string") throw new Error("address must be a string");
  if (address.length > 90) throw new Error("address too long");
  if (address.toLowerCase() !== address && address.toUpperCase() !== address) {
    throw new Error("mixed case address");
  }
  const lower = address.toLowerCase();
  const separator = lower.lastIndexOf("1");
  if (separator < 1 || separator + 7 > lower.length) {
    throw new Error("invalid address separator");
  }
  const hrp = lower.slice(0, separator);
  const data = lower.slice(separator + 1);
  const values: number[] = [];
  for (const ch of data) {
    const index = BECH32_CHARSET.indexOf(ch);
    if (index < 0) throw new Error("invalid address character");
    values.push(index);
  }
  if (polymod(hrpExpand(hrp).concat(values)) ^ BECH32M_CONST) {
    throw new Error("invalid checksum");
  }
  const payload = convertBits(values.slice(0, -6), 5, 8, false);
  return { hrp, payload: Uint8Array.from(payload) };
}

function utf8(value: string): Uint8Array {
  return new TextEncoder().encode(value);
}

function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((sum, part) => sum + part.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

export function pqPublicKeyHash(publicKey: Uint8Array | string): Uint8Array {
  const bytes =
    typeof publicKey === "string" ? hexToBytes(publicKey) : publicKey;
  if (bytes.length !== PQ_PUBLIC_KEY_SIZE) {
    throw new Error(`ML-DSA-65 public key must be ${PQ_PUBLIC_KEY_SIZE} bytes`);
  }
  const domain = utf8(PQ_ADDRESS_DOMAIN);
  const preimage = new Uint8Array(domain.length + 1 + bytes.length);
  preimage.set(domain, 0);
  preimage.set(bytes, domain.length + 1);
  return sha256(preimage);
}

export function encodePQAddress(publicKey: Uint8Array | string): string {
  const hash = pqPublicKeyHash(publicKey);
  const payload = new Uint8Array(1 + hash.length);
  payload[0] = PQ_ADDRESS_VERSION;
  payload.set(hash, 1);
  return bech32mEncode(PQ_ADDRESS_HRP, convertBits(payload, 8, 5, true));
}

export function decodePQAddress(address: string): {
  version: number;
  keyHash: string;
} {
  const { hrp, payload } = bech32mDecode(address);
  if (hrp !== PQ_ADDRESS_HRP) throw new Error("wrong address prefix");
  if (payload.length !== 33) throw new Error("invalid PQ address payload");
  if (payload[0] !== PQ_ADDRESS_VERSION) {
    throw new Error("unsupported PQ address version");
  }
  return { version: payload[0]!, keyHash: bytesToHex(payload.slice(1)) };
}

export function isPQAddress(address: string): boolean {
  try {
    decodePQAddress(address);
    return true;
  } catch {
    return false;
  }
}

export function pqKeypairFromSeed(seed: Uint8Array): PQKeyMaterial {
  if (seed.length !== 32) throw new Error("ML-DSA-65 seed must be 32 bytes");
  const { secretKey, publicKey } = ml_dsa65.keygen(seed);
  return {
    privateKey: secretKey,
    publicKey,
    publicKeyHex: bytesToHex(publicKey),
    address: encodePQAddress(publicKey),
  };
}

function seedMaterialBytes(seedMaterial: Uint8Array | string): Uint8Array {
  return typeof seedMaterial === "string" ? utf8(seedMaterial) : seedMaterial;
}

function hkdfSha256(
  salt: Uint8Array,
  ikm: Uint8Array,
  info: Uint8Array
): Uint8Array {
  const prk = hmac(sha256, salt, ikm);
  let blocks: Uint8Array = new Uint8Array(0);
  let counter = 1;
  while (blocks.length < 32) {
    blocks = concatBytes(
      blocks,
      hmac(sha256, prk, concatBytes(info, Uint8Array.of(counter)))
    );
    counter += 1;
  }
  return blocks.slice(0, 32);
}

/** Node-compatible master ML-DSA seed from mnemonic + second factor. */
export function pqSeedFromMaterial(
  mnemonic: string,
  secondFactor: string
): Uint8Array {
  return hkdfSha256(
    utf8(PQ_MASTER_SALT),
    utf8(`${mnemonic}:${secondFactor}`),
    utf8(PQ_MASTER_INFO)
  );
}

/** Branch-scoped PQ seed, parallel to a peer/site branch. */
export function pqBranchSeed(
  masterSeed: Uint8Array,
  branchPeer: string
): Uint8Array {
  return concatBytes(masterSeed, utf8(":branch:"), utf8(branchPeer));
}

export function pqKelSeed(
  seedMaterial: Uint8Array | string,
  secondFactor: string,
  index: number
): Uint8Array {
  if (!Number.isInteger(index) || index < 0) {
    throw new Error("rotation index must be a non-negative integer");
  }
  const ikm = concatBytes(
    seedMaterialBytes(seedMaterial),
    utf8(":"),
    utf8(String(secondFactor))
  );
  const info = concatBytes(utf8(PQ_KEL_INFO), utf8(":"), utf8(String(index)));
  const prk = hmac(sha256, utf8(PQ_KEL_SALT), ikm);
  let blocks: Uint8Array = new Uint8Array(0);
  let counter = 1;
  while (blocks.length < 32) {
    blocks = concatBytes(
      blocks,
      hmac(sha256, prk, concatBytes(info, Uint8Array.of(counter)))
    );
    counter += 1;
  }
  return blocks.slice(0, 32);
}

export function pqKelKey(
  seedMaterial: Uint8Array | string,
  secondFactor: string,
  index: number
): PQKeyMaterial {
  return pqKeypairFromSeed(pqKelSeed(seedMaterial, secondFactor, index));
}

/** PQ key material at the shared rotation counter. */
export function pqMaterialAt(
  seedMaterial: Uint8Array | string,
  secondFactor: string,
  index: number
): PQKeyMaterial {
  return pqKelKey(seedMaterial, secondFactor, index);
}

function sortLower(a: string, b: string): number {
  const al = a.toLowerCase();
  const bl = b.toLowerCase();
  return al < bl ? -1 : al > bl ? 1 : 0;
}

export function buildPQV8TxHash(fields: PQV8TxFields): string {
  const inputsConcat = (fields.inputs ?? [])
    .map((input) => input.id)
    .sort(sortLower)
    .join("");
  const outputsConcat = [...fields.outputs]
    .sort((a, b) => sortLower(a.to, b.to))
    .map((output) => output.to + output.value.toFixed(8))
    .join("");
  const fee = fields.fee ?? 0;
  const masternodeFee = fields.masternodeFee ?? 0;
  const version = fields.version ?? 8;
  const preimage =
    fields.publicKey +
    String(fields.time) +
    (fields.dhPublicKey ?? "") +
    (fields.rid ?? "") +
    (fields.relationshipHash ?? "") +
    fee.toFixed(8) +
    masternodeFee.toFixed(8) +
    (fields.requesterRid ?? "") +
    (fields.requestedRid ?? "") +
    inputsConcat +
    outputsConcat +
    String(version) +
    (fields.prerotatedKeyHash ?? "") +
    (fields.twicePrerotatedKeyHash ?? "") +
    (fields.publicKeyHash ?? "") +
    (fields.prevPublicKeyHash ?? "") +
    (fields.confirmingPrevPublicKeyHash ?? "") +
    (fields.confirmingPublicKeyHash ?? "") +
    (fields.confirmingPrerotatedKeyHash ?? "") +
    (fields.confirmingTwicePrerotatedKeyHash ?? "") +
    (fields.confirmingPublicKey ?? "");
  return bytesToHex(sha256(utf8(preimage)));
}

export function signPQMessage(
  message: string | Uint8Array,
  privateKey: Uint8Array
): string {
  const bytes = typeof message === "string" ? utf8(message) : message;
  return bytesToBase64(ml_dsa65.sign(bytes, privateKey));
}

export function verifyPQMessage(
  signature: string,
  message: string | Uint8Array,
  publicKey: Uint8Array
): boolean {
  try {
    const bytes = typeof message === "string" ? utf8(message) : message;
    return ml_dsa65.verify(base64ToBytes(signature), bytes, publicKey);
  } catch {
    return false;
  }
}

export function buildAndSignPQV8Txn(
  signer: { privateKey: Uint8Array; publicKey: Uint8Array },
  fields: PQV8TxFields,
  confirmingSigner?: { privateKey: Uint8Array; publicKey: Uint8Array }
): SignedPQV8Txn {
  const publicKey = fields.publicKey || bytesToHex(signer.publicKey);
  const version = fields.version ?? 8;
  if (version !== 8) {
    throw new Error("PQ signing requires a version 8 transaction");
  }
  const full: PQV8TxFields = {
    ...fields,
    publicKey,
    version,
    fee: fields.fee ?? 0,
    masternodeFee: fields.masternodeFee ?? 0,
    inputs: (fields.inputs ?? []).map((input) => ({ id: input.id })),
  };
  const hash = buildPQV8TxHash(full);
  const signature = signPQMessage(hash, signer.privateKey);
  const confirmingSignature =
    confirmingSigner && full.confirmingPublicKey
      ? signPQMessage(hash, confirmingSigner.privateKey)
      : fields.confirmingSignature ?? "";

  const out: SignedPQV8Txn = {
    time: fields.time,
    rid: fields.rid ?? "",
    id: signature,
    relationship: fields.relationship ?? "",
    relationship_hash: fields.relationshipHash ?? "",
    public_key: publicKey,
    dh_public_key: fields.dhPublicKey ?? "",
    fee: fields.fee ?? 0,
    masternode_fee: fields.masternodeFee ?? 0,
    hash,
    inputs: full.inputs ?? [],
    outputs: full.outputs,
    version,
    private: false,
    never_expire: false,
    prev_public_key_hash: fields.prevPublicKeyHash ?? "",
    public_key_hash: fields.publicKeyHash ?? "",
    prerotated_key_hash: fields.prerotatedKeyHash ?? "",
    twice_prerotated_key_hash: fields.twicePrerotatedKeyHash ?? "",
    confirming_prev_public_key_hash:
      fields.confirmingPrevPublicKeyHash ?? "",
    confirming_public_key_hash: fields.confirmingPublicKeyHash ?? "",
    confirming_prerotated_key_hash: fields.confirmingPrerotatedKeyHash ?? "",
    confirming_twice_prerotated_key_hash:
      fields.confirmingTwicePrerotatedKeyHash ?? "",
    confirming_public_key: fields.confirmingPublicKey ?? "",
    confirming_signature: confirmingSignature,
  };
  if (fields.counter !== undefined && fields.counter !== null) {
    out.counter = fields.counter;
  }
  if (fields.inceptionPublicKeyHash) {
    out.inception_public_key_hash = fields.inceptionPublicKeyHash;
  }
  return out;
}
