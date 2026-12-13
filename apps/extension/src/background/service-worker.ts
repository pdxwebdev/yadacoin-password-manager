/**
 * MV3 service worker — vault sign-in/rotate for harness pages via content script.
 * Password home SP is resolved automatically (no user Node URL).
 */
import {
  BASE_USDC,
  baseReceiveAddress,
  signPayoutBinding,
  signUsdcPermit,
  baseTokenBalance,
  bytesToHex,
  hashPassword,
  hexToBytes,
  LEGACY_KEYS,
  materialFromPrivCc,
  nodeUrlToWebSocketUrl,
  normalizeNodeBaseUrl,
  normalizeSiteId,
  passwordAuthPresenceProof,
  postAuthSessionResult,
  registerSite,
  resyncSiteFromNode,
  resyncVaultFromNode,
  resolvePasswordHome,
  rotateSitePassword,
  sealToRatchetPub,
  sealToX25519,
  siteForSignIn,
  syncInceptionFromNode,
  broadcastTxns,
  buildInceptionTxn,
  confirmInceptionVisible,
  createVaultSeed,
  identityAfterInception,
  isAlreadyInceptedError,
  unlockIdentity,
  vaultIdFromData,
  websocketPeerIdentity,
  VaultStore,
  type PasswordAuthRequestPayload,
  type SiteRegistration,
  type StoredSite,
  type StoredVault,
  type VaultIdentity,
} from "@yadacoin/password-core";
import { createExtensionVaultBackend } from "../shared/vault-backend.js";
import { announceFile } from "../shared/announce.js";
import { rememberHome, resolveHomeApiBase } from "../shared/home.js";

const store = new VaultStore(createExtensionVaultBackend());
let migrated = false;

async function ensureMigrated(): Promise<void> {
  if (migrated) return;
  await store.migrateLegacy(LEGACY_KEYS.extension);
  migrated = true;
}

function storeSite(site: SiteRegistration): StoredSite {
  return {
    siteId: site.siteId,
    branchPeer: site.branchPeer,
    counter: site.counter,
    tipPrevPkh: site.tipPrevPkh,
    branchInceptionPkh: site.branchInceptionPkh,
    tipPriv: bytesToHex(site.tip.privateKey),
    tipCc: bytesToHex(site.tip.chainCode),
    currentPassword: site.currentPassword,
    nextPassword: site.nextPassword,
    kp0Priv: bytesToHex(site.kp0.privateKey),
    kp0Cc: bytesToHex(site.kp0.chainCode),
  };
}

function siteFromStored(s: StoredSite): SiteRegistration {
  return {
    siteId: s.siteId,
    branchPeer: s.branchPeer,
    kp0: materialFromPrivCc(hexToBytes(s.kp0Priv), hexToBytes(s.kp0Cc)),
    tip: materialFromPrivCc(hexToBytes(s.tipPriv), hexToBytes(s.tipCc)),
    counter: s.counter,
    tipPrevPkh: s.tipPrevPkh,
    currentPassword: s.currentPassword,
    nextPassword: s.nextPassword,
    branchInceptionPkh: s.branchInceptionPkh,
  };
}

async function loadVault(): Promise<StoredVault | null> {
  await ensureMigrated();
  const entry = await store.getActiveVault();
  return entry?.data ?? null;
}

async function saveVault(v: StoredVault): Promise<void> {
  await ensureMigrated();
  const id = vaultIdFromData(v);
  await store.updateVaultData(id, v);
  await store.setActiveVaultId(id);
}

/** Home SP API base for this vault + page origin. */
async function apiBase(pageOrigin?: string): Promise<string> {
  const v = await loadVault();
  return resolveHomeApiBase({
    username: v?.username || "",
    pageOrigin,
    cachedHome: v?.nodeUrl && pageOrigin && v.nodeUrl.replace(/\/+$/, "").toLowerCase() === pageOrigin.replace(/\/+$/, "").toLowerCase()
      ? undefined
      : v?.nodeUrl,
    requestPermission: false,
  });
}

/**
 * Soft-refresh inception fields from the home SP. Never blocks register/sign-in.
 */
async function refreshInception(
  v: StoredVault,
  baseUrl: string
): Promise<StoredVault> {
  const base = normalizeNodeBaseUrl(baseUrl);
  if (!base) return v;

  let next: StoredVault = v.nodeUrl === base ? v : { ...v, nodeUrl: base };

  try {
    const identity: VaultIdentity = unlockIdentity(
      v.mnemonic,
      v.secondFactor,
      v.username,
      {
        identityType: v.identityType,
        mainDepth: v.mainDepth,
        tipPrevPkh: v.tipPrevPkh,
      }
    );
    const synced = await syncInceptionFromNode({ baseUrl: base }, identity);
    if (synced.inceptionDone) {
      next = {
        ...next,
        inceptionDone: true,
        mainDepth: synced.identity.mainDepth,
        tipPrevPkh: synced.identity.tipPrevPkh,
      };
    }
  } catch {
    /* proceed — register/sign-in will surface real node errors */
  }

  if (
    next.inceptionDone !== v.inceptionDone ||
    next.mainDepth !== v.mainDepth ||
    next.tipPrevPkh !== v.tipPrevPkh ||
    next.nodeUrl !== v.nodeUrl
  ) {
    await saveVault(next);
  }
  return next;
}

/**
 * Canonical payout key for onramp swaps.
 *
 * Only confirmed key events may choose the Yadacoin address. Using a
 * mempool-only rotation (or a cached depth ahead of the chain) could pay an
 * address the current identity cannot use yet.
 */
async function canonicalPayoutIdentity(
  v: StoredVault,
  baseUrl: string
): Promise<VaultIdentity> {
  const base = normalizeNodeBaseUrl(baseUrl);
  if (!base) throw new Error("could not resolve the password home node for the Yadacoin address");
  const seeded = unlockIdentity(v.mnemonic, v.secondFactor, v.username, {
    identityType: v.identityType,
    mainDepth: v.mainDepth,
    tipPrevPkh: v.tipPrevPkh,
  });
  const synced = await syncInceptionFromNode(
    { baseUrl: base },
    seeded,
    { includeMempool: true }
  );
  if (!synced.aligned) {
    throw new Error(
      synced.status.incepted
        ? `Inception for @${v.username} is broadcast but not confirmed in a block yet. The swap signs automatically after it confirms.`
        : synced.alignError || "Refusing to pay: the key event tip is not confirmed on-chain"
    );
  }
  if (
    synced.identity.tipSigner.address === synced.identity.k0.address &&
    synced.identity.mainDepth > 1
  ) {
    throw new Error("Refusing to pay: tip signer is still the inception key");
  }
  await saveVault({
    ...v,
    nodeUrl: base,
    inceptionDone: true,
    mainDepth: synced.identity.mainDepth,
    tipPrevPkh: synced.identity.tipPrevPkh,
  });
  return synced.identity;
}

/**
 * The stable Yadacoin identity address is K0. The KEL tip can spend funds
 * sent to any address in the same KEL, so paying K0 avoids showing users a
 * rotating signing-key address that looks unrelated to their identity.
 */
function yadacoinPayoutAddress(identity: VaultIdentity): string {
  return identity.k0.address;
}

/**
 * Broadcast inception for a stored vault if it is not on the home SP yet.
 * Resolves home, refreshes from the node, and broadcasts the inception txn.
 * The signed txn is also sent to the return-node origin (where the user will
 * sign in) so that node's mempool sees the identity without waiting for
 * block propagation. Returns the (possibly updated) vault plus a
 * human-readable error when no node accepted the broadcast.
 */
async function broadcastInceptionFor(
  v: StoredVault,
  pageOrigin?: string,
  returnUrl?: string
): Promise<{ vault: StoredVault; error: string }> {
  try {
    const base = await resolveHomeApiBase({
      username: v.username,
      pageOrigin,
      cachedHome: v.nodeUrl,
      requestPermission: false,
    });
    if (!base) return { vault: v, error: "could not resolve password home SP" };
    let next = await refreshInception(v, base);
    if (next.inceptionDone) return { vault: next, error: "" };
    const identity = unlockIdentity(next.mnemonic, next.secondFactor, next.username, {
      identityType: next.identityType,
      mainDepth: next.mainDepth,
      tipPrevPkh: next.tipPrevPkh,
    });
    const txn = buildInceptionTxn(identity);
    let inceptionHome = "";
    try {
      const route = await resolvePasswordHome(
        base,
        v.username,
        identity.usernameSignature
      );
      inceptionHome = normalizeNodeBaseUrl(route?.node_http_base || "");
    } catch {
      /* home not resolvable yet */
    }
    const targets: string[] = [];
    const addTarget = (raw?: string) => {
      const originBase = normalizeNodeBaseUrl(raw || "");
      if (!originBase || !/^https?:\/\//i.test(originBase)) return;
      if (!targets.some((t) => sameNode(t, originBase))) targets.push(originBase);
    };
    addTarget(PURCHASE_HOME);
    addTarget(inceptionHome);
    addTarget(base);
    addTarget(returnUrl);
    const results = await Promise.all(
      targets.map(async (target) => {
        try {
          const res = await broadcastTxns({ baseUrl: target }, txn);
          return { target, res, error: "" };
        } catch (e) {
          return { target, res: null, error: e instanceof Error ? e.message : String(e) };
        }
      })
    );
    const accepted = results.find(
      (r) => r.res && (r.res.ok || isAlreadyInceptedError(r.res.body?.message))
    );
    if (accepted) {
      const visible = await confirmInceptionVisible({ baseUrl: accepted.target }, identity);
      if (!visible) {
        const rejected = { ...next, nodeUrl: base };
        await saveVault(rejected);
        const reply = accepted.res
          ? `HTTP ${accepted.res.status}${accepted.res.body?.message ? ": " + accepted.res.body.message : ""}`
          : "no response";
        return {
          vault: rejected,
          error: `Inception for @${v.username} was sent to ${accepted.target} (${reply}) but is not visible there. If the username is taken by another key, restore that vault or choose another username; otherwise retry.`,
        };
      }
    }
    if (accepted) {
      // The pre-inception home pick often falls back to the page/return node
      // because the identity is not announced yet. Once the inception lands,
      // resolve again and push the same txn to the real home SP so it has the
      // identity before the browser/page starts an auth session there.
      let finalHome = "";
      const resolveFrom = accepted.target || base;
      for (let i = 0; i < 6; i += 1) {
        try {
          const route = await resolvePasswordHome(resolveFrom, v.username);
          const candidate = normalizeNodeBaseUrl(route?.node_http_base || "");
          if (route?.status && candidate) {
            finalHome = candidate;
            break;
          }
        } catch {
          /* announcement not visible yet */
        }
        await new Promise((resolve) => setTimeout(resolve, 1000));
      }
      if (finalHome && !targets.some((t) => sameNode(t, finalHome))) {
        try {
          await broadcastTxns({ baseUrl: finalHome }, txn);
        } catch {
          /* already incepted or home unreachable */
        }
      }
      const homeBase = finalHome || inceptionHome || base;
      const after = identityAfterInception(identity);
      next = {
        ...next,
        nodeUrl: homeBase,
        mainDepth: after.mainDepth,
        tipPrevPkh: after.tipPrevPkh,
        inceptionDone: true,
      };
      await saveVault(next);
      return { vault: next, error: "" };
    }
    next = { ...next, nodeUrl: base };
    await saveVault(next);
    const failed = results.find((r) => r.res) || results.find((r) => r.error);
    const message = failed?.res
      ? String(
          failed.res.body?.message ||
            failed.res.body?.error?.message ||
            `inception failed (${failed.res.status})`
        )
      : failed?.error || "inception broadcast failed";
    return { vault: next, error: message };
  } catch (e) {
    return { vault: v, error: e instanceof Error ? e.message : String(e) };
  }
}

const EXT_VERSION = "0.1.41";
/** Purchases run through Center Identity, so it must see the inception too. */
const PURCHASE_HOME = "https://centeridentity.com";

function sameNode(a: string, b: string): boolean {
  return a.replace(/\/+$/, "").toLowerCase() === b.replace(/\/+$/, "").toLowerCase();
}

let siaWait: Promise<void> | null = null;

type UploadJob = {
  requestId: string;
  appKey: string;
  fileB64: string;
  mime: string;
  thumbB64: string;
};

let uploadJob: UploadJob | null = null;
let uploadDone: ((value: Record<string, unknown>) => void) | null = null;
let uploadSender: chrome.runtime.MessageSender | null = null;

function takeUploadJob(): UploadJob | null {
  const job = uploadJob;
  uploadJob = null;
  return job;
}

function finishUploadJob(result: Record<string, unknown>): void {
  const done = uploadDone;
  uploadDone = null;
  done?.(result);
}

async function uploadInPage(
  sender: chrome.runtime.MessageSender,
  requestId: string,
  job: UploadJob
): Promise<Record<string, unknown>> {
  uploadJob = job;
  uploadSender = sender;
  const result = new Promise<Record<string, unknown>>((resolve, reject) => {
    const timer = setTimeout(() => {
      uploadJob = null;
      uploadDone = null;
      reject(new Error("Sia upload timed out"));
    }, 20 * 60 * 1000);
    uploadDone = (value) => {
      clearTimeout(timer);
      if (value.ok === false) reject(new Error(String(value.message || "upload failed")));
      else resolve(value);
    };
  });
  reportProgress(sender, requestId, "Uploading to Sia");
  await chrome.windows.create({
    url: chrome.runtime.getURL("upload.html"),
    type: "popup",
    width: 420,
    height: 220,
    focused: true,
  });
  return result;
}

async function storeFromPage(
  message: Record<string, unknown>,
  sender: chrome.runtime.MessageSender
): Promise<Record<string, unknown>> {
  const requestId = String(message.requestId || "");
  const origin = String(message.origin || "").toLowerCase();
  if (!requestId || !origin.startsWith("http")) throw new Error("invalid upload request");
  const title = String(message.title || "").trim();
  if (!title) throw new Error("title is required");
  const fileB64 = String(message.fileB64 || "");
  if (!fileB64) throw new Error("file bytes missing");
  let v = await loadVault();
  if (!v?.mnemonic) throw new Error("no vault");
  if (!v.siaAppKey) {
    await requestSiaKey();
    const next = await loadVault();
    if (!next?.siaAppKey) throw new Error("Sia app key was not saved");
    v.siaAppKey = next.siaAppKey;
  }
  const baseUrl = await apiBase(origin);
  reportProgress(sender, requestId, "Checking the key event log");
  const seeded = unlockIdentity(v.mnemonic, v.secondFactor, v.username, {
    identityType: v.identityType,
    mainDepth: v.mainDepth,
    tipPrevPkh: v.tipPrevPkh,
  });
  const synced = await syncInceptionFromNode({ baseUrl }, seeded);
  if (!synced.aligned) {
    throw new Error(synced.alignError || "Refusing to sign: key event tip is not this vault");
  }
  const uploaded = await uploadInPage(sender, requestId, {
    requestId,
    appKey: v.siaAppKey,
    fileB64,
    mime: String(message.mime || ""),
    thumbB64: String(message.thumbB64 || ""),
  });
  const thumbnail_file_id = String(uploaded.thumbnail_file_id || "");
  const thumbnail_share_url = String(uploaded.thumbnail_share_url || "");
  const file = Uint8Array.from(atob(fileB64), (c) => c.charCodeAt(0));
  if (synced.identity.tipSigner.address === synced.identity.k0.address && synced.identity.mainDepth > 1) {
    throw new Error("Refusing to sign: tip signer is still the inception key");
  }
  v = {
    ...v,
    inceptionDone: true,
    mainDepth: synced.identity.mainDepth,
    tipPrevPkh: synced.identity.tipPrevPkh,
    nodeUrl: baseUrl,
  };
  await saveVault(v);
  const txns = announceFile(synced.identity, {
    title,
    description: String(message.description || ""),
    filename: String(message.filename || ""),
    mime: String(message.mime || ""),
    size: file.length,
    type: String(message.kind || ""),
    file_id: String(uploaded.file_id || ""),
    share_url: String(uploaded.share_url || ""),
    thumbnail_file_id,
    thumbnail_share_url,
  });
  const res = await broadcastTxns({ baseUrl }, txns);
  if (!res.ok) throw new Error(res.body?.message || `announce failed (${res.status})`);
  await saveVault({ ...v, mainDepth: v.mainDepth + 2, nodeUrl: baseUrl });
  return {
    ok: true,
    file_id: uploaded.file_id,
    share_url: uploaded.share_url,
    thumbnail_file_id,
    thumbnail_share_url,
    transaction_id: txns[0]?.id || "",
    message: "announced",
  };
}

function requestSiaKey(): Promise<void> {
  if (siaWait) return siaWait;
  siaWait = new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => {
      chrome.runtime.onMessage.removeListener(onMsg);
      reject(new Error("Sia approval timed out"));
    }, 180000);
    function onMsg(msg: { type?: string; ok?: boolean; message?: string }) {
      if (!msg || msg.type !== "YADA_SIA_KEY_READY") return;
      clearTimeout(timer);
      chrome.runtime.onMessage.removeListener(onMsg);
      if (!msg.ok) reject(new Error(msg.message || "Sia connection failed"));
      else resolve(undefined);
    }
    chrome.runtime.onMessage.addListener(onMsg);
    void chrome.windows.create({
      url: chrome.runtime.getURL("sia.html"),
      type: "popup",
      width: 420,
      height: 240,
      focused: true,
    });
  }).finally(() => {
    siaWait = null;
  });
  return siaWait!;
}

let approveInFlight: string | null = null;
let approveTail: Promise<void> = Promise.resolve();

async function approveAuthRequest(
  p: PasswordAuthRequestPayload,
  pendingNodeUrl: string,
  pageOrigin: string,
  verificationCode = "",
  rpToken = ""
): Promise<{ ok: boolean; message: string; action?: string }> {
  if (!p?.session_id) return { ok: false, message: "no pending request" };
  if (approveInFlight === p.session_id) {
    return { ok: true, message: "Already approving", action: p.action };
  }
  approveInFlight = p.session_id;
  await chrome.storage.local.set({ yadaApproveBusy: p.session_id });
  try {
    const v = await loadVault();
    if (!v) throw new Error("no vault");
    const nodeUrl =
      pendingNodeUrl.replace(/\/+$/, "") ||
      (p.home_node || "").replace(/\/+$/, "") ||
      (await apiBase(pageOrigin || undefined));
    const identity: VaultIdentity = unlockIdentity(v.mnemonic, v.secondFactor, v.username, {
      identityType: v.identityType,
      mainDepth: v.mainDepth,
      tipPrevPkh: v.tipPrevPkh,
    });
    let siteKey = p.site || "";
    if (siteKey.startsWith("http://") || siteKey.startsWith("https://")) {
      siteKey = normalizeSiteId(siteKey);
    }
    const action = (p.action || "signin").toLowerCase();

    if (action === "storage") {
      const boxPub = String(p.boxPub || "").trim();
      if (!/^[0-9a-fA-F]{64}$/.test(boxPub)) {
        throw new Error("storage request has no page key");
      }
      if (!v.siaAppKey) {
        await requestSiaKey();
        const next = await loadVault();
        if (!next?.siaAppKey) throw new Error("Sia app key was not saved");
        v.siaAppKey = next.siaAppKey;
      }
      const siaBox = await sealToX25519(v.siaAppKey, boxPub);
      await postAuthSessionResult(nodeUrl, p.session_id, {
        result_token: p.result_token,
        ok: true,
        action: "storage",
        nonce: p.nonce,
        siaBox,
        message: "storage key returned",
      });
      await chrome.storage.local.remove(["yadaPendingAuth", "yadaPendingHome", "yadaApproveBusy"]);
      await chrome.action.setBadgeText({ text: "" });
      return { ok: true, message: "Storage key returned to the page", action };
    }

    if (action === "client") {
      const asked = (p.username || "").replace(/^@/, "").toLowerCase();
      const mine = (v.username || "").replace(/^@/, "").toLowerCase();
      if (asked && mine && asked !== mine) {
        throw new Error("username does not match this vault");
      }
      const address = baseReceiveAddress(v.mnemonic);
      const identityId = vaultIdFromData(v);
      const resultBody = {
        result_token: p.result_token,
        ok: true,
        action: "client",
        nonce: p.nonce,
        username: (v.username || "").replace(/^@/, ""),
        identity: identityId,
        baseAddress: address,
        message: "client identity returned",
      };
      await postAuthSessionResult(nodeUrl, p.session_id, resultBody);
      await chrome.storage.local.remove(["yadaPendingAuth", "yadaPendingHome", "yadaApproveBusy"]);
      await chrome.action.setBadgeText({ text: "" });
      return { ok: true, message: "Identity returned to the page", action };
    }

    if (action === "status") {
      await postAuthSessionResult(nodeUrl, p.session_id, {
        result_token: p.result_token,
        ok: true,
        action: "status",
        nonce: p.nonce,
        message: "status ok",
        registered: !!v.sites?.[siteKey],
        counter: v.sites?.[siteKey]?.counter ?? null,
      });
      await chrome.storage.local.remove(["yadaPendingAuth", "yadaPendingHome", "yadaApproveBusy"]);
      await chrome.action.setBadgeText({ text: "" });
      return { ok: true, message: "Status approved", action };
    }

    const rotateBase =
      action === "operator" && siteKey.startsWith("http") ? siteKey : nodeUrl;
    const siteReg = await siteForSignIn({ baseUrl: rotateBase }, identity, siteKey);
    const rotated = await rotateSitePassword(
      { baseUrl: rotateBase },
      identity,
      siteReg,
      undefined,
      { expectedHash: p.expectedHash || undefined }
    );
    v.sites[siteKey] = storeSite(rotated.site);
    await saveVault(v);
    const password = rotated.site.currentPassword;
    const counter = rotated.site.counter;
    const nextHash = hashPassword(rotated.site.nextPassword);
    const sealTo =
      action === "operator"
        ? pendingNodeUrl || (siteKey.startsWith("http") ? siteKey : nodeUrl)
        : nodeUrl;
    const pubRes = await fetch(
      sealTo.replace(/\/+$/, "") +
        "/password-rotation/ratchet-pub?username_signature=" +
        encodeURIComponent(identity.usernameSignature),
      { headers: { Accept: "application/json" } }
    );
    const pubData = await pubRes.json().catch(() => ({}));
    if (!pubRes.ok || !pubData.public_key) {
      throw new Error(
        pubData.message || "refusing to send a plaintext password — no ratchet public key"
      );
    }
    const passwordEnc = await sealToRatchetPub(
      JSON.stringify({ p: password, b: p.bind_id || "" }),
      pubData.public_key
    );
    const resultBody = {
      result_token: p.result_token,
      verification_code: verificationCode,
      // Same-browser proof: only the requesting tab received this token.
      ...(rpToken ? { rp_token: rpToken } : {}),
      ok: true,
      action: action === "operator" ? "operator" : action === "register" ? "register" : "signin",
      nonce: p.nonce,
      password_enc: passwordEnc,
      nextPasswordHash: nextHash,
      counter,
      registered: true,
      message:
        action === "operator"
          ? `operator approved · counter ${counter}`
          : `approved · counter ${counter}`,
    };
    const home = (p.home_node || "").replace(/\/+$/, "");
    const page = (pageOrigin || "").replace(/\/+$/, "");
    const ordered = [page, pendingNodeUrl, home, siteKey.startsWith("http") ? siteKey : "", nodeUrl]
      .map((b) => b.replace(/\/+$/, ""))
      .filter(Boolean)
      .filter((b, i, all) => all.findIndex((x) => sameNode(x, b)) === i);
    let posted = false;
    let firstErr = "";
    const primary = ordered[0] || nodeUrl;
    try {
      await postAuthSessionResult(primary, p.session_id, resultBody);
      posted = true;
    } catch (e) {
      firstErr = e instanceof Error ? e.message : String(e);
    }
    if (!posted) {
      for (const base of ordered.slice(1)) {
        try {
          await postAuthSessionResult(base, p.session_id, resultBody);
          posted = true;
          break;
        } catch (e) {
          firstErr = e instanceof Error ? e.message : String(e);
        }
      }
    }
    if (!posted) {
      throw new Error(firstErr || "could not deliver approval to the sign-in node");
    }
    await chrome.storage.local.remove(["yadaPendingAuth", "yadaPendingHome"]);
    await chrome.action.setBadgeText({ text: "" });
    approveTail = Promise.all(
      ordered
        .filter((b) => !sameNode(b, primary))
        .map((base) => postAuthSessionResult(base, p.session_id, resultBody).catch(() => {}))
    ).then(() => {});
    return {
      ok: true,
      action,
      message:
        action === "operator"
          ? "Operator request approved — wallet can finish unlock"
          : "Request approved",
    };
  } finally {
    await chrome.storage.local.remove("yadaApproveBusy");
  }
}

function notifyOnramp(type: string, detail: Record<string, string> = {}): void {
  void chrome.tabs.query({}).then((tabs) => {
    for (const tab of tabs) {
      if (tab.id == null || !tab.url || !tab.url.includes("/crypto-onramp")) continue;
      chrome.tabs.sendMessage(tab.id, { type, ...detail }, () => {
        void chrome.runtime.lastError;
      });
    }
  });
}

function reportProgress(
  sender: chrome.runtime.MessageSender,
  requestId: unknown,
  message: string
): void {
  const tabId = sender.tab && sender.tab.id;
  if (tabId == null || requestId == null || requestId === "") return;
  chrome.tabs.sendMessage(
    tabId,
    { type: "YADA_PASSWORD_PROGRESS", requestId, message },
    () => {
      void chrome.runtime.lastError;
    }
  );
}

let authWs: WebSocket | null = null;
let authWsKey = "";
let forcedAuthHome: { username: string; base: string } | null = null;
let forcedAuthHomeLoaded = false;

async function loadForcedAuthHome(): Promise<void> {
  if (forcedAuthHomeLoaded) return;
  forcedAuthHomeLoaded = true;
  try {
    const stored = await chrome.storage.local.get("yadaAuthHome");
    const row = stored.yadaAuthHome as { username?: string; home?: string } | undefined;
    const base = normalizeNodeBaseUrl(String(row?.home || ""));
    if (row?.username && base) forcedAuthHome = { username: row.username, base };
  } catch {
    /* ignore */
  }
}

async function activePageOrigin(): Promise<string> {
  try {
    const tabs = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
    const url = tabs.find((t) => t.url && /^https?:/i.test(t.url))?.url || "";
    if (!url) return "";
    return new URL(url).origin.toLowerCase();
  } catch {
    return "";
  }
}

async function activeOnrampOrigin(): Promise<string> {
  try {
    const tabs = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
    const url =
      tabs.find(
        (t) => t.url && /^https?:/i.test(t.url) && t.url.includes("/crypto-onramp")
      )?.url || "";
    if (!url) return "";
    return new URL(url).origin.toLowerCase();
  } catch {
    return "";
  }
}

const AUTH_POPUP_SHOWN_KEY = "yadaAuthPopupShownFor";
let lastOpenedAuthSession = "";
function isInteractiveSignIn(action: string | undefined): boolean {
  return ["operator", "signin", "register", "client"].includes(
    String(action || "").toLowerCase()
  );
}
/** Surface a delivered sign-in request once instead of waiting for a badge click. */
async function openAuthPopup(sessionId: string): Promise<void> {
  if (!sessionId || sessionId === lastOpenedAuthSession) return;
  try {
    const shown = await chrome.storage.local.get(AUTH_POPUP_SHOWN_KEY);
    if (String(shown[AUTH_POPUP_SHOWN_KEY] || "") === sessionId) return;
    lastOpenedAuthSession = sessionId;
    await chrome.storage.local.set({ [AUTH_POPUP_SHOWN_KEY]: sessionId });
  } catch {
    return;
  }
  // Give the requesting page time to persist yadaActiveAuthSession/rp_token
  // from the POST response before the popup looks for it.
  await new Promise((resolve) => setTimeout(resolve, 250));
  try {
    await chrome.action.openPopup?.();
  } catch {
    /* popup may be unavailable in this browser; the badge still marks it */
  }
}

const SWAP_POPUP_SHOWN_KEY = "yadaSwapPopupShownFor";
let lastOpenedSwapSession = "";
/** Surface a pending swap once per purchase instead of on every poll. */
async function openSwapPopup(sessionId: string): Promise<void> {
  if (!sessionId || sessionId === lastOpenedSwapSession) return;
  try {
    const shown = await chrome.storage.local.get(SWAP_POPUP_SHOWN_KEY);
    if (String(shown[SWAP_POPUP_SHOWN_KEY] || "") === sessionId) return;
    lastOpenedSwapSession = sessionId;
    await chrome.storage.local.set({ [SWAP_POPUP_SHOWN_KEY]: sessionId });
  } catch {
    return;
  }
  try {
    await chrome.action.openPopup?.();
  } catch {
    /* popup may be unavailable in this browser; the badge still marks it */
  }
}

async function connectAuthSocket(baseUrl: string): Promise<void> {
  const v = await loadVault();
  if (!v?.inceptionDone || !v.username) return;
  const base = normalizeNodeBaseUrl(baseUrl);
  if (!base) return;
  const identity = unlockIdentity(v.mnemonic, v.secondFactor, v.username, {
    identityType: v.identityType,
    mainDepth: v.mainDepth,
    tipPrevPkh: v.tipPrevPkh,
  });
  const peer = websocketPeerIdentity(identity);
  const key = `${base}|${peer.public_key}`;
  if (
    authWs &&
    authWsKey === key &&
    (authWs.readyState === WebSocket.OPEN ||
      authWs.readyState === WebSocket.CONNECTING)
  ) {
    return;
  }
  if (authWs) {
    try {
      authWs.onclose = null;
      authWs.close();
    } catch {
      /* ignore */
    }
    authWs = null;
  }
  const wsUrl = nodeUrlToWebSocketUrl(base);
  if (!wsUrl) return;
  authWsKey = key;
  const ws = new WebSocket(wsUrl);
  authWs = ws;
  let rpcId = 1;
  const send = (method: string, params: Record<string, unknown> = {}) => {
    if (ws.readyState !== WebSocket.OPEN) return;
    ws.send(JSON.stringify({ id: rpcId++, jsonrpc: "2.0", method, params }));
  };
  ws.onopen = () => {
    send("connect", { identity: peer });
  };
  ws.onmessage = (ev) => {
    let msg: { method?: string; params?: PasswordAuthRequestPayload; result?: { pending?: PasswordAuthRequestPayload[] } };
    try {
      msg = JSON.parse(String(ev.data || ""));
    } catch {
      return;
    }
    if (msg.method === "connect_confirm") {
      send(
        "join_password_auth",
        passwordAuthPresenceProof(identity.username, identity.k0.privateKey)
      );
      return;
    }
    const payload = (msg.params || msg.result) as
      | PasswordAuthRequestPayload
      | { pending?: PasswordAuthRequestPayload[] }
      | undefined;
    if (msg.method === "join_password_auth_confirm") {
      const list =
        (
          payload as
            | { pending?: PasswordAuthRequestPayload[] }
            | undefined
        )?.pending || [];
      const row = list
        .slice()
        .sort(
          (a, b) =>
            Number((b as { expires_at?: number }).expires_at || 0) -
            Number((a as { expires_at?: number }).expires_at || 0)
        )[0];
      if (row) {
        void chrome.storage.local
          .set({ yadaPendingAuth: row, yadaPendingHome: base })
          .then(() => {
            void chrome.action.setBadgeText({ text: "1" });
            if (isInteractiveSignIn(row.action)) {
              void openAuthPopup(String(row.session_id || ""));
            }
          });
      }
      return;
    }
    if (msg.method === "password_auth_request" && payload && "session_id" in payload) {
      const request = payload as PasswordAuthRequestPayload;
      void chrome.storage.local
        .set({ yadaPendingAuth: request, yadaPendingHome: base })
        .then(() => {
          void chrome.action.setBadgeText({ text: "1" });
          if (isInteractiveSignIn(request.action)) {
            void openAuthPopup(String(request.session_id || ""));
          }
        });
    }
    if (msg.method === "wyda_swap_request" && payload && "session_id" in payload) {
      if ((payload as { permit_signed?: boolean }).permit_signed) return;
      void chrome.storage.local.set({ yadaPendingSwap: payload });
    }
  };
  ws.onclose = () => {
    if (authWs === ws) authWs = null;
  };
}

async function connectAuthHome(): Promise<void> {
  await loadForcedAuthHome();
  const v = await loadVault();
  if (!v?.inceptionDone || !v.username) return;
  const username = v.username.replace(/^@/, "");
  const forced =
    forcedAuthHome &&
    forcedAuthHome.username.toLowerCase() === username.toLowerCase()
      ? forcedAuthHome.base
      : "";
  let base = forced;
  if (!base) {
    const pageOrigin = await activePageOrigin();
    base = await resolveHomeApiBase({
      username: v.username,
      pageOrigin: pageOrigin || undefined,
      cachedHome:
        v.nodeUrl && pageOrigin && v.nodeUrl.replace(/\/+$/, "").toLowerCase() === pageOrigin
          ? undefined
          : v.nodeUrl,
      requestPermission: false,
    });
  }
  if (!base) return;
  await connectAuthSocket(base);
}

chrome.runtime.onInstalled.addListener(() => {
  console.info("Yada Password extension installed", EXT_VERSION);
  void chrome.storage.local.remove(["yadaPendingUnwrap", "yadaLastUnwrap"]);
  void ensureMigrated();
  void import("../shared/home.js").then((m) => m.refreshTopologyCache()).catch(() => {});
  chrome.alarms.create("yada-auth-home", { periodInMinutes: 1 });
  void connectAuthHome().catch(() => {});
  void pollPendingSwap().catch(() => {});
});

chrome.runtime.onStartup.addListener(() => {
  chrome.alarms.create("yada-auth-home", { periodInMinutes: 1 });
  void connectAuthHome().catch(() => {});
  void pollPendingSwap().catch(() => {});
});

const AUTO_SWAP_ARM_KEY = "yadaAutoSwapArm";
const SWAP_RETRY_ALARM = "yada-swap-retry";
const AUTO_SWAP_ARM_TTL_MS = 24 * 60 * 60 * 1000;

type AutoSwapArm = {
  wallet_address: string;
  source_amount?: string;
  session_id?: string;
  origin?: string;
  armed_at: number;
  expires_at: number;
};

type PendingSwapRow = {
  session_id?: string;
  source_amount?: string;
  wallet_address?: string;
  permit_signed?: boolean;
  created?: number;
};

/** Every HTTP base that may serve the onramp endpoints for this vault. */
async function onrampBases(): Promise<string[]> {
  const stored = await chrome.storage.local.get("yadaOnrampOrigin");
  const origin = String(stored.yadaOnrampOrigin || "").replace(/\/+$/, "");
  const page = await activeOnrampOrigin();
  const base = (await apiBase().catch(() => "")).replace(/\/+$/, "");
  const bases = new Set<string>();
  if (origin.startsWith("http")) bases.add(origin);
  if (page.startsWith("http")) bases.add(page);
  if (base.startsWith("http")) bases.add(base);
  return [...bases];
}

async function loadAutoSwapArm(): Promise<AutoSwapArm | null> {
  const got = await chrome.storage.local.get(AUTO_SWAP_ARM_KEY);
  const arm = got[AUTO_SWAP_ARM_KEY] as AutoSwapArm | undefined;
  if (!arm?.wallet_address) return null;
  if (Date.now() > (arm.expires_at || 0)) return null;
  return arm;
}

async function armAutoSwap(input: {
  wallet_address: string;
  source_amount?: string;
  session_id?: string;
  origin?: string;
}): Promise<void> {
  if (!input.wallet_address) return;
  const now = Date.now();
  const arm: AutoSwapArm = {
    wallet_address: input.wallet_address,
    source_amount: String(input.source_amount || ""),
    session_id: String(input.session_id || ""),
    origin: String(input.origin || ""),
    armed_at: now,
    expires_at: now + AUTO_SWAP_ARM_TTL_MS,
  };
  const patch: Record<string, unknown> = { [AUTO_SWAP_ARM_KEY]: arm };
  if (arm.origin) patch.yadaOnrampOrigin = arm.origin;
  await chrome.storage.local.remove("yadaPendingSwap");
  await chrome.storage.local.set(patch);
}

type PendingSwapPostResult =
  | { kind: "ok" }
  | { kind: "http"; status: number; reason: string }
  | { kind: "network" };

async function postPendingSwap(saved: Record<string, string>): Promise<void> {
  const bases = await onrampBases();
  const results = await Promise.all(
    bases.map(async (base): Promise<PendingSwapPostResult> => {
      try {
        const res = await fetch(base + "/crypto-onramp/pending-swap", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(saved),
        });
        if (res.ok) return { kind: "ok" };
        let reason = "";
        try {
          const body = (await res.json()) as { reason?: string; error?: string };
          reason = String(body.reason || body.error || "");
        } catch {
          /* response was not JSON */
        }
        return { kind: "http", status: res.status, reason };
      } catch {
        return { kind: "network" };
      }
    })
  );
  if (results.some((item) => item.kind === "ok")) return;
  const rejected = results.find(
    (item): item is { kind: "http"; status: number; reason: string } =>
      item.kind === "http" && item.status >= 400 && item.status < 500
  );
  if (rejected) {
    const hints: Record<string, string> = {
      spender_mismatch:
        "Yada Password is signing an outdated Base bridge. Reload or update the Yada Password extension, then try again.",
      owner_mismatch:
        "The active Yada Password wallet does not match the wallet used for this purchase.",
      row_missing: "This purchase is no longer pending. Start the purchase again from the onramp page.",
      not_pending: "This swap was already handled.",
      binding_invalid: "The payout signature was rejected. Reload Yada Password and try again.",
    };
    const error = new Error(
      hints[rejected.reason] ||
        "the permit was rejected (" +
          rejected.status +
          (rejected.reason ? ", " + rejected.reason : "") +
          ")"
    ) as Error & { permanent?: boolean; reason?: string };
    error.permanent = true;
    error.reason = rejected.reason;
    throw error;
  }
  const statuses = results.map((item) =>
    item.kind === "http" ? String(item.status) : "network"
  );
  throw new Error("could not reach the onramp node (" + statuses.join(", ") + ")");
}

/**
 * Sign a USDC permit and report it. When `sourceAmount` is omitted the permit
 * covers the full delivered USDC balance, so an automatic swap cannot be
 * invalidated by onramp fees reducing the delivered amount.
 */
async function performSwap(
  v: StoredVault,
  sessionId: string,
  sourceAmount?: string
): Promise<Record<string, string>> {
  if (!v.mnemonic) throw new Error("no vault");
  const baseUrl = (await apiBase()).replace(/\/+$/, "");
  const identity = await canonicalPayoutIdentity(v, baseUrl);
  const permit = await signUsdcPermit(v.mnemonic, sourceAmount);
  const yadacoinAddress = yadacoinPayoutAddress(identity);
  const binding = signPayoutBinding(v.mnemonic, yadacoinAddress, permit.r);
  const saved = {
    ...permit,
    session_id: sessionId || "",
    wallet_address: permit.owner,
    yadacoin_address: yadacoinAddress,
    payout_sig: binding.signature,
    source_amount: sourceAmount || "",
  };
  await postPendingSwap(saved);
  const done = await chrome.storage.local.get("yadaFulfilledSwaps");
  const ids = Array.isArray(done.yadaFulfilledSwaps) ? done.yadaFulfilledSwaps : [];
  if (sessionId && !ids.includes(sessionId)) ids.push(sessionId);
  await chrome.storage.local.set({ yadaFulfilledSwaps: ids.slice(-100) });
  notifyOnramp("YADA_SWAP_DONE", saved);
  return saved;
}

async function scheduleSwapRetry(): Promise<void> {
  try {
    await chrome.alarms.create(SWAP_RETRY_ALARM, { delayInMinutes: 1 });
  } catch {
    /* alarms unavailable */
  }
}

async function markSwapDebug(
  stage: string,
  detail: Record<string, unknown> = {}
): Promise<void> {
  try {
    await chrome.storage.local.set({
      yadaSwapDebug: { stage, at: Date.now(), ...detail },
    });
  } catch {
    /* diagnostics must never break the swap */
  }
}

async function ensurePollAlarm(): Promise<void> {
  try {
    const existing = await chrome.alarms.get("yada-auth-home");
    if (!existing) {
      await chrome.alarms.create("yada-auth-home", { periodInMinutes: 1 });
    }
  } catch {
    /* alarms unavailable */
  }
}

/**
 * Runs on every alarm and startup. With an armed intent this signs and reports
 * the swap in the background as soon as USDC lands — even if the purchase tab
 * was closed during Stripe checkout. Without an arm it falls back to the badge/
 * popup flow so a purchase is never stranded silently.
 */
let pollInFlight = false;

async function pollPendingSwap(): Promise<void> {
  if (pollInFlight) return;
  pollInFlight = true;
  try {
  await markSwapDebug("poll-start");
  const v = await loadVault();
  await markSwapDebug("vault", { mnemonic: !!v?.mnemonic, username: v?.username || "" });
  if (!v?.mnemonic) {
    await markSwapDebug("no-vault");
    console.info("[yada-swap] no vault mnemonic");
    return;
  }
  const wallet = baseReceiveAddress(v.mnemonic);
  const username = (v.username || "").replace(/^@/, "");
  const arm = await loadAutoSwapArm();
  const armOrigin = String(arm?.origin || "").replace(/\/+$/, "");
  // Query only the origin where this purchase was made. Otherwise a local dev
  // node (127.0.0.1:8111) can answer first with unrelated rows and mask the
  // real purchase.
  const bases = armOrigin.startsWith("http") ? [armOrigin] : await onrampBases();
  let data: { swaps?: PendingSwapRow[] } = {};
  for (const base of bases) {
    try {
      const res = await fetch(
        base +
          "/crypto-onramp/pending-swap?username=" +
          encodeURIComponent(username) +
          "&wallet=" +
          encodeURIComponent(wallet),
        { cache: "no-store" }
      );
      if (res.ok) {
        data = (await res.json()) as { swaps?: PendingSwapRow[] };
        break;
      }
    } catch {
      /* try the next base */
    }
  }
  if (!arm) await chrome.alarms.clear(SWAP_RETRY_ALARM).catch(() => undefined);
  if (arm?.session_id) {
    const signed = (data.swaps || []).some(
      (item) => item.session_id === arm.session_id && item.permit_signed
    );
    if (signed) {
      // Another instance already signed this purchase; stop retrying.
      await markSwapDebug("already-signed", { session: arm.session_id });
      await chrome.storage.local.remove(AUTO_SWAP_ARM_KEY).catch(() => undefined);
      await chrome.alarms.clear(SWAP_RETRY_ALARM).catch(() => undefined);
      return;
    }
  }
  const done = await chrome.storage.local.get("yadaFulfilledSwaps");
  const ids = Array.isArray(done.yadaFulfilledSwaps) ? done.yadaFulfilledSwaps : [];
  const unsigned = (data.swaps || []).filter(
    (item): item is PendingSwapRow & { session_id: string } =>
      !!item?.session_id && !item.permit_signed
  );
  if (!unsigned.length) {
    await markSwapDebug("no-unsigned", {
      rows: (data.swaps || []).length,
      arm_session: arm?.session_id || "",
    });
    console.info("[yada-swap] no unsigned rows", {
      rows: (data.swaps || []).length,
      arm: !!arm,
    });
    return;
  }
  const armActive =
    !!arm && arm.wallet_address.toLowerCase() === wallet.toLowerCase();
  const windowStart = arm ? Math.floor(arm.armed_at / 1000) - 120 : 0;
  // Select the row from this armed purchase explicitly. When the arm carries a
  // session id, use it even if a later re-arm moved the time window past the row
  // (revisiting the onramp page re-arms with a fresh armed_at). Older abandoned
  // rows must not block it, and must not trigger the popup.
  const armedRow = armActive
    ? arm?.session_id
      ? unsigned.find((item) => item.session_id === arm.session_id)
      : unsigned.find((item) => (item.created || 0) >= windowStart)
    : undefined;

  if (armedRow && arm) {
    let balance = 0n;
    try {
      balance = BigInt(await baseTokenBalance(v.mnemonic, BASE_USDC));
    } catch (err) {
      await markSwapDebug("balance-error", {
        message: err instanceof Error ? err.message : String(err),
      });
      console.warn("[yada-swap] base balance check failed", err);
      balance = 0n;
    }
    if (balance <= 0n) {
      await markSwapDebug("waiting-usdc", {
        session: armedRow.session_id,
        balance: balance.toString(),
      });
      console.info("[yada-swap] waiting for USDC", { session: armedRow.session_id });
      // Payment confirmed but USDC has not landed yet; retry shortly even if the
      // periodic alarm was lost (extension reload keeps the arm but not the alarm).
      await scheduleSwapRetry();
      return;
    }
    // Sign for the purchase amount only when the wallet holds more than it, so USDC
    // the user already had is not swept up. A fee-reduced delivery signs the full balance.
    const purchased = arm.source_amount ? Number(arm.source_amount) : NaN;
    const cap = Number.isFinite(purchased) && purchased > 0 ? BigInt(Math.round(purchased * 1e6)) : 0n;
    const signAmount = cap > 0n && balance > cap ? arm.source_amount : undefined;
    try {
      await performSwap(v, armedRow.session_id, signAmount);
      await markSwapDebug("posted", { session: armedRow.session_id, signAmount });
      console.info("[yada-swap] posted permit", { session: armedRow.session_id, signAmount });
      await chrome.storage.local.remove([AUTO_SWAP_ARM_KEY, "yadaPendingSwap"]);
      await chrome.alarms.clear(SWAP_RETRY_ALARM).catch(() => undefined);
      await chrome.action.setBadgeText({ text: "" });
      return;
    } catch (err) {
      const permanent = !!(err as Error & { permanent?: boolean }).permanent;
      await markSwapDebug("sign-error", {
        message: err instanceof Error ? err.message : String(err),
        permanent,
      });
      console.warn("[yada-swap] automatic sign failed", err);
      if (permanent) {
        await chrome.storage.local.remove(AUTO_SWAP_ARM_KEY).catch(() => undefined);
        await chrome.alarms.clear(SWAP_RETRY_ALARM).catch(() => undefined);
        /* fall through to the popup so a rejected permit is never silent */
      } else {
        // Network or RPC hiccup: keep the arm and retry instead of asking the
        // user to approve the same swap repeatedly.
        await scheduleSwapRetry();
        return;
      }
    }
  }

  if (armActive && !armedRow) {
    // Armed purchase whose row has not been created by the webhook yet.
    await markSwapDebug("no-armed-row", {
      arm_session: arm?.session_id || "",
      unsigned: unsigned.map((item) => item.session_id).slice(0, 5),
    });
    await scheduleSwapRetry();
    return;
  }

  // Unarmed (e.g. a new browser) or the automatic swap failed: surface only recent
  // rows so abandoned purchases do not reopen the popup every minute.
  const recentStart = Math.floor(Date.now() / 1000) - 24 * 60 * 60;
  const handled = new Set(ids);
  const recentPool = unsigned.filter((item) => !handled.has(item.session_id));
  const recent = (armedRow ? [armedRow] : recentPool).find(
    (item) => (item.created || 0) >= recentStart
  );
  if (!recent) return;
  const origin = arm?.origin || bases[0] || "";
  await chrome.storage.local.set({
    yadaPendingSwap: recent,
    ...(origin ? { yadaOnrampOrigin: origin } : {}),
  });
  await chrome.action.setBadgeText({ text: "1" });
  await openSwapPopup(String(recent.session_id || ""));
  } finally {
    pollInFlight = false;
  }
}

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === SWAP_RETRY_ALARM) {
    void pollPendingSwap().catch(() => {});
    return;
  }
  if (alarm.name !== "yada-auth-home") return;
  void connectAuthHome().catch(() => {});
  void pollPendingSwap().catch(() => {});
});
void ensurePollAlarm();
void pollPendingSwap().catch(() => {});

chrome.runtime.onConnect.addListener(() => {});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message || typeof message !== "object") return false;

  if (message.type === "YADA_POLL_SWAP") {
    void pollPendingSwap().catch(() => undefined);
    sendResponse({ ok: true });
    return false;
  }

  if (
    message.type === "YADA_STORE_PENDING_SWAP" ||
    message.type === "YADA_ARM_AUTO_SWAP"
  ) {
    const msg = message as {
      wallet_address?: string;
      source_amount?: string;
      session_id?: string;
      origin?: string;
    };
    void (async () => {
      try {
        await armAutoSwap({
          wallet_address: String(msg.wallet_address || ""),
          source_amount: String(msg.source_amount || ""),
          session_id: String(msg.session_id || ""),
          origin: String(msg.origin || ""),
        });
        sendResponse({ ok: true });
        await pollPendingSwap().catch(() => undefined);
      } catch (err) {
        sendResponse({
          ok: false,
          message: err instanceof Error ? err.message : String(err),
        });
      }
    })();
    return true;
  }

  if (message.type === "YADA_USE_AUTH_HOME") {
    void (async () => {
      const home = normalizeNodeBaseUrl(String(message.home || ""));
      if (!home) {
        sendResponse({ ok: false, message: "invalid home node" });
        return;
      }
      try {
        const wanted = String(message.username || "")
          .replace(/^@/, "")
          .trim();
        let v = await loadVault();
        if (
          wanted &&
          (!v?.username || v.username.replace(/^@/, "") !== wanted)
        ) {
          const entries = await store.listVaults();
          const match = entries.find(
            (entry: { data?: { username?: string } }) =>
              (entry.data?.username || "").replace(/^@/, "") === wanted
          );
          if (!match) {
            sendResponse({
              ok: false,
              message: `no vault for ${wanted}; add or select it in Yada Password`,
            });
            return;
          }
          await store.setActiveVaultId(match.id);
          v = await loadVault();
        }
        if (v?.username) {
          const username = v.username.replace(/^@/, "");
          forcedAuthHome = { username, base: home };
          forcedAuthHomeLoaded = true;
          rememberHome(username, home);
          await chrome.storage.local.set({ yadaAuthHome: { username, home } });
        }
        // Force a fresh join so pending requests are drained and a half-open
        // socket cannot hide the request.
        if (authWs) {
          try {
            authWs.onclose = null;
            authWs.close();
          } catch {
            /* ignore */
          }
          authWs = null;
          authWsKey = "";
        }
        await connectAuthSocket(home);
        sendResponse({ ok: true, home, username: v?.username || "" });
      } catch (e) {
        sendResponse({ ok: false, message: e instanceof Error ? e.message : String(e) });
      }
    })();
    return true;
  }

  if (message.type === "YADA_REGISTER_SITE") {
    void (async () => {
      const say = (text: string) => reportProgress(sender, message.requestId, text);
      try {
        say("Resolving password home…");
        const origin = String(message.origin || "").toLowerCase();
        if (!origin.startsWith("http")) {
          sendResponse({ ok: false, message: "invalid origin" });
          return;
        }
        const baseUrl = await apiBase(origin);
        if (!baseUrl) {
          sendResponse({
            ok: false,
            extVersion: EXT_VERSION,
            message: "could not resolve password home SP",
          });
          return;
        }
        let v = await loadVault();
        if (!v) {
          sendResponse({ ok: false, message: "no vault" });
          return;
        }
        say("Syncing the key event log…");
        v = await refreshInception(v, baseUrl);
        say("Registering this origin on the node…");
        const identity: VaultIdentity = unlockIdentity(
          v.mnemonic,
          v.secondFactor,
          v.username,
          {
            identityType: v.identityType,
            mainDepth: v.mainDepth,
            tipPrevPkh: v.tipPrevPkh,
          }
        );
        const result = await registerSite({ baseUrl }, identity, origin);
        v.mainDepth = result.identity.mainDepth;
        v.tipPrevPkh = result.identity.tipPrevPkh;
        v.nodeUrl = baseUrl;
        v.sites[result.site.branchPeer] = storeSite(result.site);
        say("Saving vault…");
        await saveVault(v);
        sendResponse({
          ok: true,
          extVersion: EXT_VERSION,
          homeNode: baseUrl,
          registered: true,
          counter: result.site.counter,
          password: result.site.currentPassword,
          passwordHash: hashPassword(result.site.currentPassword),
          nextPasswordHash: hashPassword(result.site.nextPassword),
          message: `registered · counter ${result.site.counter}`,
        });
      } catch (e) {
        sendResponse({
          ok: false,
          extVersion: EXT_VERSION,
          message: e instanceof Error ? e.message : String(e),
        });
      }
    })();
    return true;
  }

  if (message.type === "YADA_SWAP_USDC") {
    void (async () => {
      try {
        const v = await loadVault();
        if (!v?.mnemonic) {
          sendResponse({ ok: false, message: "no vault" });
          return;
        }
        const msg = message as { sessionId?: string; source_amount?: string };
        const sessionId = String(msg.sessionId || "");
        const saved = await performSwap(v, sessionId, msg.source_amount);
        await chrome.storage.local.remove(["yadaPendingSwap", AUTO_SWAP_ARM_KEY]);
        sendResponse({ ok: true, ...saved });
      } catch (e) {
        sendResponse({ ok: false, message: e instanceof Error ? e.message : String(e) });
      }
    })();
    return true;
  }

  if (message.type === "YADA_BASE_USDC") {
    void (async () => {
      try {
        const v = await loadVault();
        if (!v?.mnemonic) {
          sendResponse({ ok: false });
          return;
        }
        sendResponse({ ok: true, usdc: await baseTokenBalance(v.mnemonic, "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913") });
      } catch (e) {
        sendResponse({ ok: false, message: e instanceof Error ? e.message : String(e) });
      }
    })();
    return true;
  }

  if (message.type === "YADA_CLIENT_IDENTITY") {
    void (async () => {
      try {
        let v = await loadVault();
        if (!v?.mnemonic) {
          sendResponse({ ok: false, message: "no vault", extVersion: EXT_VERSION, canCreateVault: true });
          return;
        }
        const address = baseReceiveAddress(v.mnemonic);
        const payoutIdentity = unlockIdentity(v.mnemonic, v.secondFactor, v.username, {
          identityType: v.identityType,
          mainDepth: v.mainDepth,
          tipPrevPkh: v.tipPrevPkh,
        });
        sendResponse({
          ok: true,
          username: (v.username || "").replace(/^@/, ""),
          identity: vaultIdFromData(v),
          yadacoinAddress: yadacoinPayoutAddress(payoutIdentity),
          baseAddress: address,
          inceptionDone: !!v.inceptionDone,
          extVersion: EXT_VERSION,
          canCreateVault: true,
        });
        void connectAuthHome().catch(() => {});
      } catch (e) {
        sendResponse({
          ok: false,
          message: e instanceof Error ? e.message : String(e),
          extVersion: EXT_VERSION,
          canCreateVault: true,
        });
      }
    })();
    return true;
  }

  if (message.type === "YADA_CREATE_VAULT") {
    void (async () => {
      try {
        const username = String(message.username || "").trim().replace(/^@/, "");
        const secondFactor = String(message.secondFactor || "");
        if (!username) throw new Error("username required");
        if (!secondFactor) throw new Error("master password required");
        const existing = await loadVault();
        if (existing?.mnemonic) {
          const origin = String(message.origin || "");
          const returnUrl = String(message.returnUrl || "");
          const done = existing.inceptionDone
            ? { vault: existing, error: "" }
            : await broadcastInceptionFor(existing, origin, returnUrl);
          sendResponse({
            ok: true,
            existing: true,
            username: (existing.username || "").replace(/^@/, ""),
            baseAddress: baseReceiveAddress(existing.mnemonic),
            inceptionDone: !!done.vault.inceptionDone,
            inceptionError: done.error,
          });
          void connectAuthHome().catch(() => {});
          return;
        }
        const mnemonic = createVaultSeed(128);
        const identity: VaultIdentity = unlockIdentity(mnemonic, secondFactor, username);
        const vaultId = identity.k0.address;
        let stored: StoredVault = {
          mnemonic,
          secondFactor,
          username,
          identityType: "social",
          mainDepth: 0,
          tipPrevPkh: "",
          inceptionDone: false,
          sites: {},
        };
        await store.saveVault(vaultId, stored, { name: username });
        await store.setActiveVaultId(vaultId);
        const incepted = await broadcastInceptionFor(
          stored,
          String(message.origin || ""),
          String(message.returnUrl || "")
        );
        stored = incepted.vault;
        sendResponse({
          ok: true,
          existing: false,
          username,
          baseAddress: baseReceiveAddress(mnemonic),
          mnemonic,
          inceptionDone: !!stored.inceptionDone,
          inceptionError: incepted.error,
        });
        void connectAuthHome().catch(() => {});
      } catch (e) {
        sendResponse({
          ok: false,
          message: e instanceof Error ? e.message : String(e),
          extVersion: EXT_VERSION,
          canCreateVault: true,
        });
      }
    })();
    return true;
  }

  if (message.type === "YADA_INCEPT_VAULT") {
    void (async () => {
      try {
        const v = await loadVault();
        if (!v?.mnemonic) {
          sendResponse({ ok: false, message: "no vault" });
          return;
        }
        if (v.inceptionDone) {
          sendResponse({ ok: true, inceptionDone: true, username: (v.username || "").replace(/^@/, "") });
          void connectAuthHome().catch(() => {});
          return;
        }
        const done = await broadcastInceptionFor(
          v,
          String(message.origin || ""),
          String(message.returnUrl || "")
        );
        sendResponse({
          ok: true,
          inceptionDone: !!done.vault.inceptionDone,
          inceptionError: done.error,
          username: (done.vault.username || "").replace(/^@/, ""),
          baseAddress: baseReceiveAddress(done.vault.mnemonic),
        });
        void connectAuthHome().catch(() => {});
      } catch (e) {
        sendResponse({ ok: false, message: e instanceof Error ? e.message : String(e) });
      }
    })();
    return true;
  }

  if (message.type === "YADA_SIGNIN_ROTATE") {
    void (async () => {
      const say = (text: string) => reportProgress(sender, message.requestId, text);
      try {
        say("Resolving password home…");
        const origin = String(message.origin || "").toLowerCase();
        if (!origin.startsWith("http")) {
          sendResponse({ ok: false, message: "invalid origin" });
          return;
        }
        const baseUrl = await apiBase(origin);
        if (!baseUrl) {
          sendResponse({
            ok: false,
            extVersion: EXT_VERSION,
            message: "could not resolve password home SP",
          });
          return;
        }
        say("Unlocking vault…");
        let v = await loadVault();
        if (!v) {
          sendResponse({ ok: false, message: "no vault" });
          return;
        }
        say("Syncing the key event log…");
        v = await refreshInception(v, baseUrl);
        const identity: VaultIdentity = unlockIdentity(
          v.mnemonic,
          v.secondFactor,
          v.username,
          {
            identityType: v.identityType,
            mainDepth: v.mainDepth,
            tipPrevPkh: v.tipPrevPkh,
          }
        );
        let stored = v.sites[origin];
        let site: SiteRegistration;
        if (!stored) {
          say("Resyncing this origin from the node…");
          site = await resyncSiteFromNode({ baseUrl }, identity, origin);
        } else {
          say("Loading this origin…");
          site = siteFromStored(stored);
        }
        say("Rotating the password on the node…");
        const result = await rotateSitePassword({ baseUrl }, identity, site);
        v.sites[origin] = storeSite(result.site);
        v.nodeUrl = baseUrl;
        say("Saving vault…");
        await saveVault(v);
        sendResponse({
          ok: true,
          extVersion: EXT_VERSION,
          homeNode: baseUrl,
          authenticated: true,
          rotated: true,
          counter: result.site.counter,
          password: result.site.currentPassword,
          passwordHash: hashPassword(result.site.currentPassword),
          nextPasswordHash: hashPassword(result.site.nextPassword),
          message: `signed in & rotated to counter ${result.site.counter}`,
        });
      } catch (e) {
        sendResponse({
          ok: false,
          extVersion: EXT_VERSION,
          message: e instanceof Error ? e.message : String(e),
        });
      }
    })();
    return true;
  }

  if (message.type === "YADA_RESYNC_SITE") {
    void (async () => {
      const say = (text: string) => reportProgress(sender, message.requestId, text);
      try {
        say("Resolving password home…");
        const origin = String(message.origin || "").toLowerCase();
        if (!origin.startsWith("http")) {
          sendResponse({ ok: false, message: "invalid origin" });
          return;
        }
        const baseUrl = await apiBase(origin);
        if (!baseUrl) {
          sendResponse({
            ok: false,
            extVersion: EXT_VERSION,
            message: "could not resolve password home SP",
          });
          return;
        }
        say("Unlocking vault…");
        let v = await loadVault();
        if (!v) {
          sendResponse({ ok: false, message: "no vault" });
          return;
        }
        say("Syncing the key event log…");
        v = await refreshInception(v, baseUrl);
        const identity: VaultIdentity = unlockIdentity(
          v.mnemonic,
          v.secondFactor,
          v.username,
          {
            identityType: v.identityType,
            mainDepth: v.mainDepth,
            tipPrevPkh: v.tipPrevPkh,
          }
        );
        const sites: Record<string, SiteRegistration> = {};
        for (const [k, s] of Object.entries(v.sites || {})) {
          sites[k] = siteFromStored(s);
        }
        say("Resyncing vault from the node…");
        const full = await resyncVaultFromNode({ baseUrl }, identity, sites);
        let site = full.sites[origin];
        if (!site) {
          site = await resyncSiteFromNode({ baseUrl }, full.identity, origin);
          full.sites[origin] = site;
        }
        const nextSites: Record<string, StoredSite> = {};
        for (const [k, s] of Object.entries(full.sites)) {
          nextSites[k] = storeSite(s);
        }
        const nextVault: StoredVault = {
          ...v,
          nodeUrl: baseUrl,
          mainDepth: full.identity.mainDepth,
          tipPrevPkh: full.identity.tipPrevPkh,
          inceptionDone: full.kelDepth > 0,
          sites: nextSites,
        };
        say("Saving vault…");
        await saveVault(nextVault);
        sendResponse({
          ok: true,
          extVersion: EXT_VERSION,
          homeNode: baseUrl,
          resynced: true,
          counter: site.counter,
          message: `resynced · counter ${site.counter}`,
        });
      } catch (e) {
        sendResponse({
          ok: false,
          extVersion: EXT_VERSION,
          message: e instanceof Error ? e.message : String(e),
        });
      }
    })();
    return true;
  }

  if (message.type === "YADA_APPROVE_AUTH") {
    return (async () => {
      try {
        const p = message.request as PasswordAuthRequestPayload;
        const pendingNodeUrl = String(message.pendingNodeUrl || "");
        const pageOrigin = String(message.pageOrigin || "");
        const verificationCode = String(message.verificationCode || "");
        const rpToken = String(message.rpToken || "");
        const result = await approveAuthRequest(
          p,
          pendingNodeUrl,
          pageOrigin,
          verificationCode,
          rpToken
        );
        await approveTail;
        return result;
      } catch (e) {
        return {
          ok: false,
          message: e instanceof Error ? e.message : String(e),
        };
      } finally {
        approveInFlight = null;
      }
    })();
  }

  if (message.type === "YADA_UPLOAD_PROGRESS") {
    if (uploadSender) reportProgress(uploadSender, message.requestId, String(message.message || ""));
    sendResponse({ ok: true });
    return false;
  }

  if (message.type === "YADA_UPLOAD_TAKE") {
    const job = takeUploadJob();
    sendResponse(job ? { ok: true, ...job } : { ok: false, message: "no upload waiting" });
    return false;
  }

  if (message.type === "YADA_UPLOAD_DONE") {
    finishUploadJob(message);
    sendResponse({ ok: true });
    return false;
  }

  if (message.type === "YADA_STORE_FILE") {
    void (async () => {
      try {
        const result = await storeFromPage(message, sender);
        sendResponse(result);
      } catch (e) {
        sendResponse({ ok: false, message: e instanceof Error ? e.message : String(e) });
      }
    })();
    return true;
  }

  if (message.type === "YADA_SITE_STATUS") {
    void (async () => {
      const origin = String(message.origin || "").toLowerCase();
      const v = await loadVault();
      const stored = v?.sites?.[origin];
      sendResponse({
        ok: true,
        extVersion: EXT_VERSION,
        registered: !!stored,
        counter: stored?.counter ?? null,
      });
    })();
    return true;
  }

  return false;
});

void connectAuthHome().catch(() => {});
