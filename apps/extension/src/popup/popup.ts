import {
  baseReceiveAddress,
  broadcastTxns,
  buildInceptionTxn,
  bytesToHex,
  confirmInceptionVisible,
  createVaultSeed,
  fetchPendingAuthSessions,
  getPasswordHome,
  hexToBytes,
  identityAfterInception,
  isAlreadyInceptedError,
  LEGACY_KEYS,
  materialFromPrivCc,
  normalizeNodeBaseUrl,
  normalizeSiteId,
  postAuthSessionResult,
  registerSite,
  rotateSitePassword,
  resyncVaultFromNode,
  siteAtCounter,
  siteKeysForOrigin,
  syncInceptionFromNode,
  unlockIdentity,
  vaultIdFromData,
  VaultStore,
  type PasswordAuthRequestPayload,
  type SiteRegistration,
  type StoredSite,
  type StoredVault,
  type VaultIdentity,
} from "@yadacoin/password-core";
import { mountWalletPanel } from "@yadacoin/password-shared-ui";
import { bootTheme } from "../shared/theme-boot.js";
import { resolveHomeApiBase } from "../shared/home.js";
import { loadSettings } from "../shared/settings.js";
import {
  enableSiteAndNode,
  injectBridgeIntoTab,
  requestOriginAccess,
} from "../shared/permissions.js";
import { createExtensionVaultBackend } from "../shared/vault-backend.js";


const store = new VaultStore(createExtensionVaultBackend());

function $(id: string): HTMLElement {
  const el = document.getElementById(id);
  if (!el) throw new Error(`#${id} missing`);
  return el;
}

function showAlert(message: string, kind: "error" | "success" | "" = "") {
  const el = $("alert");
  if (!message) {
    el.hidden = true;
    el.textContent = "";
    el.className = "pm-alert";
    return;
  }
  el.hidden = false;
  el.textContent = message;
  el.className = `pm-alert${kind ? ` pm-alert--${kind}` : ""}`;
}

async function getActiveOrigin(): Promise<string> {
  try {
    if (typeof chrome === "undefined" || !chrome.tabs?.query) return "";
    const tabs = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
    const url = tabs.find((t) => t.url && /^https?:/i.test(t.url))?.url || "";
    if (!url) return "";
    const u = new URL(url);
    if (u.protocol !== "http:" && u.protocol !== "https:") return "";
    return u.origin.toLowerCase();
  } catch {
    return "";
  }
}

interface ActiveAuthSession {
  session_id: string;
  origin: string;
  at?: number;
  /** Present only when the extension is running in the requesting browser. */
  rp_token?: string;
}

const ACTIVE_AUTH_STORAGE_KEY = "yadaActiveAuthSession";
let activeAuthRpToken = "";
const ACTIVE_AUTH_MAX_AGE_MS = 6 * 60 * 1000;

/** Read the auth session a tab started from its sessionStorage. */
async function readAuthSessionFromTab(
  tabId: number,
  tabUrl: string
): Promise<ActiveAuthSession | null> {
  try {
    const tabOrigin = new URL(tabUrl).origin.toLowerCase();
    const results = await chrome.scripting.executeScript({
      target: { tabId },
      func: (key: string) => {
        try {
          return sessionStorage.getItem(key) || "";
        } catch {
          return "";
        }
      },
      args: [ACTIVE_AUTH_STORAGE_KEY],
    });
    const raw = typeof results?.[0]?.result === "string" ? results[0].result : "";
    if (!raw) return null;
    const parsed = JSON.parse(raw) as ActiveAuthSession;
    if (!parsed?.session_id || !parsed?.origin) return null;
    if ((parsed.origin || "").toLowerCase() !== tabOrigin) return null;
    if (parsed.at && Date.now() - parsed.at > ACTIVE_AUTH_MAX_AGE_MS) return null;
    return parsed;
  } catch {
    return null;
  }
}

/** Session the requesting tab started. Falls back to other tabs in the window. */
async function getActiveAuthSession(): Promise<ActiveAuthSession | null> {
  try {
    if (
      typeof chrome === "undefined" ||
      !chrome.tabs?.query ||
      !chrome.scripting?.executeScript
    ) {
      return null;
    }
    const tabs = await chrome.tabs.query({
      active: true,
      lastFocusedWindow: true,
    });
    const activeTab = tabs.find(
      (t) => t.id != null && t.url && /^https?:\/\//i.test(t.url)
    );
    if (activeTab?.id && activeTab.url) {
      const active = await readAuthSessionFromTab(activeTab.id, activeTab.url);
      if (active) return active;
    }
    // The extension popup can be opened from a different tab. Look for the
    // sign-in tab that actually started the request in this window.
    const windowTabs = await chrome.tabs.query({ lastFocusedWindow: true });
    for (const tab of windowTabs) {
      if (!tab.id || !tab.url || !/^https?:\/\//i.test(tab.url)) continue;
      if (activeTab?.id != null && tab.id === activeTab.id) continue;
      const found = await readAuthSessionFromTab(tab.id, tab.url);
      if (found) return found;
    }
    return null;
  } catch {
    return null;
  }
}

/**
 * The WebSocket push can beat the page's POST response, so the requesting tab
 * may not have written yadaActiveAuthSession yet when the popup opens. Retry
 * briefly before falling back to the 6-digit code.
 */
async function getActiveAuthSessionWithRetry(): Promise<ActiveAuthSession | null> {
  for (let attempt = 0; attempt < 5; attempt++) {
    const found = await getActiveAuthSession();
    if (found) return found;
    if (attempt < 4) {
      await new Promise((resolve) => setTimeout(resolve, 250));
    }
  }
  return null;
}

async function fillSiteFromOrigin(origin: string, vault: StoredVault | null) {
  if (!origin) return;
  const key = normalizeSiteId(origin);
  const input = $("siteId") as HTMLInputElement;
  input.value = key;
  if (vault?.sites?.[key]) {
    $("sitePassword").textContent = vault.sites[key]!.currentPassword;
  } else {
    $("sitePassword").textContent = "—";
  }
}

async function ensureNodeAccess(nodeUrl: string): Promise<void> {
  const ok = await requestOriginAccess(nodeUrl);
  if (!ok) throw new Error("Permission denied for password home node");
}

async function ensureSiteAccess(siteId: string, nodeUrl: string): Promise<void> {
  const ok = await enableSiteAndNode(siteId, nodeUrl);
  if (!ok) throw new Error("Permission denied for this site or home node");
  const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
  const tabId = tabs[0]?.id;
  if (tabId != null) await injectBridgeIntoTab(tabId);
}

/** Deterministic password-home API base (no user Node URL). */
async function getApiBase(username?: string): Promise<string> {
  const origin = await getActiveOrigin();
  const v = await loadVault();
  const base = await resolveHomeApiBase({
    username: (username || v?.username || "").trim(),
    pageOrigin: origin || undefined,
    cachedHome: v?.nodeUrl,
  });
  await ensureNodeAccess(base);
  return base;
}

async function loadVault(): Promise<StoredVault | null> {
  const entry = await store.getActiveVault();
  return entry?.data ?? null;
}

async function saveActiveVault(v: StoredVault): Promise<void> {
  const id = vaultIdFromData(v);
  await store.updateVaultData(id, v);
  await store.setActiveVaultId(id);
}

function identityFromStored(v: StoredVault): VaultIdentity {
  return unlockIdentity(v.mnemonic, v.secondFactor, v.username, {
    identityType: v.identityType,
    mainDepth: v.mainDepth,
    tipPrevPkh: v.tipPrevPkh,
  });
}

async function ensureIncepted(
  v: StoredVault,
  nodeUrl: string,
  opts?: { silent?: boolean }
): Promise<StoredVault> {
  const base = normalizeNodeBaseUrl(nodeUrl);
  if (!base) return v;
  try {
    await ensureNodeAccess(base);
    const id = identityFromStored(v);
    const { identity, inceptionDone } = await syncInceptionFromNode(
      { baseUrl: base },
      id
    );
    // Not on node yet — keep local vault so caller can broadcast inception.
    if (!inceptionDone) return v;
    const next: StoredVault = {
      ...v,
      nodeUrl: base,
      inceptionDone: true,
      mainDepth: identity.mainDepth,
      tipPrevPkh: identity.tipPrevPkh,
    };
    if (
      next.inceptionDone !== v.inceptionDone ||
      next.mainDepth !== v.mainDepth ||
      next.tipPrevPkh !== v.tipPrevPkh ||
      next.nodeUrl !== v.nodeUrl
    ) {
      await saveActiveVault(next);
    }
    return next;
  } catch (e) {
    if (opts?.silent) return v;
    throw e;
  }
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

let walletPanel: ReturnType<typeof mountWalletPanel> | null = null;

function ensureWalletPanel(): ReturnType<typeof mountWalletPanel> {
  if (!walletPanel) {
    walletPanel = mountWalletPanel({
      container: $("walletMount"),
      getVault: loadVault,
      resolveNodeUrl: async (v) => getApiBase(v?.username),
    });
  }
  return walletPanel;
}

function setTab(name: string) {
  for (const btn of document.querySelectorAll<HTMLButtonElement>(".pm-tab")) {
    btn.setAttribute("aria-selected", btn.dataset.tab === name ? "true" : "false");
  }
  $("panel-request").hidden = name !== "request";
  $("panel-setup").hidden = name !== "setup";
  $("panel-site").hidden = name !== "site";
  $("panel-status").hidden = name !== "status";
  $("panel-wallet").hidden = name !== "wallet";
  if (name === "wallet") void ensureWalletPanel().refresh();
}

function fillFormFromVault(v: StoredVault | null) {
  if (!v) {
    ($("username") as HTMLInputElement).value = "";
    ($("secondFactor") as HTMLInputElement).value = "";
    ($("mnemonic") as HTMLTextAreaElement).value = "";
    return;
  }
  ($("username") as HTMLInputElement).value = v.username || "";
  ($("secondFactor") as HTMLInputElement).value = v.secondFactor || "";
  ($("mnemonic") as HTMLTextAreaElement).value = v.mnemonic || "";
}

async function refreshVaultSelect(selectedId?: string | null) {
  const sel = $("vaultSelect") as HTMLSelectElement;
  const vaults = await store.listVaults();
  const activeId =
    selectedId !== undefined ? selectedId : await store.getActiveVaultId();
  sel.innerHTML = "";
  if (!vaults.length) {
    const opt = document.createElement("option");
    opt.value = "";
    opt.textContent = "— no vault —";
    sel.appendChild(opt);
    return;
  }
  for (const e of vaults) {
    const opt = document.createElement("option");
    opt.value = e.id;
    const label = e.name || e.data.username || e.id.slice(0, 12);
    opt.textContent = `${label} · ${e.id.slice(0, 10)}…`;
    if (e.id === activeId) opt.selected = true;
    sel.appendChild(opt);
  }
}

async function switchToVault(id: string) {
  if (!id) return;
  const entry = await store.getVault(id);
  if (!entry) throw new Error("vault not found");
  await store.setActiveVaultId(id);
  fillFormFromVault(entry.data);
  await refreshVaultSelect(id);
  await fillSiteFromOrigin(await getActiveOrigin(), entry.data);
  setTab(entry.data.inceptionDone ? "request" : "setup");
  await refreshStatus();
}

interface PendingSwap {
  session_id?: string;
  source_amount?: string;
  wallet_address?: string;
  permit_signed?: boolean;
}

let pendingRemote: PasswordAuthRequestPayload | null = null;
let pendingNodeUrl = "";
let pendingSwap: PendingSwap | null = null;

async function markSwapHandled(sessionId: string | undefined): Promise<void> {
  if (!sessionId) return;
  const stored = await chrome.storage.local.get("yadaFulfilledSwaps");
  const ids = Array.isArray(stored.yadaFulfilledSwaps) ? stored.yadaFulfilledSwaps : [];
  if (!ids.includes(sessionId)) ids.push(sessionId);
  await chrome.storage.local.set({ yadaFulfilledSwaps: ids.slice(-100) });
}

const CODE_ACTIONS = new Set(["operator", "signin", "register"]);

function authNeedsCode(p: PasswordAuthRequestPayload | null): boolean {
  if (!p || !CODE_ACTIONS.has(String(p.action || "").toLowerCase())) return false;
  // Same-browser approvals present the tab's rp_token instead of the code.
  return !activeAuthRpToken;
}

function authCodeValue(): string {
  const el = $("authCode") as HTMLInputElement | null;
  return (el?.value || "").replace(/\D/g, "").slice(0, 6);
}

function updateApproveEnabled(p: PasswordAuthRequestPayload | null): void {
  const approve = $("approveRequestBtn") as HTMLButtonElement;
  if (!p) {
    approve.disabled = true;
    return;
  }
  approve.disabled = authNeedsCode(p) ? authCodeValue().length !== 6 : false;
}

function renderPendingRequest(
  p: PasswordAuthRequestPayload | null,
  nodeUrl = ""
) {
  pendingRemote = p;
  pendingNodeUrl = p ? nodeUrl.replace(/\/+$/, "") : "";
  const summary = $("requestSummary");
  const approve = $("approveRequestBtn") as HTMLButtonElement;
  const deny = $("denyRequestBtn") as HTMLButtonElement;
  const codeField = $("authCodeField") as HTMLElement | null;
  const codeInput = $("authCode") as HTMLInputElement | null;
  const sameBrowser = $("authSameBrowser") as HTMLElement | null;
  if (codeField) codeField.hidden = !authNeedsCode(p);
  if (sameBrowser) {
    sameBrowser.hidden = !(
      p && CODE_ACTIONS.has(String(p.action || "").toLowerCase()) && !authNeedsCode(p)
    );
  }
  if (codeInput) codeInput.value = "";
  if (!p) {
    if (!pendingSwap) {
      summary.textContent = "No pending request";
      approve.disabled = true;
      deny.disabled = true;
    }
    return;
  }
  pendingSwap = null;
  summary.textContent = [
    `action: ${p.action}`,
    `site: ${p.site}`,
    `user: ${p.username || "—"}`,
    `session: ${p.session_id}`,
    p.home_node ? `home: ${p.home_node}` : "",
  ]
    .filter(Boolean)
    .join("\n");
  // Approve stays disabled until the 6-digit code from the browser is entered.
  updateApproveEnabled(p);
  deny.disabled = false;
}

function sameNode(a: string, b: string): boolean {
  return a.replace(/\/+$/, "").toLowerCase() === b.replace(/\/+$/, "").toLowerCase();
}

let requestLoadingTimer: number | undefined;

function setRequestLoading(on: boolean, text?: string): void {
  const box = $("requestLoading") as HTMLElement | null;
  const label = $("requestLoadingText");
  if (!box) return;
  if (text && label) label.textContent = text;
  window.clearTimeout(requestLoadingTimer);
  if (on) {
    // Show only when the fetch is slow enough to notice, to avoid flicker.
    requestLoadingTimer = window.setTimeout(() => {
      box.hidden = false;
    }, 150);
  } else {
    box.hidden = true;
  }
}

async function showAutoSwapWaiting(): Promise<void> {
  if (pendingSwap || pendingRemote) return;
  const got = await chrome.storage.local.get(["yadaAutoSwapArm", "yadaSwapDebug"]);
  const arm = got.yadaAutoSwapArm as { expires_at?: number } | undefined;
  if (!arm || Date.now() > Number(arm.expires_at || 0)) return;
  const box = $("requestLoading") as HTMLElement | null;
  const label = $("requestLoadingText");
  if (!box) return;
  if (label) {
    const dbg = got.yadaSwapDebug as
      | { stage?: string; message?: string; balance?: string; rows?: number }
      | undefined;
    let detail = "";
    if (dbg?.stage) {
      detail = " [" + dbg.stage;
      if (dbg.message) detail += ": " + dbg.message;
      else if (dbg.stage === "waiting-usdc") {
        detail += ": " + (Number(dbg.balance || 0) / 1e6).toFixed(2) + " USDC";
      } else if (typeof dbg.rows === "number") {
        detail += ": " + dbg.rows + " rows";
      }
      detail += "]";
    }
    label.textContent =
      "Automatic swap pending. Waiting for USDC and signing in the background…" + detail;
  }
  box.hidden = false;
}

async function drainPendingRequests(): Promise<void> {
  setRequestLoading(true, "Checking for requests…");
  try {
    await drainPendingRequestsInner();
  } finally {
    setRequestLoading(false);
  }
  await showAutoSwapWaiting();
}

async function drainPendingRequestsInner(): Promise<void> {
  const v = await loadVault();
  if (!v?.mnemonic) {
    renderPendingRequest(null);
    showAlert("Unlock the vault first.", "error");
    return;
  }
  const id = identityFromStored(v);
  const q = {
    username: id.username,
    username_signature: id.usernameSignature,
    public_key: id.k0.publicKeyHex,
    inception_pkh: id.k0.address,
  };
  let swapError = "";
  const swapPromise = loadPendingSwap().catch((e) => {
    swapError = e instanceof Error ? e.message : String(e);
    return null;
  });
  const pageOrigin = await getActiveOrigin();
  const active = await getActiveAuthSessionWithRetry();
  const stored = await chrome.storage.local.get(["yadaPendingAuth", "yadaPendingHome"]);
  const storedPending = stored.yadaPendingAuth as PasswordAuthRequestPayload | undefined;
  const storedFresh =
    !!storedPending?.session_id &&
    (!storedPending.expires_at ||
      Number(storedPending.expires_at) * 1000 > Date.now());
  if (storedPending?.session_id && !storedFresh) {
    await chrome.storage.local.remove(["yadaPendingAuth", "yadaPendingHome"]);
  }
  const storedSite = String(storedPending?.site || "");
  const storedSiteMatchesPage =
    !pageOrigin || !storedSite.startsWith("http") || sameNode(storedSite, pageOrigin);
  const storedMatchesActive =
    !!active && active.session_id === storedPending?.session_id;
  if (storedFresh && (storedSiteMatchesPage || storedMatchesActive || !active)) {
    // Same-browser approvals use the tab's rp_token. If the requesting tab is
    // not readable (wrong window, disabled storage), still show the request
    // and fall back to the 6-digit code shown in the requesting browser.
    activeAuthRpToken = storedMatchesActive ? active?.rp_token || "" : "";
    renderPendingRequest(storedPending!, stored.yadaPendingHome || "");
    showAlert(`Pending ${storedPending!.action} for ${storedPending!.site}`, "success");
    setTab("request");
    return;
  }
  const bases: string[] = [];
  try {
    const home = await getApiBase(v.username);
    if (home) bases.push(home);
  } catch {
    /* fall through to the page node */
  }
  try {
    const announced = await chrome.storage.local.get("yadaAuthHome");
    const ann = announced.yadaAuthHome as
      | { username?: string; home?: string }
      | undefined;
    const annName = (ann?.username || "").replace(/^@/, "");
    const mine = (v.username || "").replace(/^@/, "");
    if (ann?.home && (!annName || annName === mine)) {
      const home = normalizeNodeBaseUrl(ann.home);
      if (home && !bases.some((b) => sameNode(b, home))) bases.push(home);
    }
  } catch {}
  const page = await getActiveOrigin();
  if (page && !bases.some((b) => sameNode(b, page))) {
    bases.push(page.replace(/\/+$/, ""));
  }
  let first: PasswordAuthRequestPayload | null = null;
  let from = "";
  let lastErr = "";
  let checked = 0;
  let checkedBase = "";
  for (const base of bases) {
    try {
      await ensureNodeAccess(base);
      const rows = await fetchPendingAuthSessions(
        base,
        q,
        {
          username: id.username,
          privateKey: id.k0.privateKey,
        }
      );
      checked++;
      if (!checkedBase) checkedBase = base.replace(/\/+$/, "");
      // Prefer the request the active tab started. If that tab cannot be
      // read, still surface a pending request for this identity; approval
      // then requires the 6-digit code shown in the requesting browser.
      const sameBrowser = active
        ? (rows || []).find((r) => r.session_id === active.session_id)
        : undefined;
      const pageMatch = (rows || []).find(
        (r) => pageOrigin && r.site && sameNode(r.site, pageOrigin)
      );
      const match =
        sameBrowser ||
        pageMatch ||
        (!active ? (rows || [])[0] : undefined);
      if (match) {
        first = match;
        activeAuthRpToken = sameBrowser ? active?.rp_token || "" : "";
        from = base.replace(/\/+$/, "");
        break;
      }
    } catch (e) {
      lastErr = e instanceof Error ? e.message : String(e);
    }
  }
  if (first) {
    renderPendingRequest(first, from);
    showAlert(`Pending ${first.action} for ${first.site}`, "success");
    setTab("request");
  } else {
    const swap = await swapPromise;
    if (swap) {
      pendingSwap = swap;
      pendingRemote = null;
      const dbgGot = await chrome.storage.local.get("yadaSwapDebug");
      const dbg = dbgGot.yadaSwapDebug as
        | {
            stage?: string;
            message?: string;
            balance?: string;
            rows?: number;
            mnemonic?: boolean;
            username?: string;
            at?: number;
          }
        | undefined;
      let auto = "auto: (background has not reported)";
      if (dbg?.stage) {
        auto = "auto: " + dbg.stage;
        if (dbg.message) auto += ": " + dbg.message;
        if (dbg.stage === "vault") {
          auto += `: mnemonic=${dbg.mnemonic ? "yes" : "no"} user=${dbg.username || "—"}`;
        } else if (dbg.stage === "waiting-usdc") {
          auto += ": " + (Number(dbg.balance || 0) / 1e6).toFixed(2) + " USDC";
        } else if (typeof dbg.rows === "number") {
          auto += ": " + dbg.rows + " rows";
        }
        if (dbg.at) auto += " @" + new Date(dbg.at).toLocaleTimeString();
      }
      $("requestSummary").textContent = [
        "action: swap USDC to WYDA",
        `amount: ${swap.source_amount || "all"}`,
        `wallet: ${swap.wallet_address || "—"}`,
        `session: ${swap.session_id || "—"}`,
        auto,
      ].join("\n");
      ($("approveRequestBtn") as HTMLButtonElement).disabled = false;
      ($("denyRequestBtn") as HTMLButtonElement).disabled = false;
      showAlert("Pending USDC to WYDA swap", "success");
      setTab("request");
      return;
    }
    renderPendingRequest(null, "");
    if (swapError) {
      showAlert(swapError, "error");
    } else {
      const hint = checked
        ? await noRequestHint(v, id, checkedBase, "")
        : await noRequestHint(v, id, bases[0] || "", lastErr || "No node to check for auth requests.");
      showAlert(hint.text, hint.kind);
    }
  }
  const busy = await chrome.storage.local.get("yadaApproveBusy");
  if (busy.yadaApproveBusy) {
    setApproveBusy(true);
    showAlert("Approving…", "success");
  }
}

async function noRequestHint(
  v: StoredVault,
  id: VaultIdentity,
  home: string,
  failure: string
): Promise<{ text: string; kind: "error" | "success" }> {
  if (!v.inceptionDone) {
    return {
      text: "This vault is not incepted yet. Open Setup, broadcast inception, then sign in again.",
      kind: "error",
    };
  }
  const route = home
    ? await Promise.race([
        getPasswordHome(home, id.username).catch(() => null),
        new Promise<null>((resolve) => window.setTimeout(() => resolve(null), 4000)),
      ])
    : null;
  const onChain = (route?.inception_pkh || "").trim();
  if (onChain && onChain !== id.k0.address) {
    return {
      text: `This vault (${id.k0.address.slice(0, 10)}…) is not the identity registered for @${id.username} (${onChain.slice(0, 10)}…). Use the vault that owns this username.`,
      kind: "error",
    };
  }
  if (failure) return { text: failure, kind: "error" };
  return {
    text: home
      ? `No pending auth requests on ${home}. Start sign-in again on the site.`
      : "No pending auth requests.",
    kind: "success",
  };
}

function setApproveBusy(busy: boolean): void {
  const approve = $("approveRequestBtn") as HTMLButtonElement;
  const deny = $("denyRequestBtn") as HTMLButtonElement;
  approve.disabled = busy || (!pendingRemote && !pendingSwap);
  deny.disabled = busy || (!pendingRemote && !pendingSwap);
  approve.textContent = busy ? "Approving…" : "Approve";
}

async function approvePendingRequest(): Promise<void> {
  if (pendingSwap) {
    setApproveBusy(true);
    await chrome.storage.local.remove("yadaAutoSwapArm").catch(() => undefined);
    const sessionId = pendingSwap.session_id;
    const res = (await chrome.runtime.sendMessage({ type: "YADA_SWAP_USDC", sessionId, source_amount: pendingSwap.source_amount })) as { ok?: boolean; message?: string; swap?: string } | undefined;
    setApproveBusy(false);
    if (!res?.ok) throw new Error(res?.message || "permit failed");
    await markSwapHandled(sessionId);
    await chrome.storage.local.remove("yadaPendingSwap");
    pendingSwap = null;
    renderPendingRequest(null);
    showAlert("Permit signed. The swap is handled for you.", "success");
    return;
  }
  if (!pendingRemote) return;
  const active = await getActiveAuthSession();
  const sameBrowser =
    !!active && active.session_id === pendingRemote.session_id;
  const rpToken = sameBrowser ? active?.rp_token || activeAuthRpToken || "" : "";
  if (!rpToken) activeAuthRpToken = "";
  const verificationCode = authCodeValue();
  const needsCode =
    CODE_ACTIONS.has(String(pendingRemote.action || "").toLowerCase()) &&
    !rpToken;
  if (needsCode && verificationCode.length !== 6) {
    const codeField = $("authCodeField") as HTMLElement | null;
    if (codeField) codeField.hidden = false;
    const codeInput = $("authCode") as HTMLInputElement | null;
    if (codeInput) codeInput.focus();
    updateApproveEnabled(pendingRemote);
    showAlert("Enter the 6-digit code shown in the requesting browser.", "error");
    return;
  }
  const p = pendingRemote;
  const nodeUrl = pendingNodeUrl;
  const pageOrigin = await getActiveOrigin();
  setApproveBusy(true);
  showAlert("Approving…", "success");
  const res = (await chrome.runtime.sendMessage({
    type: "YADA_APPROVE_AUTH",
    request: p,
    pendingNodeUrl: nodeUrl,
    pageOrigin,
    verificationCode,
    rpToken,
  })) as { ok?: boolean; message?: string } | undefined;
  if (chrome.runtime.lastError) {
    throw new Error(chrome.runtime.lastError.message || "approve failed");
  }
  if (!res?.ok) throw new Error(res?.message || "approve failed: no response from extension");
  renderPendingRequest(null);
  await chrome.storage.local.remove("yadaApproveBusy");
  setApproveBusy(false);
  showAlert(String(res.message || "Request approved"), "success");
  const v = await loadVault();
  if (v && p.site) void fillSiteFromOrigin(p.site, v);
}

async function denyPendingRequest(): Promise<void> {
  if (pendingSwap) {
    const sessionId = pendingSwap.session_id;
    if (sessionId) {
      const origins = await swapOrigins();
      await Promise.all(
        origins.map(async (origin) => {
          try {
            await fetch(origin.replace(/\/+$/, "") + "/crypto-onramp/pending-swap", {
              method: "POST",
              headers: { "content-type": "application/json" },
              body: JSON.stringify({ session_id: sessionId, status: "denied" }),
            });
          } catch {
            /* keep trying the other nodes */
          }
        })
      );
      await markSwapHandled(sessionId);
    }
    pendingSwap = null;
    await chrome.storage.local.remove("yadaPendingSwap");
    renderPendingRequest(null);
    showAlert("Swap denied", "success");
    return;
  }
  if (!pendingRemote) return;
  const active = await getActiveAuthSession();
  if (!active || active.session_id !== pendingRemote.session_id) {
    pendingRemote = null;
    renderPendingRequest(null);
    showAlert(
      "This request was not started in the active tab. Open the page that started sign-in and deny there.",
      "error"
    );
    return;
  }
  const p = pendingRemote;
  const v = await loadVault();
  const nodeUrl =
    pendingNodeUrl ||
    (p.home_node || "").replace(/\/+$/, "") ||
    (await getApiBase(v?.username));
  await postAuthSessionResult(nodeUrl, p.session_id, {
    result_token: p.result_token,
    ok: false,
    deny: true,
    action: p.action,
    nonce: p.nonce,
    message: "denied by user",
  });
  await chrome.storage.local.remove(["yadaPendingAuth", "yadaPendingHome"]);
  renderPendingRequest(null);
  showAlert("Request denied", "success");
}

async function onrampOrigins(): Promise<string[]> {
  const tabs = await chrome.tabs.query({});
  const out = new Set<string>();
  for (const tab of tabs) {
    if (!tab.url || !tab.url.includes("/crypto-onramp")) continue;
    try {
      out.add(new URL(tab.url).origin);
    } catch {
      /* ignore */
    }
  }
  return [...out];
}

async function swapOrigins(): Promise<string[]> {
  const out = new Set<string>();
  const add = (value: string | undefined) => {
    const origin = String(value || "").replace(/\/+$/, "");
    if (origin.startsWith("http")) out.add(origin);
  };
  const remembered = await chrome.storage.local.get("yadaOnrampOrigin");
  add(remembered.yadaOnrampOrigin);
  const v = await loadVault();
  add(v?.nodeUrl);
  for (const origin of await onrampOrigins()) add(origin);
  return [...out];
}

async function loadPendingSwap(): Promise<PendingSwap | null> {
  const stored = await chrome.storage.local.get(["yadaPendingSwap", "yadaFulfilledSwaps"]);
  const fulfilled = new Set<string>(Array.isArray(stored.yadaFulfilledSwaps) ? stored.yadaFulfilledSwaps : []);
  const bases = await swapOrigins();
  const v = await loadVault();
  if (!v?.mnemonic) return null;
  const username = (v.username || "").replace(/^@/, "");
  const wallet = baseReceiveAddress(v.mnemonic);
  const candidates = bases.length ? bases : [];
  const rows: PendingSwap[] = [];
  for (const base of candidates) {
    const url =
      base.replace(/\/+$/, "") +
      "/crypto-onramp/pending-swap?username=" +
      encodeURIComponent(username) +
      "&wallet=" +
      encodeURIComponent(wallet);
    try {
      const res = await fetch(url);
      if (!res.ok) continue;
      const data = await res.json();
      for (const item of data.swaps || []) {
        if (item?.session_id) rows.push(item);
      }
      if (data.swaps?.length) {
        const origin = base.replace(/\/+$/, "");
        // Never let a local dev node become the remembered onramp origin.
        if (!/^https?:\/\/(localhost|127\.0\.0\.1)([:/]|$)/i.test(origin)) {
          await chrome.storage.local.set({ yadaOnrampOrigin: origin });
        }
      }
    } catch {
      continue;
    }
  }
  const isHandled = (row: PendingSwap | undefined): boolean =>
    Boolean(
      row &&
        (row.permit_signed || (row.session_id && fulfilled.has(String(row.session_id))))
    );
  if (!rows.length) {
    const local = stored.yadaPendingSwap as PendingSwap | undefined;
    if (local?.session_id && isHandled(local)) {
      await chrome.storage.local.remove("yadaPendingSwap");
      return null;
    }
    if (local?.session_id) return local;
    return null;
  }
  const row = rows.find((item) => item.session_id && !isHandled(item)) || null;
  if (!row) {
    await chrome.storage.local.remove("yadaPendingSwap");
    return null;
  }
  await chrome.storage.local.set({ yadaPendingSwap: row });
  return row;
}

async function refreshStatus() {
  const v = await loadVault();
  if (!v) {
    $("k0Addr").textContent = "no vault";
    $("payoutAddr").textContent = "—";
    $("baseAddr").textContent = "—";
    $("mainDepth").textContent = "—";
    $("siteList").textContent = "—";
    return;
  }
  try {
    const id = identityFromStored(v);
    $("k0Addr").textContent = id.k0.address;
    $("payoutAddr").textContent = id.tipSigner.address;
    $("baseAddr").textContent = baseReceiveAddress(v.mnemonic);
    $("mainDepth").textContent =
      String(v.mainDepth) + (v.inceptionDone ? " (incepted)" : " (pending inception)");
    $("siteList").textContent =
      Object.keys(v.sites || {}).join("\n") || "(none registered)";
  } catch (e) {
    $("k0Addr").textContent = e instanceof Error ? e.message : String(e);
  }
}

async function main() {
  await bootTheme();
  await loadSettings();
  // Opening the popup is a user gesture: wake the service worker, make sure the
  // background poll alarm exists, and let an armed pending swap sign now.
  void chrome.alarms.create("yada-auth-home", { periodInMinutes: 1 }).catch(() => undefined);
  void chrome.runtime
    .sendMessage({ type: "YADA_POLL_SWAP" })
    .catch(async (e) => {
      await chrome.storage.local
        .set({
          yadaSwapDebug: {
            stage: "poll-wake-failed",
            message: e instanceof Error ? e.message : String(e),
            at: Date.now(),
          },
        })
        .catch(() => undefined);
    });

  await store.migrateLegacy(LEGACY_KEYS.extension);

  const vault = await loadVault();
  fillFormFromVault(vault);
  await refreshVaultSelect();

  const activeOrigin = await getActiveOrigin();
  await fillSiteFromOrigin(activeOrigin, vault);

  setTab(vault?.inceptionDone ? "request" : "setup");
  void drainPendingRequests().catch((e) => {
    showAlert(e instanceof Error ? e.message : String(e), "error");
  });
  const busy = await chrome.storage.local.get("yadaApproveBusy");
  if (busy.yadaApproveBusy) {
    setApproveBusy(true);
    showAlert("Approving…", "success");
  }

  ($("vaultSelect") as HTMLSelectElement).addEventListener("change", () => {
    void (async () => {
      const id = ($("vaultSelect") as HTMLSelectElement).value;
      if (!id) return;
      try {
        await switchToVault(id);
        showAlert("Switched vault", "success");
      } catch (e) {
        showAlert(e instanceof Error ? e.message : String(e), "error");
      }
    })();
  });

  $("newVaultBtn").addEventListener("click", () => {
    fillFormFromVault(null);
    $("sitePassword").textContent = "—";
    setTab("setup");
    showAlert("Enter a new seed (or Generate), then Save vault", "success");
  });

  $("deleteVaultBtn").addEventListener("click", () => {
    void (async () => {
      const id = await store.getActiveVaultId();
      if (!id) {
        showAlert("No vault to delete", "error");
        return;
      }
      if (!confirm("Delete the active vault from this device? This cannot be undone.")) {
        return;
      }
      await store.deleteVault(id);
      const next = await store.getActiveVault();
      fillFormFromVault(next?.data ?? null);
      await refreshVaultSelect();
      await fillSiteFromOrigin(await getActiveOrigin(), next?.data ?? null);
      setTab(next?.data?.inceptionDone ? "request" : "setup");
      showAlert("Vault deleted", "success");
      await refreshStatus();
    })();
  });

  for (const btn of document.querySelectorAll<HTMLButtonElement>(".pm-tab")) {
    btn.addEventListener("click", () => {
      void (async () => {
        const tab = btn.dataset.tab || "setup";
        setTab(tab);
        if (tab === "status") await refreshStatus();
        if (tab === "request") await drainPendingRequests();
        if (tab === "site") {
          const origin = (await getActiveOrigin()) || activeOrigin;
          const v = await loadVault();
          await fillSiteFromOrigin(origin, v);
        }
      })();
    });
  }

  ($("authCode") as HTMLInputElement | null)?.addEventListener("input", (e) => {
    const el = e.target as HTMLInputElement;
    el.value = (el.value || "").replace(/\D/g, "").slice(0, 6);
    updateApproveEnabled(pendingRemote);
  });
  $("refreshRequestBtn").addEventListener("click", () => {
    activeAuthRpToken = "";
    void chrome.runtime.sendMessage({ type: "YADA_POLL_SWAP" }).catch(() => undefined);
    void drainPendingRequests().catch((e) =>
      showAlert(e instanceof Error ? e.message : String(e), "error")
    );
  });
  $("approveRequestBtn").addEventListener("click", () => {
    void approvePendingRequest().catch((e) => {
      setApproveBusy(false);
      showAlert(e instanceof Error ? e.message : String(e), "error");
    });
  });
  $("denyRequestBtn").addEventListener("click", () => {
    void denyPendingRequest().catch((e) =>
      showAlert(e instanceof Error ? e.message : String(e), "error")
    );
  });

  $("allowSiteBtn").addEventListener("click", async () => {
    showAlert("");
    try {
      const origin = await getActiveOrigin();
      if (!origin) throw new Error("This tab has no http(s) origin");
      const home = await getApiBase();
      await ensureSiteAccess(origin, home);
      showAlert("This page can talk to Yada Password. Register or Sign in here.", "success");
    } catch (e) {
      showAlert(e instanceof Error ? e.message : String(e), "error");
    }
  });

  $("genSeedBtn").addEventListener("click", () => {
    ($("mnemonic") as HTMLTextAreaElement).value = createVaultSeed(128);
    showAlert("New seed generated — write it down, then Save vault", "success");
  });

  $("saveVaultBtn").addEventListener("click", async () => {
    showAlert("");
    try {
      const username = ($("username") as HTMLInputElement).value.trim();
      const secondFactor = ($("secondFactor") as HTMLInputElement).value;
      const mnemonic = ($("mnemonic") as HTMLTextAreaElement).value.trim();
      const id = unlockIdentity(mnemonic, secondFactor, username);
      const vaultId = id.k0.address;
      const existing = await store.getVault(vaultId);
      const prev = existing?.data ?? null;
      let stored: StoredVault = {
        mnemonic,
        secondFactor,
        username,
        identityType: "social",
        mainDepth: prev?.mainDepth ?? 0,
        tipPrevPkh: prev?.tipPrevPkh ?? "",
        inceptionDone: prev?.inceptionDone ?? false,
        sites: prev?.sites ?? {},
        nodeUrl: prev?.nodeUrl,
      };
      await store.saveVault(vaultId, stored, {
        name: username || existing?.name,
      });
      await store.setActiveVaultId(vaultId);
      try {
        const home = await getApiBase(username);
        stored = await ensureIncepted(stored, home, { silent: true });
        if (stored.nodeUrl !== home) {
          stored = { ...stored, nodeUrl: home };
          await saveActiveVault(stored);
        }
      } catch {
        /* home resolve optional until inception */
      }
      await refreshVaultSelect(vaultId);
      const ready = stored.inceptionDone
        ? "incepted on home SP"
        : "inception still needed";
      showAlert(
        `Vault saved · K0 ${id.k0.address.slice(0, 12)}… · ${ready}`,
        "success"
      );
      if (stored.inceptionDone) setTab("request");
      await refreshStatus();
    } catch (e) {
      showAlert(e instanceof Error ? e.message : String(e), "error");
    }
  });

  $("inceptionBtn").addEventListener("click", async () => {
    showAlert("");
    try {
      let v = await loadVault();
      if (!v) throw new Error("Save vault first");
      const nodeUrl = await getApiBase(v.username);
      v = await ensureIncepted(v, nodeUrl);
      if (v.inceptionDone) {
        showAlert("Already incepted on home SP — vault updated", "success");
        const origin = await getActiveOrigin();
        await fillSiteFromOrigin(origin, v);
        setTab("site");
        return;
      }
      let identity = identityFromStored(v);
      const txn = buildInceptionTxn(identity);
      const res = await broadcastTxns({ baseUrl: nodeUrl }, txn);
      const already = isAlreadyInceptedError(res.body?.message);
      if (!res.ok && res.body?.status === false && !already) {
        v = await ensureIncepted(v, nodeUrl);
        if (v.inceptionDone) {
          showAlert("Already incepted on home SP — vault updated", "success");
          const origin = await getActiveOrigin();
          await fillSiteFromOrigin(origin, v);
          setTab("site");
          return;
        }
        throw new Error(res.body?.message || `broadcast failed (${res.status})`);
      }
      if (!(await confirmInceptionVisible({ baseUrl: nodeUrl }, identity))) {
        const reply = `HTTP ${res.status}${res.body?.message ? ": " + res.body.message : ""}`;
        throw new Error(`Inception for @${v.username} was sent to ${nodeUrl} (${reply}) but is not visible there. If the username is taken by another key, restore that vault or choose another username; otherwise retry.`);
      }
      identity = identityAfterInception(identity);
      v = {
        ...v,
        nodeUrl,
        mainDepth: identity.mainDepth,
        tipPrevPkh: identity.tipPrevPkh,
        inceptionDone: true,
      };
      await saveActiveVault(v);
      showAlert(
        already
          ? "Inception already on chain — vault updated"
          : "Inception broadcast · identity on mempool/chain",
        "success"
      );
      const origin = await getActiveOrigin();
      await fillSiteFromOrigin(origin, v);
      setTab("site");
    } catch (e) {
      showAlert(e instanceof Error ? e.message : String(e), "error");
    }
  });

  $("registerSiteBtn").addEventListener("click", async () => {
    showAlert("");
    try {
      const siteId = ($("siteId") as HTMLInputElement).value.trim();
      if (!siteId) throw new Error("Site origin required");
      let v = await loadVault();
      if (!v?.inceptionDone) throw new Error("Broadcast inception first");
      const nodeUrl = await getApiBase(v.username);
      await ensureSiteAccess(siteId, nodeUrl);
      const identity = identityFromStored(v);
      const result = await registerSite({ baseUrl: nodeUrl }, identity, siteId);
      v = {
        ...v,
        nodeUrl,
        mainDepth: result.identity.mainDepth,
        tipPrevPkh: result.identity.tipPrevPkh,
        sites: {
          ...v.sites,
          [result.site.branchPeer]: storeSite(result.site),
        },
      };
      await saveActiveVault(v);
      $("sitePassword").textContent = result.site.currentPassword;
      showAlert(
        `Registered ${result.site.branchPeer} · counter ${result.site.counter}`,
        "success"
      );
    } catch (e) {
      showAlert(e instanceof Error ? e.message : String(e), "error");
    }
  });

  $("resyncBtn").addEventListener("click", async () => {
    showAlert("");
    try {
      let v = await loadVault();
      if (!v) throw new Error("No vault");
      const nodeUrl = await getApiBase(v.username);
      const identity = identityFromStored(v);
      const sites: Record<string, SiteRegistration> = {};
      for (const [k, s] of Object.entries(v.sites || {})) {
        sites[k] = siteFromStored(s);
      }
      const result = await resyncVaultFromNode({ baseUrl: nodeUrl }, identity, sites);
      const nextSites: Record<string, StoredSite> = {};
      for (const [k, s] of Object.entries(result.sites)) {
        nextSites[k] = storeSite(s);
      }
      v = {
        ...v,
        nodeUrl,
        mainDepth: result.identity.mainDepth,
        tipPrevPkh: result.identity.tipPrevPkh,
        inceptionDone: result.kelDepth > 0,
        sites: nextSites,
      };
      await saveActiveVault(v);
      await refreshStatus();
      const origin = await getActiveOrigin();
      await fillSiteFromOrigin(origin, v);
      const bits = [
        `KEL depth ${result.kelDepth}`,
        result.rewoundSites.length
          ? `rewound ${result.rewoundSites.length} site(s)`
          : "",
        result.replacedSites.length
          ? `rebuilt ${result.replacedSites.length} site branch(es)`
          : "",
        result.removedSites.length
          ? `removed ${result.removedSites.length} stale site(s)`
          : "",
      ].filter(Boolean);
      showAlert("Resync complete · " + bits.join(" · "), "success");
    } catch (e) {
      showAlert(e instanceof Error ? e.message : String(e), "error");
    }
  });

  $("rotateSiteBtn").addEventListener("click", async () => {
    showAlert("");
    try {
      const siteId = ($("siteId") as HTMLInputElement).value.trim();
      if (!siteId) throw new Error("Site origin required");
      let v = await loadVault();
      if (!v) throw new Error("No vault");
      const nodeUrl = await getApiBase(v.username);
      await ensureSiteAccess(siteId, nodeUrl);
      const key = normalizeSiteId(siteId);
      const identity = identityFromStored(v);
      let site;
      const stored = v.sites[key];
      if (stored) {
        site = siteFromStored(stored);
      } else {
        const { branchPeer, kp0 } = siteKeysForOrigin(identity, siteId);
        const tipRes = await fetch(
          nodeUrl.replace(/\/+$/, "") +
            "/password-rotation/offchain/tip?branch_peer=" +
            encodeURIComponent(branchPeer)
        );
        const tipData = await tipRes.json();
        if (!tipRes.ok || !tipData.status || !tipData.tip) {
          throw new Error("Site not registered — register first");
        }
        site = siteAtCounter(
          identity,
          { siteId, branchPeer, kp0 },
          Number(tipData.tip.counter ?? 0)
        );
      }
      const result = await rotateSitePassword({ baseUrl: nodeUrl }, identity, site);
      v = {
        ...v,
        nodeUrl,
        sites: { ...v.sites, [key]: storeSite(result.site) },
      };
      await saveActiveVault(v);
      $("sitePassword").textContent = result.site.currentPassword;
      showAlert(
        `Signed in & rotated · counter ${result.site.counter} · next password ready`,
        "success"
      );
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      if (tab?.id) await chrome.tabs.reload(tab.id);
    } catch (e) {
      showAlert(e instanceof Error ? e.message : String(e), "error");
    }
  });

  chrome.storage.onChanged.addListener((changes, area) => {
    if (area !== "local") return;
    if (
      changes.yadaAutoSwapArm ||
      changes.yadaFulfilledSwaps ||
      changes.yadaSwapDebug
    ) {
      void drainPendingRequests().catch(() => undefined);
    }
  });

  await refreshStatus();
}

void main();
