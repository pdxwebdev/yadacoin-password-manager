import {
  activatePQWallet,
  fetchPQWalletBalance,
  fetchPQWalletHistory,
  resolvePQWalletState,
  sendPQPayment,
  type PQWalletBalance,
  type PQWalletHistory,
  type PQWalletState,
  type StoredVault,
} from "@yadacoin/password-core";

export interface WalletPanelOptions {
  container: HTMLElement;
  getVault: () => Promise<StoredVault | null>;
  resolveNodeUrl: (vault: StoredVault | null) => Promise<string> | string;
}

export interface WalletPanelHandle {
  refresh: (opts?: { keepMessage?: boolean }) => Promise<void>;
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function shortAddress(value: string, size = 14): string {
  if (!value) return "";
  if (value.length <= size * 2 + 3) return value;
  return `${value.slice(0, size)}…${value.slice(-size)}`;
}

function formatTime(seconds: number): string {
  if (!seconds) return "";
  const date = new Date(seconds * 1000);
  if (Number.isNaN(date.getTime())) return "";
  return date.toLocaleString();
}

function messageFor(error: unknown): string {
  return error instanceof Error ? error.message : String(error || "Unknown error");
}

export function mountWalletPanel(options: WalletPanelOptions): WalletPanelHandle {
  const { container } = options;
  const root = document.createElement("div");
  root.className = "pm-wallet";
  root.innerHTML = `
    <div class="pm-wallet__head">
      <div>
        <div class="pm-wallet__label">PQ Wallet</div>
        <div class="pm-wallet__status" data-wallet-status>Loading…</div>
      </div>
      <button class="pm-btn pm-btn--ghost" type="button" data-wallet-refresh>Refresh</button>
    </div>
    <div class="pm-wallet__balance-card">
      <div class="pm-wallet__label">Available balance</div>
      <div class="pm-wallet__balance" data-wallet-balance>—</div>
      <div class="pm-wallet__pending" data-wallet-pending></div>
      <div class="pm-btn-row">
        <button class="pm-btn" type="button" data-wallet-activate hidden>Activate PQ wallet</button>
      </div>
    </div>
    <div class="pm-wallet__section">
      <div class="pm-wallet__section-title">Receive</div>
      <div class="pm-wallet__address" data-wallet-address>—</div>
      <div class="pm-btn-row">
        <button class="pm-btn pm-btn--ghost" type="button" data-wallet-copy>Copy receive address</button>
      </div>
      <div class="pm-wallet__hint">
        Share this yada1 address. It stays tied to your on-chain KEL identity and
        rotates automatically after each spend.
      </div>
    </div>
    <div class="pm-wallet__section" data-wallet-send-section>
      <div class="pm-wallet__section-title">Send</div>
      <div class="pm-field">
        <label for="walletTo">Recipient (yada1…)</label>
        <input class="pm-input" id="walletTo" data-wallet-to placeholder="yada1…" autocomplete="off" spellcheck="false" />
      </div>
      <div class="pm-field">
        <label for="walletAmount">Amount (YDA)</label>
        <input class="pm-input" id="walletAmount" data-wallet-amount type="number" min="0" step="0.00000001" placeholder="0.00000000" />
      </div>
      <div class="pm-field">
        <label for="walletFee">Network fee (YDA, optional)</label>
        <input class="pm-input" id="walletFee" data-wallet-fee type="number" min="0" step="0.00000001" value="0" />
      </div>
      <div class="pm-btn-row">
        <button class="pm-btn" type="button" data-wallet-send>Send YDA</button>
      </div>
    </div>
    <div class="pm-wallet__section">
      <div class="pm-wallet__section-head">
        <div class="pm-wallet__section-title">Transaction history</div>
        <button class="pm-btn pm-btn--ghost" type="button" data-wallet-history-refresh>Refresh history</button>
      </div>
      <div class="pm-wallet__history" data-wallet-history>
        <div class="pm-muted">No transactions loaded.</div>
      </div>
    </div>
    <div class="pm-alert" data-wallet-message hidden></div>
  `;
  container.replaceChildren(root);

  const byData = <T extends HTMLElement>(name: string): T =>
    root.querySelector(`[data-wallet-${name}]`) as T;
  const statusEl = byData<HTMLDivElement>("status");
  const refreshBtn = byData<HTMLButtonElement>("refresh");
  const balanceEl = byData<HTMLDivElement>("balance");
  const pendingEl = byData<HTMLDivElement>("pending");
  const activateBtn = byData<HTMLButtonElement>("activate");
  const addressEl = byData<HTMLDivElement>("address");
  const copyBtn = byData<HTMLButtonElement>("copy");
  const sendSection = byData<HTMLDivElement>("send-section");
  const toInput = byData<HTMLInputElement>("to");
  const amountInput = byData<HTMLInputElement>("amount");
  const feeInput = byData<HTMLInputElement>("fee");
  const sendBtn = byData<HTMLButtonElement>("send");
  const historyRefreshBtn = byData<HTMLButtonElement>("history-refresh");
  const historyEl = byData<HTMLDivElement>("history");
  const messageEl = byData<HTMLDivElement>("message");

  let walletState: PQWalletState | null = null;
  let activeVault: StoredVault | null = null;
  let activeBaseUrl = "";
  let loading = false;

  function setMessage(text: string, kind: "info" | "success" | "error" = "info") {
    if (!text) {
      messageEl.hidden = true;
      messageEl.textContent = "";
      messageEl.className = "pm-alert";
      return;
    }
    messageEl.hidden = false;
    messageEl.textContent = text;
    messageEl.className =
      kind === "error"
        ? "pm-alert pm-alert--error"
        : kind === "success"
        ? "pm-alert pm-alert--success"
        : "pm-alert";
  }

  function setBusy(busy: boolean) {
    for (const btn of [
      refreshBtn,
      activateBtn,
      copyBtn,
      sendBtn,
      historyRefreshBtn,
    ]) {
      btn.disabled = busy;
    }
  }

  function renderHistory(history: PQWalletHistory | null, emptyText: string) {
    if (!history || !history.transactions.length) {
      historyEl.innerHTML = `<div class="pm-muted">${escapeHtml(emptyText)}</div>`;
      return;
    }
    historyEl.innerHTML = history.transactions
      .map((txn) => {
        const isSent = txn.direction === "sent";
        const isReceived = txn.direction === "received";
        const sign = isSent ? "-" : isReceived ? "+" : "";
        const directionLabel = isSent
          ? "Sent"
          : isReceived
          ? "Received"
          : txn.direction === "self"
          ? "Self transfer"
          : "KEL rotation";
        const status = txn.pending ? "Pending" : "Confirmed";
        const time = formatTime(txn.time);
        const knownOwn = new Set(
          [txn.publicKeyHash, txn.confirmingPublicKeyHash].filter(Boolean)
        );
        const externalOutput =
          isSent
            ? txn.outputs.find((out) => out.to && !knownOwn.has(out.to))
            : undefined;
        const detail = externalOutput
          ? `To ${shortAddress(externalOutput.to, 10)}`
          : shortAddress(txn.id, 12);
        return `
          <div class="pm-wallet__tx ${txn.pending ? "pm-wallet__tx--pending" : ""}">
            <div class="pm-wallet__tx-main">
              <div class="pm-wallet__tx-dir">${escapeHtml(directionLabel)}</div>
              <div class="pm-wallet__tx-meta">
                ${escapeHtml(status)}${time ? ` · ${escapeHtml(time)}` : ""}${
                  txn.blockIndex != null ? ` · block #${txn.blockIndex}` : ""
                }
              </div>
              <div class="pm-wallet__tx-id" title="${escapeHtml(txn.id)}">${escapeHtml(detail)}</div>
            </div>
            <div class="pm-wallet__tx-amount ${isSent ? "is-sent" : isReceived ? "is-received" : ""}">
              ${sign}${escapeHtml(txn.amount)} YDA
            </div>
          </div>
        `;
      })
      .join("");
  }

  function renderBalance(balance: PQWalletBalance | null) {
    if (!balance) {
      balanceEl.textContent = "—";
      pendingEl.textContent = "";
      return;
    }
    balanceEl.textContent = `${balance.balance} YDA`;
    const pending = Number(balance.pendingBalance || 0);
    if (Number.isFinite(pending) && pending !== 0) {
      const prefix = pending > 0 ? "+" : "";
      pendingEl.textContent = `Pending ${prefix}${balance.pendingBalance} YDA`;
    } else {
      pendingEl.textContent = "";
    }
  }

  async function refresh(refreshOpts?: { keepMessage?: boolean }): Promise<void> {
    if (loading) return;
    loading = true;
    setBusy(true);
    if (!refreshOpts?.keepMessage) setMessage("");
    statusEl.textContent = "Loading wallet…";
    try {
      const vault = await options.getVault();
      activeVault = vault;
      if (!vault || !vault.mnemonic || !vault.secondFactor) {
        walletState = null;
        activeBaseUrl = "";
        statusEl.textContent = "No unlocked vault";
        addressEl.textContent = "—";
        balanceEl.textContent = "—";
        pendingEl.textContent = "";
        activateBtn.hidden = true;
        sendSection.hidden = true;
        renderHistory(null, "Set up or unlock a vault to use the PQ wallet.");
        return;
      }
      const baseUrl = String(
        (await options.resolveNodeUrl(vault)) || ""
      ).replace(/\/+$/, "");
      activeBaseUrl = baseUrl;
      if (!baseUrl) {
        throw new Error("Node URL is not configured for this vault.");
      }
      const state = await resolvePQWalletState({
        baseUrl,
        mnemonic: vault.mnemonic,
        secondFactor: vault.secondFactor,
      });
      walletState = state;
      addressEl.textContent = state.receiveAddress;
      activateBtn.hidden = state.incepted;
      sendSection.hidden = !state.incepted;
      if (!state.incepted) {
        statusEl.textContent = "PQ wallet not activated";
        balanceEl.textContent = "0.00000000 YDA";
        pendingEl.textContent = "";
        renderHistory(
          null,
          "Activate your PQ wallet to broadcast its KEL inception."
        );
        return;
      }
      const [balance, history] = await Promise.all([
        fetchPQWalletBalance({ baseUrl, address: state.receiveAddress }),
        fetchPQWalletHistory({
          baseUrl,
          address: state.receiveAddress,
          limit: 50,
          page: 1,
        }),
      ]);
      statusEl.textContent = `KEL tip · key #${state.signerIndex ?? 0}`;
      renderBalance(balance);
      renderHistory(history, "No wallet transactions yet.");
    } catch (error) {
      statusEl.textContent = "Wallet error";
      setMessage(messageFor(error), "error");
    } finally {
      loading = false;
      setBusy(false);
    }
  }

  async function handleCopy() {
    const address = walletState?.receiveAddress || "";
    if (!address) return;
    try {
      await navigator.clipboard.writeText(address);
      setMessage("Receive address copied.", "success");
    } catch {
      try {
        const area = document.createElement("textarea");
        area.value = address;
        area.style.position = "fixed";
        area.style.opacity = "0";
        document.body.appendChild(area);
        area.select();
        document.execCommand("copy");
        area.remove();
        setMessage("Receive address copied.", "success");
      } catch {
        setMessage("Could not copy address automatically.", "error");
      }
    }
  }

  async function withVaultContext(): Promise<{
    vault: StoredVault;
    baseUrl: string;
  } | null> {
    const vault = activeVault ?? (await options.getVault());
    const baseUrl = String(
      activeBaseUrl || (vault ? await options.resolveNodeUrl(vault) : "") || ""
    ).replace(/\/+$/, "");
    if (!vault || !vault.mnemonic || !vault.secondFactor || !baseUrl) {
      setMessage("Set up a vault and node URL first.", "error");
      return null;
    }
    return { vault, baseUrl };
  }

  async function handleActivate() {
    const context = await withVaultContext();
    if (!context) return;
    if (
      !window.confirm(
        "Activate your PQ wallet? This broadcasts a v8 KEL inception transaction from your vault identity."
      )
    ) {
      return;
    }
    setBusy(true);
    setMessage("Broadcasting PQ wallet inception…", "info");
    try {
      const result = await activatePQWallet({
        baseUrl: context.baseUrl,
        mnemonic: context.vault.mnemonic,
        secondFactor: context.vault.secondFactor,
      });
      await refresh({ keepMessage: true });
      if (result.txn) {
        setMessage(`Activation broadcast: ${result.txn.id}`, "success");
      }
    } catch (error) {
      setMessage(`Activation failed: ${messageFor(error)}`, "error");
    } finally {
      setBusy(false);
    }
  }

  async function handleSend() {
    const context = await withVaultContext();
    if (!context) return;
    const to = toInput.value.trim();
    const amount = amountInput.value.trim();
    const fee = feeInput.value.trim() || "0";
    if (!to) {
      setMessage("Enter a recipient yada1 address.", "error");
      return;
    }
    if (!amount) {
      setMessage("Enter an amount to send.", "error");
      return;
    }
    if (
      !window.confirm(
        `Send ${amount} YDA to ${to}${fee && fee !== "0" ? ` (fee ${fee} YDA)` : ""}?`
      )
    ) {
      return;
    }
    setBusy(true);
    setMessage("Signing and broadcasting transaction…", "info");
    try {
      const result = await sendPQPayment({
        baseUrl: context.baseUrl,
        mnemonic: context.vault.mnemonic,
        secondFactor: context.vault.secondFactor,
        state: walletState ?? undefined,
        to,
        amount,
        fee,
      });
      toInput.value = "";
      amountInput.value = "";
      await refresh({ keepMessage: true });
      setMessage(`Transaction broadcast: ${result.txn.id}`, "success");
    } catch (error) {
      setMessage(`Send failed: ${messageFor(error)}`, "error");
    } finally {
      setBusy(false);
    }
  }

  async function handleHistoryRefresh() {
    const context = await withVaultContext();
    if (!context || !walletState) {
      await refresh();
      return;
    }
    setBusy(true);
    try {
      const history = await fetchPQWalletHistory({
        baseUrl: context.baseUrl,
        address: walletState.receiveAddress,
        limit: 50,
        page: 1,
      });
      renderHistory(history, "No wallet transactions yet.");
    } catch (error) {
      setMessage(`History failed: ${messageFor(error)}`, "error");
    } finally {
      setBusy(false);
    }
  }

  refreshBtn.addEventListener("click", () => {
    void refresh();
  });
  historyRefreshBtn.addEventListener("click", () => {
    void handleHistoryRefresh();
  });
  copyBtn.addEventListener("click", () => {
    void handleCopy();
  });
  activateBtn.addEventListener("click", () => {
    void handleActivate();
  });
  sendBtn.addEventListener("click", () => {
    void handleSend();
  });

  return { refresh };
}
