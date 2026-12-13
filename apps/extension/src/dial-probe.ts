import { VaultStore } from "@yadacoin/password-core";
import { uploadWithKey } from "./shared/sia.js";
import { createExtensionVaultBackend } from "./shared/vault-backend.js";

const KNOWN = "https://s3.boringreallife.com:9984/sia/rhp/v4";
const logEl = document.getElementById("log");
const statusEl = document.getElementById("status");

function say(text: string): void {
  const line = new Date().toISOString().slice(11, 19) + " " + text;
  if (logEl) logEl.textContent += line + "\n";
  if (statusEl) statusEl.textContent = text;
}

function serializeWebTransport(): void {
  const Native = globalThis.WebTransport;
  let gate = Promise.resolve();
  function Queued(this: WebTransport, url: string, options?: WebTransportOptions) {
    const started = gate.then(() => {
      say("sdk dial " + url);
      const wt = new Native(url, options);
      return wt.ready.then(
        () => {
          say("sdk ready " + url);
          return wt;
        },
        (e: unknown) => {
          const msg = e instanceof Error ? e.message : String(e);
          say("sdk fail " + url + " " + msg);
          try {
            wt.close();
          } catch {
            /* already closed */
          }
          throw e;
        }
      );
    });
    gate = started.then(
      () => undefined,
      () => undefined
    );
    return {
      ready: started.then(() => undefined),
      closed: started.then((wt) => wt.closed),
      createBidirectionalStream: () => started.then((wt) => wt.createBidirectionalStream()),
      createUnidirectionalStream: () => started.then((wt) => wt.createUnidirectionalStream()),
      close: (info?: WebTransportCloseInfo) => {
        void started.then((wt) => wt.close(info)).catch(() => undefined);
      },
    } as WebTransport;
  }
  Queued.prototype = Native.prototype;
  globalThis.WebTransport = Queued as unknown as typeof WebTransport;
}

async function oneDial(url: string): Promise<void> {
  say("solo dial " + url);
  const wt = new WebTransport(url);
  const timer = new Promise<never>((_, reject) =>
    setTimeout(() => reject(new Error("solo timeout 20s")), 20000)
  );
  try {
    await Promise.race([wt.ready, timer]);
    say("solo ready " + url);
  } catch (e) {
    say("solo fail " + url + " " + (e instanceof Error ? e.message : String(e)));
  } finally {
    try {
      wt.close();
    } catch {
      /* already closed */
    }
  }
}

async function appKey(): Promise<string> {
  const store = new VaultStore(createExtensionVaultBackend());
  const entry = await store.getActiveVault();
  const key = entry?.data.siaAppKey || "";
  if (!/^[0-9a-fA-F]+$/.test(key)) throw new Error("no Sia app key in the vault");
  return key;
}

async function main(): Promise<void> {
  await oneDial(KNOWN);
  say("serializing SDK dials");
  serializeWebTransport();
  const key = await appKey();
  const blob = new Blob([new Uint8Array(32)]);
  const uploaded = await uploadWithKey(key, blob);
  say("uploaded " + uploaded.file_id);
}

main().catch((e) => say(e instanceof Error ? e.message : String(e)));
