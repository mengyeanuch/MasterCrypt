"use strict";

const host = "com.mastercrypt.browser";
const byId = id => document.getElementById(id);
let target;
let revision = 0;
let activeToken;

function state(text) {
  byId("status").textContent = text;
}

function setIndicator(connection) {
  const indicator = byId("indicator");
  const connected = connection === "connected";
  const locked = connection === "locked";
  indicator.dataset.state = connected ? "connected" : locked ? "locked" : "off";
  const labels = {
    checking: "Checking…",
    connected: "Vault connected",
    locked: "Vault locked",
    disabled: "Browser connection off",
    disconnected: "MasterCrypt not reachable",
    unauthorized: "Not paired",
    approval: "Waiting for approval",
    busy: "MasterCrypt is busy",
    upgrade: "Vault upgrade needed",
    blocked: "Site blocked"
  };
  byId("connection").textContent = labels[connection] ?? "Not connected";
}

async function send(action, fields = {}, token) {
  try {
    const message = token ? {action, token, ...fields} : {action, ...fields};
    return await chrome.runtime.sendNativeMessage(host, message);
  } catch {
    return {state: "disconnected"};
  }
}

async function savedTokens() {
  const stored = await chrome.storage.local.get(["token", "tokens"]);
  return stored.tokens ?? (stored.token ? [stored.token] : []);
}

async function findVault() {
  const {pending} = await chrome.storage.local.get("pending");
  const saved = await savedTokens();
  const tokens = pending ? [pending, ...saved] : saved;
  for (const token of tokens) {
    const result = await send("status", {}, token);
    if (result.state === "connected" && token === pending) {
      await chrome.storage.local.set({tokens: [token, ...saved.filter(item => item !== token)].slice(0, 16)});
      await chrome.storage.local.remove("pending");
    }
    if (result.state !== "unauthorized") return {result, token};
  }
  return {result: await send("status")};
}

function showConnectionState(connection, token) {
  const messages = {
    disconnected: "Open MasterCrypt, check the Browser setup, then click Redetect.",
    disabled: "Allow browser connections in MasterCrypt, then click Redetect.",
    locked: token ? "Unlock your vault to see accounts for this site."
      : "Open and unlock a vault in MasterCrypt, then click Redetect.",
    unauthorized: "Connect this browser to the open vault.",
    blocked: "This site is blocked by your vault.",
    upgrade: "Change the master password in MasterCrypt to upgrade this older vault, then connect.",
    busy: "Finish the open dialog in MasterCrypt, then click Redetect."
  };
  state(messages[connection] ?? "Could not connect. Click Redetect.");
  setIndicator(connection);
  byId("connect").hidden = connection !== "unauthorized";
  byId("unlock").hidden = connection !== "locked" || !token;
}

function inspect(expectedUrl, operation, credential) {
  if (window !== window.top || location.protocol !== "https:" || location.href !== expectedUrl) {
    return null;
  }
  if (operation === "probe") return true;
  const visible = input => !input.disabled && !input.readOnly && input.getClientRects().length > 0;
  const passwords = [...document.querySelectorAll("input[type=password]")].filter(visible);
  if (passwords.length !== 1) return null;
  const password = passwords[0];
  const form = password.form;
  if (!form || new URL(form.action, location.href).origin !== location.origin) return null;
  if ([...form.elements].some(element => element.hasAttribute("formaction") &&
      new URL(element.getAttribute("formaction"), location.href).origin !== location.origin)) return null;
  const usernames = [...form.elements].filter(input => input instanceof HTMLInputElement && visible(input)
    && (input.autocomplete === "username" || ["text", "email"].includes(input.type)));
  const username = usernames.length === 1 ? usernames[0] : null;
  function set(input, value) {
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;
    setter.call(input, value);
    input.dispatchEvent(new Event("input", {bubbles: true}));
    input.dispatchEvent(new Event("change", {bubbles: true}));
  }
  if (username && typeof credential.username === "string") set(username, credential.username);
  set(password, credential.password);
  return true;
}

async function refresh() {
  const thisRevision = ++revision;
  target = undefined;
  byId("accounts").replaceChildren();
  byId("connect").hidden = true;
  byId("unlock").hidden = true;
  setIndicator("checking");
  state("Looking for your vault…");
  const [tab] = await chrome.tabs.query({active: true, currentWindow: true});
  const {result: status, token} = await findVault();
  if (thisRevision !== revision) return;
  activeToken = token;
  if (status.state !== "connected") {
    showConnectionState(status.state, token);
    return;
  }
  setIndicator("connected");
  if (!tab?.url?.startsWith("https://")) {
    state("Open an HTTPS website to use the vault");
    return;
  }
  try {
    const [probe] = await chrome.scripting.executeScript({
      target: {tabId: tab.id, frameIds: [0]},
      func: inspect, args: [tab.url, "probe", null]
    });
    if (thisRevision !== revision) return;
    if (!probe?.result || !probe.documentId) {
      state("This browser page is unavailable.");
      return;
    }
    const thisTarget = {tabId: tab.id, documentIds: [probe.documentId]};
    const result = await send("search", {url: tab.url}, token);
    if (thisRevision !== revision) return;
    if (result.state !== "connected") {
      showConnectionState(result.state, token);
      return;
    }
    target = {script: thisTarget, url: tab.url, token};
    const site = new URL(tab.url).hostname;
    state(result.entries.length ? `Choose an account for ${site}.` : `No saved accounts for ${site}.`);
    for (const entry of result.entries) {
      const button = document.createElement("button");
      button.textContent = entry.title;
      if (entry.username) {
        const username = document.createElement("small");
        username.textContent = entry.username;
        button.append(username);
      }
      button.addEventListener("click", () => fill(entry.id));
      byId("accounts").append(button);
    }
  } catch {
    state("Page unavailable");
  }
}

async function fill(id) {
  const current = target;
  if (!current) return;
  try {
    const credential = await send("fill", {url: current.url, id}, current.token);
    if (target !== current || credential.state !== "connected" || typeof credential.password !== "string") {
      await refresh();
      return;
    }
    const [result] = await chrome.scripting.executeScript({
      target: current.script, func: inspect, args: [current.url, "fill", credential]
    });
    state(result?.result ? "Filled" : "No eligible top-level form");
  } catch {
    state("Page changed or form unavailable");
  }
}

byId("redetect").onclick = refresh;
byId("unlock").onclick = async () => {
  const response = await send("unlock", {}, activeToken);
  if (response.state === "locked") {
    state("Unlock in MasterCrypt, then reopen this popup.");
  } else {
    await refresh();
  }
};
byId("connect").onclick = async () => {
  const currentRevision = ++revision;
  byId("connect").hidden = true;
  const random = crypto.getRandomValues(new Uint8Array(32));
  const token = btoa(String.fromCharCode(...random)).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token)));
  const code = [...digest.slice(0, 3)].map(byte => byte.toString(16).padStart(2, "0")).join("").toUpperCase();
  await chrome.storage.local.set({pending: token});
  if (currentRevision !== revision) return;
  state(`Approve connection code ${code} in MasterCrypt, then reopen this popup.`);
  const response = await send("connect", {}, token);
  if (currentRevision !== revision) return;
  if (response.state === "connected") {
    await refresh();
  } else if (response.state !== "approval") {
    showConnectionState(response.state);
  }
};
chrome.storage.local.setAccessLevel({accessLevel: "TRUSTED_CONTEXTS"}).then(refresh);
