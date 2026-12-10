/* Brivacoin desktop UI. All user-controlled values are rendered as text.
 * Money stays in decimal strings/BigInt; secrets never enter browser storage.
 * The Wails asset server injects its runtime and Go bindings before this script.
 */
(() => {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const api = window.go && window.go.main && window.go.main.App;
  const native = Boolean(api && typeof api.GetState === "function");
  let state = null;
  let busy = false;
  let refreshPending = false;
  let refreshVersion = 0;
  let mnemonicReady = false;
  let mnemonicRevealed = false;
  let quote = null, selectingFile = false, selectedQuote = null, approvingTransfer = false;
  const retrying = new Set(), recalling = new Set();
  function spendReady() { return !!state?.running && !state.syncPending && !state.starting; }
  function canSelectFile() { return native && (state?.running || state?.starting) && !selectingFile && !selectedQuote && transferReady(); }
  let retryFile = null;
  let currentTab = "host";
  let pollingTimer = null;
  let previousLists = { files: "", payouts: "", logs: "" };
  let refreshFailed = false;

  function text(id, value) { $(id).textContent = value == null ? "—" : String(value); }
  function node(tag, className, value) {
    const result = document.createElement(tag);
    if (className) result.className = className;
    if (value !== undefined) result.textContent = String(value);
    return result;
  }
  function icon(name) {
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    const use = document.createElementNS("http://www.w3.org/2000/svg", "use");
    use.setAttribute("href", "#i-" + name); svg.setAttribute("aria-hidden", "true"); svg.append(use);
    return svg;
  }
  function message(error) {
    const value = error instanceof Error ? error.message : String(error || "The operation failed.");
    return value.slice(0, 1000);
  }
  function toast(value, isError = false) {
    const item = node("div", "toast" + (isError ? " error" : ""), String(value).slice(0, 1000));
    $("toast-region").append(item);
    while ($("toast-region").childElementCount > 3) $("toast-region").firstElementChild.remove();
    window.setTimeout(() => item.remove(), isError ? 11000 : 6500);
  }
  function formError(id, error) { text(id, error ? message(error) : ""); $(id).hidden = !error; }
  function amount(value) {
    // Reject non-string amounts instead of silently rounding an integer >2^53.
    return typeof value === "string" && /^\d+(?:\.\d{1,8})?$/.test(value) ? value : "—";
  }
  function atoms(value) {
    if (amount(value) === "—") return null;
    const [whole, fractional = ""] = value.split(".");
    return BigInt(whole) * 100000000n + BigInt(fractional.padEnd(8, "0"));
  }
  function byteCount(value) { return Number.isSafeInteger(value) && value >= 0 ? value : null; }
  function bytes(value) {
    const n = byteCount(value); if (n === null) return "—";
    if (n < 1000) return n + " B";
    const units = ["kB", "MB", "GB", "TB"];
    const index = Math.min(3, Math.floor(Math.log(n) / Math.log(1000)) - 1);
    const scaled = n / Math.pow(1000, index + 1);
    return new Intl.NumberFormat(undefined, { maximumFractionDigits: scaled < 10 ? 2 : 1 }).format(scaled) + " " + units[index];
  }
  function when(value, short = false) {
    if (!value) return "";
    const date = new Date(value); if (Number.isNaN(date.getTime())) return "";
    return date.toLocaleString(undefined, short ? { month: "short", day: "numeric" } : { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
  }
  function emptyList(target, glyph, title, detail, compact = true) {
    const box = node("div", "empty-state" + (compact ? " compact" : ""));
    box.append(icon(glyph), node("h3", "", title), node("p", "", detail)); target.replaceChildren(box);
  }
  function dialog(id) { if (!$(id).open) $(id).showModal(); }
  function close(id) { if ($(id).open) $(id).close(); }
  async function confirmRemoval(title, target, detail, action) {
    const modal = $("removal-dialog");
    if (modal.open) return false;
    text("removal-title", title);
    text("removal-target", target);
    text("removal-detail", detail);
    text("removal-confirm", action);
    const form = modal.querySelector("form");
    return new Promise(resolve => {
      function decide(accepted) {
        form.removeEventListener("submit", onSubmit);
        modal.removeEventListener("cancel", onCancel);
        modal.removeEventListener("close", onCancel);
        modal.close();
        resolve(accepted);
      }
      function onSubmit(event) {
        event.preventDefault();
        decide(event.submitter === $("removal-confirm"));
      }
      function onCancel(event) {
        if (event.type === "close" && modal.open) return;
        event.preventDefault();
        decide(false);
      }
      form.addEventListener("submit", onSubmit);
      modal.addEventListener("cancel", onCancel);
      modal.addEventListener("close", onCancel, {once:true});
      modal.showModal();
    });
  }

  async function call(name, ...args) {
    if (!native) throw new Error("Open the desktop application to use this action.");
    if (typeof api[name] !== "function") throw new Error("This build does not expose " + name + ".");
    return await api[name](...args);
  }
  async function withBusy(title, detail, action) {
    if (busy) throw new Error("Please wait for the current operation to finish.");
    refreshVersion++;
    busy = true; document.body.classList.add("busy"); document.querySelector(".shell").inert = true;
    text("busy-title", title); text("busy-detail", detail); $("busy-overlay").hidden = false;
    try { return await action(); }
    finally { busy = false; document.body.classList.remove("busy"); document.querySelector(".shell").inert = false; $("busy-overlay").hidden = true; updateSetupButton(); }
  }
  function concealMnemonic() {
    $("mnemonic-grid").hidden = true;
    $("toggle-mnemonic").setAttribute("aria-expanded", "false");
    text("toggle-mnemonic", "Reveal recovery phrase");
  }
  function clearSecrets() {
    // Best-effort DOM cleanup; JS/Go runtimes cannot promise complete memory erasure.
    $("setup-password").value = ""; $("setup-password-confirm").value = "";
    $("unlock-password").value = ""; $("restore-phrase").value = "";
    $("mnemonic-grid").replaceChildren(); $("recovery-confirm").checked = $("signing-confirm").checked = false; mnemonicReady = false; mnemonicRevealed = false; concealMnemonic(); $("toggle-mnemonic").disabled = true;
    $("setup-public-address").value = ""; $("copy-setup-address").disabled = true;
  }
  function showScreen(screen) {
    for (const name of ["loading", "setup", "unlock", "dashboard"]) $(name + "-screen").hidden = name !== screen;
    document.body.classList.toggle("onboarding-mode", ["setup", "unlock"].includes(screen));
    document.querySelector(".breadcrumb").textContent = ["setup", "unlock"].includes(screen) ? "Brivacoin" : "Workspace";
    if (screen === "setup") text("breadcrumb-current", "Set up your node");
    else if (screen === "unlock") text("breadcrumb-current", "Unlock wallet");
    else text("breadcrumb-current", currentTab === "host" ? "Provide Space" : "My Files");
  }
  function chooseTab(tab, focus = false) {
    currentTab = tab === "files" ? "files" : "host";
    for (const name of ["host", "files"]) {
      const active = name === currentTab;
      $(name + "-panel").hidden = !active;
      $("nav-" + name).classList.toggle("selected", active);
      $("nav-" + name).setAttribute("aria-selected", String(active));
      $("nav-" + name).tabIndex = active ? 0 : -1;
    }
    $("nav-" + currentTab).append(document.querySelector(".nav-dot"));
    text("breadcrumb-current", currentTab === "host" ? "Provide Space" : "My Files");
    if (focus) $("nav-" + currentTab).focus();
  }
  function stat(id, count) {
    const el = $(id); el.replaceChildren();
    if (count === null) { el.append(document.createTextNode("— "), node("small", "", "GB")); return; }
    const display = bytes(count).split(" "); el.append(document.createTextNode(display[0] + " "), node("small", "", display.slice(1).join(" ")));
  }
  const downloading = new Set();
  // Both selectors reflect one backend setting. Never predict a mode change
  // from a click or use the selected mode to label a transfer already in flight.
  const transportPanels = [$("files-transport"), $("settings-transport")];
  const transportNames = new Map([["tor", "Tor"], ["auto", "Auto"], ["relay", "Relay only"]]);
  const transportDescription = {
    tor: "Transfers use Tor. Relay-only uploads stay paused in this mode.",
    relay: "Files travel through a third connected node over the private network. The intermediary must have Relay only or Auto enabled.",
    auto: "Auto uses Tor and can retry through an available relay.",
  };
  let transportSession = "", fileTransport = "", transportBusy = false, transportError = "";
  function transferReady() {
    return !transportSession || (!transportBusy && !!fileTransport);
  }
  function renderTransport() {
    const supported = transportNames.has(fileTransport);
    const pending = transportBusy ? (supported ? "Changing mode…" : "Checking file transfer mode…") : "";
    for (const panel of transportPanels) {
      panel.hidden = !transportSession || fileTransport === "unsupported";
      if (panel.hidden) continue;
      for (const button of panel.querySelectorAll("[data-route]")) {
        button.setAttribute("aria-pressed", String(button.dataset.route === fileTransport));
        button.disabled = !supported || transportBusy;
      }
      let status = transportDescription[fileTransport] || "";
      if (supported && panel.id === "settings-transport") {
        status += " Messages and payments always use Tor.";
      }
      const label = panel.querySelector(".transport-status");
      if (label.textContent !== (pending || status)) label.textContent = pending || status;
      const error = panel.querySelector(".transport-error");
      error.hidden = !transportError;
      if (error.textContent !== transportError) error.textContent = transportError;
      panel.querySelector(".transport-refresh").hidden = supported || transportBusy;
    }
    $("upload-zone").disabled = !canSelectFile();
    if (state?.screen === "dashboard") renderFiles(state.files || []);
  }
  async function selectTransport(requested) {
    if (!transportSession || transportBusy || (requested && (busy || !transportNames.has(requested) || requested === fileTransport))) return;
    const session = transportSession;
    transportBusy = true;
    transportError = "";
    renderTransport();
    try {
      if (requested) {
        try { await call("SetFileTransport", requested); }
        catch (error) {
          if (session !== transportSession) return;
          transportError = message(error);
        }
      }
      if (session !== transportSession) return;
      const current = await call("GetFileTransport");
      if (session !== transportSession) return;
      if (!transportNames.has(current) && current !== "unsupported") throw new Error("Unknown file transfer mode.");
      fileTransport = current;
      if (requested && requested !== current && !transportError) transportError = "Mode did not change. Check your node connection.";
    } catch (error) {
      if (session !== transportSession) return;
      fileTransport = "";
      transportError = "Could not verify the file transfer mode. " + message(error);
    } finally {
      if (session === transportSession) {
        transportBusy = false;
        renderTransport();
      }
    }
  }
  function syncTransport(next) {
    const session = next.screen === "dashboard" && next.running &&
      typeof api?.GetFileTransport === "function" && typeof api?.SetFileTransport === "function"
      ? JSON.stringify([next.address, next.chainID, next.peerID]) : "";
    if (session !== transportSession) {
      transportSession = session;
      fileTransport = transportError = "";
      transportBusy = false;
      if (session) { void selectTransport(); return; }
      renderTransport();
    }
    $("upload-zone").disabled = !canSelectFile();
  }
  for (const panel of transportPanels) {
    panel.append($("file-transport-template").content.cloneNode(true));
    const hint = panel.querySelector(".transport-hint");
    hint.id = panel.id + "-hint";
    for (const button of panel.querySelectorAll("[data-route]")) {
      button.setAttribute("aria-describedby", hint.id);
      button.addEventListener("click", () => void selectTransport(button.dataset.route));
    }
    panel.querySelector(".transport-refresh").addEventListener("click", () => void selectTransport());
  }


  function transferProgress(transfer) {
    const box = node("div", "transfer-progress");
    const upload = transfer.direction === "upload";
    const sent = byteCount(transfer.bytes) || 0, total = byteCount(transfer.total) || 1;
    const speed = byteCount(transfer.rate) || 0;
    const pct = Math.min(99, Math.floor(100 * sent / total));
    const seconds = speed && sent < total ? Math.ceil((total - sent) / speed) : 0;
    const estimate = seconds > 60 ? Math.ceil(seconds / 60) + " min" : seconds + " s";
    const phase = sent >= total ? (upload ? "Awaiting receipts" : "Verifying") : (upload ? "Uploading" : "Downloading");
    const bar = node("progress");
    bar.max = 100; bar.value = pct;
    bar.setAttribute("aria-label", phase);
    const detail = speed ? (upload ? "Sending " : "Receiving ") + bytes(speed) + "/s" +
      (seconds ? " · ~" + estimate + " left" : "") : "Measuring speed…";
    const route = transportNames.get(transfer.transport);
    const hosts = transfer.hosts;
    const placement = upload && Number.isSafeInteger(hosts) && hosts > 0 ? hosts + (hosts === 1 ? " host" : " hosts") : "";
    if (route || placement) box.append(node("small", "", [route, placement].filter(Boolean).join(" · ")));
    box.append(node("strong", "", phase + " · " + pct + "%"), bar, node("small", "", detail));
    if (upload && Number.isSafeInteger(transfer.acknowledged)) {
      const saved = Math.min(total, byteCount(transfer.acknowledged) || 0);
      const rate = byteCount(transfer.receiptRate) || 0;
      box.append(node("small", "saved-speed", bytes(saved) + " / " + bytes(total) + " saved on hosts" +
        (rate ? " · " + bytes(rate) + "/s avg" : "")));
    }
    box.title = (upload ? "Sending counts encrypted bytes sent. Saved counts only pieces acknowledged by hosts. " : "") +
      "File traffic yields to rewards, messages and IBR transfers. Recent target" +
      (transfer.target > 0 ? " (" + bytes(transfer.target) + "/s)" : "") + ". Some time may be needed for verification.";
    return box;
  }
  function renderFiles(files) {
    const signature = JSON.stringify([Boolean(state && state.running), !!state?.starting, files, state.transfers, Array.from(downloading), Array.from(retrying), transferReady()]); if (previousLists.files === signature) return; previousLists.files = signature;
    text("file-count", files.length);
    const list = $("file-list");
    if (state?.starting) { emptyList(list, "folder", "Opening your catalog…", "You can select a file while the node starts.", false); return; }
    if (!files.length) { emptyList(list, "folder", "A private place for your files.", "Your first upload starts with an exact cost quote. Nothing is uploaded until you confirm.", false); return; }
    const fragment = document.createDocumentFragment();
    for (const file of files) {
      const row = node("div", "file-row");
      const filename = node("div", "file-name"), image = node("span", "file-icon"); image.append(icon("file"));
      const nameBlock = node("div"); const name = node("strong", "", file.name || "Unnamed file"); name.title = String(file.name || "Unnamed file");
      nameBlock.append(name, node("small", "", [when(file.created, true), state.storageChoice ? (file.untilDeleted ? "Permanent" : "Monthly") : ""].filter(Boolean).join(" · "))); filename.append(image, nameBlock);
      const download = node("button", "icon-button"); download.type = "button"; download.setAttribute("aria-label", "Download " + String(file.name || "file")); download.append(icon("download")); download.disabled = !native || !state.running;
      download.addEventListener("click", () => downloadFile(file.id));
      const pendingDeletion = (file.status || "").startsWith("Deletion pending");
      const status = node("div", "file-status", file.status || "Stored");
      const transfer = state.transfers && state.transfers[file.id];
      const staged = /upload pending/i.test(String(file.status || ""));
      if (transfer && !pendingDeletion) status.replaceChildren(transferProgress(transfer));
      else if (staged && !pendingDeletion && !/paused/i.test(file.status)) status.append(node("small", "queue-note", "Automatic retry enabled"));
      download.disabled = download.disabled || !transferReady() || staged || downloading.has(file.id) || Boolean(transfer);
      const actions = node("div", "file-actions");
      if (pendingDeletion) {
        actions.append(node("small", "muted", "Automatic retry"));
      } else {
        actions.append(download);
        const remove = node("button", "button small danger", "Delete");
        remove.type = "button";
        remove.disabled = !native || !state.running || downloading.has(file.id);
        remove.setAttribute("aria-label", "Delete file " + file.name);
        remove.addEventListener("click", () => deleteFile(file, false));
        actions.append(remove);
      }
      if (!pendingDeletion && !transfer && /awaiting payment submission|upload pending/i.test(String(file.status || ""))) {
        const retry = node("button", "text-button retry-button", staged ? "Retry now" : "Resume payment"); retry.type = "button"; retry.disabled = !native || !state.running || !transferReady() || retrying.has(file.id);
        retry.addEventListener("click", () => { retryFile = file; renderTermLabels(state); text("retry-name", file.name); text("retry-price", amount(file.price)); formError("retry-error", null); dialog("retry-dialog"); });
        nameBlock.append(retry);
      }
      row.append(filename, node("span", "file-size", bytes(file.size)), node("span", "file-price", amount(file.price) + " IBR"), status, actions);
      fragment.append(row);
    }
    list.replaceChildren(fragment);
  }
  function renderPayouts(payouts) {
    const signature = JSON.stringify(payouts); if (previousLists.payouts === signature) return; previousLists.payouts = signature;
    text("payout-count", payouts.length ? payouts.length + " recorded" : "No payouts yet");
    const list = $("payout-list");
    if (!payouts.length) { emptyList(list, "clock", "Your next chapter starts here.", "Confirmed rewards will appear in this activity log."); return; }
    const fragment = document.createDocumentFragment();
    for (const payout of payouts.slice(-200).reverse()) {
      const row = node("div", "payout-row"), label = node("div"), time = node("time", "", when(payout.time));
      if (payout.time) time.dateTime = String(payout.time);
      label.append(time, node("p", "", payout.detail || "Confirmed storage reward"));
      row.append(label, node("span", "payout-amount", "+" + amount(payout.amount) + " IBR")); fragment.append(row);
    }
    list.replaceChildren(fragment);
  }
  function renderLogs(logs) {
    const signature = JSON.stringify(logs); if (previousLists.logs === signature) return; previousLists.logs = signature;
    const list = $("node-log");
    if (!logs.length) { emptyList(list, "network", "Ready when you are.", "Connection and storage events appear while your node runs."); return; }
    const fragment = document.createDocumentFragment();
    for (const entry of logs.slice(-100).reverse()) fragment.append(node("div", "log-row", typeof entry === "string" ? entry : [when(entry.time), entry.detail || entry.message || "Node event"].filter(Boolean).join(" · ")));
    list.replaceChildren(fragment);
  }
  function renderCounter(id, meterID, value) {
    const count = atoms(value);
    const meter = $(meterID);
    if (count === null) {
      text(id, "—");
      meter.hidden = true;
      return;
    }
    const whole = (count / 100000000n).toLocaleString();
    const fraction = (count % 100000000n).toString().padStart(8, "0").replace(/0+$/, "");
    text(id, whole + (fraction ? "." + fraction : ""));
    // The meter is only visual. The numeric label above retains all eight decimal places.
    meter.value = Number(value);
    meter.hidden = false;
  }

  let previousUsage = "";
  function renderUsage(usage) {
    const hours = Number($("usage-period").value);
    const hour = Math.floor(Date.now() / 3600000);
    const signature = [hour, hours, usage?.since, usage?.runningSeconds, usage?.received, usage?.sent].join("/");
    if (signature === previousUsage) return;
    previousUsage = signature;
    const seconds = byteCount(usage?.runningSeconds);
    text("usage-running", seconds === null ? "—" : [
      Math.floor(seconds / 86400) + "d", Math.floor(seconds / 3600) % 24 + "h",
      Math.floor(seconds / 60) % 60 + "m"
    ].join(" "));
    text("usage-received", bytes(usage?.received));
    text("usage-sent", bytes(usage?.sent));
    const since = usage?.since > 0 ? new Date(usage.since * 1000).toLocaleDateString() : "";
    text("usage-since", since ? "Peer traffic and app running time measured on this device since " + since + "." : "Waiting for the first local measurement.");
    const chart = $("usage-bars");
    chart.replaceChildren();
    const step = hours === 24 ? 1 : 24;
    const end = Math.floor(hour / step) * step;
    const start = end - hours + step;
    const bins = Array.from({length: hours / step}, () => ({received: 0, sent: 0}));
    for (const bucket of usage?.hours || []) {
      const index = Math.floor((bucket.start / 3600 - start) / step);
      if (index >= 0 && index < bins.length) {
        bins[index].received += bucket.received;
        bins[index].sent += bucket.sent;
      }
    }
    const dateLabel = h => new Date(h * 3600000).toLocaleString(undefined, step === 1
      ? {month: "short", day: "numeric", hour: "2-digit", timeZone: "UTC"}
      : {month: "short", day: "numeric", timeZone: "UTC"});
    const max = Math.max(0, ...bins.map(b => b.received + b.sent));
    for (const [index, bin] of bins.entries()) {
      const bar = node("div", "usage-bar");
      bar.setAttribute("role", "listitem");
      const label = dateLabel(start + index * step) + " UTC · " + bytes(bin.received) + " received, " + bytes(bin.sent) + " sent";
      bar.title = label;
      bar.setAttribute("aria-label", label);
      for (const key of ["sent","received"]) {
        const segment = node("span", "usage-" + key);
        segment.style.height = (max ? 100 * bin[key] / max : 0) + "%";
        bar.append(segment);
      }
      chart.append(bar);
    }
    text("usage-start", dateLabel(start));
    text("usage-end", dateLabel(end) + " UTC");
    text("usage-scale", max ? "Peak " + bytes(max) : since ? "No recorded traffic" : "");
  }
  $("usage-period").addEventListener("change", () => renderUsage(state?.usage));

  function renderPendingTransfers(transfers) {
    const signature = JSON.stringify(transfers);
    if (signature === previousLists.transfers) return;
    previousLists.transfers = signature;
    $("pending-transfers").hidden = !transfers.length;
    const fragment = document.createDocumentFragment();
    for (const item of transfers) {
      const row = node("div", "log-row");
      const description = node("div", "", amount(item.amount) + " IBR · " + item.status);
      const address = node("small", "", item.recipient);
      address.style.overflowWrap = "anywhere";
      row.append(description, address);
      if (!item.txid) {
        const cancel = node("button", "button ghost", "Cancel");
        cancel.type = "button";
        cancel.addEventListener("click", async () => {
          cancel.disabled = true;
          try { await call("CancelQueuedTransfer", item.id); await refresh(); }
          catch (error) { formError("send-error", error); cancel.disabled = false; }
        });
        row.append(cancel);
      }
      fragment.append(row);
    }
    $("pending-transfer-list").replaceChildren(fragment);
  }

  const validatorStates = new Map([
    ["verifying", ["Verifying", "This node checks blocks automatically. The network tracks its certified storage proofs for eligibility."]],
    ["eligible", ["Eligible", "This wallet qualifies for selection. It does not sign blocks until the network confirms its place."]],
    ["active", ["Active validator", "This wallet signs blocks automatically. Keep this node online and use only one signing copy."]],
    ["retired", ["Rotated out", "This wallet has left the signing group. It can continue verifying blocks and hosting files."]],
    ["founder", ["Launch validator", "This node is one of the original validators. The network needs the launch group until it confirms a handover."]],
    ["banned", ["Banned", "This address is permanently barred from signing. Participating hosts can delete its encrypted uploads. Local originals are unaffected."]],
  ]);
  let exportingPeer = false;
  function renderValidation(next) {
    const rotating = next.rotating === true;
    $("rotation-info").hidden = !rotating;
    $("signing-notice").hidden = !rotating;
    $("signing-confirm").required = rotating;
    const dashboard = rotating && next.screen === "dashboard";
    $("validator-summary").hidden = $("validation-panel").hidden = !dashboard;
    $("export-peer-panel").hidden = !dashboard || typeof api?.ExportPeerHints !== "function";
    $("export-peer-hints").disabled = exportingPeer || !next.running;
    if (!dashboard) return;
    const count = byteCount(next.validatorCount), quorum = byteCount(next.validatorQuorum);
    const ready = next.running && !next.starting && !next.syncPending && count && quorum && quorum <= count;
    const status = ready ? validatorStates.get(next.validatorStatus) : null;
    const [label, description] = status || ["Checking status", "Waiting for the local ledger to synchronize."];
    const votes = quorum + " of " + count + " signatures";
    const community = next.communityIndependent === true;
    const group = community ? "Community validators" : "Original validators still required";
    const summary = ready ? group + " · " + votes : "Checking the current signing group…";
    text("validator-badge", label);
    $("validator-badge").dataset.state = status ? next.validatorStatus : "";
    text("validator-network", summary);
    text("quorum-state", ready ? summary + ". " + (community
      ? "The launch group has been replaced. One seat can rotate each hour."
      : "At least two eligible wallets must complete a certified handover before confirmations can continue without the launch group.") : summary);
    text("validator-state", label + ". " + description);
    const rounds = byteCount(next.validatorRounds), span = byteCount(next.validatorSpan);
    text("validator-rounds", ready && rounds !== null ? rounds.toLocaleString() + " / 60" : "—");
    text("validator-span", ready && span !== null ? Math.floor(span / 6).toLocaleString() + " / 60 min" : "—");
    text("validator-recent", ready ? (next.validatorRecent ? "Yes" : "No") : "—");
  }

  function renderState(next) {
    if (!next || !["setup", "unlock", "dashboard"].includes(next.screen)) throw new Error("The backend returned an invalid application state.");
    const prior = state;
    state = next;
    $("sync-banner").hidden = !next.syncPending || next.screen !== "dashboard";
    if (!$("sync-banner").hidden) {
      const notice = next.starting ? "Opening your local vault. You can copy your address, write a message or choose a file." :
        "Showing the last local balance. You can draft messages and select files while the ledger syncs. Payments wait for synchronization.";
      if ($("sync-banner").textContent !== notice) text("sync-banner", notice);
    }
    if (prior?.screen === "dashboard" && next.screen !== "dashboard") {
      for (const modal of document.querySelectorAll("dialog[open]")) modal.close();
      quote = selectedQuote = null;
      $("pending-quote").hidden = true;
      $("send-amount").value = $("send-address").value = $("receive-address").value = "";
      $("send-result").hidden = true;
      if (next.startupError) formError("unlock-error", next.startupError);
    }
    if (!prior || prior.genesisID !== next.genesisID || prior.rotating !== next.rotating) $("signing-confirm").checked = false;
    renderValidation(next);
    $("setup-network-pin").hidden = !next.genesisID;
    text("setup-genesis", next.genesisID || "");
    if (Number.isSafeInteger(next.allocationMaxGB)) {
      const limit = next.allocationMaxGB;
      const floor = Math.max(10, next.allocationMinGB || 10);
      $("allocation-number").min = $("allocation").min = String(floor);
      if (next.screen === "setup" && !prior && Number($("allocation-number").value) < floor) $("allocation").value = $("allocation-number").value = String(floor);
      $("allocation-number").max = String(limit);
      $("allocation").max = String(Math.max(floor, limit));
      $("allocation").disabled = limit < floor;
      text("allocation-ceiling", limit.toLocaleString() + " GB");
      for (const button of document.querySelectorAll("[data-allocation]")) button.disabled = Number(button.dataset.allocation) < floor || Number(button.dataset.allocation) > limit;
      if (next.screen === "setup") syncAllocation();
    }
    $("edit-allocation").disabled = !native || !next.running;
    const screen = next.screen;
    showScreen(screen);
    text("setup-network-label", "Brivacoin community network");
    let setupHelp = "Reserve at least 10 GB. Verified space can earn rewards even when empty. Both initial validators must confirm the first block. Eligible hosts can join the validator group automatically.";
    if (next.automaticWelcome) setupHelp += " The 1 IBR activation grant requires confirmation and a remaining grant from the 100,000 available.";
    text("setup-network-help", setupHelp);
    text("network-mode-label", "COMMUNITY · 1.0.0");
    const overview = next.overview || {};
    let welcomeRemaining = overview.welcomeRemaining;
    const confirmed = typeof overview.height === "string" && /^\d+$/.test(overview.height) && (overview.height !== "0" || next.status === "Online");
    if (!confirmed) welcomeRemaining = undefined;
    renderCounter("welcome-cap-label", "welcome-progress", welcomeRemaining);
    renderCounter("supply-remaining-label", "supply-progress", confirmed ? overview.remainingLifetimeCap : undefined);
    $("message-nav").hidden = next.screen !== "dashboard";
    if (next.screen === "dashboard") renderUsage(next.usage);
    if (screen === "setup") updateSetupButton();
    if (next.screen !== "dashboard") { syncTransport(next); return; }
    const live = native, running = Boolean(next.running);
    const online = live && running && (next.status === "Online" || next.status === "Online · initial wallet");
    const status = !live ? "Not connected" : next.starting ? next.status : !running ? "Offline" : online || next.status === "Checking Tor connection" || next.status === "Peer connected · ledger sync pending" ? next.status : "Waiting for connection";
    text("node-status-label", status);
    text("sidebar-status", status);
    for (const dot of [$("sidebar-status-dot"), $("node-status-pill").querySelector(".status-dot")]) {
      dot.classList.toggle("online", online);
      dot.classList.toggle("waiting", live && (running || !!next.starting) && !online);
    }
    $("node-status-pill").classList.toggle("online", online);
    stat("stat-capacity", live ? byteCount(next.capacity) : null); stat("stat-used", live ? byteCount(next.used) : null);
    text("balance-label", next.syncPending ? "LOCAL BALANCE · SYNCING" : "CONFIRMED BALANCE");
    const balance = live ? amount(next.balance) : "—";
    text("wallet-balance", balance); text("header-balance", balance + " IBR"); text("send-balance", (next.syncPending ? "Local · syncing  " : "Confirmed: ") + balance + " IBR");
    $("confirm-send").disabled = !spendReady() || approvingTransfer;
    $("parcel-quote").disabled = $("parcel-pay").disabled = !spendReady();
    $("parcel-sync").hidden = spendReady();
    if (quote && $("upload-dialog").open && !$("term-choice").disabled) updateQuoteApproval();
    text("hourly-amount", running && amount(next.accrued) !== "—" ? next.accrued + " IBR" : "—");
    renderPendingTransfers(next.pendingTransfers || []);
    const capacity = byteCount(next.capacity), used = byteCount(next.used);
    const occupied = byteCount(next.occupied) === null ? used : next.occupied;
    const ratio = live && capacity > 0 && occupied !== null ? Math.min(100, occupied / capacity * 100) : 0;
    $("capacity-progress").value = ratio;
    text("capacity-percent", live && capacity > 0 ? ratio.toFixed(1) + "% occupied" : "—");
    text("capacity-caption", live && capacity > 0 ? bytes(used) + " stored · " + bytes(capacity) + " allocated" : "Allocation will appear when the node starts");
    $("receive-address").value = next.address || ""; $("network-peer-id").value = next.peerID || "";
    // Transport addresses are not part of the desktop state interface.
    text("network-chain", next.chainID || "—"); text("network-role", next.isValidator ? "Validator + storage node" : "Storage / client node");
    $("network-genesis-id").value = next.genesisID || "";
    for (const el of document.querySelectorAll("[data-native]")) el.disabled = !native || !running;
    if (next.starting) {
      for (const id of ["send-button", "parcel-open"]) $(id).disabled = false;
    }
    syncTransport(next);
    $("pending-quote").disabled = !running || !transferReady();
    $("welcome-status").hidden = !running || !next.welcomeStatus;
    text("welcome-status", next.welcomeStatus || "");
    const unitPrice = amount(next.storageUnitRate);
    const billingTerm = next.storageChoice ? "30 days · 10× for permanent" : next.oneTimeStorage ? "one-time" : "for 30 days";
    text("billing-price-label", unitPrice === "—" ? "Price by file size" : unitPrice + " IBR / 100 GB · " + billingTerm);
    text("file-price-heading", next.storageChoice ? "STORAGE FEE" : next.oneTimeStorage ? "ONE-TIME FEE" : "MONTHLY COST");
    text("governance-term", next.storageChoice ? "Vote on the 30-day price per 100 GB. Permanent storage costs ten times the monthly quote." : "Vote on the " + (next.oneTimeStorage ? "one-time storage price per 100 GB." : "storage price per 100 GB for 30 days."));
    renderTermLabels(next);
    text("proof-time-label", "10-second storage checks");
    text("reward-condition", "Verified reservations can earn even when empty. Reserved space accounts for 30% of rewards and paid storage for 70%. If all hosts are empty, all rewards go to reservations.");
    text("reward-window-label", "Hourly payouts · UTC");
    $("wallet-button").disabled = !native || !next.address;
    $("receive-button").disabled = !native || !next.address;
    $("stop-node-button").disabled = !native || !running;
    for (const [id, value] of [["minted", overview.minted], ["burned", overview.burned], ["circulating", overview.circulating], ["welcome", welcomeRemaining], ["remaining", overview.remainingLifetimeCap]]) {
      text("overview-" + id, amount(value) === "—" ? "—" : amount(value) + " IBR");
    }
    text("overview-tip", overview.tip || "—");
    text("overview-sync", overview.syncStatus || "—");
    text("overview-height", typeof overview.height === "string" && /^\d+$/.test(overview.height) ? overview.height : "—");
    updateTrialControls();
    if ($("governance-dialog").open) void showGovernance();
    renderFiles(Array.isArray(next.files) ? next.files : []); renderPayouts(Array.isArray(next.payouts) ? next.payouts : []); renderLogs(Array.isArray(next.logs) ? next.logs : []);
  }
  function updateTrialControls() {
    if (!state || !state.running) return;
    text("trial-client-note", state.welcomeStatus || "Activation requires confirmation and an available grant.");
  }
  async function refresh() {
    if (!native || refreshPending || busy) return;
    refreshPending = true;
    const version = refreshVersion;
    try {
      const next = await call("GetState");
      if (version !== refreshVersion || busy) return;
      renderState(next);
      refreshFailed = false;
    } catch (error) {
      if (version !== refreshVersion || busy) return;
      if (!refreshFailed) toast(message(error), true); refreshFailed = true;
      if (state && state.screen === "dashboard") { text("node-status-label", "Status unavailable"); $("node-status-pill").classList.remove("online"); }
      else { showScreen("loading"); $("loading-screen").replaceChildren(node("h2", "", "Could not open the local node"), node("p", "", message(error))); }
    } finally { refreshPending = false; }
  }
  function scheduleRefresh() {
    const timer = pollingTimer = window.setTimeout(async () => { if (!document.hidden && !busy) await refresh(); if (timer === pollingTimer) scheduleRefresh(); }, state?.starting ? 350 : state?.syncPending ? 1200 : currentTab === "files" && (downloading.size || Object.keys(state?.transfers || {}).length || state?.files?.some(f => /upload pending/i.test(f.status))) ? 900 : 4000);
  }
  function showMnemonic(wallet) {
    if (!wallet || typeof wallet.mnemonic !== "string") throw new Error("Wallet generation did not return a recovery phrase.");
    const words = wallet.mnemonic.trim().split(/\s+/);
    if (words.length !== 12) throw new Error("The generated recovery phrase must have 12 words.");
    $("mnemonic-grid").replaceChildren(...words.map(word => node("li", "", word)));
    $("setup-public-address").value = typeof wallet.address === "string" ? wallet.address : "";
    $("copy-setup-address").disabled = !$("setup-public-address").value;
    // Avoid retaining a second copy in application state or browser storage.
    words.fill(""); mnemonicReady = true; mnemonicRevealed = false;
    concealMnemonic(); $("toggle-mnemonic").disabled = false;
    $("recovery-confirm").checked = $("signing-confirm").checked = false; updateSetupButton();
  }
  function allocationGB() {
    const raw = $("allocation-number").value;
    if (!/^\d{1,5}$/.test(raw)) return null;
    const value = Number(raw);
    return Number.isSafeInteger(value) && value >= Number($("allocation-number").min) && value <= Number($("allocation-number").max) ? value : null;
  }
  function syncAllocation(fromSlider = false) {
    if (fromSlider) $("allocation-number").value = $("allocation").value;
    const gb = allocationGB();
    $("allocation-number").setAttribute("aria-invalid", String(gb === null));
    if (gb !== null) $("allocation").value = String(gb);
    text("allocation-validation", gb === null ? (Number($("allocation-number").max) < Number($("allocation-number").min) ? "This volume cannot reserve the " + $("allocation-number").min + " GB minimum." : "Enter a whole number from " + $("allocation-number").min + " to " + Number($("allocation-number").max).toLocaleString() + " GB.") : "Selected: " + new Intl.NumberFormat().format(gb) + " GB. This reserves real disk space.");
    updateSetupButton();
  }
  function updateSetupButton() {
    const needsConsent = state?.rotating && !$("signing-confirm").checked;
    $("start-node-button").disabled = !native || busy || needsConsent || !mnemonicReady || !mnemonicRevealed || allocationGB() === null || !$("recovery-confirm").checked || $("setup-password").value.length < 12 || $("setup-password").value !== $("setup-password-confirm").value;
  }
  async function prepareSetupWallet() {
    if (mnemonicReady) return;
    try {
      showMnemonic(await withBusy("Preparing your wallet", "Generating your recovery phrase on this computer.", () => call("GenerateWallet")));
    } catch (error) { formError("setup-error", error); }
  }
  async function startNode() {
    formError("setup-error", null);
    if ($("start-node-button").disabled || (state?.rotating && !$("signing-confirm").checked)) return;
    try {
      const next = await withBusy("Starting your node",
        "Reserving disk space, encrypting your wallet and connecting the network. Keep this window open.",
        () => call("StartNode", $("setup-password").value, allocationGB(), "", ""));
      clearSecrets(); renderState(next); toast("Your local node is ready.");
    } catch (error) {
      // Native setup may have persisted a profile or encrypted wallet before a
      // transport failed. Reconcile the screen without creating another wallet.
      try {
        const next = await call("GetState");
        if (next.screen === "unlock" || next.screen === "dashboard") clearSecrets();
        renderState(next);
      } catch (_) { /* Retain the current form if state cannot be read. */ }
      if (state && state.screen === "unlock") formError("unlock-error", error);
      else if (state && state.screen === "dashboard") toast(message(error), true);
      else formError("setup-error", error);
    }
  }
  function walletTab(tab) {
    const receive = tab !== "send";
    $("receive-panel").hidden = !receive; $("send-form").hidden = receive;
    updateTrialControls();
    $("wallet-tab-receive").classList.toggle("selected", receive); $("wallet-tab-send").classList.toggle("selected", !receive);
    text("wallet-dialog-title", receive ? "Receive IBR" : "Send IBR");
    if (!receive) $("send-address").focus();
  }
  function openWallet(tab) { if (!native || !state || !state.address) return; walletTab(tab); dialog("wallet-dialog"); }
  async function copyText(value, input) {
    try {
      if (window.runtime && typeof window.runtime.ClipboardSetText === "function") {
        const success = await window.runtime.ClipboardSetText(value); if (success === false) throw new Error("Could not copy to clipboard.");
      } else if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") await navigator.clipboard.writeText(value);
      else { input.focus(); input.select(); toast("The public value is selected. Use your system copy shortcut."); return; }
      toast("Public value copied.");
    } catch (error) { input.focus(); input.select(); toast(message(error), true); }
  }
  function renderTermLabels(profile) {
    const single = profile.oneTimeStorage || (profile.storageChoice && quote?.untilDeleted);
    text("upload-term", single ? "Pay once. The contract lasts until you delete the file. Availability depends on the hosts keeping their copies." : "This payment covers 30 days of storage.");
    for (const el of document.querySelectorAll("[data-storage-fee]")) {
      const once = el.closest("#retry-dialog") ? (profile.oneTimeStorage || retryFile?.untilDeleted) : single;
      el.textContent = once ? "One-time storage fee" : "Monthly storage cost";
    }
  }
  function showStorageQuote(result) {
    if (!result?.token || amount(result.price) === "—" || amount(result.balance) === "—") throw new Error("Invalid storage quote. Select the file again.");
    quote = result;
    const route = transportNames.get(fileTransport);
    text("quote-route", route ? route + " · Encrypted pieces" : "Automatic storage placement");
    $("quote-puzzle").hidden = !route;
    $("quote-spread").hidden = !state.hourlyPayouts;
    $("quote-placement").hidden = !!route;
    text("quote-name", result.name); text("quote-size", bytes(result.size)); text("quote-price", result.price); text("quote-balance", result.balance + " IBR");
    $("term-choice").hidden = !state.storageChoice;
    $("term-choice").disabled = false;
    $("term-month").checked = !result.untilDeleted;
    $("term-permanent").checked = !!result.untilDeleted;
    renderTermLabels(state);
    updateQuoteApproval();
  }
  function updateQuoteApproval() {
    if (!quote) return;
    const balance = atoms(state.balance) !== null ? state.balance : quote.balance;
    text("quote-balance-label", state.syncPending ? "Local balance · syncing" : "Your confirmed balance");
    text("quote-balance", balance + " IBR");
    const enough = atoms(balance) >= atoms(quote.price);
    $("confirm-upload").disabled = !enough || !spendReady() || !transferReady();
    formError("upload-error", !spendReady() ? "Waiting for ledger synchronization. No payment has been signed." :
      enough ? null : "Your balance is below this quote. Choose another plan or receive IBR before uploading.");
  }
  async function changePlan() {
    if (!quote || !state?.storageChoice || $("term-choice").disabled) return;
    const prev = quote, permanent = $("term-permanent").checked;
    $("confirm-upload").disabled = true; $("term-choice").disabled = true;
    text("quote-price", "…"); formError("upload-error", null);
    try {
      const result = await call("RequoteStorage", prev.token, permanent);
      if (prev !== quote) return;
      if (!!result?.untilDeleted !== permanent) throw new Error("The requested plan is unavailable. Select your file again.");
      showStorageQuote(result);
    } catch (error) {
      if (prev !== quote) return;
      quote = null;
      text("quote-price", "—"); formError("upload-error", error);
    }
  }
  $("term-choice").addEventListener("change", changePlan);
  $("upload-dialog").addEventListener("close", () => { quote = null; });
  function reviewChosenFile() {
    if (!selectedQuote || !state?.running || !transferReady() || document.querySelector("dialog[open]")) return;
    const result = selectedQuote;
    selectedQuote = null;
    $("pending-quote").hidden = true;
    $("upload-zone").disabled = !canSelectFile();
    try {
      showStorageQuote(result);
      dialog("upload-dialog");
    } catch (error) { toast(message(error), true); }
  }
  $("pending-quote").addEventListener("click", reviewChosenFile);
  async function chooseUpload(path) {
    if (busy || !canSelectFile()) return;
    const session = state.address;
    selectingFile = true;
    $("upload-zone").disabled = true;
    try {
      // The picker can open immediately after password verification. Only this
      // callback waits for a usable local ledger, never navigation or polling.
      const result = await (path ? call("QuoteDroppedFile", path) : call("ChooseUpload"));
      if (!result?.token || state?.address !== session) return;
      selectedQuote = result;
      text("pending-quote", "Review selected file · " + result.name);
      $("pending-quote").hidden = false;
      $("pending-quote").disabled = !state.running || !transferReady();
      if (currentTab === "files") reviewChosenFile();
    } catch (error) { toast(message(error), true); }
    finally { selectingFile = false; $("upload-zone").disabled = !canSelectFile(); }
  }
  async function upload() {
    if (!quote || busy || !spendReady() || !transferReady() || $("confirm-upload").disabled) return;
    const currentQuote = quote;
    quote = null;
    formError("upload-error", null); close("upload-dialog");
    try {
      toast("Upload started · " + currentQuote.name);
      const uploaded = await call("Upload", currentQuote.token);
      await refresh(); toast(uploaded.name + " · " + uploaded.status);
    } catch (error) { await refresh(); toast(message(error), true); }
  }
  async function deleteFile(file, pending) {
    if (busy) return;
    if (!pending && !await confirmRemoval("Delete this file?", file.name, "This removes your recovery information and asks the network to delete its stored copies. Offline hosts can acknowledge deletion when they reconnect. Your original file and any copies saved separately remain on disk.", "Delete file")) return;
    try {
      const result = await call("DeleteFile", file.id);
      toast(result);
    } catch (error) {
      toast(message(error), true);
    } finally {
      await refresh();
    }
  }

  async function downloadFile(id) {
    if (busy || !transferReady() || downloading.has(id)) return;
    downloading.add(id);
    renderFiles(state.files || []);
    try {
      const destination = await call("Download", id);
      if (destination) toast("File downloaded and verified.");
    } catch (error) { toast(message(error), true); }
    finally { downloading.delete(id); await refresh(); }
  }
  let backingUp = false;
  async function backupCatalog() {
    if (busy || backingUp) return;
    backingUp = true;
    try { const result = await call("BackupCatalog"); if (result) toast("Encrypted recovery catalog saved. Keep the original files and your recovery backup."); }
    catch (error) { toast(message(error), true); }
    finally { backingUp = false; }
  }
  function configureDrop() {
    // Native Wails supplies absolute paths; browsers must never guess paths from
    // filenames. The backend verifies the selected path before opening any file.
    if (native && window.runtime && typeof window.runtime.OnFileDrop === "function") {
      window.runtime.OnFileDrop((_x, _y, paths) => {
        if (busy || currentTab !== "files" || !Array.isArray(paths) || !paths.length) return;
        if (paths.length !== 1) { toast("Please upload one file at a time so you can review its cost.", true); return; }
        void chooseUpload(paths[0]);
      }, true);
    }
    // Prevent browser navigation when previewing the static frontend.
    if (!native) for (const event of ["dragover", "drop"]) window.addEventListener(event, e => e.preventDefault());
  }

  for (const button of document.querySelectorAll("[data-tab]")) button.addEventListener("click", () => chooseTab(button.dataset.tab));
  document.querySelector(".main-nav").addEventListener("keydown", event => {
    if (["ArrowLeft", "ArrowRight", "ArrowUp", "ArrowDown", "Home", "End"].includes(event.key)) {
      event.preventDefault(); chooseTab(event.key === "Home" ? "host" : event.key === "End" ? "files" : currentTab === "host" ? "files" : "host", true);
    }
  });
  document.querySelector(".brand").addEventListener("click", event => { event.preventDefault(); chooseTab("host"); });
  for (const button of document.querySelectorAll("[data-close]")) button.addEventListener("click", () => close(button.dataset.close));
  $("network-about-info").addEventListener("click", () => dialog("network-about-dialog"));
  $("allocation").addEventListener("input", () => syncAllocation(true));
  $("allocation-number").addEventListener("input", () => syncAllocation());
  for (const button of document.querySelectorAll("[data-allocation]")) button.addEventListener("click", () => { $("allocation-number").value = button.dataset.allocation; syncAllocation(); });
  $("toggle-mnemonic").addEventListener("click", () => {
    if (!mnemonicReady) return;
    if (!$("mnemonic-grid").hidden) { concealMnemonic(); return; }
    $("mnemonic-grid").hidden = false; mnemonicRevealed = true;
    $("toggle-mnemonic").setAttribute("aria-expanded", "true");
    text("toggle-mnemonic", "Hide recovery phrase"); updateSetupButton();
  });
  window.addEventListener("blur", concealMnemonic);
  document.addEventListener("visibilitychange", () => { if (document.hidden) concealMnemonic(); });
  for (const id of ["recovery-confirm", "signing-confirm", "setup-password", "setup-password-confirm"]) $(id).addEventListener("input", updateSetupButton);
  $("start-node-button").addEventListener("click", startNode);
  $("restore-toggle").addEventListener("click", () => { $("restore-form").hidden = !$("restore-form").hidden; if (!$("restore-form").hidden) $("restore-phrase").focus(); });
  $("restore-button").addEventListener("click", async () => {
    if (busy) return; formError("setup-error", null);
    try {
      const phrase = $("restore-phrase").value.trim();
      if (phrase.split(/\s+/).length !== 12) throw new Error("Enter exactly 12 recovery words. The backend verifies the checksum.");
      showMnemonic(await withBusy("Restoring your wallet", "Deriving your wallet and encryption keys locally.", () => call("RestoreWallet", phrase)));
      $("restore-phrase").value = ""; $("restore-form").hidden = true; toast("Wallet restored. Confirm your saved phrase before starting.");
    } catch (error) { formError("setup-error", error); }
  });
  $("unlock-form").addEventListener("submit", async event => {
    event.preventDefault(); if (busy || $("unlock-button").disabled) return;
    formError("unlock-error", null);
    $("unlock-button").disabled = $("unlock-password").disabled = true;
    text("unlock-label", "Verifying wallet…");
    refreshVersion++;
    try {
      const next = await call("Unlock", $("unlock-password").value);
      refreshVersion++;
      clearSecrets();
      renderState(next);
      if (next.starting) { window.clearTimeout(pollingTimer); scheduleRefresh(); }
    } catch (error) { $("unlock-password").value = ""; formError("unlock-error", error); }
    finally {
      $("unlock-button").disabled = $("unlock-password").disabled = false;
      text("unlock-label", "Unlock & start node");
      if (state?.screen === "unlock") $("unlock-password").focus();
    }
  });
  $("wallet-button").addEventListener("click", () => openWallet("receive")); $("receive-button").addEventListener("click", () => openWallet("receive")); $("send-button").addEventListener("click", () => openWallet("send"));
  $("wallet-tab-receive").addEventListener("click", () => walletTab("receive")); $("wallet-tab-send").addEventListener("click", () => walletTab("send"));
  $("trial-receive-button").addEventListener("click", () => openWallet("receive"));
  $("copy-address").addEventListener("click", () => copyText($("receive-address").value, $("receive-address")));
  $("copy-setup-address").addEventListener("click", () => copyText($("setup-public-address").value, $("setup-public-address")));
  $("copy-peer-id").addEventListener("click", () => copyText($("network-peer-id").value, $("network-peer-id")));
  $("copy-genesis-id").addEventListener("click", () => copyText($("network-genesis-id").value, $("network-genesis-id")));
  $("send-form").addEventListener("submit", async event => {
    event.preventDefault(); if (busy || $("confirm-send").disabled) return; formError("send-error", null); $("send-result").hidden = true;
    const address = $("send-address").value.trim(), value = $("send-amount").value.trim();
    try {
      if (!/^ibr1[a-z2-7]+$/.test(address)) throw new Error("Enter a valid IBR public address. Its checksum is verified by the backend.");
      const quantity = atoms(value);
      if (quantity === null || quantity <= 0n) throw new Error("Enter a positive IBR amount with at most 8 decimal places.");
      if (quantity > 75000000n * 100000000n) throw new Error("An amount cannot exceed the 75,000,000 IBR supply cap.");
      if (state && atoms(state.balance) !== null && quantity > atoms(state.balance)) throw new Error("This amount exceeds your confirmed balance.");
      approvingTransfer = true; $("confirm-send").disabled = true;
      const result = await call("Send", address, value);
      $("send-amount").value = ""; text("send-result", (result.status || "Submitted") + (result.txid ? " · " + result.txid : "")); $("send-result").hidden = false;
      await refresh();
    } catch (error) { formError("send-error", error); }
    finally { approvingTransfer = false; $("confirm-send").disabled = !spendReady(); }
  });
  $("upload-zone").addEventListener("click", () => chooseUpload()); $("confirm-upload").addEventListener("click", upload);
  $("backup-button").addEventListener("click", backupCatalog); $("files-backup-button").addEventListener("click", backupCatalog);
  $("import-button").addEventListener("click", async () => {
    if (busy) return;
    try { const result = await withBusy("Restoring your catalog", "Select an encrypted catalog backup. Your wallet verifies it before importing file manifests.", () => call("ImportCatalog")); if (result) { await refresh(); chooseTab("files"); toast(String(result)); } }
    catch (error) { toast(message(error), true); }
  });
  $("confirm-retry").addEventListener("click", async () => {
    if (busy || !retryFile || retrying.has(retryFile.id)) return;
    const file = retryFile;
    retryFile = null;
    close("retry-dialog");
    retrying.add(file.id);
    renderFiles(state.files || []);
    try { const result = await call("RetryStorage", file.id); toast(String(result || "Payment submitted for confirmation.")); }
    catch (error) { toast(message(error), true); }
    finally { retrying.delete(file.id); await refresh(); }
  });
  let governance = null;
  let governanceLoading = false;
  let queuedVoteWindow = null;

  function chainDuration(seconds) {
    if (!Number.isSafeInteger(seconds) || seconds < 0) return "—";
    const units = [["y", 365 * 86400], ["d", 86400], ["h", 3600], ["m", 60], ["s", 1]];
    const parts = [];
    for (const [label, size] of units) {
      const count = Math.floor(seconds / size);
      if (count || parts.length || size === 1) parts.push(count + label);
      seconds %= size;
    }
    return parts.join(" ");
  }

  async function showGovernance() {
    if (governanceLoading || !$("governance-dialog").open) return;
    governanceLoading = true;
    try {
      const value = await call("GetPriceGovernance");
      const isOpen = value.status === "Open";
      const price = v => !v || amount(v) === "—" ? "—" : v + " IBR";
      const percentage = bps => Number.isSafeInteger(bps) ? (bps / 100).toFixed(2) + "%" : "—";
      const utc = timestamp => {
        if (!timestamp) return "—";
        const date = new Date(timestamp);
        return Number.isFinite(date.getTime()) ? date.toISOString().slice(0, 19).replace("T", " ") + " UTC" : "—";
      };
      const rows = [
        ["Current price", price(value.currentPrice)],
        ["Voting", value.status],
        [isOpen ? "Voting opens" : "Next vote opens", utc(value.windowOpensAt)],
        [isOpen ? "Voting closes" : "Next vote closes", utc(value.windowClosesAt)],
        ["Time remaining in confirmed slots", chainDuration(value.secondsRemaining)],
        ["Your wallet", !isOpen ? "Evaluated when voting opens" : value.voted ? "Voted" : value.eligible ? "Eligible" : "Ineligible"]
      ];
      if (isOpen) rows.push(
        ["Confirmed votes", value.voters + " of " + value.eligibleHosts + " eligible wallets"],
        ["Participation by voting power", percentage(value.participationBps)],
        ["Proposed price (weighted median)", price(value.proposedPrice)],
        ["Allowed price range", price(value.minPrice) + " to " + price(value.maxPrice)]
      );
      if (value.previousWindowStartSlot) rows.push(
        ["Previous result", value.result],
        ["Previous confirmed votes", value.previousVoters + " of " + value.previousEligibleHosts + " eligible wallets"],
        ["Previous participation by voting power", percentage(value.previousParticipationBps)],
        ["Previous weighted median", price(value.previousProposedPrice)],
        ["Price before previous decision", price(value.previousPrice)]
      );
      const fragment = document.createDocumentFragment();
      for (const [label, detail] of rows) {
        const pair = node("div", "");
        pair.append(node("dt", "", label), node("dd", "", detail));
        fragment.append(pair);
      }
      $("governance-values").replaceChildren(fragment);
      governance = value;
      $("governance-vote").disabled = !spendReady() || !isOpen || !value.eligible || value.voted || queuedVoteWindow === value.windowStartSlot;
      $("governance-price").disabled = $("governance-vote").disabled;
    } catch (error) {
      governance = null;
      $("governance-vote").disabled = true;
      $("governance-price").disabled = true;
      $("governance-values").replaceChildren();
      text("governance-result", message(error));
    } finally { governanceLoading = false; }
  }
  $("governance-button").addEventListener("click", () => {
    $("governance-vote").disabled = true;
    $("governance-price").disabled = true;
    dialog("governance-dialog");
    text("governance-result", "");
    void showGovernance();
  });
  $("governance-form").addEventListener("submit", async event => {
    event.preventDefault();
    if (!spendReady() || !governance || $("governance-vote").disabled) return;
    const price = $("governance-price").value.trim();
    const quantity = atoms(price);
    if (quantity === null || quantity === 0n) {
      text("governance-result", "Enter a positive IBR amount with up to eight decimal places.");
      return;
    }
    const windowSlot = governance.windowStartSlot;
    $("governance-vote").disabled = true;
    queuedVoteWindow = windowSlot;
    try {
      const tx = await call("VoteStoragePrice", price, windowSlot);
      text("governance-result", "Vote submitted. Transaction " + tx);
    } catch (error) {
      queuedVoteWindow = null;
      text("governance-result", message(error));
    }
    await showGovernance();
  });

  $("overview-button").addEventListener("click", () => dialog("overview-dialog"));
  $("edit-allocation").addEventListener("click", () => {
    const min = state.allocationMinGB;
    const max = state.allocationMaxGB;
    const input = $("space-gb");
    input.min = min;
    input.max = max;
    input.value = Math.floor(state.capacity / 1e9);
    text("space-limits", "Available range: " + min.toLocaleString() + "–" + max.toLocaleString() + " GB. The minimum protects hosted data. You can reserve up to half this volume.");
    text("space-error", "");
    dialog("space-dialog");
  });
  $("space-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    if (busy || $("space-save").disabled) return;
    $("space-save").disabled = true;
    text("space-error", "Updating the disk reservation…");
    try {
      renderState(await call("ResizeAllocation", Number($("space-gb").value)));
      close("space-dialog");
      toast("Storage allocation updated.");
    } catch (error) {
      text("space-error", message(error));
    } finally { $("space-save").disabled = false; }
  });
  $("export-peer-hints").addEventListener("click", async () => {
    if (exportingPeer || !state?.rotating || !state.running) return;
    exportingPeer = $("export-peer-hints").disabled = true;
    formError("export-peer-error", null);
    $("export-peer-result").hidden = true;
    try {
      const saved = await call("ExportPeerHints");
      if (saved) {
        text("export-peer-result", "Contact saved. Share the file only if you want others to find this node.");
        $("export-peer-result").hidden = false;
      }
    } catch (error) {
      formError("export-peer-error", error);
    } finally {
      exportingPeer = false;
      $("export-peer-hints").disabled = !state?.running;
    }
  });
  $("validator-details").addEventListener("click", () => $("network-button").click());
  $("network-button").addEventListener("click", () => {
    formError("export-peer-error", null);
    $("export-peer-result").hidden = true;
    dialog("network-dialog");
  });
  $("stop-node-button").addEventListener("click", async () => {
    if (busy) return; close("network-dialog");
    try { await withBusy("Stopping your local node", "Closing peer connections and syncing your encrypted storage.", () => call("ShutdownNode")); clearSecrets(); await refresh(); toast("Node stopped. Rewards are paused."); }
    catch (error) { toast(message(error), true); }
  });
  // Private delivery: quotes and payment amounts are authoritative decimal strings.
  let parcelPath = "", parcelQuote = null, parcelPreviewID = "";
  let draftRevision = 0;
  const parcelResetQuote = () => { draftRevision++; parcelQuote = null; $("parcel-review").hidden = true; };
  const parcelResetPreview = () => { parcelPreviewID = ""; text("parcel-preview-text", ""); text("parcel-preview-name", ""); $("parcel-preview").hidden = true; $("parcel-save").hidden = true; };
  let parcelPolling = false;
  let parcelListRequest = 0;
  let readAddress = "", readIDs = new Set();
  function showUnread(inbox) {
    if (readAddress !== state.address) {
      readAddress = state.address;
      try { readIDs = new Set(JSON.parse(localStorage.getItem("read-messages/" + readAddress) || "[]")); }
      catch (_) { readIDs = new Set(); }
    }
    const count = inbox.reduce((n, item) => n + (readIDs.has(item.id) ? 0 : 1), 0);
    const badge = $("message-count");
    badge.hidden = count === 0;
    badge.textContent = String(count);
    badge.setAttribute("aria-label", count + " unread messages");
  }
  function markRead(id, inbox) {
    const currentIDs = new Set(inbox.map(item => item.id));
    readIDs = new Set([...readIDs].filter(value => currentIDs.has(value)));
    readIDs.add(id);
    try { localStorage.setItem("read-messages/" + readAddress, JSON.stringify([...readIDs])); }
    catch (_) { /* Ephemeral webviews retain read state until shutdown. */ }
    showUnread(inbox);
  }
  async function recallParcel(item) {
    if (busy || recalling.has(item.id)) return;
    if (!item.recallPending) {
      const target = item.recipient ? `To ${item.recipient} · ${item.id}` : item.id;
      const ok = await confirmRemoval("Recall this delivery?", target, "This removes the message and attachment from Brivacoin when the recipient acknowledges your request. Copies already exported or backed up remain with their holder. Confirmed fees and gifts stay on the ledger.", "Recall delivery");
      if (!ok) return;
    }
    formError("parcel-error", null);
    $("parcel-action-result").hidden = true;
    try {
      recalling.add(item.id);
      const result = await call("RecallParcel", item.id);
      text("parcel-action-result", result);
      $("parcel-action-result").hidden = false;
    } catch (error) {
      formError("parcel-error", error);
    } finally {
      recalling.delete(item.id);
      try { await refreshParcels(); } catch (error) { formError("parcel-error", error); }
    }
  }

  function localDeleteButton(items, inbox, bulk = false) {
    const label = bulk ? "Delete all from Inbox" : inbox ? "Delete from Inbox" : "Delete sent copy";
    const button = node("button", "button danger small", label);
    button.type = "button";
    button.addEventListener("click", async () => {
      const target = bulk ? items.length + " received messages" : items[0].id;
      const detail = inbox
        ? "This removes the selected messages and their attachments from your Inbox. Saved files and the sender’s copies are kept."
        : "This removes your sent copy and its Recall button. The recipient keeps the message and attachment.";
      if (!await confirmRemoval(label + "?", target, detail, "Delete")) return;
      button.disabled = true;
      try {
        for (const item of items) {
          await call(inbox ? "DeleteInboxParcel" : "DeleteOutboxParcel", item.id);
          if (inbox && parcelPreviewID === item.id) parcelResetPreview();
        }
      } catch (error) { formError("parcel-error", error); }
      finally {
        try { await refreshParcels(); } catch (error) { formError("parcel-error", error); }
        button.disabled = false;
      }
    });
    return button;
  }

  async function refreshParcels() {
    const request = ++parcelListRequest;
    const address = state.address;
    const [outbox, inbox] = await Promise.all([call("ParcelOutbox"), call("ParcelInbox")]);
    if (request !== parcelListRequest || state?.address !== address || !$("parcel-dialog").open) return [];
    showUnread(inbox || []);
    const out = $("parcel-outbox"), inc = $("parcel-inbox");
    out.replaceChildren();
    inc.replaceChildren();
    for (const item of outbox || []) {
      const row = node("div", "quote-balance parcel-row");
      const summary = node("div", "parcel-summary");
      summary.append(node("span", "", item.id.slice(0, 12) + "… · " + item.status));
      if (item.recipient) summary.append(node("small", "", "To " + item.recipient));
      const actions = node("div", "parcel-actions");
      if (!item.recallPending && item.status !== "Delivered" && !item.status.includes("conflict")) {
        const deliver = node("button", "button secondary small", "Retry / deliver");
        deliver.addEventListener("click", async () => {
          if (busy) return;
          try {
            formError("parcel-error", null);
            deliver.disabled = true;
            const result = await call("RetryParcel", item.id);
            toast(result);
            await refreshParcels();
          } catch (e) {
            formError("parcel-error", e);
            deliver.disabled = false;
          }
        });
        actions.append(deliver);
      }
      const recall = node("button", item.recallPending ? "button secondary small" : "button danger small", item.recallPending ? "Check recall" : "Recall");
      recall.type = "button";
      recall.addEventListener("click", () => recallParcel(item));
      actions.append(recall);
      if (item.status === "Delivered") actions.append(localDeleteButton([item], false));
      row.append(summary, actions);
      out.append(row);
    }
    const received = inbox || [];
    if (parcelPreviewID && !received.some(item => item.id === parcelPreviewID)) parcelResetPreview();
    if (received.length > 1) inc.append(localDeleteButton(received, true, true));
    for (const item of received) {
      const row = node("div", "quote-balance parcel-row");
      row.append(node("span", "parcel-summary", item.sender));
      const decrypt = node("button", "button secondary small", "Decrypt");
      decrypt.addEventListener("click", async () => {
        try {
          parcelResetPreview();
          parcelPreviewID = item.id;
          const p = await call("ReadParcel", item.id);
          if (parcelPreviewID !== item.id || !$("parcel-dialog").open) return;
          markRead(item.id, received);
          text("parcel-preview-text", p.text);
          text("parcel-preview-name", p.name ? p.name + " · " + bytes(p.size) : "No attachment");
          $("parcel-preview").hidden = false;
          $("parcel-save").hidden = !p.name;
        } catch (e) {
          if (parcelPreviewID === item.id) parcelResetPreview();
          formError("parcel-error", e);
        }
      });
      const actions = node("div", "parcel-actions");
      actions.append(decrypt, localDeleteButton([item], true));
      row.append(actions);
      inc.append(row);
    }
    if (!out.childElementCount) out.append(node("p", "small-note", "No outgoing deliveries."));
    if (!inc.childElementCount) inc.append(node("p", "small-note", "No received deliveries."));
    return outbox || [];
  }
  for (const button of document.querySelectorAll("[data-parcel-view]")) {
    button.addEventListener("click", async () => {
      const view = button.dataset.parcelView;
      for (const name of ["inbox","outbox","compose"]) $("parcel-" + name + "-panel").hidden = name !== view;
      text("parcel-title", button.textContent);
      formError("parcel-error", null);
      $("parcel-action-result").hidden = true;
      parcelResetPreview();
      dialog("parcel-dialog");
      if (view !== "compose") {
        try { await refreshParcels(); } catch (e) { formError("parcel-error", e); }
      }
    });
  }
  for(const id of ["parcel-recipient","parcel-text","parcel-gift"])$(id).addEventListener("input",parcelResetQuote);
  $("parcel-pick").addEventListener("click",async()=>{try{const p=await call("PickParcelAttachment");if(p){parcelPath=p;text("parcel-attachment",p.split(/[\\/]/).pop());parcelResetQuote();}}catch(e){formError("parcel-error",e);}});
  $("parcel-clear").addEventListener("click",()=>{parcelPath="";text("parcel-attachment","No file selected");parcelResetQuote();});
  $("parcel-quote").addEventListener("click", async () => {
    parcelResetQuote();
    const revision = draftRevision;
    formError("parcel-error", null);
    try {
      const q = await call("PrepareParcel", $("parcel-recipient").value.trim(), $("parcel-text").value, parcelPath, $("parcel-gift").value.trim());
      if (revision !== draftRevision) return;
      parcelQuote = q;
      text("parcel-fee", q.fee + " IBR"); text("parcel-gift-value", q.gift + " IBR"); text("parcel-total", q.total + " IBR");
      text("parcel-target", "Pay for encrypted delivery to " + q.recipient + " · " + bytes(q.size));
      $("parcel-review").hidden = false;
    } catch (error) { if (revision === draftRevision) formError("parcel-error", error); }
  });
  $("parcel-pay").addEventListener("click", async () => {
    if (!parcelQuote || !spendReady()) return;
    const q = parcelQuote;
    parcelResetQuote();
    const revision = draftRevision;
    try {
      formError("parcel-error", null);
      const result = await call("PayParcel", q.token);
      if (revision === draftRevision) {
        $("parcel-text").value = ""; $("parcel-gift").value = "0"; parcelPath = ""; text("parcel-attachment", "No file selected");
      }
      toast(result.status);
      await refreshParcels();
    } catch (error) { formError("parcel-error", error); }
  });
  $("parcel-save").addEventListener("click",async()=>{try{if(parcelPreviewID){const path=await call("SaveParcelAttachment",parcelPreviewID);if(path)toast("Attachment saved. It has not been opened.");}}catch(e){formError("parcel-error",e);}});
  $("parcel-dialog").addEventListener("close",()=>{parcelResetQuote();parcelResetPreview();$("parcel-text").value="";$("parcel-recipient").value="";$("parcel-gift").value="0";parcelPath="";text("parcel-attachment","No file selected");});
  const parcelTimer = window.setInterval(async () => {
    if (!native || !state || !state.running || busy || parcelPolling || $("removal-dialog").open || $("parcel-pay").disabled) return;
    parcelPolling = true;
    try {
      if ($("parcel-dialog").open) await refreshParcels();
      else {
        const address = state.address;
        const inbox = await call("ParcelInbox");
        if (state?.address === address && !$("parcel-dialog").open) showUnread(inbox || []);
      }
    } catch (_) { /* Existing saved payment remains retryable; no second fee. */ }
    finally { parcelPolling = false; }
  }, 5000);
  window.addEventListener("beforeunload", () => { clearSecrets(); window.clearInterval(parcelTimer); if (pollingTimer !== null) window.clearTimeout(pollingTimer); if (native && window.runtime && typeof window.runtime.OnFileDropOff === "function") window.runtime.OnFileDropOff(); });

  async function initialize() {
    chooseTab("host"); configureDrop();
    if (!native) {
      $("preview-banner").hidden = false;
      renderState({ screen: "dashboard", running: false, files: [], payouts: [], logs: [] });
      if (window.WailsInvoke) toast("The desktop runtime is present, but App bindings are unavailable. Check the desktop build.", true);
      return;
    }
    await refresh();
    if (state && state.screen === "setup") {
      await prepareSetupWallet();
    }
    scheduleRefresh();
  }
  void initialize();
})();
