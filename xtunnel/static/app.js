"use strict";
const $ = (id) => document.getElementById(id);
let prints = null;
let timer = null;
let filled = false;

function showError(text) {
  $("error").textContent = text || "";
  $("error").hidden = !text;
}

async function call(path, body) {
  const options = body === undefined ? {} : {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-XTunnel": "1" },
    body: JSON.stringify(body),
  };
  let response;
  try {
    response = await fetch(path, options);
  } catch {
    throw new Error("ارتباط با پنل قطع شد؛ تونل SSH را بررسی کن.");
  }
  const data = await response.json();
  if (response.status === 401) {
    showLogin();
    throw new Error("");
  }
  if (!response.ok) throw new Error(data.error);
  return data;
}

// Runs an action with its button disabled, and shows any error.
async function act(button, work) {
  showError("");
  button.disabled = true;
  try {
    await work();
  } catch (error) {
    showError(error.message);
  } finally {
    button.disabled = false;
  }
}

function showLogin() {
  clearTimeout(timer);
  $("app").hidden = true;
  $("login").hidden = false;
}

function resetConfirm() {
  prints = null;
  $("confirm").hidden = true;
  $("scan").hidden = false;
}

const STATUS = {
  active: "فعال", disabled: "متوقف", expired: "زمان تمام شده", quota: "حجم تمام شده",
};

function el(tag, text, className) {
  const node = document.createElement(tag);
  if (text) node.textContent = text;
  if (className) node.className = className;
  return node;
}

const gigabytes = (bytes) => (bytes / 1024 ** 3).toLocaleString("fa", { maximumFractionDigits: 2 });
const expiryText = (client) => client.expires
  ? new Date(client.expires * 1000).toLocaleDateString("fa-IR") : "نامحدود";
const quotaText = (client) => client.quota ? `${gigabytes(client.quota)} گیگابایت` : "نامحدود";

function copyButton(label, text) {
  const button = el("button", label);
  button.disabled = !text;
  button.onclick = () => act(button, async () => {
    await navigator.clipboard.writeText(text);
    button.textContent = "کپی شد";
    setTimeout(() => { button.textContent = label; }, 1500);
  });
  return button;
}

// The text to send to a customer.
function customerMessage(client) {
  const lines = [`اشتراک: ${client.name}`, `اعتبار تا: ${expiryText(client)}`,
    `حجم: ${quotaText(client)}`, "", "کانفیگ اصلی:", client.link];
  if (client.game_link) lines.push("", "کانفیگ گیم (UDP):", client.game_link);
  return lines.join("\n");
}

async function updateClient(client, change) {
  await call("/api/clients/update", { name: client.name, ...change });
  await refresh(true);
}

function field(label, name, value) {
  const wrap = el("label", label + " ");
  const input = el("input");
  Object.assign(input, { name, value, dir: "ltr", inputMode: "decimal" });
  wrap.append(input);
  return wrap;
}

function editor(client) {
  const box = el("details");
  const form = el("form", "", "row");
  const left = client.expires
    ? Math.max(1, Math.ceil((client.expires - Date.now() / 1000) / 86400)) : "";
  const reset = el("label", "", "check");
  const resetInput = el("input");
  Object.assign(resetInput, { type: "checkbox", name: "reset" });
  reset.append(resetInput, "صفر شدن مصرف");
  const save = el("button", "ذخیره", "primary");
  form.append(field("اعتبار از امروز (روز)", "days", left),
    field("حجم کل (گیگابایت)", "quota_gb", client.quota ? +(client.quota / 1024 ** 3).toFixed(2) : ""),
    reset, save);
  form.onsubmit = (event) => {
    event.preventDefault();
    const { days, quota_gb } = form.elements;
    const change = { quota_gb: quota_gb.value, reset: resetInput.checked };
    // Untouched days must not move the expiry date.
    if (days.value !== String(left) || client.status === "expired") change.days = days.value;
    act(save, () => updateClient(client, change));
  };
  box.append(el("summary", "تمدید و ویرایش"), form);
  return box;
}

function renderClients(clients) {
  $("clients").replaceChildren(...clients.map((client) => {
    const item = el("li");
    const title = el("div");
    const off = client.status === "active" ? "" : " off";
    title.append(el("strong", client.name), el("span", STATUS[client.status], "badge" + off));
    const usage = el("p", `مصرف ${gigabytes(client.used)} از ${quotaText(client)}، اعتبار تا ${expiryText(client)}`);
    const row = el("div", "", "row");
    const toggle = el("button", client.enabled ? "توقف" : "فعال کردن");
    toggle.onclick = () => act(toggle, () => updateClient(client, { enabled: !client.enabled }));
    const remove = el("button", "حذف", "danger");
    remove.onclick = () => {
      if (!confirm(`مشتری ${client.name} حذف شود؟ کانفیگش از کار می‌افتد.`)) return;
      act(remove, async () => {
        await call("/api/clients/remove", { name: client.name });
        await refresh(true);
      });
    };
    row.append(copyButton("کپی پیام مشتری", client.link && customerMessage(client)),
      copyButton("کپی کانفیگ", client.link));
    if (client.game_link) row.append(copyButton("کپی کانفیگ گیم", client.game_link));
    row.append(toggle, remove);
    item.append(title, usage, row, editor(client));
    item.dataset.name = client.name.toLowerCase();
    return item;
  }));
  $("search").hidden = clients.length < 8;
  if ($("search").hidden) $("search").value = "";
  filterClients();
}

function filterClients() {
  const wanted = $("search").value.trim().toLowerCase();
  for (const item of $("clients").children) item.hidden = !item.dataset.name.includes(wanted);
}
$("search").oninput = filterClients;

let shownClients = "";
function render(state, force) {
  $("login").hidden = true;
  $("app").hidden = false;
  const { tunnel, job } = state;
  $("st-service").textContent = state.service ? "در حال اجرا" : tunnel ? "متوقف" : "ساخته نشده";
  $("st-entry").textContent = tunnel ? `${tunnel.iran_host}:${tunnel.port}` : "—";
  $("st-exit").textContent = state.exit ? `${state.exit.host} (${state.exit.xray})` : "—";
  $("st-game").textContent = state.game ? `${tunnel.iran_host}:${state.game.port}` : "—";
  $("probe").disabled = !tunnel;
  $("probe-game").hidden = !state.game;
  const form = $("exit-form").elements;
  if (!filled) {
    filled = true;
    form.xray.value = state.default_xray;
    if (tunnel) {
      form.iran_host.value = tunnel.iran_host;
      form.port.value = tunnel.port;
      form.sni.value = tunnel.sni;
    }
    if (state.exit) form.host.value = state.exit.host;
    if (state.game) {
      form.game.checked = true;
      form.game_port.value = state.game.port;
      form.game_exit_port.value = state.game.exit_port;
    }
    $("game-fields").hidden = !form.game.checked;
  }
  const clients = JSON.stringify(state.clients);
  // Do not redraw under someone who is typing in an open editor.
  if (clients !== shownClients && (force || !document.querySelector("#clients details[open]"))) {
    shownClients = clients;
    renderClients(state.clients);
  }
  $("job").hidden = !(job.running || job.done || job.error);
  $("job-log").replaceChildren(...job.log.map((line) => {
    const item = document.createElement("li");
    item.textContent = line;
    return item;
  }));
  $("job-state").className = job.error ? "error" : "";
  $("job-state").textContent = job.running ? "در حال انجام…" : job.error || (job.done ? "تمام شد." : "");
  for (const id of ["scan", "deploy", "remove"]) $(id).disabled = job.running;
  clearTimeout(timer);
  timer = setTimeout(() => refresh().catch((e) => showError(e.message)), job.running ? 1500 : 30000);
}

async function refresh(force) {
  render(await call("/api/state"), force);
}

$("exit-form").elements.game.onchange = (event) => {
  $("game-fields").hidden = !event.target.checked;
};

$("login-form").onsubmit = (event) => {
  event.preventDefault();
  const form = event.target;
  act(event.submitter, async () => {
    const password = form.elements.password.value;
    form.reset();
    await call("/api/login", { password });
    await refresh();
  });
};

$("logout").onclick = (event) => act(event.target, async () => {
  await call("/api/logout", {});
  showLogin();
});

$("exit-form").onsubmit = (event) => {
  event.preventDefault();
  act($("scan"), async () => {
    const { host, ssh_port } = event.target.elements;
    const result = await call("/api/scan", { host: host.value, ssh_port: ssh_port.value });
    prints = result.prints;
    $("prints").textContent = prints.join("\n");
    $("confirm").hidden = false;
    $("scan").hidden = true;
  });
};

for (const name of ["host", "ssh_port"]) {
  $("exit-form").elements[name].addEventListener("input", resetConfirm);
}

async function startJob(path) {
  const form = $("exit-form");
  await call(path, { ...Object.fromEntries(new FormData(form)), prints });
  form.elements.password.value = "";
  form.elements.key.value = "";
  resetConfirm();
  await refresh();
}

$("deploy").onclick = (event) => act(event.target, () => startJob("/api/deploy"));
$("remove").onclick = (event) => {
  if (confirm("تونل از هر دو سرور حذف شود؟")) act(event.target, () => startJob("/api/remove"));
};

for (const id of ["probe", "probe-game"]) {
  $(id).onclick = (event) => act(event.target, async () => {
    $("probe-result").textContent = "";
    const { ms } = await call("/api/probe", { game: id === "probe-game" });
    $("probe-result").textContent = `وصل است، ${ms} میلی‌ثانیه`;
  });
}

$("client-form").onsubmit = (event) => {
  event.preventDefault();
  const form = event.target;
  act(event.submitter, async () => {
    await call("/api/clients/add", Object.fromEntries(new FormData(form)));
    form.reset();
    await refresh(true);
  });
};

refresh().catch((error) => showError(error.message));
