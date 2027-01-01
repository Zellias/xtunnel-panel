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

function renderClients(clients) {
  $("clients").replaceChildren(...clients.map((client) => {
    const item = document.createElement("li");
    const name = document.createElement("span");
    name.textContent = client.name;
    const copy = document.createElement("button");
    copy.textContent = "کپی لینک";
    copy.disabled = !client.link;
    copy.onclick = () => act(copy, async () => {
      await navigator.clipboard.writeText(client.link);
      copy.textContent = "کپی شد";
      setTimeout(() => { copy.textContent = "کپی لینک"; }, 1500);
    });
    const remove = document.createElement("button");
    remove.textContent = "حذف";
    remove.className = "danger";
    remove.onclick = () => {
      if (!confirm(`کاربر ${client.name} حذف شود؟ لینکش از کار می‌افتد.`)) return;
      act(remove, async () => {
        await call("/api/clients/remove", { name: client.name });
        await refresh();
      });
    };
    item.append(name, copy, remove);
    return item;
  }));
}

let shownClients = "";
function render(state) {
  $("login").hidden = true;
  $("app").hidden = false;
  const { tunnel, job } = state;
  $("st-service").textContent = state.service ? "در حال اجرا" : tunnel ? "متوقف" : "ساخته نشده";
  $("st-entry").textContent = tunnel ? `${tunnel.iran_host}:${tunnel.port}` : "—";
  $("st-exit").textContent = state.exit ? `${state.exit.host} (${state.exit.xray})` : "—";
  $("probe").disabled = !tunnel;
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
  }
  const clients = JSON.stringify(state.clients);
  if (clients !== shownClients) {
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
  if (job.running) timer = setTimeout(() => refresh().catch((e) => showError(e.message)), 1500);
}

async function refresh() {
  render(await call("/api/state"));
}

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

$("probe").onclick = (event) => act(event.target, async () => {
  $("probe-result").textContent = "";
  const { ms } = await call("/api/probe", {});
  $("probe-result").textContent = `وصل است، ${ms} میلی‌ثانیه`;
});

$("client-form").onsubmit = (event) => {
  event.preventDefault();
  const form = event.target;
  act(event.submitter, async () => {
    await call("/api/clients/add", { name: form.elements.name.value });
    form.reset();
    await refresh();
  });
};

refresh().catch((error) => showError(error.message));
