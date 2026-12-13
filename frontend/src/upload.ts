// Progressive enhancement for the upload page. Without this script the form
// still works: it posts normally and the server answers with a result page.
// This adds drag and drop, a progress bar and an in-place list of what was
// received (with SHA-256), all on a single request so a one-use drop-box link
// is not spent twice.
//
// Security rules for this file: never use innerHTML/outerHTML/eval. Everything
// that comes from the page or the server goes in through textContent. The
// strict CSP (script-src 'self', no inline) enforces the same in the browser.

interface Received {
  name: string;
  size: number;
  sha256: string;
}

/** Narrows an unknown JSON value to the server's response shape. */
export function parseReceived(data: unknown): Received[] {
  if (typeof data !== "object" || data === null || !("files" in data)) return [];
  const files = data.files;
  if (!Array.isArray(files)) return [];
  const out: Received[] = [];
  for (const f of files) {
    if (typeof f !== "object" || f === null) continue;
    const { name, size, sha256 } = f as { name?: unknown; size?: unknown; sha256?: unknown };
    if (typeof name === "string" && typeof size === "number" && typeof sha256 === "string") {
      out.push({ name, size, sha256 });
    }
  }
  return out;
}

export function humanSize(n: number): string {
  if (n < 1024) return `${String(n)} B`;
  let v = n / 1024;
  let last = "KiB";
  for (const u of ["KiB", "MiB", "GiB", "TiB"]) {
    last = u;
    if (v < 1024 || u === "TiB") break;
    v /= 1024;
  }
  return `${v.toFixed(1)} ${last}`;
}

function byId<T extends HTMLElement>(id: string, ctor: new () => T): T | null {
  const el = document.getElementById(id);
  return el instanceof ctor ? el : null;
}

function cell(cls: string, text: string, code = false): HTMLTableCellElement {
  const td = document.createElement("td");
  td.className = cls;
  if (code) {
    const c = document.createElement("code");
    c.textContent = text;
    td.appendChild(c);
  } else {
    td.textContent = text;
  }
  return td;
}

function init(): void {
  const form = byId("up", HTMLFormElement);
  const input = byId("files", HTMLInputElement);
  const bar = byId("bar", HTMLProgressElement);
  const status = document.getElementById("status");
  const progress = document.getElementById("progress");
  const table = document.getElementById("recv");
  const tbody = table?.querySelector("tbody");
  if (!form || !input || !bar || !status || !progress || !table || !tbody) return;
  document.documentElement.classList.add("js");
  const max = Number(form.dataset["max"] ?? "0");
  let busy = false;

  const say = (msg: string, bad = false): void => {
    progress.hidden = false;
    status.textContent = msg;
    status.className = bad ? "bad" : "";
  };

  const addRows = (recs: Received[]): void => {
    const now = new Date().toISOString().slice(11, 19);
    for (const r of recs) {
      const tr = document.createElement("tr");
      tr.append(cell("c-name", r.name), cell("c-size", humanSize(r.size)), cell("c-hash", r.sha256, true), cell("c-date", now));
      tbody.prepend(tr);
    }
    table.hidden = false;
    const h = document.getElementById("rh");
    if (h) h.hidden = false;
  };

  const send = (files: File[]): void => {
    if (busy || files.length === 0) return;
    const total = files.reduce((n, f) => n + f.size, 0);
    // Checked before sending so a too-big batch does not use up a one-time link.
    if (max > 0 && total > max) {
      say(`Too large: ${humanSize(total)} is over the ${humanSize(max)} limit.`, true);
      return;
    }
    const fd = new FormData();
    for (const f of files) fd.append("file", f, f.name);
    const xhr = new XMLHttpRequest();
    xhr.open("POST", form.action);
    xhr.setRequestHeader("Accept", "application/json");
    xhr.upload.addEventListener("progress", (ev) => {
      if (!ev.lengthComputable) return;
      bar.value = Math.round((ev.loaded / ev.total) * 100);
      say(`Uploading ${String(bar.value)}%`);
    });
    xhr.addEventListener("load", () => {
      busy = false;
      if (xhr.status === 201) {
        let recs: Received[] = [];
        try {
          recs = parseReceived(JSON.parse(xhr.responseText) as unknown);
        } catch {
          // fall through: the upload worked even if the reply was unreadable
        }
        bar.value = 100;
        say(`Done: ${String(recs.length || files.length)} file(s) sent.`);
        addRows(recs);
        form.reset();
      } else {
        say(`Failed (${String(xhr.status)}): ${xhr.responseText.slice(0, 100)}`, true);
      }
    });
    xhr.addEventListener("error", () => {
      busy = false;
      say("Network error.", true);
    });
    busy = true;
    bar.value = 0;
    say("Starting…");
    xhr.send(fd);
  };

  form.addEventListener("submit", (ev) => {
    ev.preventDefault();
    send(Array.from(input.files ?? []));
  });

  const over = (on: boolean) => (ev: Event): void => {
    ev.preventDefault();
    form.classList.toggle("over", on);
  };
  form.addEventListener("dragover", over(true));
  form.addEventListener("dragleave", over(false));
  form.addEventListener("drop", (ev) => {
    over(false)(ev);
    const dropped = ev.dataTransfer?.files;
    if (dropped && dropped.length > 0) send(Array.from(dropped));
  });
}

init();
