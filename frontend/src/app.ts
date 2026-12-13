// Progressive enhancement for the directory listing. The page is complete
// without this script (plain links, server-side sorting, ?hash= links); this
// adds a live filter, in-place sorting, copy-as-command and an inline hash.
//
// Security rules for this file: never use innerHTML/outerHTML/eval. All text
// from the page or the server goes in through textContent. The strict CSP
// (script-src 'self', no inline) enforces the same on the browser side.

type Format = "curl" | "wget" | "powershell" | "certutil";
type SortKey = "name" | "size" | "date";

const FORMATS: readonly Format[] = ["curl", "wget", "powershell", "certutil"];

/** POSIX shell single-quote: close, escape the quote, reopen. */
export function shQuote(s: string): string {
  return "'" + s.replace(/'/g, "'\\''") + "'";
}

/** PowerShell single-quote: a literal quote is doubled. */
export function psQuote(s: string): string {
  return "'" + s.replace(/'/g, "''") + "'";
}

/** Safe local file name taken from a URL path. */
export function fileNameOf(url: URL): string {
  const last = url.pathname.split("/").filter((p) => p !== "").pop() ?? "download";
  let name = last;
  try {
    name = decodeURIComponent(last);
  } catch {
    // keep the still-encoded name
  }
  // Drop characters that are special to shells or illegal in Windows names.
  const cleaned = Array.from(name, (ch) => (ch.charCodeAt(0) < 0x20 || '"<>|*?\\/:'.includes(ch) ? "_" : ch)).join("");
  return cleaned === "" ? "download" : cleaned;
}

/** Builds the download one-liner. `url` must be absolute. */
export function buildCommand(fmt: Format, url: URL): string {
  const href = url.href;
  const name = fileNameOf(url);
  const insecure = url.protocol === "https:";
  switch (fmt) {
    case "curl":
      return `curl ${insecure ? "-k " : ""}-fLO ${shQuote(href)}`;
    case "wget":
      return `wget ${insecure ? "--no-check-certificate " : ""}${shQuote(href)}`;
    case "powershell":
      return `iwr ${psQuote(href)} -OutFile ${psQuote(name)}`;
    case "certutil":
      return `certutil -urlcache -split -f "${href.replace(/"/g, "%22")}" "${name}"`;
  }
}

async function copyText(text: string): Promise<boolean> {
  if (window.isSecureContext && typeof navigator.clipboard !== "undefined") {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // fall through to the legacy path
    }
  }
  // Plain-HTTP pages on a remote IP are not a secure context, so there is no
  // async clipboard API; use a temporary textarea instead.
  const ta = document.createElement("textarea");
  ta.value = text;
  ta.className = "clip";
  ta.setAttribute("readonly", "");
  document.body.appendChild(ta);
  ta.select();
  try {
    // Deprecated but the only option off a secure context (plain HTTP).
    // eslint-disable-next-line @typescript-eslint/no-deprecated
    return document.execCommand("copy");
  } catch {
    return false;
  } finally {
    ta.remove();
  }
}

function flash(el: HTMLElement, text: string): void {
  const prev = el.dataset["label"] ?? el.textContent;
  el.dataset["label"] = prev;
  el.textContent = text;
  window.setTimeout(() => {
    el.textContent = el.dataset["label"] ?? prev;
  }, 1200);
}

function selectValue<T extends string>(id: string, allowed: readonly T[], fallback: T): () => T {
  const el = document.getElementById(id);
  return () => {
    const v = el instanceof HTMLSelectElement ? el.value : "";
    return allowed.find((a) => a === v) ?? fallback;
  };
}

function init(): void {
  const body = document.querySelector("table.files > tbody");
  if (!body) return;
  document.documentElement.classList.add("js");

  const getFormat = selectValue<Format>("fmt", FORMATS, "curl");
  const getAlgo = selectValue("algo", ["sha256", "sha512", "sha1", "md5"] as const, "sha256");
  const rows = (): HTMLTableRowElement[] =>
    Array.from(body.querySelectorAll<HTMLTableRowElement>("tr")).filter((r) => r.dataset["name"] !== undefined);

  // Copy button on every file row.
  for (const row of rows()) {
    if (row.dataset["dir"] === "1") continue;
    const link = row.querySelector<HTMLAnchorElement>("a.name");
    const cell = row.querySelector<HTMLElement>("td.c-act");
    if (!link || !cell) continue;
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "copy";
    btn.textContent = "copy";
    btn.title = "Copy a download command";
    btn.addEventListener("click", () => {
      const cmd = buildCommand(getFormat(), new URL(link.href, window.location.href));
      void copyText(cmd).then((ok) => {
        flash(btn, ok ? "copied" : "failed");
      });
    });
    cell.prepend(btn);
  }

  // Inline hash instead of navigating to the plain-text answer.
  body.addEventListener("click", (ev) => {
    const target = ev.target;
    if (!(target instanceof HTMLAnchorElement) || !target.classList.contains("hash")) return;
    ev.preventDefault();
    const url = new URL(target.href, window.location.href);
    url.searchParams.set("hash", getAlgo());
    const cell = target.parentElement;
    if (!cell) return;
    let out = cell.querySelector<HTMLElement>(".hashout");
    if (!out) {
      out = document.createElement("code");
      out.className = "hashout";
      cell.append(out);
    }
    const slot = out;
    slot.textContent = "…";
    fetch(url, { credentials: "same-origin", cache: "no-store" })
      .then(async (res) => {
        const text = (await res.text()).trim();
        if (!res.ok) {
          slot.textContent = text;
          return;
        }
        const sum = text.split(/\s+/)[0] ?? text;
        slot.textContent = sum;
        slot.title = `${getAlgo()} (click to copy)`;
        slot.onclick = () => {
          void copyText(sum).then((ok) => {
            if (ok) flash(slot, "copied");
          });
        };
      })
      .catch(() => {
        slot.textContent = "request failed";
      });
  });

  // Live filter.
  const filter = document.getElementById("filter");
  const count = document.querySelector<HTMLElement>(".count");
  if (filter instanceof HTMLInputElement) {
    filter.addEventListener("input", () => {
      const q = filter.value.trim().toLowerCase();
      let shown = 0;
      for (const row of rows()) {
        const hit = q === "" || (row.dataset["name"] ?? "").toLowerCase().includes(q);
        row.hidden = !hit;
        if (hit) shown++;
      }
      if (count) count.textContent = `${String(shown)} items`;
    });
  }

  // In-place sorting. Folders stay first; the server-side links still work
  // without JS.
  const heads = document.querySelectorAll<HTMLAnchorElement>("th a[data-sort]");
  heads.forEach((a) => {
    a.addEventListener("click", (ev) => {
      ev.preventDefault();
      const key = a.dataset["sort"] as SortKey | undefined;
      if (key === undefined) return;
      const th = a.parentElement;
      const asc = th?.getAttribute("aria-sort") !== "ascending";
      sortRows(key, asc);
      heads.forEach((h) => {
        h.parentElement?.setAttribute("aria-sort", "none");
        h.querySelector(".arrow")?.remove();
      });
      th?.setAttribute("aria-sort", asc ? "ascending" : "descending");
      const arrow = document.createElement("span");
      arrow.className = "arrow";
      arrow.textContent = asc ? "▲" : "▼";
      a.append(" ", arrow);
    });
  });

  function sortRows(key: SortKey, asc: boolean): void {
    const num = (r: HTMLTableRowElement, k: "size" | "mtime"): number =>
      k === "size" ? Number(r.dataset["size"] ?? "0") : Number(r.dataset["mtime"] ?? "0");
    const nameOf = (r: HTMLTableRowElement): string => (r.dataset["name"] ?? "").toLowerCase();
    const sorted = rows().sort((a, b) => {
      const da = a.dataset["dir"] === "1";
      const db = b.dataset["dir"] === "1";
      if (da !== db) return da ? -1 : 1;
      const c =
        key === "size"
          ? num(a, "size") - num(b, "size")
          : key === "date"
            ? num(a, "mtime") - num(b, "mtime")
            : nameOf(a).localeCompare(nameOf(b));
      if (c !== 0) return asc ? c : -c;
      return nameOf(a).localeCompare(nameOf(b));
    });
    for (const r of sorted) body?.appendChild(r);
  }
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", init);
} else {
  init();
}
