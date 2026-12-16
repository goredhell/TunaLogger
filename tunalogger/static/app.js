"use strict";
// Log içeriği güvenilmezdir: sayfaya yalnızca metin düğümü olarak eklenir, innerHTML kullanılmaz.
const root = document.getElementById("root"), tip = document.getElementById("tip");
let me = null, timer = null, seq = 0;
const F = { preset: "24", from: "", to: "", dev: "", src: "" };

function h(tag, props, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (k === "class") e.className = v;
    else if (k in e && k !== "style" && k !== "list") e[k] = v;
    else e.setAttribute(k, v);
  }
  e.append(...kids.flat(9).filter(x => x != null && x !== false));
  return e;
}
function s(tag, props, ...kids) {
  const e = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(props || {})) e.setAttribute(k, v);
  e.append(...kids.flat());
  return e;
}
async function api(path, body) {
  const o = body === undefined ? {} : { method: "POST", headers: { "X-TunaLogger": "1", "Content-Type": "application/json" }, body: JSON.stringify(body) };
  let r;
  try { r = await fetch("/api/" + path, o); } catch { throw new Error("Sunucuya ulaşılamıyor"); }
  const d = await r.json().catch(() => ({}));
  if (r.status === 401 && me) { me = null; login(); }
  if (!r.ok) throw new Error(d.error || "İstek başarısız (" + r.status + ")");
  return d;
}

// ---------- biçimleme ----------
const nf = new Intl.NumberFormat("tr-TR");
const num = v => v == null ? "" : nf.format(v);
function bytes(v) {
  if (v == null) return "";
  const u = ["B", "KB", "MB", "GB", "TB", "PB"];
  let i = 0;
  while (v >= 1024 && i < 5) { v /= 1024; i++; }
  return new Intl.NumberFormat("tr-TR", { maximumFractionDigits: v < 10 && i ? 1 : 0 }).format(v) + " " + u[i];
}
// Sunucu zamanları Türkiye saatidir ve bölge bilgisi taşımaz; tarayıcı bölgesine çevrilmez
const can = p => me.perms.includes(p);
const asDate = v => new Date(/GMT|Z$/.test(v) ? v : v.slice(0, 19) + "Z");
const p2 = x => String(x).padStart(2, "0");
function when(v, sec = true) {
  if (!v) return "";
  const d = asDate(v);
  return `${p2(d.getUTCDate())}.${p2(d.getUTCMonth() + 1)}.${d.getUTCFullYear()} ${p2(d.getUTCHours())}:${p2(d.getUTCMinutes())}` + (sec ? ":" + p2(d.getUTCSeconds()) : "");
}
const day = d => d.split("-").reverse().join(".");
function dur(x) {
  if (x == null) return "";
  const g = Math.floor(x / 86400), sa = Math.floor(x % 86400 / 3600), dk = Math.floor(x % 3600 / 60);
  return g ? `${g} g ${sa} sa` : sa ? `${sa} sa ${dk} dk` : dk ? `${dk} dk` : `${x} sn`;
}
const trNow = () => new Date(Date.now() + 3 * 3600e3).toISOString().slice(0, 19);
const tag = (cls, text) => h("span", { class: "tag " + cls }, text);

// ---------- bileşenler ----------
function table(cols, rows, empty = "Bu aralıkta kayıt yok.") {
  if (!rows.length) return h("p", { class: "muted" }, empty);
  return h("div", { class: "scroll" }, h("table", {},
    h("thead", {}, h("tr", {}, cols.map(c => h("th", { class: c.n ? "n" : "" }, c.t)))),
    h("tbody", {}, rows.map(r => h("tr", {}, cols.map(c => {
      const v = c.f ? c.f(r) : r[c.k];
      return h("td", { class: (c.n ? "n " : "") + (c.w ? "wrap" : "") }, v == null ? "" : v);
    }))))));
}
const panel = (title, ...kids) => h("section", { class: "panel" }, title && h("h2", {}, title), ...kids);
function hover(el, text) {
  el.addEventListener("pointermove", e => showTip(e, text));
  el.addEventListener("pointerleave", () => tip.hidden = true);
  return el;
}
function showTip(e, text) {
  tip.textContent = text; tip.hidden = false;
  tip.style.left = Math.min(e.clientX + 14, innerWidth - tip.offsetWidth - 8) + "px";
  tip.style.top = Math.min(e.clientY + 14, innerHeight - tip.offsetHeight - 8) + "px";
}
function bars(rows, key = "bytes", fmt = bytes, click) {
  if (!rows.length) return h("p", { class: "muted" }, "Bu aralıkta kayıt yok.");
  const max = Math.max(...rows.map(r => r[key]), 1);
  return h("div", { class: "bars" }, rows.map(r => [
    h("div", { class: "name", title: r.name }, click ? h("button", { class: "link", onclick: () => click(r.name) }, r.name) : r.name),
    hover(h("div", { class: "track" }, h("div", { class: "bar", style: `width:${r[key] / max * 68}%` }), h("span", { class: "val" }, fmt(r[key]))),
      `${r.name}\n${r.bytes != null ? bytes(r.bytes) + "\n" : ""}${num(r.sessions)} oturum/kayıt`)]));
}
function niceMax(v, base) {
  let m = 1;
  while (m * base <= v) m *= base;
  for (const k of [1, 2, 4, 5, 8, 10, 20, 40, 50, 80, 100, 200, 400, 500, 800, 1024]) if (k * m >= v) return k * m;
  return v;
}
function lines(rows, step, series, { fmt = bytes, base = 1024, top = 0, gap = false, width = 1000, height = 230, label = "Zamana göre trafik" } = {}) {
  if (!rows.length) return h("p", { class: "muted" }, "Bu aralıkta kayıt yok.");
  const W = width, H = height, L = 66, R = 12, T = 10, B = 24;
  const at = new Map(rows.map(r => [+asDate(r.t), r])), t0 = +asDate(rows[0].t), t1 = +asDate(rows.at(-1).t), pts = [];
  for (let t = t0; t <= t1; t += step * 1000) pts.push(at.get(t) || { t: new Date(t).toISOString(), ...Object.fromEntries(series.map(x => [x.k, gap ? null : 0])) });
  const max = top || niceMax(Math.max(1, ...pts.flatMap(p => series.map(x => p[x.k] || 0))), base);
  const X = i => L + (pts.length < 2 ? .5 : i / (pts.length - 1)) * (W - L - R), Y = v => H - B - v / max * (H - T - B);
  const g = s("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": label });
  for (let i = 0; i <= 4; i++) {
    const y = Y(max * i / 4);
    g.append(s("line", { x1: L, x2: W - R, y1: y, y2: y, stroke: "var(--line)" }), s("text", { x: L - 8, y: y + 4, "text-anchor": "end" }, fmt(max * i / 4)));
  }
  const every = Math.max(1, Math.ceil(pts.length / Math.max(3, W / 140)));
  pts.forEach((p, i) => {
    if (i % every === 0 && X(i) < W - 50) { const w = when(p.t, false); g.append(s("text", { x: X(i), y: H - 6, "text-anchor": i ? "middle" : "start" }, t1 - t0 > 2 * 864e5 ? w.slice(0, 5) : w.slice(11))); }
  });
  for (const x of series) {
    const no = i => i < 0 || pts[i][x.k] == null;  // veri olmayan aralıkta çizgi kesilir
    const pa = pts.map((p, i) => no(i) ? "" : `${no(i - 1) ? "M" : "L"}${X(i).toFixed(1)} ${Y(p[x.k]).toFixed(1)}`).join("");
    if (x.area && pts.length > 1 && !pts.some((_, i) => no(i))) g.append(s("path", { d: `${pa}L${X(pts.length - 1)} ${H - B}L${X(0)} ${H - B}Z`, fill: x.c, opacity: .1 }));
    g.append(s("path", { d: pa, fill: "none", stroke: x.c, "stroke-width": 2, "stroke-linejoin": "round", "stroke-linecap": "round" }));
  }
  const cross = s("line", { y1: T, y2: H - B, stroke: "var(--ink2)", visibility: "hidden" });
  g.append(cross);
  g.addEventListener("pointermove", e => {
    const b = g.getBoundingClientRect(), i = Math.max(0, Math.min(pts.length - 1, Math.round(((e.clientX - b.left) / b.width * W - L) / (W - L - R) * (pts.length - 1)))), p = pts[i];
    cross.setAttribute("x1", X(i)); cross.setAttribute("x2", X(i)); cross.setAttribute("visibility", "visible");
    showTip(e, when(p.t, false) + "\n" + series.map(x => `${x.t}: ${p[x.k] == null ? "veri yok" : fmt(p[x.k])}`).join("\n") + (p.blocked != null ? `\nEngellenen: ${num(p.blocked)}` : ""));
  });
  g.addEventListener("pointerleave", () => { tip.hidden = true; cross.setAttribute("visibility", "hidden"); });
  return h("div", {}, series.length > 1 && h("div", { class: "legend" }, series.map(x => h("span", {}, h("i", { style: "background:" + x.c }), x.t))), g);
}

// ---------- süzgeç ----------
function range() {
  if (F.preset !== "ozel") {
    const to = trNow();
    return { to, from: new Date(Date.parse(to + "Z") - F.preset * 3600e3).toISOString().slice(0, 19) };
  }
  return { from: F.from, to: F.to };
}
function params(extra = {}) {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries({ ...range(), dev: F.dev, src: F.src, ...extra })) if (v !== "" && v != null && v !== false) q.set(k, v);
  return q.toString();
}
const opt = (v, t, cur) => h("option", { value: v, selected: v === cur }, t);
const field = (t, el) => h("label", {}, t, el);
function srcSelect(change) {
  return me.imports.length > 0 && field("Veri kaynağı", h("select", { onchange: e => { F.src = e.target.value; const m = me.imports.find(x => x.id === F.src); if (m) { F.preset = "ozel"; F.from = m.days[0] + "T00:00"; F.to = m.days.at(-1) + "T23:59"; } else F.preset = "24"; change(); } },
    opt("", "Canlı arşiv", F.src), me.imports.map(m => opt(m.id, "Geçici: " + m.name, F.src))));
}
function bar(load, extra = []) {
  const box = h("form", { class: "panel filters" });
  const draw = () => {
    box.replaceChildren(...[
      srcSelect(() => { draw(); load(); }),
      field("Zaman", h("select", { onchange: e => { const r = range(); F.preset = e.target.value; if (F.preset === "ozel") { F.from = r.from.slice(0, 16); F.to = r.to.slice(0, 16); } draw(); load(); } },
        [["1", "Son 1 saat"], ["24", "Son 24 saat"], ["168", "Son 7 gün"], ["720", "Son 30 gün"], ["ozel", "Özel aralık"]].map(([v, t]) => opt(v, t, F.preset)))),
      F.preset === "ozel" && field("Başlangıç", h("input", { type: "datetime-local", value: F.from, onchange: e => F.from = e.target.value })),
      F.preset === "ozel" && field("Bitiş", h("input", { type: "datetime-local", value: F.to, onchange: e => F.to = e.target.value })),
      field("Firewall", h("select", { onchange: e => { F.dev = e.target.value; load(); } }, opt("", "Tümü", F.dev), me.devices.map(d => opt(d, d, F.dev)))),
      ...extra, h("button", { class: "primary" }, "Getir")].filter(Boolean));
  };
  draw();
  box.addEventListener("submit", e => { e.preventDefault(); load(); });
  return box;
}
const printBtn = () => h("button", { onclick: () => print() }, "Yazdır / PDF");
const csvBtn = (kind, q) => can("csv") && h("button", { onclick: async e => {
  const b = e.target; b.disabled = true;
  try {
    const r = await fetch(`/api/csv/${kind}?${q()}`);
    if (!r.ok) throw new Error((await r.json()).error);
    const a = h("a", { href: URL.createObjectURL(await r.blob()), download: `tunalogger-${kind}-${trNow().slice(0, 10)}.csv` });
    a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 60000);
  } catch (x) { alert(x.message); }
  b.disabled = false;
} }, "CSV indir");

// ---------- sayfalar ----------
function person(name) { location.hash = "kisi/" + encodeURIComponent(name); }
const who = r => r && (can("kullanicilar") ? h("button", { class: "link", onclick: () => person(r) }, r) : r);
// Görünen menü yetkiye göre süzülür; asıl denetim sunucudadır
const RULES = { hesap: () => true, ayarlar: () => me.super, arsiv: () => can("arsiv") || can("disa") || can("ice"), kisi: () => can("kullanicilar") };
const allowed = k => RULES[k] ? RULES[k]() : can(k);
const PAGES = {
  canli: ["Canlı panel", livePage],
  genel: ["Genel bakış", async (out, get) => {
    const alerts = h("div", {});
    const body = h("div", { style: "display:flex;flex-direction:column;gap:14px" });
    const load = () => get(body, async () => {
      const st = await api("status"), d = await api("dashboard?" + params()), k = d.kpi;
      alerts.replaceChildren(panel(st.alerts.length ? "Uyarılar" : null, st.alerts.length
        ? st.alerts.map(a => h("div", { class: "alert" }, tag(a.level === "kritik" ? "crit" : "warn", a.level === "kritik" ? "Kritik" : "Uyarı"), h("span", {}, a.text)))
        : tag("ok", "Tüm kaynaklardan log geliyor, bekleyen uyarı yok")));
      const tile = (l, v) => h("div", { class: "panel tile" }, h("div", { class: "v" }, v), h("div", { class: "l" }, l));
      return [
        h("div", { class: "tiles" }, tile("İndirilen", bytes(k.rcvd)), tile("Gönderilen", bytes(k.sent)), tile("Oturum", num(k.sessions)),
          tile("Kimliği bilinen kullanıcı", num(k.users)), tile("Kaynak IP", num(k.ips)), tile("Engellenen bağlantı", num(k.blocked))),
        panel("Trafik", lines(d.series, d.step, [{ k: "rcvd", t: "İndirilen", c: "var(--s1)" }, { k: "sent", t: "Gönderilen", c: "var(--s2)" }])),
        h("div", { class: "grid2" },
          panel("En çok trafik yapan kullanıcı / cihaz", bars(d.users, "bytes", bytes, can("kullanicilar") && person)), panel("Uygulama / servis", bars(d.apps)),
          panel("Hedef IP", bars(d.dests)), panel("Hedef ülke", bars(d.countries)),
          panel("En çok engellenen bağlantılar", bars(d.blocked, "sessions", num)), panel("Tehdit ve engellenen web kategorileri", bars(d.threats, "sessions", num)),
          panel("Firewall", bars(d.devices)),
          panel("Log kaynakları", table([{ t: "Kaynak", k: "n" }, { t: "Son log", f: r => when(r.last) || "henüz yok" }, { t: "Servis açıldığından beri", n: 1, f: r => r.count == null ? "" : num(r.count) }],
            [...Object.entries(st.collector?.devices || {}).map(([n, v]) => ({ n, ...v })), ...Object.entries(st.dhcp).map(([n, v]) => ({ n, last: v.last }))]),
            h("p", { class: "muted" }, `Disk: ${bytes(st.disk.free)} boş / ${bytes(st.disk.total)}`)))];
    });
    out.append(h("div", { class: "head" }, h("h1", {}, "Genel bakış"), printBtn()), alerts, bar(load), body);
    load();
  }],
  kullanicilar: ["Kullanıcılar", async (out, get) => {
    const body = h("div");
    const load = () => get(body, async () => panel(null, table([{ t: "Kullanıcı / cihaz", f: r => who(r.name) }, { t: "Kimlik", f: r => r.is_user ? "Kullanıcı" : "Yalnızca cihaz" },
      { t: "IP", w: 1, k: "ips" }, { t: "İndirilen", n: 1, f: r => bytes(r.rcvd) }, { t: "Gönderilen", n: 1, f: r => bytes(r.sent) }, { t: "Oturum", n: 1, f: r => num(r.sessions) },
      { t: "Engellenen", n: 1, f: r => num(r.blocked) }, { t: "Farklı hedef", n: 1, f: r => num(r.dests) }, { t: "İlk", f: r => when(r.first_ts) }, { t: "Son", f: r => when(r.last_ts) }],
      (await api("users?" + params())).rows)));
    out.append(h("div", { class: "head" }, h("h1", {}, "Kullanıcılar"), h("div", { class: "filters" }, csvBtn("users", params), printBtn())), bar(load), body);
    load();
  }],
  vpn: ["VPN", async (out, get) => {
    const body = h("div", { style: "display:flex;flex-direction:column;gap:14px" });
    const load = () => get(body, async () => {
      const d = await api("vpn?" + params());
      const site = d.sessions.filter(r => r.site), users = d.sessions.filter(r => !r.site);
      return [panel(`Kullanıcı oturumları (${num(users.length)})`, vpnTable(users)), site.length > 0 && panel("Siteler arası tüneller", vpnTable(site)),
        panel(`Başarısız girişler (${num(d.failures.length)}${d.failures.length === 500 ? "+, son 500 gösteriliyor" : ""})`, table([{ t: "Zaman", f: r => when(r.ts) }, { t: "Firewall", k: "dev" }, { t: "Kullanıcı", f: r => who(r.user) },
          { t: "Uzak IP", k: "remip" }, { t: "Neden", k: "reason" }, { t: "Mesaj", w: 1, k: "msg" }], d.failures))];
    });
    out.append(h("div", { class: "head" }, h("h1", {}, "VPN"), h("div", { class: "filters" }, csvBtn("vpn", params), printBtn())), bar(load), body);
    load();
  }],
  trafik: ["Trafik", listPage("Trafik", "traffic", [["user", "Kullanıcı"], ["srcip", "Kaynak IP"], ["dstip", "Hedef IP"], ["dstport", "Hedef port"], ["q", "Uygulama, kural, ülke"]], accessCols(), true)],
  web: ["Web ve tehdit", listPage("Web ve tehdit", "web", [["user", "Kullanıcı"], ["srcip", "Kaynak IP"], ["dstip", "Hedef IP"], ["q", "Site, kategori, tehdit"]],
    [{ t: "Zaman", f: r => when(r.ts) }, { t: "Firewall", k: "dev" }, { t: "Tür", k: "subtype" }, { t: "İşlem", k: "action" }, { t: "Kullanıcı", f: r => who(r.user) }, { t: "Kaynak IP", k: "srcip" },
      { t: "Site", w: 1, f: r => (r.hostname || r.dstip || "") + (r.url && r.url !== "/" ? r.url.slice(0, 160) : "") }, { t: "Kategori", k: "cat" }, { t: "Uygulama", k: "app" }, { t: "Tehdit", k: "threat" }, { t: "Mesaj", w: 1, k: "msg" }], true)],
  olaylar: ["Olaylar", listPage("Sistem ve yönetici olayları", "event", [["user", "Kullanıcı"], ["srcip", "IP"], ["q", "Mesaj, ayar yolu"]],
    [{ t: "Zaman", f: r => when(r.ts) }, { t: "Firewall", k: "dev" }, { t: "Tür", k: "subtype" }, { t: "Düzey", k: "level" }, { t: "Kullanıcı", f: r => who(r.user) }, { t: "IP / arayüz", f: r => r.ip || r.ui },
      { t: "İşlem", f: r => [r.action, r.status].filter(Boolean).join(" / ") }, { t: "Mesaj", w: 1, f: r => r.msg || r.logdesc }, { t: "Değişen ayar", w: 1, k: "cfg" }], false,
    ["subtype", "Tür", [["", "Tümü"], ["system", "Sistem"], ["user", "Kimlik doğrulama"], ["vpn", "VPN"], ["router", "Yönlendirme"], ["ha", "HA"], ["wireless", "Kablosuz"]]])],
  dhcp: ["DHCP", listPage("DHCP kiraları", "dhcp", [["srcip", "IP"], ["q", "Cihaz adı, MAC"]],
    [{ t: "Zaman", f: r => when(r.ts) }, { t: "Sunucu", k: "dev" }, { t: "Olay", k: "event" }, { t: "IP", k: "ip" }, { t: "Cihaz adı", k: "host" }, { t: "MAC", k: "mac" }], false)],
  sorgu: ["5651 sorgusu", lookupPage],
  arsiv: ["Arşiv", archivePage],
  hotspot: ["Hotspot", listPage("Hotspot doğrulamaları", "hotspot", [["q", "Telefon, ad, MAC"], ["srcip", "IP"]],
    [{ t: "Zaman", f: r => when(r.ts) }, { t: "Olay", f: r => ({ sms: "SMS gönderildi", "sms-hata": "SMS gönderilemedi", dogrulandi: "Doğrulandı", yeniden: "Yeniden bağlandı" })[r.event] || r.event },
      { t: "Telefon", f: r => who(r.phone) }, { t: "Ad soyad", k: "name" }, { t: "MAC", k: "mac" }, { t: "IP", k: "ip" }, { t: "Ağ", k: "ssid" }, { t: "FortiGate", k: "gateway" }, { t: "Ayrıntı", w: 1, k: "detail" }], false)],
  hesap: ["Hesabım", async out => {
    const o = h("input", { type: "password", autocomplete: "current-password" }), n = h("input", { type: "password", autocomplete: "new-password" });
    out.append(h("h1", {}, "Hesabım"), panel("Parolamı değiştir", h("form", { class: "filters", style: "padding:0", onsubmit: act(async () => { await api("password", { old: o.value, new: n.value }); me = null; login("Parola değişti, yeniden giriş yapın."); }) },
      field("Mevcut parola", o), field("Yeni parola (en az 10 karakter)", n), h("button", { class: "primary" }, "Değiştir"))));
  }],
  ayarlar: ["Ayarlar", settingsPage],
};
function vpnTable(rows) {
  return table([{ t: "Kullanıcı", f: r => r.site ? r.user : who(r.user) }, { t: "Firewall", k: "dev" }, { t: "Başlangıç", f: r => when(r.start_ts) },
    { t: "Bitiş", f: r => r.end_ts ? when(r.end_ts) : tag("ok", "Açık / bitiş kaydı yok") }, { t: "Süre", n: 1, f: r => dur(r.duration) }, { t: "Uzak IP", k: "remip" }, { t: "Verilen IP", k: "tunnelip" }, { t: "Tür", k: "tunneltype" },
    { t: "Kullanıcıya", n: 1, f: r => bytes(r.sent) }, { t: "Kullanıcıdan", n: 1, f: r => bytes(r.rcvd) }, { t: "Bitiş nedeni", k: "reason" }], rows);
}
function lookupPage(out, get) {
  const box = h("div", { class: "stack" }), modes = h("div", { class: "seg noprint" });
  const pick = byMac => {
    modes.replaceChildren(...[[false, "IP ve porta göre"], [true, "MAC adresine göre"]].map(([m, t]) => h("button", { type: "button", "aria-pressed": String(m === byMac), onclick: () => pick(m) }, t)));
    box.replaceChildren();
    (byMac ? macLookup : ipLookup)(box, get);
  };
  out.append(h("div", { class: "head" }, h("h1", {}, "5651 sorgusu"), printBtn()), modes, box);
  pick(false);
}
function ipLookup(out, get) {
  const v = { when: trNow().slice(0, 16), natip: "", natport: "", dstip: "", srcip: "", tol: "2" }, body = h("div");
  const q = () => new URLSearchParams(Object.entries({ ...v, src: F.src }).filter(x => x[1] !== "")).toString();
  const inp = (k, t, ph, type = "text") => field(t, h("input", { type, step: 1, value: v[k], placeholder: ph, oninput: e => v[k] = e.target.value.trim() }));
  const load = () => get(body, async () => {
    const rows = (await api("lookup?" + q())).rows;
    return panel(`${num(rows.length)} eşleşme${rows.length === 1000 ? " (ilk 1.000; port ya da hedef IP ekleyerek daraltın)" : ""}`, table(accessCols(), rows, "Bu ölçütlere uyan oturum bulunamadı. Saat payını artırın ya da yalnızca IP ile deneyin."));
  });
  out.append(h("p", { class: "muted" }, "Resmî bir talepte verilen gerçek (dış) IP, port ve saate göre o anda açık olan oturumları; iç IP, MAC, cihaz adı ve kullanıcı bilgisiyle bulur. Saatler Türkiye saatidir; talepteki saat UTC ise 3 saat ekleyin."),
    h("form", { class: "panel filters", onsubmit: e => { e.preventDefault(); load(); } }, srcSelect(() => { }), inp("when", "Tarih ve saat", "", "datetime-local"), inp("tol", "Pay (± dakika)", "2", "number"),
      inp("natip", "Gerçek (dış) IP", "203.0.113.10"), inp("natport", "Dış port", "51234", "number"), inp("dstip", "Hedef IP", "isteğe bağlı"), inp("srcip", "İç IP", "isteğe bağlı"), h("button", { class: "primary" }, "Sorgula"), csvBtn("lookup", q)), body);
}
function macLookup(out, get) {
  const to = trNow().slice(0, 16), v = { mac: "", from: new Date(Date.parse(to + "Z") - 30 * 864e5).toISOString().slice(0, 16), to };
  const leases = h("div"), traffic = h("div", { class: "stack" });
  const from = h("input", { type: "datetime-local", value: v.from, oninput: e => v.from = e.target.value }), till = h("input", { type: "datetime-local", value: v.to, oninput: e => v.to = e.target.value });
  const enc = o => new URLSearchParams(Object.entries(o).filter(x => x[1] !== "")).toString();
  const load = () => {
    const ask = { ...v, src: F.src };  // sonuç ekrandayken form değişse de trafik ve CSV aynı sorguya ait kalır
    traffic.replaceChildren();
    get(leases, async () => {
      const d = await api("mac/history?" + enc(ask));
      const more = h("button", { class: "primary noprint", onclick: () => { more.disabled = true; show(0); } }, "Trafiği de göster");
      const show = offset => get(traffic, async () => {
        try {
          const t = await api("mac/traffic?" + enc({ ...ask, offset }));
          if (t.ips) show.ips = t.ips;
          const ips = show.ips, sum = k => ips.reduce((a, r) => a + r[k], 0), total = sum("n");
          return [panel(`Trafik: ${num(total)} oturum, ${bytes(sum("rcvd"))} inen, ${bytes(sum("sent"))} giden`, table([{ t: "IP", f: r => who(r.ip) }, { t: "Firewall", k: "dev" }, { t: "MAC kaynağı", k: "mac_src" },
            { t: "İlk oturum", f: r => when(r.first_ts) }, { t: "Son oturum", f: r => when(r.last_ts) }, { t: "Oturum", n: 1, f: r => num(r.n) }, { t: "İnen", n: 1, f: r => bytes(r.rcvd) }, { t: "Giden", n: 1, f: r => bytes(r.sent) }],
            ips, "Bu aralıkta bu cihaza ait trafik kaydı yok.")),
          total > 0 && panel("Oturumlar", table(accessCols(), t.rows), h("div", { class: "filters noprint", style: "margin-top:10px" },
            h("button", { disabled: !offset, onclick: () => show(offset - 200) }, "Önceki"), h("button", { disabled: offset + t.rows.length >= total, onclick: () => show(offset + 200) }, "Sonraki"),
            h("span", { class: "muted" }, `${num(offset + 1)}–${num(offset + t.rows.length)}. kayıtlar, en yeni önce`), csvBtn("mac-trafik", () => enc(ask))))];
        } catch (x) { more.disabled = false; throw x; }
      });
      return panel(`${d.mac}: ${num(d.rows.length)} IP dönemi`, table([{ t: "IP", f: r => who(r.ip) }, { t: "İlk kayıt", f: r => when(r.first_ts) }, { t: "Son yenileme", f: r => when(r.last_ts) },
        { t: "Bitiş", f: r => r.end_ts ? when(r.end_ts) : "Bitiş kaydı yok" }, { t: "Bitiş nedeni", k: "reason" }, { t: "Cihaz adı", k: "host" }, { t: "DHCP sunucusu", k: "dev" }, { t: "Kayıt", n: 1, f: r => num(r.records) }],
        d.rows, "Bu aralıkta bu MAC için DHCP kaydı yok. Cihaz sabit IP kullanıyorsa trafiği göstererek arayın."), h("div", { class: "filters", style: "margin-top:10px" }, more, d.rows.length > 0 && csvBtn("mac", () => enc(ask))));
    });
  };
  out.append(h("p", { class: "muted" }, "Bir cihazın MAC adresine hangi tarihlerde hangi IP adreslerinin verildiğini DHCP kayıtlarından bulur. Telefonlar her Wi-Fi ağında farklı, rastgele bir MAC kullanabilir; cihazın o ağdaki adresini yazın."),
    h("form", { class: "panel filters", onsubmit: e => { e.preventDefault(); load(); } }, srcSelect(() => { if (F.src) { from.value = v.from = F.from; till.value = v.to = F.to; } }),
      field("MAC adresi", h("input", { required: true, placeholder: "00:15:5D:01:02:03", oninput: e => v.mac = e.target.value.trim() })), field("Başlangıç", from), field("Bitiş", till), h("button", { class: "primary" }, "Sorgula")), leases, traffic);
}
function accessCols() {
  return [{ t: "Başlangıç", f: r => when(r.start_ts) }, { t: "Bitiş", f: r => when(r.end_ts) }, { t: "Firewall", k: "dev" }, { t: "Kullanıcı", f: r => who(r.user) }, { t: "İç IP", f: r => who(r.srcip) },
    { t: "MAC", f: r => r.mac && h("span", { title: "Kaynak: " + r.mac_src }, r.mac) }, { t: "MAC kaynağı", k: "mac_src" }, { t: "Cihaz", k: "host" }, { t: "Hedef IP", f: r => (r.dstip || "") + (r.dstport ? ":" + r.dstport : "") },
    { t: "Gerçek IP : port", f: r => r.natip ? r.natip + (r.natport ? ":" + r.natport : "") : "" }, { t: "Uygulama", f: r => r.app || r.service }, { t: "Ülke", k: "dstcountry" }, { t: "İşlem", f: r => r.utmaction === "block" ? "block" : r.action },
    { t: "Kural", f: r => r.policyname || r.policyid }, { t: "İnen", n: 1, f: r => bytes(r.rcvd) }, { t: "Giden", n: 1, f: r => bytes(r.sent) }];
}
function listPage(title, kind, fields, cols, blocked, sel) {
  return async (out, get, arg) => {  // arg: canlı paneldeki "İncele" düğmesinden gelen hazır süzgeç
    const v = Object.fromEntries(new URLSearchParams(arg)), body = h("div");
    let offset = 0;
    if (v.dev) { F.dev = v.dev; F.preset = "1"; F.src = ""; delete v.dev; }
    const q = () => params({ ...v });
    const show = () => get(body, async () => {
      const rows = (await api(`list/${kind}?${params({ ...v, offset })}`)).rows;
      return panel(null, table(cols, rows), h("div", { class: "filters noprint", style: "margin-top:10px" },
        h("button", { disabled: !offset, onclick: () => { offset -= 200; show(); } }, "Önceki"), h("button", { disabled: rows.length < 200, onclick: () => { offset += 200; show(); } }, "Sonraki"),
        h("span", { class: "muted" }, rows.length ? `${num(offset + 1)}–${num(offset + rows.length)}. kayıtlar, en yeni önce` : "")));
    });
    const load = () => { offset = 0; show(); };
    const extra = fields.map(([k, t]) => field(t, h("input", { value: v[k] || "", oninput: e => v[k] = e.target.value.trim() })));
    if (sel) extra.push(field(sel[1], h("select", { onchange: e => { v[sel[0]] = e.target.value; load(); } }, sel[2].map(([a, t]) => opt(a, t)))));
    if (blocked) extra.push(h("label", { class: "check" }, h("input", { type: "checkbox", onchange: e => { v.blocked = e.target.checked ? 1 : ""; load(); } }), "Yalnızca engellenen"));
    out.append(h("div", { class: "head" }, h("h1", {}, title), h("div", { class: "filters" }, csvBtn(kind, q), printBtn())), bar(load, extra), body);
    load();
  };
}
async function personPage(out, get, name) {
  const body = h("div", { style: "display:flex;flex-direction:column;gap:14px" });
  const load = () => get(body, async () => {
    const d = await api("person?" + params({ name }));
    const hrs = Array.from({ length: 24 }, (_, i) => d.hours.find(x => x.h === i) || { h: i, bytes: 0, sessions: 0 }), max = Math.max(1, ...hrs.map(x => x.sessions));
    const g = s("svg", { viewBox: "0 0 1000 150", role: "img", "aria-label": "Günün saatlerine göre oturum sayısı" }, s("line", { x1: 0, x2: 1000, y1: 125, y2: 125, stroke: "var(--line)" }));
    hrs.forEach((x, i) => {
      const H = x.sessions / max * 110, X = i * 41.6 + 9;
      if (x.sessions) g.append(s("path", { d: `M${X} 125v${-Math.max(0, H - 4)}q0-4 4-4h16q4 0 4 4v${Math.max(0, H - 4)}z`, fill: "var(--s1)" }));
      g.append(s("text", { x: X + 12, y: 142, "text-anchor": "middle" }, p2(i)), hover(s("rect", { x: i * 41.6, y: 0, width: 41.6, height: 125, fill: "transparent" }), `${p2(i)}:00–${p2(i)}:59\n${num(x.sessions)} oturum\n${bytes(x.bytes)}`));
    });
    return [panel("Günün saatlerine göre oturum", g), h("div", { class: "grid2" }, panel("Uygulama / servis", bars(d.apps)), panel("Hedef IP", bars(d.dests))),
      d.sites && panel("Ziyaret edilen siteler", table([{ t: "Site", k: "name" }, { t: "Kategori", k: "cat" }, { t: "Kayıt", n: 1, f: r => num(r.sessions) }], d.sites)), d.vpn && panel("VPN oturumları", vpnTable(d.vpn)),
      d.events && panel("Olaylar (son 100)", table([{ t: "Zaman", f: r => when(r.ts) }, { t: "Firewall", k: "dev" }, { t: "Tür", k: "subtype" }, { t: "İşlem", f: r => [r.action, r.status].filter(Boolean).join(" / ") }, { t: "Uzak IP", k: "remip" }, { t: "Mesaj", w: 1, k: "msg" }], d.events))];
  });
  out.append(h("div", { class: "head" }, h("h1", {}, name), printBtn()), bar(load), body);
  load();
}
async function archivePage(out, get) {
  const disa = can("disa"), dogrula = can("arsiv"), ice = can("ice"), admin = disa || dogrula, picked = new Set(), body = h("div", { style: "display:flex;flex-direction:column;gap:14px" });
  let data, busy = false, onlyAccess = false, results = null, keepDays = 7;
  out.append(h("div", { class: "head" }, h("h1", {}, "Arşiv")), h("p", { class: "muted" }, "Her gün gece yarısından sonra mühürlenir: saatlik dosyaların SHA-256 özetleri imzalanır, bir önceki güne zincirlenir ve zaman damgası alınır. Bugünün logları yarın dışa aktarılabilir."), body);
  const poll = async job => {
    for (; ;) {
      await load();
      const j = data.jobs.find(x => x.id === job);
      if (!j || j.state !== "çalışıyor") { if (j?.error) alert(j.error); return j; }
      await new Promise(r => setTimeout(r, 1000));
      if (!body.isConnected) return null;
    }
  };
  const run = fn => act(async () => { busy = true; try { const j = await poll((await fn()).job); if (j?.kind === "doğrulama" && j.result) results = j.result; me.imports = data.imports; } finally { busy = false; draw(); } });
  const totals = d => Object.entries(d.streams).filter(([k]) => !onlyAccess || !k.endsWith("-utm")).reduce((a, [, x]) => a + (x.gone ? 0 : x.bytes), 0);
  function draw() {
    const days = data.days, size = days.filter(d => picked.has(d.day)).reduce((a, d) => a + totals(d), 0), from = h("input", { type: "date" }), to = h("input", { type: "date" });
    const file = h("input", { type: "file", accept: ".zip" }), keep = h("input", { type: "number", min: 1, max: 90, value: keepDays, oninput: e => keepDays = +e.target.value }), prog = h("progress", { max: 1, value: 0, hidden: true });
    const streams = () => onlyAccess ? [...new Set(days.flatMap(d => Object.keys(d.streams)))].filter(k => !k.endsWith("-utm")) : null;
    const job = data.jobs.find(j => j.state === "çalışıyor");
    body.replaceChildren(...[
      job && panel(null, h("div", { class: "filters", style: "align-items:center" }, h("span", {}, job.title), h("progress", { max: 1, value: job.progress }))),
      results && panel("Doğrulama sonucu", table([{ t: "Gün", f: r => day(r.day) }, { t: "Sonuç", f: r => r.errors.length ? tag("crit", "Hatalı") : tag("ok", "Sağlam") }, { t: "Parça", n: 1, f: r => num(r.segments) }, { t: "Satır", n: 1, f: r => num(r.lines) },
        { t: "Zaman damgası", f: r => r.stamp ? when(r.stamp.time.slice(0, 19)) : "yok" }, { t: "Ayrıntı", w: 1, f: r => [...r.errors, ...r.warnings].join("; ") }], results)),
      panel("Günler", admin && h("div", { class: "filters", style: "margin-bottom:10px" }, field("Aralık seç: ilk gün", from), field("son gün", to),
        h("button", { onclick: () => { for (const d of days) if ((!from.value || d.day >= from.value) && (!to.value || d.day <= to.value)) picked.add(d.day); draw(); } }, "Aralığı ekle"), h("button", { onclick: () => { picked.clear(); draw(); } }, "Seçimi temizle"),
        h("label", { class: "check" }, h("input", { type: "checkbox", checked: onlyAccess, onchange: e => { onlyAccess = e.target.checked; draw(); } }), "Yalnızca 5651 kayıtları (web adresi logları hariç)"),
        disa && h("button", { class: "primary", disabled: busy || !picked.size, onclick: run(() => api("admin/export", { days: [...picked], streams: streams() })) }, `Dışa aktar (${picked.size} gün, ${bytes(size)})`),
        dogrula && h("button", { disabled: busy || !picked.size, onclick: run(() => api("admin/verify", { days: [...picked] })) }, "Seçilenleri doğrula")),
        table([admin && { t: "", f: r => h("input", { type: "checkbox", ariaLabel: day(r.day) + " gününü seç", checked: picked.has(r.day), onchange: e => { e.target.checked ? picked.add(r.day) : picked.delete(r.day); draw(); } }) }, { t: "Gün", f: r => day(r.day) },
          { t: "Durum", f: r => r.problems ? tag("crit", "Mühürde sorun") : r.stamped ? tag("ok", "İmzalı ve damgalı") : tag("warn", data.tsa ? "Damga bekliyor" : "İmzalı, damgasız") },
          { t: "Satır", n: 1, f: r => num(Object.values(r.streams).reduce((a, x) => a + x.lines, 0)) }, { t: "Boyut", n: 1, f: r => bytes(Object.values(r.streams).reduce((a, x) => a + (x.gone ? 0 : x.bytes), 0)) },
          { t: "Kaynaklar", w: 1, f: r => Object.entries(r.streams).filter(([k]) => k[0] !== "_").map(([k, x]) => k + (x.gone ? " (süresi doldu)" : "")).join(", ") || "log yok" }].filter(Boolean), days, "Henüz mühürlenmiş gün yok. İlk gün, gece yarısından birkaç dakika sonra burada görünür.")),
      disa && panel("Dışa aktarılan paketler", h("p", { class: "muted" }, "İndirip ayrı bir ortamda saklayın. Sunucudaki kopya 7 gün sonra silinir; asıl arşiv etkilenmez."),
        table([{ t: "Paket", f: r => h("a", { href: "/api/admin/export/" + r.name }, r.name) }, { t: "Boyut", n: 1, f: r => bytes(r.bytes) }, { t: "", f: r => h("button", { onclick: act(async () => { await api(`admin/export/${r.name}/delete`, {}); load(); }) }, "Sil") }], data.exports, "Hazır paket yok.")),
      ice && panel("Geçici içe aktarma", h("p", { class: "muted" }, "Daha önce dışa aktarılmış bir paketi incelemek için yükleyin. İmza ve özetler doğrulanır, veriler canlı arşive karışmaz; raporlarda “Veri kaynağı” olarak seçilir. Çok büyük paketleri sunucudaki " + data.incoming_dir + " klasörüne de kopyalayabilirsiniz."),
        h("form", { class: "filters", onsubmit: act(async () => {
          if (!file.files[0]) throw new Error("Bir paket dosyası seçin");
          prog.hidden = false; busy = true;
          try { await upload(file.files[0], x => prog.value = x); } finally { busy = false; }
          await load();
        }) }, field("Paket (.zip)", file), field("Saklama süresi (gün)", keep), h("button", { class: "primary", disabled: busy }, "Yükle"), prog),
        data.incoming.length > 0 && table([{ t: "Bekleyen paket", k: "name" }, { t: "Boyut", n: 1, f: r => bytes(r.bytes) }, { t: "", f: r => h("button", { class: "primary", disabled: busy, onclick: run(() => api("admin/import", { name: r.name, keep_days: keepDays })) }, "Doğrula ve aç") }], data.incoming),
        data.imports.length > 0 && table([{ t: "Açık paket", k: "name" }, { t: "Günler", f: r => r.days.length === 1 ? day(r.days[0]) : `${day(r.days[0])} – ${day(r.days.at(-1))} (${r.days.length} gün)` }, { t: "Doğrulama", f: r => r.errors ? tag("crit", r.errors + " hata") : tag("ok", "Sağlam") },
          { t: "Silinme", f: r => when(r.expires.slice(0, 19), false) }, { t: "", f: r => [h("button", { onclick: () => { F.src = r.id; F.preset = "ozel"; F.from = r.days[0] + "T00:00"; F.to = r.days.at(-1) + "T23:59"; location.hash = "genel"; } }, "İncele"), " ",
            h("button", { onclick: act(async () => { if (F.src === r.id) { F.src = ""; F.preset = "24"; } await api(`admin/import/${r.id}/delete`, {}); await load(); me.imports = data.imports; }) }, "Kaldır")] }], data.imports)),
    ].filter(Boolean));
  }
  async function load() { const d = await api("archive"); data = d; if (body.isConnected || !body.children.length) draw(); }
  await get(body, async () => { await load(); return [...body.children]; });
}
function upload(f, prog) {
  return new Promise((ok, no) => {
    const x = new XMLHttpRequest();
    x.open("POST", "/api/admin/upload?name=" + encodeURIComponent(f.name));
    x.setRequestHeader("X-TunaLogger", "1");
    x.upload.onprogress = e => prog(e.loaded / e.total);
    x.onload = () => x.status === 200 ? ok() : no(new Error((() => { try { return JSON.parse(x.responseText).error; } catch { return "Yükleme başarısız"; } })()));
    x.onerror = () => no(new Error("Yükleme kesildi"));
    x.send(f);
  });
}
const act = fn => async e => { e?.preventDefault?.(); try { await fn(); } catch (x) { alert(x.message); } };

// ---------- iskelet ----------
function login(msg) {
  clearTimeout(timer);
  seq++;
  const u = h("input", { autocomplete: "username", required: true }), p = h("input", { type: "password", autocomplete: "current-password", required: true }), err = h("div", { class: "error", role: "alert" }, msg || "");
  root.replaceChildren(h("form", { class: "panel login", onsubmit: async e => {
    e.preventDefault();
    try { await api("login", { user: u.value, password: p.value }); await start(); } catch (x) { err.textContent = x.message; }
  } }, h("h1", {}, "TunaLogger"), field("Kullanıcı adı", u), field("Parola", p), err, h("button", { class: "primary" }, "Giriş yap")));
  u.focus();
}
async function route() {
  if (!me) return;
  clearTimeout(timer);
  tip.hidden = true;
  let [key, arg] = location.hash.slice(1).split("/");
  if (!(PAGES[key] || key === "kisi") || !allowed(key)) key = Object.keys(PAGES).find(allowed);
  const my = ++seq, page = PAGES[key], out = h("main");
  root.replaceChildren(h("div", { class: "shell" }, h("nav", { "aria-label": "Menü" }, h("div", { class: "brand" }, "TunaLogger"),
    Object.entries(PAGES).filter(([k]) => allowed(k)).map(([k, [t]]) => h("a", { href: "#" + k, "aria-current": k === key || (key === "kisi" && k === "kullanicilar") ? "page" : null }, t)),
    h("div", { class: "foot" }, me.user, h("br"), h("button", { onclick: act(async () => { await api("logout", {}); me = null; login(); }) }, "Çıkış"))), out));
  if (F.src) {
    const m = me.imports.find(x => x.id === F.src);
    if (m && !["arsiv", "ayarlar", "hesap", "canli"].includes(key)) out.append(h("div", { class: "panel import-note" }, `Geçici olarak içe aktarılmış paket inceleniyor: ${m.name}. Canlı veriler gösterilmiyor.`));
  }
  let n = 0;
  const get = async (box, fn) => {
    const mine = ++n;
    box.setAttribute("aria-busy", "true");
    if (!box.children.length) box.replaceChildren(h("p", { class: "muted" }, "Yükleniyor…"));
    box.style.opacity = .55;
    let r;
    try { r = [await fn()].flat().filter(Boolean); } catch (x) { r = [h("p", { class: "error", role: "alert" }, x.message)]; }
    if (mine !== n || my !== seq) return;
    box.style.opacity = ""; box.removeAttribute("aria-busy");
    box.replaceChildren(...r);
  };
  if (key === "kisi") await personPage(out, get, decodeURIComponent(arg || ""));
  else await page[1](out, get, decodeURIComponent(arg || ""));
}
async function start() { me = await api("me"); await route(); }
addEventListener("hashchange", route);
start().catch(() => login());
