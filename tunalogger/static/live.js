"use strict";
// Canlı panel. Ortak bileşenler app.js içindedir; buradaki işlevler sayfa açılınca çağrılır.
const L = { dev: "", every: 5, view: "application", sort: "bandwidth", hours: { cpu: 24, mem: 24 } };

function bits(v) {
  if (v == null) return "";
  const u = ["bit/s", "kbit/s", "Mbit/s", "Gbit/s"];
  let i = 0;
  while (v >= 1000 && i < 3) { v /= 1000; i++; }
  return new Intl.NumberFormat("tr-TR", { maximumFractionDigits: v < 10 && i ? 1 : 0 }).format(v) + " " + u[i];
}

async function livePage(out) {
  L.dev ||= me.devices[0];
  const views = [["application", "Uygulamalar"], can("web") && ["web", "Web siteleri"], ["source", "Kaynaklar"], ["destination", "Hedefler"], ["country", "Ülkeler"]].filter(Boolean);
  const gauges = h("div", { class: "grid2" }), sums = h("div", { class: "grid3" }), list = h("div"), note = h("p", { class: "error", role: "alert", hidden: true });
  const stamp = h("span", { class: "muted", style: "align-self:center" });
  const my = seq, key = () => L.dev + "|" + L.view + "|" + L.sort;
  let now = {}, hist = null, run = 0;

  const sel = (k, opts, done) => h("select", { onchange: e => { L[k] = e.target.value; done(); } }, opts.map(([v, t]) => opt(v, t, String(L[k]))));
  const level = v => v == null ? null : v >= 90 ? tag("crit", "Kritik") : v >= 75 ? tag("warn", "Yüksek") : tag("ok", "Normal");
  const chart = (rows, k, t, o) => rows.length ? lines(rows, hist.step, [{ k, t, c: "var(--s1)", area: true }], { gap: true, width: 400, height: 170, label: t, ...o })
    : h("p", { class: "muted" }, "Son 24 saatte performans logu yok. FortiGate'te sys-perf-log-interval değerini 1 yapın (kılavuz, Canlı panel).");
  const big = (v, extra) => h("div", { class: "now" }, h("span", { class: "v" }, v), extra);

  function draw() {
    if (!hist) return;
    const gauge = (k, title) => {
      const t = Date.parse(trNow() + "Z") - L.hours[k] * 3600e3;
      return panel(null, h("div", { class: "head" }, h("h2", { style: "margin:0" }, title),
        h("div", { class: "seg", role: "group", "aria-label": title + " süresi" }, [6, 12, 24].map(x => h("button", { "aria-pressed": String(L.hours[k] === x), onclick: () => { L.hours[k] = x; draw(); } }, x + " sa")))),
        big(now[k] == null ? "–" : "%" + num(now[k]), level(now[k])),
        h("div", { class: "meter" }, h("i", { style: `width:${now[k] || 0}%` })),
        chart(hist.perf.filter(r => +asDate(r.t) >= t), k, title, { fmt: v => "%" + num(Math.round(v)), top: 100, width: 600, height: 190 }));
    };
    gauges.replaceChildren(gauge("cpu", "İşlemci"), gauge("mem", "Bellek"));
    let acc = 0;
    const cum = [];
    for (const r of hist.bytes) {  // logsuz aralıkta toplam sabit kalır
      for (let t = cum.length ? +asDate(cum.at(-1).t) + hist.step * 1000 : Infinity; t < +asDate(r.t); t += hist.step * 1000) cum.push({ t: new Date(t).toISOString(), total: acc });
      cum.push({ t: r.t, total: acc += r.bytes });
    }
    sums.replaceChildren(
      panel("Toplam bant genişliği", big(now.bps == null ? "–" : bits(now.bps)), chart(hist.perf, "bps", "Bant genişliği", { fmt: bits, base: 1000 })),
      panel("Toplam oturum", big(now.sessions == null ? "–" : num(now.sessions)), chart(hist.perf, "sessions", "Açık oturum", { fmt: v => num(Math.round(v)), base: 10 })),
      panel("Toplam veri (24 saat)", big(bytes(acc)), cum.length ? lines(cum, hist.step, [{ k: "total", t: "Birikimli veri", c: "var(--s1)", area: true }], { gap: true, width: 400, height: 170, label: "Birikimli veri" })
        : h("p", { class: "muted" }, "Son 24 saatte trafik logu yok.")));
  }

  function trace(r) {
    const k = { source: r.ip ? "srcip" : "user", destination: r.ip ? "dstip" : "q" }[L.view] || "q";
    location.hash = (L.view === "web" ? "web/" : "trafik/") + encodeURIComponent(new URLSearchParams({ [k]: r.ip || r.name, dev: L.dev }));
  }

  function drawList(d) {
    const max = Math.max(1, ...d.rows.map(r => Math.max(r.sent, r.rcvd))), bar = (v, c) => h("i", { style: `width:${v / max * 100}%;background:${c}` });
    const key = (c, t) => h("span", {}, h("i", { style: "background:" + c }), t);
    const cols = [{ t: "Ad", f: r => r.name }, { t: "Toplam veri", n: 1, f: r => bytes(r.bytes) }, { t: "Oturum", n: 1, f: r => num(r.sessions) }, { t: "Bant genişliği", n: 1, f: r => bits(r.bps) },
      { t: "Gönderilen / alınan", f: r => hover(h("div", { class: "split" }, bar(r.sent, "var(--s2)"), bar(r.rcvd, "var(--s1)")), `Gönderilen: ${bytes(r.sent)}\nAlınan: ${bytes(r.rcvd)}`) }];
    if (can(L.view === "web" ? "web" : "trafik")) cols.push({ t: "", f: r => h("button", { onclick: () => trace(r) }, "İncele") });
    list.replaceChildren(h("p", { class: "muted" }, d.source === "api" ? "FortiGate'ten anlık." : `Son ${d.minutes} dakikanın loglarından ortalama.` + (d.error ? ` API yanıtı: ${d.error}` : "")),
      h("div", { class: "legend", style: "margin-bottom:6px" }, key("var(--s2)", "Gönderilen"), key("var(--s1)", "Alınan")), table(cols, d.rows, "Şu anda kayıtlı trafik yok."));
  }

  async function tick() {
    const id = ++run, want = key(), q = "dev=" + encodeURIComponent(L.dev);
    const stale = () => my !== seq || !me || id !== run || want !== key();
    clearTimeout(timer);
    try {
      if (!hist || Date.now() - hist.at > 60e3) {
        const d = await api("live/history?" + q);
        if (stale()) return;
        hist = { ...d, at: Date.now() };
        draw();
      }
      const [n, t] = await Promise.all([api("live/now?" + q), api(`live/top?${q}&view=${L.view}&sort=${L.sort}`)]);
      if (stale()) return;
      now = n;
      note.hidden = !n.error;
      note.textContent = n.error ? `Canlı veri alınamıyor, son loglar gösteriliyor. ${n.error}` : "";
      stamp.textContent = n.source === "api" ? "FortiGate'ten okundu: " + when(n.ts).slice(11) : n.ts ? "Son performans logu: " + when(n.ts).slice(11) : "Son 30 dakikada performans logu yok";
      // Fare üstündeyken yeniden çizip ipucunu ya da düğmeyi elden kaçırma
      if (!gauges.querySelector("svg:hover") && !sums.querySelector("svg:hover")) draw();
      if (list.dataset.key !== want || !list.matches(":hover")) { drawList(t); list.dataset.key = want; }
    } catch (x) {
      if (stale()) return;
      note.hidden = false;
      note.textContent = x.message;
    }
    if (+L.every) timer = setTimeout(tick, (document.hidden ? Math.max(60, +L.every) : +L.every) * 1000);
  }

  const again = () => { list.style.opacity = .55; tick().finally(() => list.style.opacity = ""); };
  out.append(h("h1", {}, "Canlı panel"),
    h("div", { class: "panel filters" }, field("Firewall", sel("dev", me.devices.map(d => [d, d]), () => { hist = null; now = {}; again(); })),
      field("Yenileme", sel("every", [["5", "5 saniye"], ["10", "10 saniye"], ["30", "30 saniye"], ["60", "1 dakika"], ["0", "Kapalı"]], tick)), stamp),
    note, gauges, sums,
    panel("Şu anda en çok kullananlar", h("div", { class: "filters", style: "margin-bottom:10px" }, field("Görünüm", sel("view", views, again)),
      field("Sıralama", sel("sort", [["bandwidth", "Bant genişliği"], ["bytes", "Toplam veri"], ["sessions", "Oturum"]], again))), list));
  tick();
}
