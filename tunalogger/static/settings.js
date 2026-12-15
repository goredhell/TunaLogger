"use strict";
// Ayarlar (yalnızca super admin). Gizli değerler sunucudan gelmez; boş bırakılan gizli alan değişmez.
async function settingsPage(out, get) {
  const body = h("div", { class: "stack" });
  const wide = { style: "width:min(420px,80vw)" };
  const inp = (o, k, p = {}) => h("input", { value: Array.isArray(o[k]) ? o[k].join(", ") : o[k], ...p,
    oninput: e => o[k] = Array.isArray(o[k]) ? e.target.value.split(/[,;\s]+/).filter(Boolean) : e.target.value });
  const secret = (o, k) => {
    const known = o[k];
    o[k] = "";
    return h("input", { type: "password", autocomplete: "new-password", placeholder: known ? "kayıtlı, boşsa değişmez" : "tanımlı değil", oninput: e => o[k] = e.target.value });
  };
  const chk = (o, k, t) => h("label", { class: "check" }, h("input", { type: "checkbox", checked: o[k], onchange: e => o[k] = e.target.checked }), t);
  const form = (fn, ...k) => h("form", { class: "filters", onsubmit: fn }, ...k);
  const submit = t => h("button", { class: "primary" }, t);

  const load = () => get(body, async () => {
    const d = await api("settings"), S = d.settings, H = S.hotspot;
    const save = (...secs) => act(async () => { for (const x of secs) await api("settings/" + x, S[x]); alert("Kaydedildi"); load(); });

    function account(a) {
      const perms = new Set(a.perms), v = { on: a.enabled }, name = h("input", { autocomplete: "off" });
      const pw = h("input", { type: "password", autocomplete: "new-password", placeholder: a.isNew ? "en az 10 karakter" : "boşsa değişmez" });
      const head = h("summary", {}, a.isNew ? "Yeni admin ekle" : a.name, " ", a.super ? tag("ok", "Super admin") : !a.isNew && h("span", { class: "muted" }, a.enabled ? `${a.perms.length} yetki` : "kapalı"));
      if (a.super) return h("details", { class: "acc" }, head, h("p", { class: "muted" }, "Tam yetkilidir ve silinemez. Parolasını Hesabım sayfasından değiştirir."));
      return h("details", { class: "acc", open: a.open }, head,
        h("div", { class: "perms" }, Object.entries(d.perms).map(([k, t]) => h("label", { class: "check" }, h("input", { type: "checkbox", checked: perms.has(k), onchange: e => e.target.checked ? perms.add(k) : perms.delete(k) }), t))),
        form(act(async () => { await api("settings/account", { name: a.isNew ? name.value : a.name, password: pw.value, perms: [...perms], enabled: v.on }); load(); }),
          a.isNew && field("Kullanıcı adı", name), field("Parola", pw), !a.isNew && chk(v, "on", "Hesap açık"), submit(a.isNew ? "Ekle" : "Kaydet"),
          !a.isNew && h("button", { type: "button", onclick: act(async () => { if (confirm(a.name + " hesabı silinsin mi?")) { await api("settings/account", { name: a.name, delete: true }); load(); } }) }, "Sil")));
    }

    function fortigate(name) {
      const f = S.fortigates[name] || { url: "", token: false, fingerprint: "", wan: [] }, v = { url: f.url, wan: f.wan, token: f.token }, res = h("span", { role: "status" });
      return h("details", { class: "acc" }, h("summary", {}, name, " ", f.token && f.fingerprint ? tag("ok", "API tanımlı") : h("span", { class: "muted" }, "yalnızca loglar")),
        form(act(async () => {
          res.textContent = "Bağlanılıyor…";
          try {
            await api("settings/fortigate", { name, url: v.url, token: v.token || null, wan: v.wan });
            const p = await api("settings/fortigate/probe", { name });
            if (!p.known && !confirm(`${name} sertifikasının SHA-256 parmak izi:\n\n${p.fingerprint.match(/../g).join(":")}\n\nFortiGate'teki yönetim sertifikasıyla aynıysa onaylayın. Onaylamadan anahtar gönderilmez.`)) { res.textContent = ""; return; }
            res.textContent = (await api("settings/fortigate/probe", { name, fingerprint: p.fingerprint })).result;
          } catch (x) { res.textContent = ""; throw x; }
        }), field("Yönetim adresi", inp(v, "url", { placeholder: "https://10.0.0.1" })), field("Salt okunur API anahtarı", secret(v, "token")),
          field("İnternet arayüzleri", inp(v, "wan", { placeholder: "boşsa adı wan ile başlayanlar" })), submit("Kaydet ve dene"),
          f.url && h("button", { type: "button", onclick: act(async () => { if (confirm(name + " API bağlantısı kaldırılsın mı?")) { await api("settings/fortigate", { name, delete: true }); load(); } }) }, "Kaldır"), res));
    }

    const newKey = name => act(async () => {
      if (S.agents.includes(name) && !confirm("Eski anahtar geçersiz olur ve ajanın yeniden kurulması gerekir. Devam edilsin mi?")) return;
      prompt("Anahtar yalnızca bir kez gösterilir. DC'deki kurulumda yapıştırın:", (await api("settings/agent", { name })).token);
      load();
    });

    const to = h("input", { type: "email", required: true }), tel = h("input", { placeholder: "05XX XXX XX XX", required: true }), preview = h("pre", { hidden: true });
    return [
      panel("Yönetici hesapları", h("p", { class: "muted" }, "Adminler yalnızca işaretlediğiniz bölümleri görür. Değişiklik hemen geçerli olur."),
        d.accounts.map(account), account({ isNew: true, perms: [], enabled: true, open: d.accounts.length < 2 })),
      panel("E-posta (SMTP)", form(save("smtp"), field("Sunucu", inp(S.smtp, "host")), field("Port", inp(S.smtp, "port", { type: "number" })),
        field("Güvenlik", h("select", { onchange: e => S.smtp.security = e.target.value }, [["starttls", "STARTTLS"], ["ssl", "SSL/TLS"], ["none", "Yok"]].map(([v, t]) => opt(v, t, S.smtp.security)))),
        field("Kullanıcı", inp(S.smtp, "user", { autocomplete: "off" })), field("Parola", secret(S.smtp, "password")), field("Gönderen adresi", inp(S.smtp, "from")), submit("Kaydet")),
        form(act(async () => { await api("settings/test-mail", { to: to.value }); alert("Gönderildi"); }), field("Kayıtlı ayarlarla dene, alıcı", to), h("button", {}, "Deneme gönder"))),
      panel("Günlük rapor ve uyarılar", form(save("mail"), chk(S.mail, "report", "Günlük rapor gönder"), field("Rapor saati", inp(S.mail, "report_hour", { type: "number", min: 1, max: 23 })),
        field("Rapor alıcıları (virgülle)", inp(S.mail, "report_to", wide)), chk(S.mail, "alerts", "Kritik uyarıyı anında gönder"), field("Uyarı alıcıları (virgülle)", inp(S.mail, "alert_to", wide)), submit("Kaydet")),
        h("button", { onclick: act(async () => { const r = await api("settings/test-report", {}); preview.hidden = false; preview.textContent = r.subject + "\n\n" + r.text; }) }, "Dünün raporunu önizle"), preview),
      panel("FortiGate canlı bağlantısı", h("p", { class: "muted" }, "İsteğe bağlı. Tanımlarsanız canlı panel değerleri doğrudan FortiGate'ten okur; tanımlamazsanız loglardan üretir."), d.firewalls.map(fortigate)),
      panel("DHCP ajanı", d.agents.length ? table([{ t: "Sunucu", k: "name" }, { t: "Son bağlantı", f: r => r.seen ? when(r.seen) : "hiç bağlanmadı" },
        { t: "", f: r => h("button", { onclick: newKey(r.name) }, S.agents.includes(r.name) ? "Anahtarı yenile" : "Anahtar üret") }], d.agents)
        : h("p", { class: "muted" }, "config.toml içinde path satırı olmayan bir [[dhcp]] bloğu tanımlayın.")),
      panel("Hotspot", !d.hotspot && h("p", {}, tag("warn", "Kapalı"), " config.toml içinde [hotspot] enabled = true yapıp servisi yeniden başlatın. Ayarları şimdiden girebilirsiniz."),
        form(save("hotspot", "sms"), field("Firma adı", inp(H, "company")), field("FortiGate misafir adresleri (IP ya da ad)", inp(H, "gateways", wide)),
          field("RADIUS anahtarı (en az 16 karakter)", secret(H, "radius_secret")), field("FortiGate'teki grup adı", inp(H, "group")), field("Oturum süresi (saat)", inp(H, "session_hours", { type: "number" })),
          field("Numara başına günlük SMS", inp(H, "daily_per_phone", { type: "number" })), field("Saatlik toplam SMS", inp(H, "hourly_total", { type: "number" })),
          field("Misafirin onayladığı metin", h("textarea", { rows: 5, value: H.terms, style: "width:min(640px,80vw)", oninput: e => H.terms = e.target.value })),
          field("Posta Güvercini kullanıcı adı", inp(S.sms, "user", { autocomplete: "off" })), field("Posta Güvercini parolası", secret(S.sms, "password")),
          field("SMS metni ({firma} ve {kod} yerine değer yazılır)", inp(S.sms, "text", wide)), submit("Kaydet")),
        form(act(async () => { await api("settings/test-sms", { phone: tel.value }); alert("Posta Güvercini SMS'i kabul etti"); }), field("Kayıtlı ayarlarla dene (1 SMS harcar)", tel), h("button", {}, "Deneme SMS'i gönder"))),
    ];
  });
  out.append(h("h1", {}, "Ayarlar"), body);
  load();
}
