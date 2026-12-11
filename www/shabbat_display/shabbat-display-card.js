// Shabbat display: a read-only wall screen (layout "A" from www/shabbat_prototype).
// Times list, lighting-scene countdown, Pikud HaOref red / pre-alert / all-clear, night mode, burn-in drift.
// Deployed as an inline dashboard resource; this file is the source. Card: type: custom:shabbat-display-card
// shortcut: times are built in the browser's local time zone, so the display must run in Israel time.

const E = {
  candle: ['sensor.jewish_calendar_upcoming_candle_lighting_calculated', 'sensor.jewish_calendar_upcoming_shabbat_candle_lighting'],
  havdalah: 'sensor.jewish_calendar_upcoming_shabbat_havdalah',
  plag: 'sensor.jewish_calendar_plag_hamincha',
  shkia: 'sensor.jewish_calendar_shkia',
  tzet: 'sensor.jewish_calendar_t_set_hakochavim',
  parsha: 'sensor.jewish_calendar_parshat_hashavua',
  hebDate: 'sensor.jewish_calendar_date',
  holiday: 'sensor.jewish_calendar_holiday',
  kabbalat: 'input_datetime.erev_shabbat_kabbalat',
  shacharit: 'input_datetime.shabbat_shacharit',
  minchaGedola: 'input_datetime.shabbat_mincha_gedola',
  mincha: 'input_datetime.shabbat_mincha',
  maariv: 'input_datetime.shabbat_maariv',
  baseline: 'input_datetime.shabbat_night_baseline_routine',
  lightsOut: 'input_datetime.shabbat_lights_out',
  morning: 'input_datetime.shabbat_morning_lights_on',
  noonOut: 'input_datetime.shabbat_noon_lights_out',
  early: 'binary_sensor.is_early_shabbat',
  guests: 'input_boolean.guests_shabbat_dinner',
  guestsDelay: 'input_number.guests_shabbat_dinner_delay',
  mode: 'input_select.mode',
  sun: 'sun.sun',
  weather: 'weather.ims_weather',
  inside: 'sensor.living_room_temperature',
  oref: 'sensor.oref_alert',
  shelter: 'sensor.oref_alert_time_to_shelter',
  allClear: 'timer.oref_all_clear',
  failed: 'input_boolean.shabbat_automation_failed',
  news: 'sensor.ynet_feed',
  rain: 'binary_sensor.is_raining',
  clouds: 'sensor.pirateweather_cloud_coverage',
  // Saturday pickups: shown while their reminder automation is on, or once it has fired this Shabbat (it turns itself off)
  pickups: [
    ['automation.shabbat_1_3_alert_when_ezra_time', 'input_datetime.ezra_isufim', 'איסופים · עזרא'],
    ['automation.shabbat_1_4_alert_when_oz_time', 'input_datetime.oz_isufim', 'איסופים · עוז'],
  ],
};
const WEATHER = { sunny: 'בהיר', 'clear-night': 'בהיר', partlycloudy: 'מעונן חלקית', cloudy: 'מעונן', rainy: 'גשום', pouring: 'גשם חזק', 'lightning-rainy': 'סופת רעמים', lightning: 'סופת רעמים', windy: 'רוחות', 'windy-variant': 'רוחות', fog: 'ערפל', snowy: 'שלג', hail: 'ברד' };
const MIN = 60000;

const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => '&#' + c.charCodeAt(0) + ';');
const hm = (d) => `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
const left = (ms) => { const m = Math.max(0, Math.ceil(ms / MIN)); return m < 60 ? `${m} דק׳` : `${Math.floor(m / 60)}:${String(m % 60).padStart(2, '0')} שע׳`; };
const sameDay = (a, b) => a && b && a.toDateString() === b.toDateString();
const midnight = (d) => new Date(d.getFullYear(), d.getMonth(), d.getDate());

class ShabbatDisplayCard extends HTMLElement {
  setConfig(config) { this._config = config || {}; }
  getCardSize() { return 12; }

  set hass(hass) {
    this._hass = hass;
    if (!this._root) this._init();
  }

  connectedCallback() { if (this._root && !this._timer) this._start(); }
  disconnectedCallback() { clearInterval(this._timer); this._timer = null; }

  _init() {
    if (!document.getElementById('shabbat-display-fonts')) {
      const l = document.createElement('link');
      l.id = 'shabbat-display-fonts'; l.rel = 'stylesheet';
      l.href = 'https://fonts.googleapis.com/css2?family=Frank+Ruhl+Libre:wght@300;500;700&family=Assistant:wght@400;600&display=swap';
      document.head.appendChild(l);
    }
    this._root = this.attachShadow({ mode: 'open' });
    this._root.innerHTML = `<style>${CSS}</style>
      <div class="wrap" dir="rtl" lang="he">
        <div class="drift"><div class="main"></div></div>
        <div class="night"><div class="nc"></div></div>
        <div class="band"></div>
        <div class="red"></div>
        <button class="exit" hidden>יציאה ממסך מלא</button>
      </div>`;
    this._el = (s) => this._root.querySelector(s);
    // kiosk (config `kiosk: true`): in Shabbat mode cover HA's header and sidebar; moving the mouse shows an exit button
    this._el('.exit').addEventListener('click', () => { this._kioskOff = true; this._render(); });
    this.addEventListener('mousemove', () => {
      this._el('.exit').classList.add('on'); this.classList.add('moving');
      clearTimeout(this._exitT); this._exitT = setTimeout(() => { this._el('.exit').classList.remove('on'); this.classList.remove('moving'); }, 4000);
    });
    this._start();
  }

  _start() { this._render(); this._timer = setInterval(() => this._render(), 1000); }

  // ---- data ----
  _s(id) { return this._hass.states[id]; }
  _v(id) { const s = this._s(id); return s && !['unknown', 'unavailable', ''].includes(s.state) ? s.state : null; }
  _date(id) { const v = this._v(id); const d = v && new Date(v); return d && !isNaN(d) ? d : null; }
  _at(day, id) { // an input_datetime time on a given day
    const v = this._v(id); if (!v || !day) return null;
    const [h, m] = v.split(':').map(Number); const d = new Date(day); d.setHours(h, m, 0, 0); return d;
  }
  _sunsetOn(day) { // shortcut: today's next sunset time-of-day projected onto `day`, off by a minute or two
    const ns = this._s(E.sun)?.attributes?.next_setting; if (!ns || !day) return null;
    const s = new Date(ns); const d = new Date(day); d.setHours(s.getHours(), s.getMinutes(), 0, 0); return d;
  }

  _model(now) {
    const candle = E.candle.map((id) => this._date(id)).find(Boolean);
    const hav = this._date(E.havdalah);
    if (!candle || !hav) return null;
    const fri = midnight(candle), sat = midnight(hav);
    const isFri = sameDay(now, fri), isSat = sameDay(now, sat);

    const ev = (t, n, k = '') => t && { t, n, k };
    const friday = [
      isFri && ev(this._date(E.plag), 'פלג המנחה'),
      ev(candle, 'הדלקת נרות', 'k'),
      ev(this._at(fri, E.kabbalat), 'מנחה וקבלת שבת'),
      isFri && ev(this._date(E.shkia), 'שקיעה'),
      isFri && ev(this._date(E.tzet), 'צאת הכוכבים'),
    ].filter(Boolean).sort((a, b) => a.t - b.t);
    const saturday = [
      ev(this._at(sat, E.shacharit), 'שחרית'),
      ev(this._at(sat, E.minchaGedola), 'מנחה גדולה'),
      ev(this._at(sat, E.mincha), 'מנחה'),
      isSat && ev(this._date(E.shkia), 'שקיעה'),
      ev(this._at(sat, E.maariv), 'ערבית'),
      ev(hav, 'צאת שבת', 'k'),
      ...E.pickups.filter(([auto]) => this._v(auto) === 'on' || new Date(this._s(auto)?.attributes?.last_triggered || 0) >= candle)
        .map(([, time, name]) => ev(this._at(sat, time), name)),
    ].filter(Boolean).sort((a, b) => a.t - b.t);

    // mirrors automation.shabbat_2_lights_scenes; it only runs in Shabbat mode, so scenes outside candle..havdalah drop out
    const friSunset = this._sunsetOn(fri), satSunset = this._sunsetOn(sat);
    const lightsOutFri = this._at(fri, E.lightsOut);
    // pushed past midnight on guest nights: it then falls on Saturday
    const lightsOut = lightsOutFri && lightsOutFri < candle ? new Date(lightsOutFri.getTime() + 24 * 60 * MIN) : lightsOutFri;
    const morningAt = this._at(sat, E.morning);
    let evening = friSunset && new Date(friSunset.getTime() + MIN * (this._v(E.early) === 'off' ? 120 : 60));
    const baseline = this._at(fri, E.baseline);
    if (evening && baseline && evening < baseline) evening = baseline;
    if (evening && this._v(E.guests) === 'on') evening = new Date(evening.getTime() + MIN * Number(this._v(E.guestsDelay) || 0));
    if (evening && lightsOutFri && evening >= lightsOutFri) evening = null; // the automation's 'before lights-out' time check skips it too
    const sunsetScene = (d) => d && new Date(d.getTime() - 90 * MIN);
    const scenes = [
      ev(candle, 'כניסת שבת'),
      ev(sunsetScene(friSunset), 'שקיעה'),
      ev(evening, 'ערב'),
      ev(lightsOut, 'לילה טוב'),
      ev(morningAt, 'בוקר'),
      ev(new Date(new Date(sat).setHours(10, 30, 0, 0)), 'ארוחה', 'אם מעונן'),
      ev(this._at(sat, E.noonOut), 'כיבוי צהריים', 'אם בהיר'),
      ev(sunsetScene(satSunset), 'שקיעה'),
      ev(hav, 'מוצאי שבת'),
    ].filter((s) => s && s.t >= candle && s.t <= hav).sort((a, b) => a.t - b.t);

    const all = [...friday, ...saturday];
    const inShabbat = now >= candle && now < hav;
    const night = inShabbat && this._v(E.mode) === 'Shabbat' && lightsOut && morningAt && now >= lightsOut && now < morningAt;
    return {
      candle, hav, inShabbat, night, scenes,
      friday: isSat && now >= candle ? [] : friday, saturday,
      next: all.find((e) => e.t > now),
      cur: [...scenes].reverse().find((s) => s.t <= now),
      nextScene: scenes.find((s) => s.t > now),
    };
  }

  // ---- render ----
  _render() {
    if (!this._hass || !this._root) return;
    const now = new Date();
    const shabbatMode = this._v(E.mode) === 'Shabbat';
    if (!shabbatMode) this._kioskOff = false; // re-arms for next Shabbat
    const kiosk = !!this._config.kiosk && shabbatMode && !this._kioskOff;
    this.classList.toggle('kiosk', kiosk);
    this._el('.exit').hidden = !kiosk;
    const m = this._model(now);
    this._renderMain(now, m);
    this._renderNight(now, m);
    this._renderOref(now);
    // burn-in: drift a few pixels over minutes, never still for long
    const t = now.getTime() / MIN;
    this._el('.drift').style.transform = `translate(${(12 * Math.sin(t / 7)).toFixed(1)}px,${(8 * Math.cos(t / 11)).toFixed(1)}px)`;
  }

  _alerts() {
    return this._v(E.failed) === 'on' ? '<span class="al bad">אוטומציית שבת נכשלה · בדקו את התאורה</span>' : '';
  }

  _nextLine(now, m) {
    if (!m?.next) return '';
    const ms = m.next.t - now;
    if (m.next.t === m.candle && ms <= 15 * MIN) { // last 15 minutes: large minute:second countdown in candle colour
      const s = Math.max(0, Math.ceil(ms / 1000));
      return `<span class="soon">${esc(m.next.n)} בעוד <b>${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}</b></span>`;
    }
    return `${esc(m.next.n)} <b>בעוד ${left(m.next.t - now)}</b> <span class="muted">${hm(m.next.t)}</span>`;
  }

  _rotating() {
    const w = this._s(E.weather), cond = w ? (WEATHER[w.state] || '') : '';
    const out = w?.attributes?.temperature, inside = this._v(E.inside);
    const items = [
      this._v(E.parsha) && `פרשת ${this._v(E.parsha)}`,
      this._v(E.holiday),
      [out != null && `בחוץ ${Math.round(out)}° ${cond}`, inside && `בבית ${Math.round(Number(inside))}°`].filter(Boolean).join(' · '),
    ].filter(Boolean);
    return items[Math.floor(Date.now() / 30000) % items.length] || '';
  }

  _renderMain(now, m) {
    const main = this._el('.main');
    if (!m) { main.innerHTML = `<div class="clock">${hm(now)}</div><div class="muted">אין נתוני זמני שבת</div>`; return; }
    const greet = m.inShabbat && now - m.candle < 15 * MIN ? '<span class="k">שבת שלום</span> · ' : '';
    // rail on the times' side: past rows filled, a dot travels from the previous row to the next one as time passes
    const last = [...m.friday, ...m.saturday].filter((e) => e.t <= now).pop();
    const frac = last && m.next ? (now - last.t) / (m.next.t - last.t) : 0.5;
    const dot = `<i class="dot" style="top:${(-50 + frac * 100).toFixed(1)}%"></i>`;
    const row = (e) => `<li class="${e.t <= now ? 'past' : e === m.next ? 'cur' : ''}">${e === m.next ? dot : ''}<span class="t">${hm(e.t)}</span><span>${esc(e.n)}${e.k ? ' <span class="k">●</span>' : ''}</span></li>`;
    const block = (title, list) => list.length ? `<li class="day">${title}</li>${list.map(row).join('')}` : '';
    const ns = m.nextScene, prev = m.cur ? m.cur.t : now;
    const pct = ns ? Math.min(100, Math.max(0, ((now - prev) / (ns.t - prev)) * 100)) : 0;
    main.innerHTML = `
      <div class="hero">
        <div class="now"><div class="clock">${hm(now)}</div>
        <div><div class="date">${now.toLocaleDateString('he-IL', { weekday: 'long' })} · ${esc(this._v(E.hebDate) || '')} · ${now.toLocaleDateString('he-IL', { day: 'numeric', month: 'long', year: 'numeric' })}</div><div class="next">${greet}${this._nextLine(now, m)}</div><div class="rot">${esc(this._rotating())}</div></div></div>
        ${this._sky(now)}
      </div>
      <div class="cols">
        <div class="left"><ul class="times">${block('ליל שבת', m.friday)}${block('יום שבת', m.saturday)}</ul><div class="photo-slot"></div></div>
        <div class="house">
          <div><div class="lbl">התאורה עכשיו</div><div class="big">${esc(m.inShabbat && m.cur ? m.cur.n : 'חול')}</div></div>
          ${ns ? `<div><div class="lbl">הסצנה הבאה</div><div class="next">${esc(ns.n)}${ns.k ? ` <span class="muted">(${esc(ns.k)})</span>` : ''} <b>בעוד ${left(ns.t - now)}</b></div><div class="bar"><i style="width:${pct.toFixed(1)}%"></i></div></div>` : ''}
          <ul class="sc">${m.scenes.map((s) => `<li class="${s.t <= now ? 'past' : ''}"><span class="t">${hm(s.t)}</span>${esc(s.n)}${s.k ? ` <span class="muted">· ${esc(s.k)}</span>` : ''}</li>`).join('')}</ul>
          <div class="chips">${this._v(E.guests) === 'on' ? '<span>אורחים לארוחה</span>' : ''}</div>
          ${this._news()}
        </div>
      </div>
      <div class="strip">${this._alerts()}</div>`;
    this._placePhoto(now);
  }

  // family drawings come from a separate private resource that sets window.shabbatDisplayPhotos (data URIs)
  _placePhoto(now) {
    const slot = this._el('.photo-slot'), photos = window.shabbatDisplayPhotos || [];
    if (!slot || !photos.length) return;
    // shortcut: a hard switch every 10 minutes; add a crossfade once there are several photos
    const i = Math.floor(now / (10 * MIN)) % photos.length;
    if (!this._img) { this._img = document.createElement('img'); this._img.alt = ''; }
    if (this._imgIdx !== i) { this._img.src = photos[i]; this._imgIdx = i; }
    const t = now.getTime() / MIN; // very slow drift and breathing zoom, against burn-in
    this._img.style.transform = `translate(${(10 * Math.sin(t / 9)).toFixed(1)}px,${(8 * Math.cos(t / 13)).toFixed(1)}px) scale(${(1.02 + 0.02 * Math.sin(t / 17)).toFixed(3)})`;
    slot.appendChild(this._img); // the same element is moved back in after each redraw, so it is decoded once
  }

  // sky: sun on a day arc, moon (with its phase) on a night arc, clouds and rain from the weather
  _sky(now) {
    const sun = this._s(E.sun); if (!sun?.attributes?.next_rising) return '';
    const a = sun.attributes, day = sun.state === 'above_horizon', DAY = 24 * 60 * MIN;
    const nr = new Date(a.next_rising), ns = new Date(a.next_setting);
    // shortcut: the arc's other end is the next one minus 24h, a minute or two off
    const start = day ? new Date(nr - DAY) : new Date(ns - DAY), end = day ? ns : nr;
    const f = Math.min(1, Math.max(0, (now - start) / (end - start)));
    const HY = 98, RX = 170, RY = 78; // horizon line and arc radii in a flat 400x130 box
    const P = (q) => [200 - RX * Math.cos(Math.PI * q), HY - RY * Math.sin(Math.PI * q)];
    const [x, y] = P(f);
    const w = this._s(E.weather)?.state || '';
    const rain = this._v(E.rain) === 'on' || ['rainy', 'pouring', 'lightning-rainy'].includes(w);
    const cover = Number(this._v(E.clouds)) || (w === 'cloudy' ? 90 : w === 'partlycloudy' ? 50 : 0);
    const nClouds = cover > 70 ? 3 : cover > 35 ? 2 : cover > 10 ? 1 : 0;
    const sec = now.getTime() / 1000;
    const edge = Math.max(0, 1 - Math.min(f, 1 - f) / 0.18); // 1 at sunrise/sunset, 0 by mid-morning
    const dim = rain ? 0.55 : 1 - nClouds * 0.12;
    const sky = day ? ['#0f2440', '#1d3f66'] : ['#04060b', '#0b1222'];
    let body = '', stars = '';
    if (day) {
      const rays = Array.from({ length: 12 }, (_, i) => {
        const t = (i * 30 + sec * 1.5) % 360 * Math.PI / 180, r1 = 17, r2 = i % 2 ? 24 : 29;
        return `<line x1="${(x + r1 * Math.cos(t)).toFixed(1)}" y1="${(y + r1 * Math.sin(t)).toFixed(1)}" x2="${(x + r2 * Math.cos(t)).toFixed(1)}" y2="${(y + r2 * Math.sin(t)).toFixed(1)}"/>`;
      }).join('');
      body = `<circle cx="${x}" cy="${y}" r="52" fill="url(#sd-glow)" opacity="${dim}"/><g stroke="#f6cf7a" stroke-width="2" stroke-linecap="round" opacity="${0.75 * dim}">${rays}</g><circle cx="${x}" cy="${y}" r="13" fill="url(#sd-sun)"/>`;
    } else { // moon phase from a known new moon (2000-01-06 18:14 UTC), synodic month 29.53 days
      const ph = (((now - Date.UTC(2000, 0, 6, 18, 14)) / 864e5 / 29.530588853) % 1 + 1) % 1;
      const r = 12, k = Math.cos(2 * Math.PI * ph), wax = ph < 0.5;
      const lit = `M${x} ${y - r}A${r} ${r} 0 0 ${wax ? 1 : 0} ${x} ${y + r}A${Math.abs(k) * r} ${r} 0 0 ${wax ? (k > 0 ? 0 : 1) : (k > 0 ? 1 : 0)} ${x} ${y - r}Z`;
      body = `<circle cx="${x}" cy="${y}" r="40" fill="url(#sd-moonglow)" opacity="${(0.25 + 0.75 * (1 - Math.abs(k)) / 1) * dim}"/><circle cx="${x}" cy="${y}" r="${r}" fill="#1d212b"/><path d="${lit}" fill="#e3e7ef"/>`;
      if (!rain) stars = Array.from({ length: 34 }, (_, i) => { // fixed seeded field, each star breathing on its own rhythm
        const sx = (i * 97.3) % 380 + 10, sy = (i * 41.7) % (HY - 22) + 8;
        const o = (0.25 + 0.6 * Math.abs(Math.sin(sec / (2.5 + (i % 5)) + i))) * (nClouds ? 0.5 : 1);
        return `<circle cx="${sx.toFixed(1)}" cy="${sy.toFixed(1)}" r="${i % 7 ? 0.9 : 1.5}" fill="#dfe6ff" opacity="${o.toFixed(2)}"/>`;
      }).join('');
    }
    const cloud = (cx, cy, sc) => `<g transform="translate(${cx.toFixed(1)} ${cy}) scale(${sc})" fill="url(#sd-cloud)" opacity="${day ? 0.95 : 0.8}"><circle r="15"/><circle cx="16" cy="-9" r="18"/><circle cx="34" cy="-2" r="15"/><circle cx="48" cy="4" r="10"/><rect y="0" width="48" height="14" rx="7"/></g>`;
    const clouds = [[40, 48, 1], [210, 30, 0.85], [310, 54, 0.95]].slice(0, nClouds)
      .map(([bx, cy, sc], i) => cloud(((bx + sec * (0.08 + i * 0.03)) % 480) - 60, cy, sc)).join('');
    const drops = rain ? Array.from({ length: 26 }, (_, i) => {
      const dx = 20 + ((i * 61) % 360), d = -(((sec + i * 0.29) % 0.8)).toFixed(2);
      return `<line class="drop" x1="${dx}" y1="${50 + (i % 3) * 5}" x2="${dx - 4}" y2="${61 + (i % 3) * 5}" style="animation-delay:${d}s"/>`;
    }).join('') : '';
    const warm = day ? '#f08a4b' : '#6a5acd';
    return `<svg class="sky" viewBox="0 0 400 130" role="img" aria-label="${day ? 'מיקום השמש' : 'הירח'}">
      <defs>
        <radialGradient id="sd-sky" cx=".5" cy="1" r=".75" gradientTransform="translate(0 .25) scale(1 .75)"><stop offset="0" stop-color="${sky[1]}" stop-opacity=".85"/><stop offset=".55" stop-color="${sky[0]}" stop-opacity=".5"/><stop offset="1" stop-color="${sky[0]}" stop-opacity="0"/></radialGradient>
        <radialGradient id="sd-edge" cx=".5" cy="1" r=".6"><stop offset="0" stop-color="${warm}" stop-opacity=".55"/><stop offset="1" stop-color="${warm}" stop-opacity="0"/></radialGradient>
        <radialGradient id="sd-glow"><stop offset="0" stop-color="#f6cf7a" stop-opacity=".55"/><stop offset=".4" stop-color="#f2a84b" stop-opacity=".18"/><stop offset="1" stop-color="#f2a84b" stop-opacity="0"/></radialGradient>
        <radialGradient id="sd-sun" cx=".4" cy=".4"><stop offset="0" stop-color="#fff4cf"/><stop offset=".6" stop-color="#f8d27a"/><stop offset="1" stop-color="#eda94a"/></radialGradient>
        <radialGradient id="sd-moonglow"><stop offset="0" stop-color="#cfd8ff" stop-opacity=".35"/><stop offset="1" stop-color="#cfd8ff" stop-opacity="0"/></radialGradient>
        <linearGradient id="sd-cloud" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="${day ? '#7b8496' : '#3a4050'}"/><stop offset="1" stop-color="${day ? '#454c5c' : '#1f232c'}"/></linearGradient>
        <clipPath id="sd-above"><rect width="400" height="${HY}"/></clipPath>
      </defs>
      <g clip-path="url(#sd-above)">
        <rect width="400" height="${HY}" fill="url(#sd-sky)" opacity="${dim}"/>
        <ellipse cx="${f < 0.5 ? 200 - RX : 200 + RX}" cy="${HY}" rx="150" ry="70" fill="url(#sd-edge)" opacity="${(edge * dim).toFixed(2)}"/>
        ${stars}
      </g>
      <path d="M${200 - RX} ${HY}A${RX} ${RY} 0 0 1 ${200 + RX} ${HY}" fill="none" stroke="#3a3f4c" stroke-width="1.5" stroke-dasharray="2 7" stroke-linecap="round"/>
      <path d="M${200 - RX} ${HY}A${RX} ${RY} 0 0 1 ${x.toFixed(1)} ${y.toFixed(1)}" fill="none" stroke="${day ? '#f2c46b' : '#9aa3b8'}" stroke-opacity=".55" stroke-width="2.5" stroke-linecap="round"/>
      ${body}${clouds}${drops}
      <path d="M0 ${HY}C60 ${HY - 14} 110 ${HY - 6} 160 ${HY - 12}S260 ${HY - 4} 300 ${HY - 13}S370 ${HY - 5} 400 ${HY - 9}V130H0Z" fill="#0d1017"/>
      <path d="M0 ${HY + 4}C80 ${HY - 4} 150 ${HY + 6} 230 ${HY - 1}S350 ${HY + 6} 400 ${HY}V130H0Z" fill="#090b10"/>
      <text x="${200 - RX + 50}" y="122" text-anchor="middle">${day ? 'זריחה' : 'שקיעה'} ${hm(start)}</text>
      <text x="${200 + RX - 50}" y="122" text-anchor="middle">${day ? 'שקיעה' : 'זריחה'} ${hm(end)}</text>
    </svg>`;
  }

  _news() {
    const entries = (this._s(E.news)?.attributes?.entries || []).slice(0, 12);
    if (!entries.length) return '';
    const items = entries.map((e) => { const d = new Date(e.published); return `<span class="it"><span class="t">${isNaN(d) ? '' : hm(d)}</span> ${esc(e.title)}</span>`; }).join('');
    // one line moving left to right; re-rendered every second, so a clock-based negative delay keeps it continuous
    const dur = Math.round(entries.reduce((n, e) => n + String(e.title).length + 8, 0) * 0.2);
    return `<div class="news-wrap"><div class="lbl">מבזקים · ynet</div><div class="news"><div class="track" style="animation-duration:${dur}s;animation-delay:-${((Date.now() / 1000) % dur).toFixed(2)}s">${items}${items}</div></div></div>`;
  }

  _renderNight(now, m) {
    const n = this._el('.night'), on = !!m?.night;
    n.classList.toggle('on', on);
    if (!on) return;
    const nc = this._el('.nc');
    nc.innerHTML = `<div class="clock">${hm(now)}</div><div>${m.next ? `${esc(m.next.n)} ${hm(m.next.t)}` : ''}</div><div class="strip">${this._alerts()}</div>`;
    const slot = Math.floor(now.getTime() / (10 * MIN)), rnd = (k) => ((slot * 9301 + 49297 * k) % 233280) / 233280;
    nc.style.top = `${10 + rnd(1) * 60}%`; nc.style.right = `${8 + rnd(2) * 55}%`;
  }

  _renderOref(now) {
    const state = this._v(E.oref), red = this._el('.red'), band = this._el('.band');
    red.classList.toggle('on', state === 'alert');
    if (state === 'alert') {
      const since = new Date(this._s(E.oref).last_changed);
      const total = Number(this._s(E.shelter)?.attributes?.time_to_shelter ?? 90);
      const s = Math.max(0, total - Math.floor((now - since) / 1000));
      red.innerHTML = `<h1>צבע אדום</h1><p>היכנסו למרחב המוגן</p><div class="cd">${s || ''}</div><p>${s ? 'שניות להגעה' : 'הישארו במרחב המוגן'}</p>`;
    }
    const timer = this._s(E.allClear);
    const pre = state === 'pre_alert'; // a new warning beats the all-clear
    const green = !pre && state !== 'alert' && timer?.state === 'active' && timer.attributes.finishes_at;
    band.className = `band${green ? ' on green' : pre ? ' on pre' : ''}`;
    if (green) {
      const ms = Math.max(0, new Date(timer.attributes.finishes_at) - now);
      band.innerHTML = `<h1>האירוע הסתיים</h1><p>ניתן לצאת מהמרחב המוגן</p><div class="cd">${Math.floor(ms / MIN)}:${String(Math.floor((ms % MIN) / 1000)).padStart(2, '0')}</div>`;
    } else if (pre) {
      band.innerHTML = '<h1>התרעה מוקדמת</h1><p>צפויות התרעות באזור בדקות הקרובות · היו בקרבת מרחב מוגן</p>';
    }
  }
}

const CSS = `
:host{display:block;height:calc(100dvh - var(--header-height,56px));}
:host(.kiosk){position:fixed;inset:0;z-index:100;height:100dvh;cursor:none}
:host(.kiosk.moving){cursor:auto}
:host{--bg:#07080c;--ink:#aeb3bf;--hi:#e4e7ee;--dim:#5b606c;--faint:#1a1d26;--acc:#7ea6ff;--cdl:#e9c98b;--red:#ff4d4d}
.wrap{position:relative;height:100%;overflow:hidden;background:var(--bg);color:var(--ink);font:17px/1.45 Assistant,system-ui,sans-serif;padding:clamp(16px,3vw,40px);box-sizing:border-box}
*{box-sizing:border-box;min-width:0}
.drift{height:100%;transition:transform 2s linear}
.main{height:100%;display:grid;grid-template-rows:auto 1fr auto;gap:clamp(14px,2.5vh,28px)}
.muted{color:var(--dim)}.k{color:var(--cdl)}
.sky{justify-self:center;align-self:end;width:min(100%,600px);height:auto;max-height:clamp(110px,17vh,190px);overflow:visible}
.sky text{font:14px Assistant,sans-serif;fill:#7d8494}
.sky .drop{stroke:#8fb3ff;stroke-opacity:.55;stroke-width:1.4;stroke-linecap:round;animation:drop .9s linear infinite}
@keyframes drop{from{transform:translateY(-14px);opacity:0}30%{opacity:1}to{transform:translateY(44px);opacity:0}}
.hero{display:grid;grid-template-columns:minmax(0,1.25fr) minmax(0,1fr);gap:clamp(16px,4vw,56px);align-items:end;border-bottom:1px solid var(--faint);padding-bottom:clamp(10px,2vh,22px)}
.hero .now{display:flex;align-items:flex-end;gap:clamp(16px,3vw,40px)}
.clock{font:300 clamp(64px,13vw,168px)/.9 "Frank Ruhl Libre",serif;color:var(--hi);letter-spacing:-.02em;font-variant-numeric:tabular-nums}
.next{font-size:clamp(20px,2.6vw,34px);color:var(--hi)}
.next .soon{color:var(--cdl);font-weight:600}
.next .soon b{color:var(--cdl);font-variant-numeric:tabular-nums}
.next b{font-weight:600;color:var(--acc);white-space:nowrap}
.date{font-size:clamp(16px,1.8vw,24px);line-height:1.4;margin-bottom:clamp(8px,1.5vh,16px)}
.rot{font-size:clamp(16px,1.8vw,22px);min-height:1.5em}
.cols{display:grid;grid-template-columns:minmax(0,1.25fr) minmax(0,1fr);gap:clamp(16px,4vw,56px);overflow:hidden}
ul{list-style:none;margin:0;padding:0}
.left{display:grid;grid-template-columns:auto minmax(0,1fr);gap:clamp(16px,3vw,48px);min-height:0;overflow:hidden}
.photo-slot{display:flex;align-items:center;justify-content:center;min-height:0;overflow:hidden}
.photo-slot img{max-width:100%;max-height:100%;object-fit:contain;opacity:.9;transition:transform 2s linear}
.times{display:grid;align-content:start;gap:0;overflow:hidden}
.times li{position:relative;display:grid;grid-template-columns:4.2em minmax(0,1fr);gap:14px;align-items:baseline;padding:6px 0;padding-inline-start:26px;font-size:clamp(16px,1.7vw,22px)}
.times li::before{content:'';position:absolute;inset-inline-start:6px;top:0;bottom:0;width:3px;background:var(--faint)}
.times li.past::before{background:var(--acc);opacity:.45}
.times .dot{position:absolute;inset-inline-start:1px;width:13px;height:13px;margin-top:-6px;border-radius:50%;background:var(--acc);box-shadow:0 0 10px var(--acc);z-index:1}
.times .t{font:500 1.25em/1 "Frank Ruhl Libre",serif;font-variant-numeric:tabular-nums}
.times li.past{color:#353945}
.times li.cur{color:var(--hi)}.times li.cur .t{color:var(--acc)}
.times .day{font-size:13px;color:var(--dim);padding-top:10px}
.house{display:flex;flex-direction:column;gap:clamp(12px,2vh,22px);min-height:0}
.news-wrap{display:flex;flex-direction:column;gap:6px;margin-top:auto}
.news{overflow:hidden;white-space:nowrap;font-size:clamp(17px,1.8vw,22px);-webkit-mask-image:linear-gradient(90deg,transparent,#000 6%,#000 94%,transparent);mask-image:linear-gradient(90deg,transparent,#000 6%,#000 94%,transparent)}
.news .track{display:flex;width:max-content;animation:news-run linear infinite}
.news .it{padding-inline-end:3em}
.news .t{color:var(--dim);font-variant-numeric:tabular-nums}
@keyframes news-run{to{transform:translateX(50%)}}
.lbl{font-size:14px;color:var(--dim)}
.big{font:500 clamp(24px,2.8vw,38px)/1.1 "Frank Ruhl Libre",serif;color:var(--hi)}
.bar{height:4px;background:var(--faint);border-radius:2px;overflow:hidden;margin-top:8px}
.bar i{display:block;height:100%;background:var(--acc);opacity:.7}
.sc{font-size:15px;display:grid;gap:3px}
.sc li{display:flex;gap:10px}.sc li.past{color:#353945}.sc .t{width:3.2em;font-variant-numeric:tabular-nums}
.chips{display:flex;flex-wrap:wrap;gap:8px 18px;font-size:16px}
.strip{display:flex;flex-wrap:wrap;gap:10px}
.strip:empty{display:none}
.al{border:1px solid currentColor;border-radius:999px;padding:6px 16px;font-size:clamp(15px,1.6vw,20px);color:#d9a441}
.al.bad{color:var(--red)}
.night{position:absolute;inset:0;display:none;background:#000}
.night.on{display:block}
.nc{position:absolute;transition:top 20s linear,right 20s linear;color:#3c404b;text-align:center}
.nc .clock{font-size:clamp(44px,7vw,84px);color:#4a4f5b}
.nc .strip{justify-content:center;margin-top:12px}
.band{position:absolute;top:0;inset-inline:0;z-index:5;display:none;align-items:center;gap:8px 28px;flex-wrap:wrap;padding:clamp(12px,2.5vh,24px) clamp(16px,3vw,40px);color:#fff;box-shadow:0 4px 24px #000a}
.band.on{display:flex}.band.green{background:#0d5c2e}.band.pre{background:#b35a00}
.band h1{font:700 clamp(26px,4vw,52px)/1.05 "Frank Ruhl Libre",serif;margin:0}
.band p{font-size:clamp(17px,2vw,26px);margin:0}
.band .cd{margin-inline-start:auto;font:300 clamp(26px,4vw,52px)/1 "Frank Ruhl Libre",serif;opacity:.8;font-variant-numeric:tabular-nums}
.red{position:absolute;inset:0;z-index:6;display:none;background:#b00000;color:#fff;place-content:center;text-align:center;gap:10px;animation:pulse 1.6s ease-in-out infinite}
.red.on{display:grid}
.red h1{font:700 clamp(48px,10vw,140px)/1 "Frank Ruhl Libre",serif;margin:0}
.red .cd{font:300 clamp(80px,18vw,240px)/1 "Frank Ruhl Libre",serif;font-variant-numeric:tabular-nums}
.red p{font-size:clamp(20px,3vw,36px);margin:0}
@keyframes pulse{50%{background:#7a0000}}
.exit{position:absolute;top:12px;left:12px;z-index:4;opacity:0;transition:opacity .3s;font:15px Assistant,sans-serif;background:#1a1d26;color:var(--ink);border:1px solid #2a2e3a;border-radius:8px;padding:10px 14px;cursor:pointer}
.exit.on{opacity:1}
@media(prefers-reduced-motion:reduce){.red,.news .track,.sky .drop{animation:none}.drift,.nc{transition:none}}
@media(max-width:760px){:host{height:auto}.cols,.hero{grid-template-columns:minmax(0,1fr)}.main{height:auto}}
`;

customElements.define('shabbat-display-card', ShabbatDisplayCard);
window.customCards = window.customCards || [];
window.customCards.push({ type: 'shabbat-display-card', name: 'Shabbat display', description: 'Read-only Shabbat wall screen' });
