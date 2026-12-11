// Self-check for the card's logic, using real HA values from 2026-12-11. Run: node www/shabbat_display/check-card.mjs
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
process.env.TZ = 'Asia/Jerusalem';
globalThis.HTMLElement = class {};
let Card;
globalThis.customElements = { define: (_n, c) => { Card = c; } };
globalThis.window = {};
eval(readFileSync(process.argv[2] || new URL('./shabbat-display-card.js', import.meta.url), 'utf8'));

const st = (state, attributes = {}) => ({ state, attributes, last_changed: '2026-12-11T10:00:00+02:00' });
const base = {
  'sensor.jewish_calendar_upcoming_candle_lighting_calculated': st('2026-12-11T13:51:00+00:00'),
  'sensor.jewish_calendar_upcoming_shabbat_havdalah': st('2026-12-12T15:16:00+00:00'),
  'sensor.jewish_calendar_plag_hamincha': st('2026-12-11T13:33:30+00:00'),
  'sensor.jewish_calendar_shkia': st('2026-12-11T14:36:00+00:00'),
  'sensor.jewish_calendar_t_set_hakochavim': st('2026-12-11T15:06:00+00:00'),
  'input_datetime.erev_shabbat_kabbalat': st('16:25:00'),
  'input_datetime.shabbat_shacharit': st('08:15:00'),
  'input_datetime.shabbat_mincha_gedola': st('12:30:00'),
  'input_datetime.shabbat_mincha': st('16:10:00'),
  'input_datetime.shabbat_maariv': st('17:15:00'),
  'input_datetime.shabbat_night_baseline_routine': st('20:00:00'),
  'input_datetime.shabbat_lights_out': st('21:30:00'),
  'input_datetime.shabbat_morning_lights_on': st('07:45:00'),
  'input_datetime.shabbat_noon_lights_out': st('14:00:00'),
  'binary_sensor.is_early_shabbat': st('off'),
  'input_boolean.guests_shabbat_dinner': st('off'),
  'input_number.guests_shabbat_dinner_delay': st('120.0'),
  'input_select.mode': st('Shabbat'),
  'sun.sun': st('above_horizon', { next_setting: '2026-12-11T14:36:01+00:00' }),
};
const card = (over = {}) => { const c = new Card(); c._hass = { states: { ...base, ...over } }; return c; };
const names = (m) => m.scenes.map((s) => `${String(s.t.getHours()).padStart(2, '0')}:${String(s.t.getMinutes()).padStart(2, '0')} ${s.n}`);

// Friday 16:00: evening waits for the 20:00 baseline; Friday sunset scene (15:06) is before candle lighting, so it drops out
let m = card()._model(new Date('2026-12-11T16:00:00+02:00'));
assert.deepEqual(names(m), ['15:51 כניסת שבת', '20:00 ערב', '21:30 לילה טוב', '07:45 בוקר', '10:30 ארוחה', '14:00 כיבוי צהריים', '15:06 שקיעה', '17:16 מוצאי שבת']);
assert.equal(m.next.n, 'מנחה וקבלת שבת');
assert.equal(m.cur.n, 'כניסת שבת');
assert.equal(m.night, false);
assert.equal(m.friday.length, 5);

// guests with lights out pushed to 23:00: evening = 22:00
m = card({ 'input_boolean.guests_shabbat_dinner': st('on'), 'input_datetime.shabbat_lights_out': st('23:00:00') })._model(new Date('2026-12-11T16:00:00+02:00'));
assert.ok(names(m).includes('22:00 ערב'));
// guests without moving lights out: the automation skips the evening scene, so does the card
m = card({ 'input_boolean.guests_shabbat_dinner': st('on') })._model(new Date('2026-12-11T16:00:00+02:00'));
assert.ok(!m.scenes.some((s) => s.n === 'ערב'));

// night window
assert.equal(card()._model(new Date('2026-12-11T23:00:00+02:00')).night, true);
assert.equal(card()._model(new Date('2026-12-12T08:00:00+02:00')).night, false);
assert.equal(card({ 'input_select.mode': st('Home') })._model(new Date('2026-12-11T23:00:00+02:00')).night, false);

// Saturday: Friday block hidden, Saturday shkia comes from the sensor
m = card({ 'sensor.jewish_calendar_shkia': st('2026-12-12T14:37:00+00:00') })._model(new Date('2026-12-12T13:00:00+02:00'));
assert.equal(m.friday.length, 0);
assert.equal(m.next.n, 'מנחה');
assert.ok(m.saturday.some((e) => e.n === 'שקיעה'));
// pickups: Ezra on -> listed; Oz off and not fired this Shabbat -> hidden; Oz fired Saturday (now off) -> listed
const pk = { 'input_datetime.ezra_isufim': st('15:30:00'), 'input_datetime.oz_isufim': st('14:00:00'),
  'automation.shabbat_1_3_alert_when_ezra_time': st('on', { last_triggered: '2026-11-21T15:20:00+02:00' }),
  'automation.shabbat_1_4_alert_when_oz_time': st('off', { last_triggered: '2026-11-07T13:50:00+02:00' }) };
m = card(pk)._model(new Date('2026-12-11T16:00:00+02:00'));
assert.ok(m.saturday.some((e) => e.n === 'איסופים · עזרא' && e.t.getHours() === 15 && e.t.getMinutes() === 30));
assert.ok(!m.saturday.some((e) => e.n === 'איסופים · עוז'));
m = card({ ...pk, 'automation.shabbat_1_4_alert_when_oz_time': st('off', { last_triggered: '2026-12-12T13:50:00+02:00' }) })._model(new Date('2026-12-12T15:00:00+02:00'));
assert.ok(m.saturday.some((e) => e.n === 'איסופים · עוז'));
// sky: day shows the sun between sunrise and sunset; night shows a moon; clouds and rain follow the weather
const skyDay = card({ 'sun.sun': st('above_horizon', { next_rising: '2026-12-12T04:31:00+00:00', next_setting: '2026-12-11T14:36:00+00:00' }),
  'weather.ims_weather': st('rainy'), 'binary_sensor.is_raining': st('on'), 'sensor.pirateweather_cloud_coverage': st('80') })._sky(new Date('2026-12-11T11:30:00+02:00'));
assert.ok(skyDay.includes('#f2c46b') && skyDay.includes('06:31') && skyDay.includes('16:36'));
assert.equal((skyDay.match(/class="drop"/g) || []).length, 26);
assert.equal((skyDay.match(/<g transform/g) || []).length, 3);
assert.ok(!skyDay.includes('NaN'));
const skyNight = card({ 'sun.sun': st('below_horizon', { next_rising: '2026-12-12T04:31:00+00:00', next_setting: '2026-12-12T14:37:00+00:00' }) })._sky(new Date('2026-12-11T22:00:00+02:00'));
assert.ok(skyNight.includes('#e3e7ef') && skyNight.includes('#dfe6ff') && !skyNight.includes('class="drop"') && !skyNight.includes('NaN'));
// last 15 minutes before candle lighting: big mm:ss countdown; earlier: the normal line
let c = card(); m = c._model(new Date('2026-12-11T15:40:30+02:00'));
assert.ok(m.next.n === 'הדלקת נרות' && c._nextLine(new Date('2026-12-11T15:40:30+02:00'), m).includes('class="soon"') && c._nextLine(new Date('2026-12-11T15:40:30+02:00'), m).includes('10:30'));
m = c._model(new Date('2026-12-11T15:34:00+02:00'));
assert.ok(!c._nextLine(new Date('2026-12-11T15:34:00+02:00'), m).includes('soon'));
// lights-out pushed past midnight: goodnight lands on Saturday, night starts then, evening is skipped like the automation does
c = card({ 'input_datetime.shabbat_lights_out': st('00:30:00') });
m = c._model(new Date('2026-12-11T16:00:00+02:00'));
assert.ok(names(m).includes('00:30 לילה טוב') && !m.scenes.some((s) => s.n === 'ערב'));
assert.equal(c._model(new Date('2026-12-11T23:00:00+02:00')).night, false);
assert.equal(c._model(new Date('2026-12-12T01:00:00+02:00')).night, true);
// a pre-alert during the all-clear timer shows the orange band, not the green one
const els = {}; const el = (k) => (els[k] ||= { classList: { toggle() {} }, innerHTML: '', className: '' });
c = card({ 'sensor.oref_alert': st('pre_alert'), 'timer.oref_all_clear': st('active', { finishes_at: '2026-12-11T15:05:00+02:00' }) });
c._el = (sel) => el(sel); c._renderOref(new Date('2026-12-11T15:02:00+02:00'));
assert.ok(els['.band'].className.includes('pre') && !els['.band'].className.includes('green'));
// photo: nothing without photos; with photos the same img element is reused and switches every 10 minutes
c = card(); const slot = { kids: [], appendChild(n) { this.kids.push(n); } };
c._el = () => slot; c._placePhoto(new Date('2026-12-11T15:00:00+02:00')); assert.equal(slot.kids.length, 0);
globalThis.document = { createElement: () => ({ style: {} }) };
globalThis.window.shabbatDisplayPhotos = ['data:a', 'data:b'];
c._placePhoto(new Date('2026-12-11T15:00:00+02:00')); const first = c._img.src;
c._placePhoto(new Date('2026-12-11T15:10:00+02:00'));
assert.ok(slot.kids[0] === slot.kids[1] && first !== c._img.src && !c._img.style.transform.includes('NaN'));
console.log('ok');
