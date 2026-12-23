#include "tds3_webap.h"
#include "tds3_model.h"
#include "tds3_ota.h"

#include "esp_ota_ops.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_system.h"
#include "tds3_settings.h"
#include "tds3_theme.h"
#include "tds3_ui.h"
#include "sv_classify.h"
#include "sv_clock.h"
#include "sv_detect.h"
#include "sv_radio.h"
#include "sv_env.h"
#include "sv_motion.h"
#include "sv_seg.h"
#include "sv_segpack.h"
#include "sv_segrun.h"
#include "sv_segstore.h"
#include "sv_sess.h"
#include "tds3_eui.h"

#include "esp_attr.h"
#include "esp_heap_caps.h"
#include "esp_timer.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "esp_event.h"
#include "esp_http_server.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_netif.h"
#include "esp_random.h"
#include "esp_wifi.h"
#include "nvs_flash.h"

static const char *TAG = "tds3_ap";

static httpd_handle_t s_httpd;
static bool s_running;
static int s_clients;
static char s_ssid[24];

static char s_pass[TDS3_AP_PASS_MAX + 1];

static const char PAGE[] =

"<!doctype html><meta charset=utf-8>\n"
"<meta name=viewport content=\"width=device-width,initial-scale=1\">\n"
"<title>SniffCheck Surveillance</title><style>\n"
":root{--bg:#ffd93b;--panel:#fff7d6;--ink:#3f2a14;--line:#3f2a14;--muted:#7a5a34;--sh:#3f2a14;\n"
"--accent:#ff8a1e;--onacc:#3f2a14;--safe:#2fa85a;--caution:#e5701a;--avoid:#d63838;\n"
"--wifi:#2f7fd6;--ble:#7a52d6}\n"
"@media(prefers-color-scheme:dark){:root{--bg:#241a0e;--panel:#3a2a18;--ink:#f3e4bf;--line:#c8a25a;\n"
"--muted:#c9ac7e;--sh:#100a04;--accent:#ffcf4a;--onacc:#241a0e;--safe:#5ec98a;--caution:#ff9f5e;\n"
"--avoid:#ff6b6b;--wifi:#6db3f2;--ble:#b79cf0}}\n"
"body{font:15px/1.35 system-ui,sans-serif;background:var(--bg);color:var(--ink);margin:0 auto;\n"
"padding:12px;max-width:480px}\n"
"h1{font-size:20px;margin:2px 0}\n"
"h2{font-size:13px;margin:14px 0 4px;font-weight:900;text-transform:uppercase;letter-spacing:.6px}\n"
".m{color:var(--muted);font-size:13px;font-weight:700;margin:4px 0 6px}\n"
"#nav{display:flex;gap:6px;margin:6px 0 4px;position:sticky;top:0;z-index:5;background:var(--bg);\n"
"padding:6px 0}\n"
"#nav button{flex:1;margin:0;padding:8px 2px;font-size:13px;background:var(--panel);color:var(--ink)}\n"
"#nav button.act{background:var(--accent);color:var(--onacc)}\n"
".view{display:none}.view.act{display:block}\n"
".c{background:var(--panel);border:3px solid var(--line);border-radius:12px;padding:10px 12px;\n"
"margin:8px 0;box-shadow:4px 4px 0 var(--sh)}\n"
".r{display:flex;justify-content:space-between;gap:10px;padding:2px 0}\n"
".r b{color:var(--muted);font-weight:700}\n"
".r span{text-align:right;overflow-wrap:anywhere}\n"
"button{display:block;width:100%;box-sizing:border-box;margin:6px 0;padding:9px;\n"
"border:2px solid var(--line);border-radius:9px;font:800 15px system-ui;background:var(--accent);\n"
"color:var(--onacc);cursor:pointer;box-shadow:3px 3px 0 var(--sh)}\n"
"button:active{transform:translate(2px,2px);box-shadow:0 0 0 var(--sh)}\n"
"button.off{background:var(--panel);color:var(--ink)}\n"
"button.dz{background:var(--panel);color:var(--avoid);border-color:var(--avoid)}\n"
"input,select{font:15px system-ui;padding:8px;border-radius:8px;border:2px solid var(--line);\n"
"background:var(--panel);color:var(--ink);box-sizing:border-box;width:100%;margin:4px 0}\n"
".big{font-size:44px;font-weight:900;line-height:1}\n"
".ex{color:var(--muted);font-size:12px}\n"
".chips{display:flex;flex-wrap:wrap;gap:6px;margin:8px 0}\n"
".chip{border:2px solid var(--line);border-radius:999px;padding:4px 10px;background:var(--panel);\n"
"font-weight:700;font-size:13px;cursor:pointer;user-select:none}\n"
".chip.on{background:var(--accent);color:var(--onacc)}\n"
".chip i{font-style:normal;color:var(--avoid)}\n"
".tools{display:flex;gap:8px;align-items:center}\n"
".tools select{flex:1}\n"
"table{width:100%;border-collapse:collapse;font-size:13px}\n"
"td{padding:4px 2px;border-bottom:1px solid #0002;vertical-align:top}td:last-child{text-align:right}\n"
"details.d{background:var(--panel);border:3px solid var(--line);border-left-width:10px;\n"
"border-radius:12px;margin:8px 0;box-shadow:3px 3px 0 var(--sh)}\n"
"details.d summary{list-style:none;padding:8px 10px;cursor:pointer}\n"
"details.d summary::-webkit-details-marker{display:none}\n"
"details.d .body{padding:0 10px 8px;font-size:14px}\n"
".dl{font-weight:800}\n"
".ds{font-size:12.5px;color:var(--muted);font-family:ui-monospace,monospace}\n"
".pill{display:inline-block;font-size:11px;font-weight:800;padding:1px 7px;border-radius:999px;\n"
"border:2px solid var(--line);margin-left:4px;vertical-align:1px}\n"
".mono{font-family:ui-monospace,monospace}\n"
"a{color:inherit}\n"
"</style>\n"
"<h1>SniffCheck Surveillance</h1>\n"
"<div class=m id=hdr>connecting...</div>\n"
"<div id=nav>\n"
"<button id=nv-st class=act onclick=\"nav('st')\">Status</button>\n"
"<button id=nv-res onclick=\"nav('res')\">Hits</button>\n"
"<button id=nv-tl onclick=\"nav('tl')\">Timeline</button>\n"
"<button id=nv-life onclick=\"nav('life')\">Last</button>\n"
"<button id=nv-dev onclick=\"nav('dev')\">Device</button>\n"
"</div>\n"
"<div class=\"view act\" id=v-st><div id=st>loading...</div></div>\n"
"<div class=view id=v-res>\n"
"<div class=m id=resh></div>\n"
"<div class=chips id=resk></div>\n"
"<div class=tools><select id=ress onchange=\"draw()\">\n"
"<option value=t>Most recent</option><option value=p>Confidence</option><option value=r>Signal</option>\n"
"</select><label class=chip id=resn onclick=\"hereOnly=!hereOnly;draw()\">Here now</label></div>\n"
"<div id=resl></div>\n"
"</div>\n"
"<div class=view id=v-tl><div id=tl>loading...</div><div id=seg></div></div>\n"
"<div class=view id=v-life>\n"
"<div class=c id=lh>loading...</div>\n"
"<div class=chips id=lifek></div>\n"
"<div class=tools><select id=lifes onchange=\"draw()\">\n"
"<option value=t>Most recent</option><option value=p>Confidence</option><option value=r>Signal</option>\n"
"</select></div>\n"
"<div id=lifel></div>\n"
"</div>\n"
"<div class=view id=v-dev>\n"
"<h2>Radio</h2><div class=c>\n"
"<div class=r><b>Wi-Fi APs</b><span id=d-aps></span></div>\n"
"<div class=r><b>BLE devices</b><span id=d-bles></span></div>\n"
"<div class=r><b>channel</b><span id=d-ch></span></div>\n"
"<div class=r><b>frames</b><span id=d-fr></span></div>\n"
"<div class=r><b>dropped</b><span id=d-dr></span></div></div>\n"
"<h2>Device</h2><div class=c>\n"
"<div class=r><b>free internal RAM</b><span id=d-hh></span></div>\n"
"<div class=r><b>uptime</b><span id=d-up></span></div>\n"
"<div class=r><b>detection rules</b><span id=d-ru></span></div>\n"
"<button onclick=\"act('/api/bright?pct=100')\">Screen bright</button>\n"
"<button class=off onclick=\"act('/api/bright?pct=40')\">Screen dim</button></div>\n"
"<h2>Access point</h2><div class=c>\n"
"<div class=r><b>network</b><span id=d-ssid></span></div>\n"
"<div class=r><b>passphrase</b><span id=d-apf></span></div>\n"
"<input id=ap type=text maxlength=19 placeholder=\"8 or more characters\">\n"
"<button onclick=\"setap()\">Save passphrase</button>\n"
"<button class=off onclick=\"setap(1)\">Use a random one</button>\n"
"<div id=apm class=ex></div></div>\n"
"<h2>Firmware</h2><div class=c>\n"
"<div class=r><b>running</b><span id=d-slot></span></div>\n"
"<div class=r><b>version</b><span id=d-ver></span></div>\n"
"<div id=d-trial class=ex></div>\n"
"<input type=file id=fw accept=\".bin\">\n"
"<button onclick=\"upload()\">Upload firmware</button>\n"
"<div id=up class=ex></div>\n"
"<button class=off onclick=\"act('/api/restart')\">Restart device</button></div>\n"
"<h2>Danger zone</h2><div class=c>\n"
"<button class=dz onclick=\"if(confirm('Clear every detection, including the saved ones?'))act('/api/clear')\">Clear detections</button>\n"
"<button class=dz onclick=\"if(confirm('Erase every stored segment and environment?'))act('/api/tl/wipe')\">Erase the timeline</button>\n"
"</div>\n"
"</div>\n"
"<script>\n"
"var D=null,T=null,L=null,lw=0,cur='st',kRes='',kLife='',hereOnly=false,open={},last={};\n"
"const el=id=>document.getElementById(id);\n"
"const e=s=>String(s==null?'':s).replace(/[<>&\"]/g,c=>({'<':'&lt;','>':'&gt;','&':'&amp;','\"':'&quot;'}[c]));\n"
"function row(k,v){return '<div class=r><b>'+k+'</b><span>'+v+'</span></div>'}\n"
"function set(id,h){if(last[id]!==h){last[id]=h;el(id).innerHTML=h}}\n"
"function txt(id,t){var o=el(id);if(o.textContent!==String(t))o.textContent=t}\n"
"const CC={confirmed:'var(--avoid)',likely:'var(--accent)',possible:'var(--muted)'};\n"
"function ago(s){return s<60?s+'s':s<3600?Math.floor(s/60)+'m':Math.floor(s/3600)+'h'}\n"
"function tm(s){return new Date(s*1000).toLocaleString()}\n"
"function hm(s){return new Date(s*1000).toLocaleTimeString([], {hour:'2-digit',minute:'2-digit'})}\n"
"function mm(s){s=Math.round(s);return Math.floor(s/60)+':'+String(s%60).padStart(2,'0')}\n"
"function dur(s){return s<3600?Math.round(s/60)+' min':(s/3600).toFixed(1)+' h'}\n"
"function pos(la,lo){var p=(la/1e7).toFixed(5)+', '+(lo/1e7).toFixed(5);\n"
"return '<a href=\"geo:'+(la/1e7)+','+(lo/1e7)+'\">'+p+'</a>'}\n"
"function nav(v){cur=v;['st','res','tl','life','dev'].forEach(function(n){\n"
"el('v-'+n).classList.toggle('act',n===v);el('nv-'+n).classList.toggle('act',n===v)});\n"
"try{history.replaceState(null,'','#'+v)}catch(x){}\n"
"if(v==='tl'||v==='st')loadTl();if(v==='life')loadLast();draw()}\n"
"function card(x){var k=x.m,when;\n"
"if(x.e==3)when=x.lu?'last '+tm(x.lu):ago(x.t)+' before the end';\n"
"else if(x.e==2)when=x.lu?'last '+tm(x.lu):'earlier session';\n"
"else when=x.r+' dBm, '+ago(x.t)+' ago'+(x.lu?' ('+hm(x.lu)+')':'');\n"
"var h='<details class=d data-k=\"'+k+'\"'+(open[k]?' open':'')+' style=\"border-left-color:'+CC[x.b]+'\">'\n"
"+'<summary><div class=dl>'+e(x.l)+'<span class=pill style=\"background:'+CC[x.b]+';color:var(--onacc)\">'+x.p+'%</span>'\n"
"+(x.e==2?'<span class=pill>earlier</span>':'')+'</div>'\n"
"+'<div class=ds>'+e(x.k)+' | '+when+'</div>'\n"
"+'<div class=ds>'+(x.g?pos(x.la,x.lo):'no GPS fix')+'</div></summary><div class=body>'\n"
"+row('heard as',e(x.s))+(x.n?row('name',e(x.n)):'')+(x.v?row('vendor',e(x.v)):'')+(x.ap?row('appearance',e(x.ap)):'')\n"
"+row('address','<span class=mono>'+x.m+'</span>')+(x.c?row('channel',x.c):'')+row('heard',x.h+'x')\n"
"+(x.x?row('address changed',x.x+'x'):'')\n"
"+(x.cs?row('changes every',x.cs==1?'learning':mm(x.cp)+(x.cs==2?' (not yet confirmed)':' +/- '+x.cj+' s')):'')\n"
"+(x.cs==3?row('on its clock',x.co+'x'):'')\n"
"+(x.cn>=0?row('next change in',x.cn<=x.ct?'due now':mm(x.cn)+' (+/- '+x.ct+' s)'):'')\n"
"+(x.lk?row('last linked by',e(x.lk)):'')\n"
"+(x.fu?row('first seen',tm(x.fu)):'')+(x.lu?row('last seen',tm(x.lu)):'')\n"
"+(x.g?row('strongest at',pos(x.la,x.lo)):'')\n"
"+row('first seen in',x.cx=='place'?(x.ei?'place '+x.ei:'unrecognised place'):e(x.cx))\n"
"+(x.cm?row('heard while',['place','walking','driving'].filter((n,i)=>x.cm&(2<<i)).join(', ')):'')\n"
"+'<div class=ex>'+e(x.w)+'</div></div></details>';\n"
"return h}\n"
"document.addEventListener('toggle',function(ev){var t=ev.target;\n"
"if(t.dataset&&t.dataset.k){if(t.open)open[t.dataset.k]=1;else delete open[t.dataset.k]}},true);\n"
"function sorted(list,sel){var s=el(sel||'ress').value;\n"
"return list.slice().sort(s=='p'?(a,b)=>b.p-a.p:s=='r'?(a,b)=>(b.e==2?-999:b.r)-(a.e==2?-999:a.r):(a,b)=>(a.e==2)-(b.e==2)||a.t-b.t||(b.lu-a.lu))}\n"
"function kinds(id,list,sel,key,fn){var n={};list.forEach(x=>{n[x.k]=(n[x.k]||0)+1});\n"
"var h='<span class=\"chip'+(sel==''?' on':'')+'\" onclick=\"'+fn+'(\\'\\')\">All '+list.length+'</span>';\n"
"D.cats.forEach(c=>{if(n[c.name])h+='<span class=\"chip'+(sel==c.name?' on':'')+'\" onclick=\"'+fn+'(\\''+e(c.name)+'\\')\">'\n"
"+e(c.name)+' '+n[c.name]+(key&&c.a?' <i>'+c.a+' here</i>':'')+'</span>'});set(id,h)}\n"
"function pickRes(k){kRes=k;draw()}\n"
"function pickLife(k){kLife=k;draw()}\n"
"function drawSt(){var d=D,h='';\n"
"h+='<div class=c style=\"border-color:'+(d.here?'var(--avoid)':'var(--safe)')+'\">'\n"
"+'<div class=big style=\"color:'+(d.here?'var(--avoid)':'var(--safe)')+'\">'+d.here+'</div>'\n"
"+'<div>surveillance devices here now</div>'\n"
"+row('seen this session',d.min<d.total?d.min+' to '+d.total:d.total)\n"
"+row('confirmed / likely',d.conf+' / '+d.likely)\n"
"+(d.rot?row('address rotations followed',d.rot+(d.oc?' ('+d.oc+' on a clock)':'')):'')\n"
"+(d.rj?row('rejoined by clock',d.rj):'')\n"
"+row('scanning',d.appause?'<b style=\"color:var(--avoid)\">paused for the WebAP</b>':d.scan?'on':'<b style=\"color:var(--avoid)\">paused</b>')\n"
"+(d.place?row('place',e(d.place)):'')\n"
"+row('GPS',e(d.gps.state)+(d.gps.state=='fix'?', '+d.gps.sats+' sats':''))\n"
"+(d.gps.state=='fix'?row('position',pos(d.gps.lat,d.gps.lon)):'')\n"
"+(d.gps.drift>=0?row('drift','~'+d.gps.drift+' m'):'')\n"
"+row('moving',d.mo.s=='walking'?'walking, '+(d.mo.m/1000).toFixed(1)+' km in '+Math.round(d.mo.t/60)+' min'\n"
":d.mo.s=='driving'?'driving, '+d.mo.kmh+' km/h, '+(d.mo.m/1000).toFixed(1)+' km':e(d.mo.s))\n"
"+(d.appause?'<div class=ex>Nothing is being detected while the access point for this page is on. '\n"
"+'Turn the WebAP off on the device, then press Start.</div>'\n"
":'<button onclick=\"act(\\'/api/scan?on='+(d.scan?0:1)+'\\')\">'+(d.scan?'Pause scanning':'Resume scanning')+'</button>')\n"
"+'</div>';\n"
"if(T&&T.now&&T.now.seq){var n=T.now;\n"
"h+='<div class=c><div class=r><b>now</b><span>'+({visit:'At',walk:'Walking',drive:'Driving'}[n.kind]||n.kind)+' '\n"
"+(n.kind=='visit'?e(n.name||(n.env?(n.area?'area ':'place ')+n.env:'somewhere new')):'')+'</span></div>'\n"
"+row('since',(n.su?hm(n.su):'?')+' ('+dur(n.dur)+')')+row('devices here',n.dev+(n.fl?' ('+n.fl+' flagged)':''))+'</div>'}\n"
"var here=d.det.filter(x=>x.e!=2&&x.t<=90);\n"
"if(here.length){h+='<h2>Here now</h2>'+sorted(here).slice(0,5).map(card).join('')\n"
"+(here.length>5?'<div class=ex>'+(here.length-5)+' more on Hits.</div>':'')}\n"
"set('st',h)}\n"
"function drawRes(){var s=D.det.filter(x=>x.e!=2);\n"
"txt('resh',s.length+' this session, '+D.here+' here now');\n"
"kinds('resk',s,kRes,1,'pickRes');\n"
"el('resn').classList.toggle('on',hereOnly);\n"
"var l=s.filter(x=>(!kRes||x.k==kRes)&&(!hereOnly||x.t<=90));\n"
"set('resl',l.length?sorted(l).map(card).join(''):'<div class=c>Nothing '+(hereOnly?'here now':'this session')+(kRes?' of this kind':'')+' yet.</div>')}\n"
"function sessw(i){var t=i.start&&i.end?tm(i.start)+' to '+tm(i.end):'no clock that session';\n"
"var m=Math.round(i.up/60);return i.rows+' detections, '+Math.floor(m/60)+' h '+String(m%60).padStart(2,'0')+' min<br>'+t}\n"
"function drawLife(){if(!L){set('lh','loading...');return}\n"
"var a=L.last,k=L.kept,cur=lw?k:a,h='';\n"
"if(!a.valid&&!k.valid){h='No earlier session stored yet. This session is saved as it runs, and is here after the next restart.'}\n"
"else{h+='<div style=\"font-size:18px;font-weight:800\">'+(lw?'Kept session':'Last session')+(cur.kept&&!lw?' (kept)':'')+'</div>';\n"
"if(!cur.valid)h+='<div class=ex>None stored.</div>';\n"
"else if(!cur.readable)h+='<div class=ex>Saved by an older firmware; this one cannot read it.</div>';\n"
"else h+='<div>'+sessw(cur)+'</div>';\n"
"if(!lw&&a.valid&&!a.kept)h+='<button onclick=\"post(\\'/api/last/keep\\')\">Keep it</button>'\n"
"+'<div class=ex>A kept session stays until you delete it; the last session is replaced at the next restart.</div>';\n"
"if(k.valid&&!(a.valid&&a.kept))h+='<button class=off onclick=\"lw='+(lw?0:1)+';loadLast()\">'+(lw?'Show the last session':'Show the kept session')+'</button>';\n"
"if(cur.valid)h+='<button class=dz onclick=\"if(confirm(\\'Delete this stored session for good?\\'))post(\\'/api/last/clear?w='+lw+'\\')\">Delete it</button>'}\n"
"set('lh',h);\n"
"var rows=L.det||[];kinds('lifek',rows,kLife,0,'pickLife');\n"
"var l=rows.filter(x=>!kLife||x.k==kLife);\n"
"set('lifel',cur.valid&&cur.readable?(l.length?sorted(l,'lifes').map(card).join(''):'<div class=c>Nothing of this kind.</div>'):'')}\n"
"function loadLast(){return fetch('/api/last?w='+lw).then(r=>r.json()).then(x=>{L=x;draw()}).catch(()=>{})}\n"
"function post(u){fetch(u,{method:'POST'}).then(loadLast)}\n"
"function drawDev(){var d=D;txt('d-aps',d.aps);txt('d-bles',d.bles);txt('d-ch',d.ch);txt('d-fr',d.frames);\n"
"txt('d-dr',d.drops);txt('d-hh',d.hh+' kB');txt('d-up',dur(d.up));txt('d-ru',d.rules);txt('d-ssid',d.ap_ssid);\n"
"txt('d-apf',d.ap_fixed?'yours':'random each time');txt('d-slot',d.fw.slot);txt('d-ver',d.fw.ver);\n"
"txt('d-trial',d.fw.trial?'On trial - it will roll back on the next restart unless you confirm it on the device.':'')}\n"
"var KN={visit:'At',walk:'Walking',drive:'Driving'};\n"
"function envn(id,envs){var x=envs.find(v=>v.id==id);return x&&x.name?x.name:(id?'place '+id:'')}\n"
"function drawTl(){if(!T)return;var t=T,n=t.now,h='<div class=c>';\n"
"if(n.seq){h+='<div style=\"font-size:20px;font-weight:800\">'+KN[n.kind]+' '\n"
"+(n.kind=='visit'?e(n.name||(n.env?(n.area?'area ':'place ')+n.env:'somewhere new')):'')+'</div>'\n"
"+row('since',tm(n.su||0)+' ('+dur(n.dur)+')')\n"
"+(n.kind=='visit'?row('recognised',n.ident==1?'yes, visit '+(n.visits+1):n.ident==2?'new':'not yet'):'')\n"
"+(n.kind!='visit'?row('distance',(n.path/1000).toFixed(1)+' km'):n.area?row('area across',2*n.r+' m'):'')\n"
"+row('devices here',n.dev+(n.fl?' ('+n.fl+' flagged)':''))}\n"
"h+=row('stored',t.store.frames+' segments, '+Math.round(t.store.used/1024)+' of '+Math.round(t.store.cap/1024)+' KB'\n"
"+(t.store.raw?' ('+Math.round(100*t.store.used/t.store.raw)+'% of raw)':''))\n"
"+'<button onclick=\"act(\\'/api/tl/cut\\')\">New environment now</button></div>';\n"
"h+='<h2>Segments</h2><div class=c><table>'+t.segs.map(s=>'<tr><td>'+tm(s.su)+'<br><b>'+(KN[s.k]||s.k)+' '\n"
"+e(s.k=='visit'?envn(s.env,t.envs)||'unrecognised':'')+(s.area?' (area)':'')+(s.open?' (unfinished)':'')+'</b></td>'\n"
"+'<td>'+dur(s.d)+'<br>'+s.n+' dev, '+s.b+' B<br><a href=# onclick=\"return show('+s.q+')\">devices</a> '\n"
"+'<a href=\"/api/seg.hex?seq='+s.q+'\" target=_blank>hex</a></td></tr>').join('')\n"
"+(t.segs.length?'':'<tr><td>none yet</td><td></td></tr>')+'</table></div>';\n"
"h+='<h2>Environments</h2><div class=c><table>'+t.envs.map(v=>'<tr><td><b>'+e(v.name||'unnamed')+'</b> '\n"
"+'<span class=mono>'+v.id+'</span><br>'+(v.area?'area':'place')+', '+v.visits+' visit'+(v.visits==1?'':'s')+', '+dur(v.total)+'</td>'\n"
"+'<td><a href=# onclick=\"return ren(\\''+v.id+'\\')\">rename</a><br><a href=# onclick=\"return fgt(\\''+v.id+'\\')\">forget</a></td></tr>').join('')\n"
"+(t.envs.length?'':'<tr><td>none yet</td><td></td></tr>')+'</table></div>';\n"
"set('tl',h)}\n"
"function show(q){fetch('/api/seg?seq='+q).then(r=>r.json()).then(s=>{\n"
"set('seg','<div class=c><b>Segment '+s.seq+'</b> '+(KN[s.kind]||s.kind)+', '+s.devices.length+' devices'\n"
"+'<table>'+s.devices.map(d=>'<tr><td><span class=mono>'+d.m+'</span> '+e(d.s)+(d.f?' <b style=\"color:var(--avoid)\">flagged</b>':'')\n"
"+'<br>'+e(d.n||'')+(d.v?' <span class=ex>'+e(d.v)+'</span>':'')+'</td><td>'+d.r+' dBm<br>'+d.h+' min</td></tr>').join('')\n"
"+'</table><a href=# onclick=\"set(\\'seg\\',\\'\\');return false\">close</a></div>')});return false}\n"
"function fgt(id){if(confirm('Forget environment '+id+'? Its stored segments stay.'))fetch('/api/env/forget?id='+id,{method:'POST'}).then(loadTl);return false}\n"
"function ren(id){var n=prompt('Name for '+id);if(n!=null)fetch('/api/env/name?id='+id+'&name='+encodeURIComponent(n),{method:'POST'}).then(loadTl);return false}\n"
"function hdr(){var d=D,c=d.utc?new Date(d.utc*1000).toLocaleTimeString([], {hour:'2-digit',minute:'2-digit'}):'no clock';\n"
"txt('hdr',d.ap_ssid+' | '+c+' | GPS '+d.gps.state+(d.gps.drift>=0?' ~'+d.gps.drift+' m':'')+' | '+(d.scan?'scanning':'paused'))}\n"
"function draw(){if(!D)return;hdr();\n"
"if(cur=='st')drawSt();else if(cur=='res')drawRes();else if(cur=='life')drawLife();\n"
"else if(cur=='dev')drawDev();else if(cur=='tl')drawTl()}\n"
"function loadTl(){return fetch('/api/tl').then(r=>r.json()).then(t=>{T=t;draw()}).catch(()=>{})}\n"
"function load(){fetch('/api/state').then(r=>r.json()).then(d=>{D=d;draw()})\n"
".catch(err=>{if(!D)txt('hdr','Could not read the device: '+err)});\n"
"if(cur=='tl'||cur=='st')loadTl()}\n"
"function act(u){fetch(u,{method:'POST'}).then(load)}\n"
"function setap(clear){var i=el('ap'),o=el('apm'),v=clear?'':i.value;\n"
"fetch('/api/appass?p='+encodeURIComponent(v),{method:'POST'})\n"
".then(r=>r.text()).then(t=>{o.textContent=t;i.value='';load()})\n"
".catch(()=>{o.textContent='Could not reach the device.'})}\n"
"function upload(){var f=el('fw').files[0],o=el('up');\n"
"if(!f){o.textContent='Choose a .bin first.';return}\n"
"var x=new XMLHttpRequest();x.open('POST','/api/ota');\n"
"x.upload.onprogress=function(ev){o.textContent='Sending '+Math.round(ev.loaded/ev.total*100)+'%'};\n"
"x.onload=function(){try{o.textContent=JSON.parse(x.responseText).msg}catch(err){o.textContent=x.responseText||'Upload failed.'}};\n"
"x.onerror=function(){o.textContent='Upload failed - stay on this Wi-Fi while it sends.'};\n"
"o.textContent='Sending...';x.send(f)}\n"
"var h0=location.hash.slice(1);if(['st','res','tl','life','dev'].indexOf(h0)>=0)nav(h0);\n"
"load();setInterval(load,3000);\n"
"</script>\n";

#define OTA_CHUNK 4096
static char s_ota_buf[OTA_CHUNK];

static esp_err_t ota_post(httpd_req_t *r)
{
    const size_t total = (size_t)r->content_len;

    esp_err_t err = tds3_ota_begin(total);
    if (err != ESP_OK) {
        httpd_resp_send_err(r, HTTPD_500_INTERNAL_SERVER_ERROR,
                            err == ESP_ERR_NOT_FOUND
                                ? "This device has no second app slot - it "
                                  "needs one serial reflash onto the OTA layout."
                                : "Could not start the update.");
        return ESP_FAIL;
    }

    size_t got = 0;
    while (got < total) {
        const size_t want = (total - got) > OTA_CHUNK ? OTA_CHUNK : (total - got);
        const int n = httpd_req_recv(r, s_ota_buf, want);
        if (n == HTTPD_SOCK_ERR_TIMEOUT) {
            continue;
        }
        if (n <= 0) {

            ESP_LOGE(TAG, "upload broke at %u of %u B", (unsigned)got,
                     (unsigned)total);
            tds3_ota_abort();
            httpd_resp_send_err(r, HTTPD_400_BAD_REQUEST, "Upload interrupted.");
            return ESP_FAIL;
        }

        err = tds3_ota_write(s_ota_buf, (size_t)n);
        if (err != ESP_OK) {
            httpd_resp_send_err(r, HTTPD_500_INTERNAL_SERVER_ERROR,
                                "Write to flash failed.");
            return ESP_FAIL;
        }
        got += (size_t)n;
    }

    err = tds3_ota_end();
    if (err != ESP_OK) {
        httpd_resp_send_err(r, HTTPD_400_BAD_REQUEST,
                            err == ESP_ERR_OTA_VALIDATE_FAILED
                                ? "That file is not a valid image for this board."
                                : "Could not finish the update.");
        return ESP_FAIL;
    }

    httpd_resp_set_type(r, "application/json");
    httpd_resp_sendstr(r,
        "{\"ok\":true,\"msg\":\"Update written. Restart the device to run it. "
        "Your settings are kept.\"}");
    return ESP_OK;
}

static esp_err_t restart_post(httpd_req_t *r)
{
    httpd_resp_sendstr(r, "{\"ok\":true}");

    vTaskDelay(pdMS_TO_TICKS(400));
    esp_restart();
    return ESP_OK;
}

static esp_err_t page_get(httpd_req_t *r)
{
    httpd_resp_set_type(r, "text/html");
    return httpd_resp_send(r, PAGE, HTTPD_RESP_USE_STRLEN);
}

EXT_RAM_BSS_ATTR static sv_hit_t s_web_rows[SV_HITS_MAX];

static void json_str(char *dst, size_t cap, const char *src)
{
    size_t j = 0;
    for (size_t i = 0; src && src[i] && j + 2 < cap; i++) {
        const char ch = src[i];
        if (ch == '"' || ch == '\\') {
            dst[j++] = '\\';
        }
        if ((unsigned char)ch >= 0x20) {
            dst[j++] = ch;
        }
    }
    dst[j] = 0;
}

static void send_row(httpd_req_t *r, char *buf, size_t cap, const sv_hit_t *x,
                     int i, uint32_t now, bool stored, uint32_t end_s)
{
    char lbl[64], nm[72], vd[56], why[100], ap[80];
    json_str(lbl, sizeof(lbl), x->label);
    json_str(nm, sizeof(nm), x->name);
    json_str(vd, sizeof(vd), x->vendor);
    {
        const char *an = x->appearance ? tds3_eui_appearance(x->appearance) : NULL;
        json_str(ap, sizeof(ap), an ? an : "");
    }
    json_str(why, sizeof(why), x->why);
    uint32_t next_in = 0, next_tol = 0;
    const bool has_next = !stored && sv_detect_next_change(x, &next_in, &next_tol);
    snprintf(buf, cap,
             "%s{\"l\":\"%s\",\"k\":\"%s\",\"p\":%u,\"b\":\"%s\",\"r\":%d,"
             "\"t\":%lu,\"s\":\"%s\",\"n\":\"%s\",\"v\":\"%s\","
             "\"g\":%s,\"la\":%ld,\"lo\":%ld,"
             "\"m\":\"%02X:%02X:%02X:%02X:%02X:%02X\",\"c\":%u,\"h\":%u,"
             "\"w\":\"%s\",\"x\":%u,\"e\":%u,\"fu\":%lu,\"lu\":%lu,"
             "\"cx\":\"%s\",\"ei\":\"%s\",\"cm\":%u,\"ap\":\"%s\","
             "\"cs\":%u,\"cp\":%lu,\"cj\":%u,\"co\":%u,\"cn\":%ld,\"ct\":%lu,"
             "\"lk\":\"%s\"}",
             i ? "," : "", lbl, sv_cat_name(x->cat), (unsigned)x->conf,
             sv_conf_name(x->conf), (int)x->rssi_last,
             (unsigned long)(stored ? (end_s > x->last_s ? end_s - x->last_s : 0)
                                : x->prior ? 0 : now - x->last_s), sv_src_name(x->src), nm, vd,
             x->has_pos ? "true" : "false", (long)x->lat_e7, (long)x->lon_e7,
             x->mac[0], x->mac[1], x->mac[2], x->mac[3], x->mac[4], x->mac[5],
             (unsigned)x->channel, (unsigned)x->count, why,
             (unsigned)x->rotations, (unsigned)(stored ? 3 : x->prior ? 2 : x->earlier ? 1 : 0),
             (unsigned long)x->first_utc, (unsigned long)x->last_utc,
             sv_ctx_name(x->ctx_first), x->env_id, (unsigned)x->ctx_mask, ap,
             (unsigned)sv_detect_clock_state(x), (unsigned long)((x->clk.period_ms + 500) / 1000),
             (unsigned)(x->clk.jit_s ? x->clk.jit_s : 1), (unsigned)x->clk.on_time,
             has_next ? (long)next_in : -1L, (unsigned long)next_tol,
             sv_link_name(x->last_link));
    httpd_resp_sendstr_chunk(r, buf);
}

static esp_err_t state_get(httpd_req_t *r)
{
    char buf[1024];

    tds3_counts_t c;
    tds3_model_counts(&c);
    const tds3_health_t *h = tds3_ui_health();

    sv_counts_t sc;
    sv_detect_counts_in(&sc, 0, SV_SCOPE_SESSION);
    sv_radio_stats_t rs;
    sv_radio_stats(&rs);
    tds3_gps_snap_t g;
    tds3_ui_gps_snapshot(&g);
    sv_motion_info_t mi;
    sv_motion_get(&mi);
    const char *gps_state = g.state == TDS3_GPS_FIX       ? "fix"
                          : g.state == TDS3_GPS_SEARCHING ? "searching"
                          : g.state == TDS3_GPS_SILENT    ? "silent"
                                                          : "not detected";

    char place[40] = "";
    sv_radio_env_lock();
    sv_env_status_t es;
    sv_env_status(&es);
    sv_env_entry_t pe;
    if (es.cur >= 0 && sv_env_get(es.cur, &pe)) {
        char nm[24];
        json_str(nm, sizeof(nm), pe.name);
        snprintf(place, sizeof(place), "%s%s%s", pe.id, nm[0] ? " " : "", nm);
    }
    sv_radio_env_unlock();

    httpd_resp_set_type(r, "application/json");
    const int len = snprintf(buf, sizeof(buf),
             "{\"here\":%u,\"total\":%u,\"min\":%u,\"rot\":%lu,\"oc\":%lu,\"rj\":%lu,\"conf\":%u,\"likely\":%u,\"scan\":%s,\"appause\":%s,"
             "\"place\":\"%s\",\"aps\":%u,\"bles\":%u,\"ch\":%u,\"frames\":%lu,"
             "\"drops\":%lu,\"rules\":%d,\"hh\":%lu,\"up\":%lu,"
             "\"fw\":{\"slot\":\"%s\",\"ver\":\"%s\",\"trial\":%s},"
             "\"ap_ssid\":\"%s\",\"ap_fixed\":%s,"
             "\"gps\":{\"state\":\"%s\",\"sats\":%u,\"lat\":%ld,\"lon\":%ld,\"drift\":%d},"
             "\"mo\":{\"s\":\"%s\",\"kmh\":%u,\"m\":%lu,\"t\":%lu},"
             "\"utc\":%lld,"
             "\"cats\":[",
             (unsigned)sc.active, (unsigned)sc.total, (unsigned)sc.at_least, (unsigned long)sc.rotations,
             (unsigned long)sc.on_clock, (unsigned long)sc.rejoins,
             (unsigned)sc.confirmed,
             (unsigned)sc.likely, sv_radio_scanning() ? "true" : "false",
             sv_radio_paused_for_ap() ? "true" : "false", place,
             (unsigned)c.aps, (unsigned)c.bles, (unsigned)rs.channel,
             (unsigned long)rs.frames, (unsigned long)rs.dropped, sv_rule_count(),
             (unsigned long)h->head_internal_kb, (unsigned long)h->head_uptime_s,
             tds3_ota_running_label(), tds3_ota_running_version(),
             tds3_ota_pending_verify() ? "true" : "false",
             s_ssid,

             tds3_settings()->ap_pass[0] ? "true" : "false",
             gps_state, (unsigned)g.sats, (long)g.lat_e7, (long)g.lon_e7,
             mi.drift_ok ? (int)mi.drift_m : -1,
             sv_motion_name(mi.state), (unsigned)(mi.speed_dms * 36u / 100u),
             (unsigned long)mi.trip_m, (unsigned long)mi.trip_s,

             sv_clock_set() ? (long long)time(NULL) : 0LL);

    if (len >= (int)sizeof(buf)) {
        ESP_LOGE(TAG, "state header truncated (%d > %u)", len, (unsigned)sizeof(buf));
    }
    httpd_resp_sendstr_chunk(r, buf);

    for (int k = 1; k < SV_CAT_COUNT; k++) {
        snprintf(buf, sizeof(buf), "%s{\"name\":\"%s\",\"n\":%u,\"a\":%u}",
                 k > 1 ? "," : "", sv_cat_name(k), (unsigned)sc.by_cat[k],
                 (unsigned)sc.active_by_cat[k]);
        httpd_resp_sendstr_chunk(r, buf);
    }
    httpd_resp_sendstr_chunk(r, "],\"det\":[");

    const uint32_t now = (uint32_t)(esp_timer_get_time() / 1000000);
    const int n = sv_detect_copy(s_web_rows, SV_HITS_MAX, 0, 0, SV_SCOPE_SESSION,
                                 SV_SORT_RECENT);
    for (int i = 0; i < n; i++) {
        send_row(r, buf, sizeof(buf), &s_web_rows[i], i, now, false, 0);
    }
    httpd_resp_sendstr_chunk(r, "]}");
    return httpd_resp_sendstr_chunk(r, NULL);
}

static uint32_t query_u32(httpd_req_t *r, const char *key, int base);

static void sess_json(char *b, size_t n, const sv_sess_info_t *si)
{
    snprintf(b, n, "{\"valid\":%s,\"readable\":%s,\"kept\":%s,\"start\":%lu,"
                   "\"end\":%lu,\"up\":%lu,\"rows\":%u}",
             si->valid ? "true" : "false", si->readable ? "true" : "false",
             si->kept ? "true" : "false", (unsigned long)si->start_utc,
             (unsigned long)si->end_utc, (unsigned long)si->up_s, (unsigned)si->rows);
}

static esp_err_t last_get(httpd_req_t *r)
{
    EXT_RAM_BSS_ATTR static char buf[1024];
    const sv_sess_which_t w = query_u32(r, "w", 10) ? SV_SESS_KEPT : SV_SESS_LAST;
    sv_sess_info_t li, ki, si;
    sv_sess_info(SV_SESS_LAST, &li);
    sv_sess_info(SV_SESS_KEPT, &ki);
    si = w == SV_SESS_KEPT ? ki : li;
    char a[160], k[160];
    sess_json(a, sizeof(a), &li);
    sess_json(k, sizeof(k), &ki);
    httpd_resp_set_type(r, "application/json");
    snprintf(buf, sizeof(buf), "{\"last\":%s,\"kept\":%s,\"w\":%d,\"det\":[", a, k, (int)w);
    httpd_resp_sendstr_chunk(r, buf);
    const int n = sv_sess_rows(w, s_web_rows, SV_HITS_MAX);
    for (int i = 0; i < n; i++) {
        send_row(r, buf, sizeof(buf), &s_web_rows[i], i, 0, true, si.up_s);
    }
    httpd_resp_sendstr_chunk(r, "]}");
    return httpd_resp_sendstr_chunk(r, NULL);
}

static esp_err_t last_keep_post(httpd_req_t *r)
{
    return httpd_resp_sendstr(r, sv_sess_keep() ? "ok" : "nothing to keep");
}

static esp_err_t last_clear_post(httpd_req_t *r)
{
    const sv_sess_which_t w = query_u32(r, "w", 10) ? SV_SESS_KEPT : SV_SESS_LAST;
    return httpd_resp_sendstr(r, sv_sess_clear(w) ? "ok" : "nothing stored");
}

static esp_err_t scan_post(httpd_req_t *r)
{
    char q[16], val[4];
    int on = -1;
    if (httpd_req_get_url_query_str(r, q, sizeof(q)) == ESP_OK &&
        httpd_query_key_value(q, "on", val, sizeof(val)) == ESP_OK) {
        on = atoi(val);
    }
    if (on != 0 && on != 1) {
        httpd_resp_set_status(r, "400 Bad Request");
        return httpd_resp_sendstr(r, "on must be 0 or 1");
    }
    if (sv_radio_paused_for_ap()) {
        sv_radio_set_scanning(on == 1);
        return httpd_resp_sendstr(r, "Scanning is paused while the WebAP is on. "
                                     "Turn it off on the device, then press Start.");
    }
    sv_radio_set_scanning(on == 1);
    return httpd_resp_sendstr(r, "ok");
}

static esp_err_t clear_post(httpd_req_t *r)
{
    sv_detect_clear();
    return httpd_resp_sendstr(r, "ok");
}

static uint32_t query_u32(httpd_req_t *r, const char *key, int base)
{
    char q[96], val[24];
    if (httpd_req_get_url_query_str(r, q, sizeof(q)) != ESP_OK ||
        httpd_query_key_value(q, key, val, sizeof(val)) != ESP_OK) {
        return 0;
    }
    return (uint32_t)strtoul(val, NULL, base);
}

EXT_RAM_BSS_ATTR static segstore_ent_t s_web_segs[60];
EXT_RAM_BSS_ATTR static seg_env_t s_web_envs[SEG_ENV_MAX];

static esp_err_t tl_get(httpd_req_t *r)
{
    EXT_RAM_BSS_ATTR static char buf[512];
    seg_now_t n;
    sv_seg_now(&n);
    segstore_stats_t st;
    sv_segstore_stats(&st);
    char nm[40], env[9] = "";
    json_str(nm, sizeof(nm), n.env_name);
    if (n.env_id) {
        snprintf(env, sizeof(env), "%08lX", (unsigned long)n.env_id);
    }
    httpd_resp_set_type(r, "application/json");
    snprintf(buf, sizeof(buf),
             "{\"now\":{\"seq\":%lu,\"kind\":\"%s\",\"ident\":%u,\"area\":%s,"
             "\"env\":\"%s\",\"name\":\"%s\",\"visits\":%u,\"su\":%lu,\"dur\":%lu,"
             "\"path\":%lu,\"r\":%u,\"dev\":%u,\"fl\":%u},"
             "\"store\":{\"frames\":%lu,\"used\":%llu,\"cap\":%llu,\"raw\":%lu,\"lost\":%lu},"
             "\"segs\":[",
             (unsigned long)n.seq, sv_seg_kind_name(n.kind), (unsigned)n.ident,
             n.area ? "true" : "false", env, nm, (unsigned)n.env_visits,
             (unsigned long)n.start_utc, (unsigned long)n.dur_s, (unsigned long)n.path_m,
             (unsigned)n.radius_m, (unsigned)n.devices, (unsigned)n.flagged,
             (unsigned long)st.frames, (unsigned long long)st.used_bytes,
             (unsigned long long)st.capacity, (unsigned long)st.raw_bytes,
             (unsigned long)st.lost);
    httpd_resp_sendstr_chunk(r, buf);

    const int ns = sv_segstore_list(s_web_segs, 60, 0);
    for (int i = 0; i < ns; i++) {
        const segpack_hdr_t *h = &s_web_segs[i].h;
        snprintf(buf, sizeof(buf),
                 "%s{\"q\":%lu,\"k\":\"%s\",\"env\":\"%08lX\",\"su\":%lu,\"d\":%lu,"
                 "\"n\":%u,\"b\":%lu,\"raw\":%lu,\"area\":%s,\"open\":%s,\"boot\":%u}",
                 i ? "," : "", (unsigned long)h->seq,
                 sv_seg_kind_name(h->kind_flags & SEGPACK_KIND), (unsigned long)h->env_id,
                 (unsigned long)h->start_utc, (unsigned long)h->dur_s, (unsigned)h->n_dev,
                 (unsigned long)s_web_segs[i].bytes, (unsigned long)h->raw_len,
                 (h->kind_flags & SEGPACK_F_AREA) ? "true" : "false",
                 (h->kind_flags & SEGPACK_F_OPEN) ? "true" : "false", (unsigned)h->boot);
        httpd_resp_sendstr_chunk(r, buf);
    }
    httpd_resp_sendstr_chunk(r, "],\"envs\":[");
    const int ne = sv_seg_env_list(s_web_envs, SEG_ENV_MAX);
    for (int i = 0; i < ne; i++) {
        const seg_env_t *v = &s_web_envs[i];
        json_str(nm, sizeof(nm), v->name);
        snprintf(buf, sizeof(buf),
                 "%s{\"id\":\"%08lX\",\"name\":\"%s\",\"area\":%s,\"visits\":%u,"
                 "\"total\":%lu,\"lat\":%ld,\"lon\":%ld,\"r\":%u,\"lm\":%u,\"last\":%lu}",
                 i ? "," : "", (unsigned long)v->id, nm, v->area ? "true" : "false",
                 (unsigned)v->visits, (unsigned long)v->total_s,
                 (long)(v->has_pos ? v->lat_e7 : 0), (long)(v->has_pos ? v->lon_e7 : 0),
                 (unsigned)v->radius_m, (unsigned)v->lm_n, (unsigned long)v->last_utc);
        httpd_resp_sendstr_chunk(r, buf);
    }
    httpd_resp_sendstr_chunk(r, "]}");
    return httpd_resp_sendstr_chunk(r, NULL);
}

static esp_err_t seghex_get(httpd_req_t *r)
{
    size_t len = 0;
    uint8_t *f = sv_segstore_read(query_u32(r, "seq", 10), &len);
    if (!f) {
        httpd_resp_set_status(r, "404 Not Found");
        return httpd_resp_sendstr(r, "no such segment");
    }
    httpd_resp_set_type(r, "text/plain");
    EXT_RAM_BSS_ATTR static char hex[2 * 512 + 1];
    esp_err_t err = ESP_OK;
    for (size_t at = 0; at < len && err == ESP_OK; at += 512) {
        const size_t n = len - at < 512 ? len - at : 512;
        sv_segpack_hex(f + at, n, hex);
        err = httpd_resp_sendstr_chunk(r, hex);
    }
    free(f);
    httpd_resp_sendstr_chunk(r, "\n");
    return httpd_resp_sendstr_chunk(r, NULL);
}

static esp_err_t seg_get(httpd_req_t *r)
{
    size_t len = 0;
    uint8_t *f = sv_segstore_read(query_u32(r, "seq", 10), &len);
    EXT_RAM_BSS_ATTR static seg_closed_t c;
    if (!f || !sv_segpack_decode(f, len, &c)) {
        free(f);
        httpd_resp_set_status(r, "404 Not Found");
        return httpd_resp_sendstr(r, "no such segment, or it is damaged");
    }
    free(f);
    EXT_RAM_BSS_ATTR static char buf[256];
    httpd_resp_set_type(r, "application/json");
    snprintf(buf, sizeof(buf), "{\"seq\":%lu,\"kind\":\"%s\",\"env\":\"%08lX\",\"devices\":[",
             (unsigned long)c.seq, sv_seg_kind_name(c.kind), (unsigned long)c.env_id);
    httpd_resp_sendstr_chunk(r, buf);
    for (int i = 0; i < c.n_dev; i++) {
        const seg_dev_t *d = &c.dev[i];
        char nm[72], vd[56];
        json_str(nm, sizeof(nm), d->name);
        const bool random = (d->flags & SEG_OF_RANDOM) != 0;
        json_str(vd, sizeof(vd), random ? "" : tds3_eui_vendor(d->mac));
        snprintf(buf, sizeof(buf),
                 "%s{\"m\":\"%02X:%02X:%02X:%02X:%02X:%02X\",\"s\":\"%s\",\"f\":%u,"
                 "\"c\":%u,\"p\":%u,\"r\":%d,\"h\":%u,\"a\":%lu,\"z\":%lu,\"n\":\"%s\",\"v\":\"%s\"}",
                 i ? "," : "", d->mac[0], d->mac[1], d->mac[2], d->mac[3], d->mac[4], d->mac[5],
                 sv_src_name(d->src), (unsigned)d->flags, (unsigned)d->cat, (unsigned)d->conf,
                 (int)d->rssi_max, (unsigned)d->slices,
                 (unsigned long)(d->first_s - c.start_s), (unsigned long)(d->last_s - c.start_s),
                 nm, vd);
        httpd_resp_sendstr_chunk(r, buf);
    }
    free(c.dev);
    c.dev = NULL;
    httpd_resp_sendstr_chunk(r, "]}");
    return httpd_resp_sendstr_chunk(r, NULL);
}

static esp_err_t envname_post(httpd_req_t *r)
{
    char q[96], name[SEG_ENV_NAME * 3 + 1] = "", id[12] = "";
    if (httpd_req_get_url_query_str(r, q, sizeof(q)) != ESP_OK ||
        httpd_query_key_value(q, "id", id, sizeof(id)) != ESP_OK) {
        httpd_resp_set_status(r, "400 Bad Request");
        return httpd_resp_sendstr(r, "id missing");
    }
    httpd_query_key_value(q, "name", name, sizeof(name));

    char out[SEG_ENV_NAME];
    size_t j = 0;
    for (size_t i = 0; name[i] && j + 1 < sizeof(out); i++) {
        if (name[i] == '%' && name[i + 1] && name[i + 2]) {
            char hx[3] = { name[i + 1], name[i + 2], 0 };
            out[j++] = (char)strtoul(hx, NULL, 16);
            i += 2;
        } else {
            out[j++] = name[i] == '+' ? ' ' : name[i];
        }
    }
    out[j] = 0;
    const bool ok = sv_seg_env_name((uint32_t)strtoul(id, NULL, 16), out);
    return httpd_resp_sendstr(r, ok ? "ok" : "no such environment");
}

static esp_err_t envforget_post(httpd_req_t *r)
{
    const uint32_t id = query_u32(r, "id", 16);
    return httpd_resp_sendstr(r, id && sv_seg_env_forget(id) ? "ok" : "no such environment");
}

static esp_err_t tlcut_post(httpd_req_t *r)
{
    sv_segrun_cut();
    return httpd_resp_sendstr(r, "ok");
}

static esp_err_t tlwipe_post(httpd_req_t *r)
{
    sv_segrun_wipe();
    return httpd_resp_sendstr(r, "erasing");
}

static esp_err_t bright_post(httpd_req_t *r)
{
    char q[32], val[8];
    int pct = -1;
    if (httpd_req_get_url_query_str(r, q, sizeof(q)) == ESP_OK &&
        httpd_query_key_value(q, "pct", val, sizeof(val)) == ESP_OK) {
        pct = atoi(val);
    }
    if (pct < 5 || pct > 100) {
        httpd_resp_set_status(r, "400 Bad Request");
        return httpd_resp_sendstr(r, "pct must be 5..100");
    }
    tds3_settings()->brightness = (uint8_t)pct;
    tds3_settings_save();
    tds3_ui_apply_brightness();
    return httpd_resp_sendstr(r, "ok");
}

static esp_err_t appass_post(httpd_req_t *r)
{

    char q[96], val[TDS3_AP_PASS_MAX + 2] = {0};
    if (httpd_req_get_url_query_str(r, q, sizeof(q)) != ESP_OK ||
        httpd_query_key_value(q, "p", val, sizeof(val)) != ESP_OK) {
        httpd_resp_set_status(r, "400 Bad Request");
        return httpd_resp_sendstr(r, "missing p");
    }

    const size_t n = strnlen(val, sizeof(val) - 1);
    if (n == 0) {
        tds3_settings()->ap_pass[0] = '\0';
        tds3_settings_save();
        return httpd_resp_sendstr(r,
            "Cleared. A random passphrase is used again next time the AP "
            "starts.");
    }
    if (n < TDS3_AP_PASS_MIN || n > (size_t)TDS3_AP_PASS_MAX) {
        httpd_resp_set_status(r, "400 Bad Request");

        return httpd_resp_sendstr(r, "WPA2 needs 8 characters or more");
    }

    memcpy(tds3_settings()->ap_pass, val, n);
    tds3_settings()->ap_pass[n] = '\0';
    tds3_settings_save();
    ESP_LOGI(TAG, "webap passphrase set (%u chars), applies on next start",
             (unsigned)n);
    return httpd_resp_sendstr(r,
        "Saved. It applies the next time the access point starts - this one "
        "keeps its current passphrase so you are not disconnected.");
}

static void on_wifi(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    (void)arg; (void)base;

    if (id == WIFI_EVENT_AP_START) {
        ESP_LOGI(TAG, "AP started");
    } else if (id == WIFI_EVENT_AP_STOP) {
        ESP_LOGI(TAG, "AP stopped");
    } else if (id == WIFI_EVENT_AP_STACONNECTED) {
        s_clients++;
        const wifi_event_ap_staconnected_t *e = data;
        ESP_LOGI(TAG, "client joined, aid %u (%d on)", (unsigned)e->aid, s_clients);
    } else if (id == WIFI_EVENT_AP_STADISCONNECTED) {
        if (s_clients > 0) {
            s_clients--;
        }
        const wifi_event_ap_stadisconnected_t *e = data;
        ESP_LOGI(TAG, "client left, reason %u (%d on)", (unsigned)e->reason,
                 s_clients);
    }
}

esp_err_t tds3_webap_start(void)
{
    if (s_running) {
        return ESP_OK;
    }

    esp_err_t err;
    static bool s_handler;
    if (!s_handler) {
        esp_event_handler_instance_register(WIFI_EVENT, ESP_EVENT_ANY_ID, on_wifi,
                                            NULL, NULL);
        s_handler = true;
    }

    uint8_t mac[6] = {0};
    esp_read_mac(mac, ESP_MAC_WIFI_SOFTAP);
    snprintf(s_ssid, sizeof(s_ssid), "SniffCheck-%02X%02X", mac[4], mac[5]);

    const char *chosen = tds3_settings()->ap_pass;
    if (chosen[0] && strnlen(chosen, TDS3_AP_PASS_MAX + 1) >= TDS3_AP_PASS_MIN) {
        snprintf(s_pass, sizeof(s_pass), "%s", chosen);
    } else {
        static const char ALPHA[] = "abcdefghjkmnpqrstuvwxyz23456789";
        for (int i = 0; i < 10; i++) {
            s_pass[i] = ALPHA[esp_random() % (sizeof(ALPHA) - 1)];
        }
        s_pass[10] = 0;
    }

    wifi_config_t wc = {0};
    snprintf((char *)wc.ap.ssid, sizeof(wc.ap.ssid), "%s", s_ssid);
    wc.ap.ssid_len = (uint8_t)strlen(s_ssid);
    snprintf((char *)wc.ap.password, sizeof(wc.ap.password), "%s", s_pass);
    wc.ap.max_connection = 4;
    wc.ap.authmode = WIFI_AUTH_WPA2_PSK;
    wc.ap.channel = 6;

    err = sv_radio_ap_start(&wc);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "AP start: %s", esp_err_to_name(err));
        return err;
    }

    httpd_config_t hc = HTTPD_DEFAULT_CONFIG();

    hc.stack_size = 8192;
    hc.lru_purge_enable = true;
    hc.max_uri_handlers = 20;

    hc.recv_wait_timeout = 30;
    hc.send_wait_timeout = 30;
    err = httpd_start(&s_httpd, &hc);
    if (err != ESP_OK) {
        sv_radio_ap_stop();
        return err;
    }

    const httpd_uri_t uris[] = {
        { .uri = "/",                 .method = HTTP_GET,  .handler = page_get },
        { .uri = "/api/state",        .method = HTTP_GET,  .handler = state_get },
        { .uri = "/api/scan",         .method = HTTP_POST, .handler = scan_post },
        { .uri = "/api/clear",        .method = HTTP_POST, .handler = clear_post },
        { .uri = "/api/bright",       .method = HTTP_POST, .handler = bright_post },
        { .uri = "/api/appass",       .method = HTTP_POST, .handler = appass_post },
        { .uri = "/api/ota",          .method = HTTP_POST, .handler = ota_post },
        { .uri = "/api/restart",      .method = HTTP_POST, .handler = restart_post },
        { .uri = "/api/tl",           .method = HTTP_GET,  .handler = tl_get },
        { .uri = "/api/seg",          .method = HTTP_GET,  .handler = seg_get },
        { .uri = "/api/seg.hex",      .method = HTTP_GET,  .handler = seghex_get },
        { .uri = "/api/env/name",     .method = HTTP_POST, .handler = envname_post },
        { .uri = "/api/tl/cut",       .method = HTTP_POST, .handler = tlcut_post },
        { .uri = "/api/env/forget",   .method = HTTP_POST, .handler = envforget_post },
        { .uri = "/api/tl/wipe",      .method = HTTP_POST, .handler = tlwipe_post },
        { .uri = "/api/last",         .method = HTTP_GET,  .handler = last_get },
        { .uri = "/api/last/keep",    .method = HTTP_POST, .handler = last_keep_post },
        { .uri = "/api/last/clear",   .method = HTTP_POST, .handler = last_clear_post },
    };
    for (size_t i = 0; i < sizeof(uris) / sizeof(uris[0]); i++) {
        httpd_register_uri_handler(s_httpd, &uris[i]);
    }

    s_clients = 0;
    s_running = true;
    ESP_LOGI(TAG, "webap up: %s / %s at http://192.168.4.1/ (internal free %u, largest %u)",
             s_ssid, s_pass,
             (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL),
             (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL));
    return ESP_OK;
}

esp_err_t tds3_webap_stop(void)
{
    if (!s_running) {
        return ESP_OK;
    }
    if (s_httpd) {
        httpd_stop(s_httpd);
        s_httpd = NULL;
    }
    sv_radio_ap_stop();
    s_running = false;
    s_clients = 0;
    ESP_LOGI(TAG, "webap down");
    return ESP_OK;
}

bool tds3_webap_running(void) { return s_running; }
const char *tds3_webap_ssid(void) { return s_ssid; }
const char *tds3_webap_pass(void) { return s_pass; }
int tds3_webap_clients(void) { return s_clients; }
