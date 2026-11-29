import http from 'node:http';
import crypto from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
const db = new DatabaseSync(process.env.DB || 'app.db');
db.exec(`create table if not exists users(id integer primary key,email text unique,pw text,credits integer default 5,admin integer default 0);
create table if not exists sessions(t text primary key,uid integer);
create table if not exists reports(id integer primary key,uid integer,url text,json text,ts text default current_timestamp);`);
const hash=(p,s=crypto.randomBytes(8).toString('hex'))=>s+':'+crypto.scryptSync(p,s,32).toString('hex');
const check=(p,h)=>{const [s]=h.split(':');return hash(p,s)===h};
if(!db.prepare('select 1 from users').get()){const pw=process.env.ADMIN_PW||crypto.randomBytes(6).toString('hex');
 db.prepare('insert into users(email,pw,credits,admin) values(?,?,?,1)').run(process.env.ADMIN_EMAIL||'admin@local',hash(pw),9999);console.log('admin created, password:',pw)}
const esc=s=>String(s??'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const UA='Mozilla/5.0 (compatible; SeoAuditBot/1.0)';
async function get(u,ms=12000){const r=await fetch(u,{headers:{'user-agent':UA},signal:AbortSignal.timeout(ms),redirect:'follow'});return {r,t:await r.text()}}
const first=(h,re)=>(h.match(re)||[])[1]?.trim()||'';
function page(h,u){const text=h.replace(/<(script|style)[\s\S]*?<\/\1>/gi,' ').replace(/<[^>]+>/g,' ').replace(/\s+/g,' ');
 const imgs=[...h.matchAll(/<img\b[^>]*>/gi)].map(m=>m[0]);
 return {url:u,title:first(h,/<title[^>]*>([\s\S]*?)<\/title>/i),desc:first(h,/<meta[^>]+name=["']description["'][^>]+content=["']([^"']*)/i)||first(h,/<meta[^>]+content=["']([^"']*)["'][^>]+name=["']description/i),
 h1:[...h.matchAll(/<h1[^>]*>([\s\S]*?)<\/h1>/gi)].map(m=>m[1].replace(/<[^>]+>/g,'').trim()),h2:(h.match(/<h2/gi)||[]).length,words:text.split(' ').length,
 canonical:first(h,/<link[^>]+rel=["']canonical["'][^>]+href=["']([^"']*)/i),viewport:/name=["']viewport/i.test(h),schema:/application\/ld\+json/i.test(h),og:/property=["']og:title/i.test(h),
 imgs:imgs.length,noalt:imgs.filter(i=>!/\balt=["'][^"']+/i.test(i)).length,text,
 links:[...h.matchAll(/<a\b[^>]*href=["']([^"'#]+)["']/gi)].map(m=>{try{return new URL(m[1],u).href}catch{}}).filter(Boolean)}}
async function audit(url){
 const o=new URL(url);const res={url,issues:[],pages:[]};const seen=new Set([o.href]);const q=[o.href];
 const home=await get(o.href);res.https=o.protocol==='https:';
 res.robots=(await get(o.origin+'/robots.txt').catch(()=>({r:{ok:false},t:''}))).r.ok;
 res.sitemap=(await get(o.origin+'/sitemap.xml').catch(()=>({r:{ok:false}}))).r.ok;
 while(q.length&&res.pages.length<15){const u=q.shift();let g;try{g=await get(u)}catch{continue}
  if(!/html/.test(g.r.headers.get('content-type')||''))continue;const p=page(g.t,u);p.status=g.r.status;res.pages.push(p);
  for(const l of p.links){try{const x=new URL(l);if(x.origin===o.origin&&!seen.has(x.href)&&!/\.(jpg|png|pdf|zip|css|js|svg|webp)$/i.test(x.pathname)){seen.add(x.href);q.push(x.href)}}catch{}}}
 const bad=[];const ext=[...new Set(res.pages.flatMap(p=>p.links))].slice(0,40);
 await Promise.all(ext.map(async l=>{try{const r=await fetch(l,{method:'HEAD',headers:{'user-agent':UA},signal:AbortSignal.timeout(8000)});if(r.status>=400&&r.status!==405&&r.status!==403&&r.status!==999)bad.push(l)}catch{}}));
 res.broken=bad;const I=(sev,m)=>res.issues.push({sev,m});
 if(!res.https)I('high','الموقع مش HTTPS');if(!res.robots)I('low','مفيش robots.txt');if(!res.sitemap)I('med','مفيش sitemap.xml');
 for(const p of res.pages){const s=new URL(p.url).pathname;
  if(!p.title)I('high',`${s}: مفيش title`);else if(p.title.length>65||p.title.length<20)I('med',`${s}: طول الـ title ${p.title.length} (المثالي 20-65)`);
  if(!p.desc)I('med',`${s}: مفيش meta description`);if(p.h1.length!==1)I('med',`${s}: عدد H1 = ${p.h1.length} (لازم 1)`);
  if(!p.canonical)I('low',`${s}: مفيش canonical`);if(!p.viewport)I('high',`${s}: مفيش viewport للموبايل`);if(p.noalt)I('low',`${s}: ${p.noalt} صورة من ${p.imgs} من غير alt`);if(p.words<300)I('med',`${s}: المحتوى قليل (${p.words} كلمة)`);}
 if(bad.length)I('high',`${bad.length} لينك مكسور`);
 res.keywords=topWords(res.pages);return res}
const stop=new Set('the a an and or of to in is for on with at by from this that are as be it your you we our us can will all have has more not but their they or من في على الى إلى عن هذا هذه ذلك التي الذي مع او أو كل ما لا هو هي'.split(' '));
function topWords(pages){const c={};for(const p of pages){const w=(p.title+' '+p.h1.join(' ')+' '+p.text).toLowerCase().match(/[\p{L}]{3,}/gu)||[];for(let i=0;i<w.length;i++){if(stop.has(w[i]))continue;c[w[i]]=(c[w[i]]||0)+1;if(w[i+1]&&!stop.has(w[i+1])){const b=w[i]+' '+w[i+1];c[b]=(c[b]||0)+1.5}}}
 return Object.entries(c).sort((a,b)=>b[1]-a[1]).slice(0,10).map(x=>x[0])}
async function suggest(seed,hl){try{const r=await fetch('https://suggestqueries.google.com/complete/search?client=firefox&hl='+hl+'&q='+encodeURIComponent(seed),{signal:AbortSignal.timeout(6000)});return (await r.json())[1]||[]}catch{return[]}}
async function keywordPlan(seeds,hl){const out={};const ab=['',' ','a','b','c','d','e','f','g','h','i','k','l','m','n','o','p','r','s','t','w'];
 const arAb=['','ا','ب','ت','ج','ح','د','ر','س','ش','ع','ف','ق','ك','ل','م','ن','ه','و','ي'];
 for(const s of seeds.slice(0,4)){const set=new Set();const L=hl==='ar'?arAb:ab;
  await Promise.all([s+' ',...L.map(x=>s+' '+x),'best '+s,'how '+s].map(async q=>{for(const k of await suggest(q,hl))set.add(k)}));out[s]=[...set].slice(0,25)}return out}
// competitors: user-supplied (reliable) -- no free SERP source works reliably
async function compare(a,compUrls){const rows=[];for(const u of compUrls.slice(0,3)){try{const g=await get(u);const p=page(g.t,u);rows.push(p)}catch{}}
 const mine=a.pages[0];const avg=k=>rows.length?Math.round(rows.reduce((s,r)=>s+r[k],0)/rows.length):0;
 const cmp=[];if(rows.length&&mine){
  if(mine.words<avg('words'))cmp.push(`ضعف: محتوى الرئيسية ${mine.words} كلمة قصاد متوسط المنافسين ${avg('words')}`);else cmp.push(`قوة: محتوى الرئيسية ${mine.words} كلمة (المنافسين ${avg('words')})`);
  if(mine.schema&&!rows.some(r=>r.schema))cmp.push('قوة: عندك schema والمنافسين لأ');if(!mine.schema&&rows.some(r=>r.schema))cmp.push('ضعف: المنافسين عندهم schema وانت لأ');
  if(mine.h2<avg('h2'))cmp.push(`ضعف: عناوين H2 عندك ${mine.h2} والمنافسين متوسط ${avg('h2')}`);
  const mk=new Set(topWords(rows));cmp.push('كلمات المنافسين المتكررة: '+[...mk].join('، '))}
 return {rows:rows.map(r=>({url:r.url,title:r.title,words:r.words,h2:r.h2,schema:r.schema})),cmp}}
const sess=req=>{const t=(req.headers.cookie||'').match(/t=(\w+)/)?.[1];const s=t&&db.prepare('select uid from sessions where t=?').get(t);return s?db.prepare('select * from users where id=?').get(s.uid):null};
const body=req=>new Promise(r=>{let b='';req.on('data',d=>b+=d);req.on('end',()=>r(Object.fromEntries(new URLSearchParams(b))))});
const L=(c,u)=>`<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width"><body dir=rtl style="font-family:sans-serif;max-width:800px;margin:20px auto;padding:0 12px"><h2>SEO Analyzer</h2>${u?`<p>${esc(u.email)} · رصيد: ${u.credits} <a href=/>الرئيسية</a>${u.admin?' <a href=/admin>أدمن</a>':''} <a href=/logout>خروج</a></p>`:''}${c}`;
const send=(res,h,c=200,hd={})=>{res.writeHead(c,{'content-type':'text/html;charset=utf-8',...hd});res.end(h)};
http.createServer(async(req,res)=>{try{const u=new URL(req.url,'http://x');const me=sess(req);
 if(u.pathname==='/login'){if(req.method==='POST'){const f=await body(req);const r=db.prepare('select * from users where email=?').get(f.email);if(r&&check(f.password,r.pw)){const t=crypto.randomBytes(16).toString('hex');db.prepare('insert into sessions values(?,?)').run(t,r.id);return send(res,'',302,{location:'/','set-cookie':`t=${t};HttpOnly;Path=/;SameSite=Lax`})}return send(res,L('<p>بيانات غلط</p>'),401)}
  return send(res,L('<form method=post>إيميل <input name=email><br>باسورد <input name=password type=password><br><button>دخول</button></form>'))}
 if(u.pathname==='/logout')return send(res,'',302,{location:'/login','set-cookie':'t=;Max-Age=0;Path=/'});
 if(!me)return send(res,'',302,{location:'/login'});
 if(u.pathname==='/admin'&&me.admin){if(req.method==='POST'){const f=await body(req);if(f.email&&f.password)db.prepare('insert or ignore into users(email,pw,credits) values(?,?,?)').run(f.email,hash(f.password),+f.credits||5);if(f.id)db.prepare('update users set credits=? where id=?').run(+f.credits,+f.id)}
  const us=db.prepare('select id,email,credits from users').all();return send(res,L(`<h3>يوزرات</h3>${us.map(x=>`<form method=post>${esc(x.email)} <input type=hidden name=id value=${x.id}><input name=credits value=${x.credits} size=4><button>حفظ الرصيد</button></form>`).join('')}<h3>يوزر جديد</h3><form method=post><input name=email placeholder=email><input name=password placeholder=password><input name=credits value=5 size=3><button>إضافة</button></form>`,me))}
 if(u.pathname==='/run'&&req.method==='POST'){const f=await body(req);if(me.credits<1)return send(res,L('<p>الرصيد خلص</p>',me));
  let url=f.url.trim();if(!/^https?:/.test(url))url='https://'+url;
  const a=await audit(url);const hl=f.lang==='en'?'en':'ar';const seeds=f.seeds?f.seeds.split(/[,،\n]/).map(s=>s.trim()).filter(Boolean):a.keywords.slice(0,3);
  a.plan=await keywordPlan(seeds,hl);a.comp=await compare(a,(f.comps||'').split(/\s+/).filter(Boolean).map(x=>/^https?:/.test(x)?x:'https://'+x));
  db.prepare('update users set credits=credits-1 where id=?').run(me.id);const id=db.prepare('insert into reports(uid,url,json) values(?,?,?)').run(me.id,url,JSON.stringify(a)).lastInsertRowid;return send(res,'',302,{location:'/r/'+id})}
 const m=u.pathname.match(/^\/r\/(\d+)/);if(m){const r=db.prepare('select * from reports where id=? and (uid=? or ?)').get(+m[1],me.id,me.admin);if(!r)return send(res,L('مش موجود',me),404);const a=JSON.parse(r.json);const col={high:'#c00',med:'#c60',low:'#888'};
  return send(res,L(`<h3>${esc(a.url)}</h3><p>صفحات اتفحصت: ${a.pages.length} · HTTPS ${a.https?'✔':'✘'} · robots ${a.robots?'✔':'✘'} · sitemap ${a.sitemap?'✔':'✘'}</p><h3>مشاكل (${a.issues.length})</h3><ul>${a.issues.map(i=>`<li style="color:${col[i.sev]}">${esc(i.m)}</li>`).join('')}</ul>${a.broken.length?`<h4>لينكات مكسورة</h4><ul>${a.broken.map(b=>`<li>${esc(b)}</li>`).join('')}</ul>`:''}<h3>أهم كلمات في الموقع</h3><p>${a.keywords.map(esc).join('، ')}</p><h3>خطة الكلمات المفتاحية (اقتراحات Google)</h3>${Object.entries(a.plan).map(([k,v])=>`<h4>${esc(k)}</h4><p>${v.map(esc).join(' · ')}</p>`).join('')}<h3>مقارنة بالمنافسين</h3>${a.comp.rows.length?`<table border=1 cellpadding=4><tr><th>موقع<th>كلمات<th>H2<th>schema</tr>${a.comp.rows.map(x=>`<tr><td>${esc(x.url)}<td>${x.words}<td>${x.h2}<td>${x.schema?'✔':'✘'}`).join('')}</table><ul>${a.comp.cmp.map(c=>`<li>${esc(c)}</li>`).join('')}</ul>`:'<p>مفيش منافسين اتحطوا.</p>'}`,me))}
 const rs=db.prepare('select id,url,ts from reports where uid=? order by id desc limit 20').all(me.id);
 send(res,L(`<form method=post action=/run>لينك الموقع <input name=url size=40 required><br>كلمات أساسية (اختياري، بفاصلة) <input name=seeds size=40><br>منافسين (اختياري، لينكات بمسافة) <input name=comps size=50><br>لغة الكلمات <select name=lang><option value=ar>عربي<option value=en>English</select><br><button>حلّل (1 رصيد)</button></form><h3>تقارير قديمة</h3>${rs.map(r=>`<p><a href=/r/${r.id}>${esc(r.url)}</a> ${r.ts}</p>`).join('')}`,me))
}catch(e){send(res,'error: '+esc(e.message),500)}}).listen(process.env.PORT||8787,()=>console.log('up'));
