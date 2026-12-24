// Unsaid: Christmas messages under a tree. One Cloudflare Worker + one D1 database bound as DB.
const SCHEMA = [
  'CREATE TABLE IF NOT EXISTS trees(id TEXT PRIMARY KEY,name TEXT,key TEXT,created INT,opens INT,ip TEXT)',
  'CREATE TABLE IF NOT EXISTS gifts(id TEXT PRIMARY KEY,tree TEXT,msg TEXT,sender TEXT,color INT,key TEXT,created INT,opened INT DEFAULT 0,ip TEXT)',
  'CREATE INDEX IF NOT EXISTS gift_tree ON gifts(tree)'
];
let ready;
const json = (d, status = 200) => new Response(JSON.stringify(d), { status, headers: { 'content-type': 'application/json', 'cache-control': 'no-store' } });
const fail = (error, status = 400) => json({ error }, status);
const rand = n => [...crypto.getRandomValues(new Uint8Array(n))].map(b => (b % 36).toString(36)).join('');
const hash = async s => [...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s)))].map(b => b.toString(16).padStart(2, '0')).join('');
const text = s => typeof s === 'string' ? s.replace(/[\u0000-\u0008\u000b-\u001f\u007f]/g, '').trim() : '';

async function api(req, env, path) {
  const m = path.match(/^\/api\/trees(?:\/([a-z0-9]{8})(\/gifts(?:\/([a-z0-9]{10}))?)?)?$/);
  if (!m) return fail('Not found', 404);
  const [, tid, sub, gid] = m, method = req.method, now = Date.now();
  const q = (sql, ...a) => env.DB.prepare(sql).bind(...a);
  const ip = req.headers.get('cf-connecting-ip') || 'local';
  const bearer = (req.headers.get('authorization') || '').replace('Bearer ', '');
  let body = {};
  if (method === 'POST') {
    const raw = await req.text();
    if (raw.length > 8000) return fail('That is too long.', 413);
    try { body = JSON.parse(raw) || {}; } catch { return fail('Bad request'); }
    if (body.website) return fail('Rejected'); // honeypot
  }

  if (!tid) {
    if (method !== 'POST') return fail('Not allowed', 405);
    const name = text(body.name), opens = Number(body.opens);
    if (!name || name.length > 40) return fail('Name must be 1 to 40 characters.');
    if (!(opens > now + 60000 && opens < now + 370 * 864e5)) return fail('Pick an opening time in the next year.');
    const iph = await hash(ip);
    if ((await q('SELECT COUNT(*) n FROM trees WHERE ip=? AND created>?', iph, now - 36e5).first()).n >= 5) return fail('Too many trees. Try again in an hour.', 429);
    const id = rand(8), key = rand(32);
    await q('INSERT INTO trees VALUES(?,?,?,?,?,?)', id, name, await hash(key), now, opens, iph).run();
    return json({ id, key }, 201);
  }

  const tree = await q('SELECT * FROM trees WHERE id=?', tid).first();
  if (!tree) return fail('This tree does not exist.', 404);
  const who = bearer ? await hash(bearer) : '';
  const owner = who === tree.key;

  if (!sub) {
    if (method !== 'GET') return fail('Not allowed', 405);
    const { results } = await q('SELECT id,color,opened FROM gifts WHERE tree=? ORDER BY created', tid).all();
    return json({ name: tree.name, created: tree.created, opens: tree.opens, now, owner, gifts: results.map(g => ({ id: g.id, color: g.color, opened: owner && !!g.opened })) });
  }

  if (!gid) {
    if (method !== 'POST') return fail('Not allowed', 405);
    if (now >= tree.opens) return fail('This tree has been opened. Gifts are closed.', 403);
    const msg = text(body.msg), sender = text(body.sender), color = Number(body.color);
    if (!msg || msg.length > 1000) return fail('Write 1 to 1000 characters.');
    if (sender.length > 40) return fail('Name is too long.');
    if (![0, 1, 2, 3, 4].includes(color)) return fail('Pick a wrapping.');
    const iph = await hash(ip + tid);
    // shortcut: per-IP limit can block friends on one Wi-Fi; add Turnstile if spam gets through
    if ((await q('SELECT COUNT(*) n FROM gifts WHERE ip=? AND created>?', iph, now - 6e5).first()).n >= 8) return fail('Slow down and try again in a few minutes.', 429);
    if ((await q('SELECT COUNT(*) n FROM gifts WHERE tree=?', tid).first()).n >= 200) return fail('This tree is full.', 409);
    const id = rand(10), key = rand(32);
    await q('INSERT INTO gifts(id,tree,msg,sender,color,key,created,ip) VALUES(?,?,?,?,?,?,?,?)', id, tid, msg, sender, color, await hash(key), now, iph).run();
    return json({ id, key }, 201);
  }

  const gift = await q('SELECT * FROM gifts WHERE id=? AND tree=?', gid, tid).first();
  if (!gift) return fail('Gift not found.', 404);
  if (method === 'DELETE') {
    if (!owner && who !== gift.key) return fail('Not allowed', 403);
    await q('DELETE FROM gifts WHERE id=?', gid).run();
    return json({ ok: true });
  }
  if (method !== 'GET') return fail('Not allowed', 405);
  if (!owner) return fail('Only the tree owner can open gifts.', 403);
  if (now < tree.opens) return fail('Still wrapped. Wait for the countdown.', 403);
  await q('UPDATE gifts SET opened=1 WHERE id=?', gid).run();
  return json({ msg: gift.msg, sender: gift.sender });
}

export default {
  async fetch(req, env) {
    const path = new URL(req.url).pathname;
    if (path.startsWith('/api/')) {
      try {
        ready ||= env.DB.batch(SCHEMA.map(s => env.DB.prepare(s))).catch(e => { ready = null; throw e; });
        await ready;
        return await api(req, env, path);
      } catch (e) {
        console.error(e);
        return fail('The server had a problem. Try again.', 500);
      }
    }
    if (path !== '/' && !/^\/t\/[a-z0-9]{8}$/.test(path)) return new Response('Not found', { status: 404 });
    return new Response(PAGE, { headers: {
      'content-type': 'text/html;charset=utf-8', 'referrer-policy': 'no-referrer',
      'content-security-policy': "default-src 'none';script-src 'unsafe-inline' https://cdn.jsdelivr.net;style-src 'unsafe-inline' https://fonts.googleapis.com;font-src https://fonts.gstatic.com;connect-src 'self';base-uri 'none';frame-ancestors 'none'"
    } });
  }
};

const PAGE = String.raw`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Unsaid</title>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Cormorant+Garamond:ital,wght@0,500;1,500&family=Inter:wght@400;600&display=swap">
<style>
*{box-sizing:border-box;margin:0}[hidden]{display:none!important}
body{background:#111217;color:#DFE5EB;font:16px/1.5 Inter,system-ui,sans-serif}
h1,h2,.logo,textarea,#body{font-family:'Cormorant Garamond',Georgia,serif;font-weight:500}
h1{font-size:2.6rem;font-style:italic;line-height:1.1}h2{font-size:1.8rem}
header{position:absolute;inset:0 0 auto;display:flex;justify-content:space-between;align-items:center;padding:16px 20px;z-index:1}
.logo{font-size:2rem;font-style:italic;color:inherit;text-decoration:none}
button,input,textarea{font:inherit;color:inherit}button{cursor:pointer;background:none;border:0;min-height:44px;padding:0 8px}
a{color:inherit}
canvas{display:block;width:100%;height:60vh;touch-action:pan-y}
section{max-width:560px;margin:auto;padding:12px 20px 28px}
.dim{opacity:.65}hr{border:0;border-top:1px solid #ffffff22;margin:14px 0}
.row{display:flex;gap:16px;align-items:center;flex-wrap:wrap;margin-top:16px}
.primary{background:#EF233C;color:#fff;border-radius:99px;padding:12px 28px;font-weight:600;min-height:52px;flex:1}
.link{text-decoration:underline}
input,textarea{width:100%;background:#fff;color:#111217;border:1px solid #aab;border-radius:12px;padding:12px}
label{display:block;margin-top:14px}
dialog{margin:auto;width:min(560px,94vw);max-height:92vh;background:#DFE5EB;color:#111217;border:0;border-radius:24px;padding:22px}
dialog::backdrop{background:#000c}
textarea{min-height:36vh;font-size:1.5rem;line-height:1.4;resize:vertical}
.chips button{border:1px solid #11121744;border-radius:99px;margin:0 6px 6px 0;font-size:.85rem;min-height:36px;padding:0 12px}
.pick{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-top:12px}.pick label{margin:0;display:flex;gap:6px;align-items:center}.pick input{width:22px;height:22px;accent-color:#EF233C}
.box{width:64px;height:56px;margin:8px auto;border-radius:6px;position:relative;background:var(--c);box-shadow:inset 0 0 0 1px #0003}
.box:before{content:'';position:absolute;left:28px;top:0;width:8px;height:100%;background:#fff9}
.box:after{content:'';position:absolute;left:-4px;top:-8px;width:72px;height:14px;border-radius:4px;background:var(--c);box-shadow:0 2px 4px #0005}
.opening .box:after{animation:lid .9s ease-in forwards}@keyframes lid{to{transform:translateY(-48px) rotate(-24deg);opacity:0}}
.opening #body,.opening #from{animation:rise .8s .7s both}@keyframes rise{from{opacity:0;transform:translateY(24px)}}
#body{font-size:1.5rem;white-space:pre-wrap;overflow-wrap:anywhere;margin:12px 0}
#gifts{display:grid;grid-template-columns:repeat(auto-fill,minmax(96px,1fr));gap:12px;margin-top:12px}
#gifts button{border:1px solid #ffffff22;border-radius:16px;padding:12px 4px;font-size:.85rem}
#toast{position:fixed;left:50%;bottom:24px;transform:translateX(-50%);background:#DFE5EB;color:#111217;padding:10px 18px;border-radius:99px;width:max-content;max-width:90vw;z-index:9}
#toast:empty{display:none}.trap{position:absolute;left:-999px}
@media(prefers-reduced-motion:reduce){*{animation:none!important}}
</style></head><body>
<header><a class="logo" href="/">Unsaid</a><div><button id="how">How it works</button><button id="share" hidden>Share</button></div></header>
<canvas id="c" role="img" aria-label="A decorated Christmas tree with gifts underneath. Drag to turn it."></canvas>
<section aria-live="polite">
<h1 id="title">Loading…</h1><p id="made" class="dim"></p>
<div id="view" hidden><hr><p><b id="count"></b></p><p id="clock"></p>
<div class="row"><button class="primary" id="leave">🎁 Leave a gift</button><a href="/?new">Make your own</a></div>
<button class="link" id="mine" hidden>Delete my gift</button><button class="link" id="keep" hidden>Copy my private owner link</button></div>
<form id="plant" hidden><label>Your name<input name="name" maxlength="40" required autocomplete="given-name"></label>
<label>Gifts open on<input name="opens" type="datetime-local" required></label><input class="trap" name="website" tabindex="-1" autocomplete="off" aria-hidden="true">
<div class="row"><button class="primary">Make my tree</button><a id="back" hidden>Go to my tree</a></div></form>
</section>
<section id="shelf" hidden><h2>Under the tree</h2><p id="empty" class="dim">No gifts yet. Be the first to say something.</p><div id="gifts"></div></section>

<dialog id="composer" aria-label="Write your message"><form id="write">
<div id="step1"><h2 id="to"></h2><div class="chips"><button type="button">I never told you… </button><button type="button">I appreciate you because… </button><button type="button">My favourite memory of us is… </button></div>
<textarea name="msg" maxlength="1000" required aria-label="Your message" placeholder="Say the thing you usually keep to yourself."></textarea><small id="len"></small>
<div class="pick"><label><input type="radio" name="anon" value="1" checked>Anonymous</label><label><input type="radio" name="anon" value="">Sign it</label></div>
<input name="sender" maxlength="40" placeholder="Your name" aria-label="Your name" hidden>
<div class="pick" id="wraps">Wrap:</div><input class="trap" name="website" tabindex="-1" autocomplete="off" aria-hidden="true">
<div class="row"><button type="button" data-close>Close</button><button type="button" class="primary" id="next">Preview my gift</button></div></div>
<div id="step2" hidden><div class="box" id="pbox"></div><p id="pbody" style="white-space:pre-wrap;overflow-wrap:anywhere;font-size:1.3rem"></p><p id="pfrom"></p>
<div class="row"><button type="button" id="edit">Edit</button><button class="primary" id="send">Place it under the tree</button></div></div>
</form></dialog>
<dialog id="letter" aria-label="Your gift"><div class="box" id="lbox"></div><p id="body"></p><p id="from"></p><div class="row"><button id="del">Delete this gift</button><button class="primary" data-close>Keep it</button></div></dialog>
<dialog id="help"><h2>How it works</h2><p>Make a tree and share its link. Friends wrap a message as a gift and put it under your tree. When the countdown ends, only you can open them, using the same browser or your private owner link.</p><div class="row"><button class="primary" data-close>Got it</button></div></dialog>
<div id="toast" role="status"></div>

<script type="module">
var $=function(i){return document.getElementById(i)},C=['#EF233C','#DFE5EB','#D9A441','#2F6B4F','#2B4C7E'],N=['Crimson','Ice','Gold','Pine','Midnight'];
var id=location.pathname.split('/')[2],data,offset=0,key='',current,timer,scene={set:function(){}};
function get(k){try{return localStorage.getItem(k)}catch(e){return null}}
function put(k,v){try{localStorage.setItem(k,v)}catch(e){}}
function toast(t){(document.querySelector('dialog[open]')||document.body).append($('toast'));$('toast').textContent=t;clearTimeout(timer);timer=setTimeout(function(){$('toast').textContent=''},4000)}
async function api(path,o){o=o||{};var h={'content-type':'application/json'},r;if(o.key||key)h.authorization='Bearer '+(o.key||key);
 try{r=await fetch('/api/trees'+path,{method:o.method||'GET',headers:h,body:o.body&&JSON.stringify(o.body)})}catch(e){throw Error('No connection. Try again.')}
 var d=await r.json().catch(function(){return{}});if(!r.ok)throw Error(d.error||'Something went wrong.');return d}
function mine(){try{return JSON.parse(get('gift:'+id))||[]}catch(e){return[]}}
function left(){return data.opens-(Date.now()+offset)}
function share(url){if(navigator.share)return navigator.share({url:url}).catch(function(){});navigator.clipboard.writeText(url).then(function(){toast('Link copied')},function(){prompt('Copy this link',url)})}

async function load(drop){
 try{data=await api('/'+id)}catch(e){if(!data){$('title').textContent=e.message;$('made').innerHTML='<a href="">Try again</a> or <a href="/?new">make a tree</a>'}else toast(e.message);return}
 offset=data.now-Date.now();document.title=data.name+"'s tree · Unsaid";
 $('title').textContent=data.name+"'s tree";$('to').textContent='Dear '+data.name+',';
 $('made').textContent='Made on '+new Date(data.created).toLocaleDateString('en',{dateStyle:'long'});
 var n=data.gifts.length;$('count').textContent=n+(n===1?' gift':' gifts')+' under the tree';
 $('view').hidden=$('shelf').hidden=$('share').hidden=false;$('empty').hidden=n>0;$('keep').hidden=!data.owner;
 $('mine').hidden=!mine().some(function(g){return data.gifts.some(function(x){return x.id===g.id})});
 $('gifts').replaceChildren.apply($('gifts'),data.gifts.map(function(g,i){var b=document.createElement('button'),x=document.createElement('div');x.className='box';x.style.setProperty('--c',C[g.color]);
  b.append(x,'Gift '+(i+1)+' · '+(left()>0?'sealed':g.opened?'read again':data.owner?'open':'private'));b.onclick=function(){open(g)};return b}));
 scene.set(data.gifts,drop);tick()}
function tick(){if(!data)return;var s=Math.max(0,Math.ceil(left()/1000)),d=Math.floor(s/86400),t=[s/3600%24,s/60%60,s%60].map(function(v){return String(Math.floor(v)).padStart(2,'0')}).join(':');
 var was=$('leave').hidden;$('leave').hidden=!s;$('clock').textContent=s?(d?d+'d ':'')+t+' left to leave a gift before it is opened.':data.owner?'It is time. Open your gifts below.':'The gifts have been opened.';
 if(!s&&!was){$('composer').close();load()}}
async function open(g){
 if(left()>0)return toast('Still wrapped. Wait for the countdown.');
 if(!data.owner)return toast('Only '+data.name+' can open these.');
 try{var d=await api('/'+id+'/gifts/'+g.id)}catch(e){return toast(e.message)}
 current=g.id;$('body').textContent=d.msg;$('from').textContent='From '+(d.sender||'someone who cares');$('lbox').style.setProperty('--c',C[g.color]);
 var l=$('letter');l.classList.remove('opening');l.showModal();void l.offsetWidth;l.classList.add('opening');load()}
async function remove(gid,k){if(!confirm('Delete this gift for good?'))return;
 try{await api('/'+id+'/gifts/'+gid,{method:'DELETE',key:k});$('letter').close();toast('Gift deleted');load()}catch(e){toast(e.message)}}

document.querySelectorAll('[data-close]').forEach(function(b){b.onclick=function(){b.closest('dialog').close()}});
$('how').onclick=function(){$('help').showModal()};
$('share').onclick=function(){share(location.origin+'/t/'+id)};
$('keep').onclick=function(){share(location.origin+'/t/'+id+'#key='+key)};
$('del').onclick=function(){remove(current)};
$('mine').onclick=function(){var g=mine().filter(function(g){return data.gifts.some(function(x){return x.id===g.id})}).pop();if(g)remove(g.id,g.key)};

var f=$('write');
C.forEach(function(c,i){var l=document.createElement('label'),r=document.createElement('input');r.type='radio';r.name='color';r.value=i;r.defaultChecked=!i;r.style.accentColor=i===1?'#667':c;l.append(r,N[i]);$('wraps').append(l)});
function sync(){f.sender.hidden=!!f.anon.value;$('len').textContent=f.msg.value.length+' / 1000';put('draft:'+id,f.msg.value)}
f.oninput=sync;
document.querySelectorAll('.chips button').forEach(function(b){b.onclick=function(){f.msg.value+=(f.msg.value?'\n':'')+b.textContent;f.msg.focus();sync()}});
function step(n){$('step1').hidden=n!==1;$('step2').hidden=n!==2}
$('leave').onclick=function(){f.msg.value=get('draft:'+id)||'';sync();step(1);$('composer').showModal()};
$('next').onclick=function(){if(!f.msg.value.trim())return toast('Write a few words first.');$('pbody').textContent=f.msg.value.trim();$('pfrom').textContent='From '+(!f.anon.value&&f.sender.value.trim()||'Anonymous');$('pbox').style.setProperty('--c',C[f.color.value]);step(2)};
$('edit').onclick=function(){step(1)};
f.onsubmit=async function(e){e.preventDefault();if($('step2').hidden)return $('next').click();$('send').disabled=true;$('send').textContent='Wrapping…';
 try{var g=await api('/'+id+'/gifts',{method:'POST',body:{msg:f.msg.value,sender:f.anon.value?'':f.sender.value,color:Number(f.color.value),website:f.website.value}});
  put('gift:'+id,JSON.stringify(mine().concat(g)));f.reset();sync();$('composer').close();scrollTo({top:0,behavior:'smooth'});await load(g.id);toast('Your gift is under the tree ✨')}
 catch(err){toast(err.message);f.msg.focus()}
 $('send').disabled=false;$('send').textContent='Place it under the tree'};

if(id){
 var h=location.hash.match(/^#key=([a-z0-9]{32})$/);if(h){put('own:'+id,h[1]);history.replaceState(null,'',location.pathname)}
 key=(h&&h[1])||get('own:'+id)||'';if(key)put('last',id);
 load();setInterval(tick,1000);document.addEventListener('visibilitychange',function(){if(!document.hidden)load()});
}else{
 var p=$('plant'),now=new Date(),x=new Date(now.getFullYear(),11,25);if(x<=now)x.setFullYear(x.getFullYear()+1);
 p.opens.value=new Date(x-x.getTimezoneOffset()*60000).toISOString().slice(0,16);
 $('title').textContent='Say what you never say.';$('made').textContent='Plant a tree. Let friends fill it with words.';p.hidden=false;
 if(get('last')){$('back').href='/t/'+get('last');$('back').hidden=false}
 p.onsubmit=async function(e){e.preventDefault();try{var t=await api('',{method:'POST',body:{name:p.elements.name.value,opens:new Date(p.opens.value).getTime(),website:p.website.value}});location.href='/t/'+t.id+'#key='+t.key}catch(err){toast(err.message)}};
}

import('https://cdn.jsdelivr.net/npm/three@0.160.0/build/three.module.js').then(function(T){
 var cv=$('c'),R=new T.WebGLRenderer({canvas:cv,antialias:true,alpha:true}),S=new T.Scene(),cam=new T.PerspectiveCamera(35,1,.1,60),W=new T.Group(),G=new T.Group(),still=matchMedia('(prefers-reduced-motion:reduce)').matches;
 R.setPixelRatio(Math.min(devicePixelRatio,2));S.add(W,new T.HemisphereLight(0xdfe5eb,0x222233,1.6));W.add(G);
 var sun=new T.DirectionalLight(0xffffff,1.6);sun.position.set(4,8,6);S.add(sun);
 var glow=new T.PointLight(0xffc857,12,6);glow.position.set(0,5,.6);S.add(glow);
 function mat(c){return new T.MeshStandardMaterial({color:c,roughness:.45})}
 function mesh(geo,m,x,y,z,parent){var o=new T.Mesh(geo,m);o.position.set(x,y,z);(parent||W).add(o);return o}
 mesh(new T.CylinderGeometry(3.3,3.3,.24,64),mat(0x6b4430),0,-.12,0);
 mesh(new T.CylinderGeometry(.22,.28,1,16),mat(0x4a2f22),0,.5,0);
 var green=mat(0x1f4d3a);for(var i=0;i<9;i++){var r=2-i*.19;mesh(new T.CylinderGeometry(r*.5,r,.4,48),green,0,.95+i*.41,0)}
 var bulb=new T.SphereGeometry(.045,8,8),ball=new T.SphereGeometry(.13,20,20);
 function rad(y){return Math.max(.2,2.05-(y-.75)*.48)}
 for(i=0;i<9;i++){r=2.02-i*.19;var n=Math.round(r*12);for(var j=0;j<n;j++){var a=j/n*6.283+i;mesh(bulb,new T.MeshBasicMaterial({color:[0xff4455,0xffd166,0x5ee08a,0x66b3ff,0xfff4dd][(i+j)%5]}),Math.cos(a)*r,.76+i*.41+Math.sin(j*1.7)*.03,Math.sin(a)*r)}}
 for(i=0;i<28;i++){var t=i%8;r=2.04-t*.19;a=i*2.4;mesh(ball,mat(C[[0,1,2,4][i%4]]),Math.cos(a)*r,.66+t*.41,Math.sin(a)*r)}
 var sh=new T.Shape();for(i=0;i<10;i++){a=i*Math.PI/5+Math.PI/2;var q=i%2?.17:.4;sh[i?'lineTo':'moveTo'](Math.cos(a)*q,Math.sin(a)*q)}
 mesh(new T.ExtrudeGeometry(sh,{depth:.1,bevelEnabled:false}),new T.MeshStandardMaterial({color:0xffd166,emissive:0xb8860b}),0,4.85,-.05);
 var dot=document.createElement('canvas');dot.width=dot.height=32;var d=dot.getContext('2d'),gr=d.createRadialGradient(16,16,0,16,16,16);gr.addColorStop(0,'#fff');gr.addColorStop(1,'#fff0');d.fillStyle=gr;d.fillRect(0,0,32,32);
 var P=new Float32Array(2100);for(i=0;i<2100;i+=3){P[i]=Math.random()*14-7;P[i+1]=Math.random()*9;P[i+2]=Math.random()*10-5}
 var sg=new T.BufferGeometry();sg.setAttribute('position',new T.BufferAttribute(P,3));
 S.add(new T.Points(sg,new T.PointsMaterial({size:.09,map:new T.CanvasTexture(dot),transparent:true,depthWrite:false})));
 var cube=new T.BoxGeometry(.44,.4,.44),r1=new T.BoxGeometry(.09,.42,.46),r2=new T.BoxGeometry(.46,.42,.09),bow=new T.TorusGeometry(.08,.025,8,16);
 function set(list,drop){G.clear();list.slice(0,60).forEach(function(g,i){var a=Math.PI/2+i*2.4,r=1.75+(i%3)*.45,o=new T.Group(),rib=mat(g.color===1?0xef233c:0xdfe5eb);o.position.set(Math.cos(a)*r,g.id===drop?5:.2,Math.sin(a)*r);o.rotation.y=-a;o.userData=g;
  mesh(cube,mat(C[g.color]),0,0,0,o);mesh(r1,rib,0,0,0,o);mesh(r2,rib,0,0,0,o);mesh(bow,rib,-.07,.26,0,o);mesh(bow,rib,.07,.26,0,o);G.add(o);if(g.id===drop)W.rotation.y=a-Math.PI/2})}
 var down=null,moved=0,hold=0;
 cv.onpointerdown=function(e){down=e.clientX;moved=0};
 cv.onpointermove=function(e){if(down===null)return;W.rotation.y+=(e.clientX-down)*.01;moved+=Math.abs(e.clientX-down);down=e.clientX;hold=performance.now()+3000};
 cv.onpointercancel=function(){down=null};
 cv.onpointerup=function(e){down=null;if(moved>6)return;var b=cv.getBoundingClientRect(),ray=new T.Raycaster();ray.setFromCamera(new T.Vector2((e.clientX-b.left)/b.width*2-1,1-(e.clientY-b.top)/b.height*2),cam);
  var o=ray.intersectObjects(W.children,true)[0];if(o&&o.object.parent.parent===G)open(o.object.parent.userData)};
 function size(){var w=cv.clientWidth,h=cv.clientHeight,a=w/h;R.setSize(w,h,false);cam.aspect=a;cam.position.set(0,4,a<1?12/Math.max(a,.6):12);cam.lookAt(0,2.4,0);cam.updateProjectionMatrix()}
 addEventListener('resize',size);size();
 R.setAnimationLoop(function(t){if(!still){if(down===null&&performance.now()>hold)W.rotation.y+=.0015;for(var i=0;i<2100;i+=3){P[i+1]-=.008+(i%7)*.0015;P[i]+=Math.sin(t/900+i)*.002;if(P[i+1]<0)P[i+1]=9}sg.attributes.position.needsUpdate=true}
  G.children.forEach(function(o){o.position.y+=(.2-o.position.y)*.07});R.render(S,cam)});
 scene={set:set};if(data)set(data.gifts);
}).catch(function(){$('c').style.height='90px'});
</script></body></html>`;
