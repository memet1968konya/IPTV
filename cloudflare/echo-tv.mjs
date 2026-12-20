// Set PANEL_USER and PANEL_PASS as Cloudflare Worker secrets. Use a random password.
const cookieName="__Host-echo";
const enc=new TextEncoder();
const attempts=new Map();
const ttl=8*3600;
const login=message=>`<!doctype html><html lang="tr"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ECHO TV · Giriş</title>
<style>
*{box-sizing:border-box}body{background:radial-gradient(ellipse at 30% 5%,#113345,transparent 58%),#08111f;color:#eef6ff;font:16px system-ui;margin:0;min-height:100svh;display:grid;place-items:center;padding:20px}
main{width:min(410px,100%);background:#101f31;border:1px solid #294059;padding:clamp(22px,6vw,38px);border-radius:24px;box-shadow:0 24px 80px #0005}
header{display:flex;align-items:center;font-size:23px;font-weight:900;letter-spacing:1px;gap:6px}b{color:#56ecd0}svg{margin-right:5px}
h1{font-size:27px;margin:32px 0 22px;letter-spacing:-.7px}label{font-size:14px;color:#cad8e6}input,button{display:block;width:100%;padding:14px;border:1px solid #344c65;border-radius:10px;font:inherit}input{background:#091626;color:white;margin:7px 0 18px}button{background:#56ecd0;color:#061e25;cursor:pointer;font-weight:750;margin-top:24px}button:hover{background:#8ff7e3}:focus-visible{outline:2px solid #56ecd0;outline-offset:3px}p{color:#ffb6a8;font-size:14px}small{display:block;color:#a8bed2;text-align:center;margin-top:20px}
</style><main><header><svg width="35" height="32" viewBox="0 0 35 32" fill="none" stroke="#56ecd0" stroke-width="2.5"><rect x="2" y="3" width="31" height="22" rx="6"/><path d="M12 30h11M15 10l6 4-6 4z"/></svg>ECHO <b>TV</b></header>
<h1>Panel girişi</h1><form action="/giris" method="post">
<label for="u">Kullanıcı adı</label><input id="u" name="user" autocomplete="username" autocapitalize="off" required maxlength="100">
<label for="p">Şifre</label><input id="p" name="pass" type="password" autocomplete="current-password" maxlength="256" required>
<p role="alert">${message}</p><button>Giriş yap</button></form><small>Oturum süresi 8 saat</small></main></html>`;

async function gate(req,env,url){
 const headers={"Cache-Control":"private, no-store","X-Content-Type-Options":"nosniff","Referrer-Policy":"same-origin","X-Frame-Options":"DENY","Content-Security-Policy":"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src https://flagcdn.com; connect-src 'self'; form-action 'self'; frame-src https://www.youtube-nocookie.com; frame-ancestors 'none'; base-uri 'none'","Content-Type":"text/html; charset=utf-8"};
 const reply=(s,msg)=>new Response(req.method==="HEAD"?null:msg,{status:s,headers});
 const redirect=(value,age)=>new Response(null,{status:303,headers:{...headers,Location:"/","Set-Cookie":cookieName+"="+value+"; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age="+age}});
 const post=req.method==="POST";
 if(post){
   const origin=req.headers.get("Origin");
   const site=req.headers.get("Sec-Fetch-Site");
   const local=(origin===url.origin || ((origin===null || origin==="null") && site==="same-origin"));
   if(!local || (site && site!=="same-origin"))return reply(403,login("İstek doğrulanamadı. Paneli yeni sekmede açıp tekrar deneyin."));
 }
 if(url.pathname==="/cikis")return post?redirect("",0):reply(405,"");
 if(!env.PANEL_USER || env.PANEL_USER.length>100 || !env.PANEL_PASS || env.PANEL_PASS.length>256)return reply(503,"Panel giriş ayarları eksik.");
 const hmac={name:"HMAC",hash:"SHA-256"};
 const key=await crypto.subtle.importKey("raw",enc.encode(env.PANEL_PASS),hmac,false,["sign","verify"]);
 const scope=JSON.stringify([url.origin,env.PANEL_USER]);
 if(post){
   if(url.pathname!=="/giris")return reply(405,"");
   const ip=req.headers.get("CF-Connecting-IP")||"local";
   const now=Date.now();
   let stat=attempts.get(ip);
   if(!stat || now>=stat.until)stat={count:0,until:now+300000};
   if(stat.count>=8)return reply(429,login("Çok fazla deneme. 5 dakika sonra tekrar deneyin."));
   if(!req.headers.get("Content-Type")?.startsWith("application/x-www-form-urlencoded")||!req.body)return reply(400,login("Form geçersiz."));
   if(attempts.size>=4096)attempts.delete(attempts.keys().next().value);
   stat.count++;attempts.set(ip,stat);
   const reader=req.body.getReader(),bytes=new Uint8Array(4096);
   let size=0;
   while(true){
     const {done,value}=await reader.read();
     if(done)break;
     if(size+value.length>4096){reader.cancel();return reply(413,"");}
     bytes.set(value,size);size+=value.length;
   }
   const form=new URLSearchParams(new TextDecoder().decode(bytes.subarray(0,size)));
   const input=enc.encode(JSON.stringify([form.get("user"),form.get("pass")]));
   const expected=enc.encode(JSON.stringify([env.PANEL_USER,env.PANEL_PASS]));
   const sig=await crypto.subtle.sign("HMAC",key,expected);
   if(!await crypto.subtle.verify("HMAC",key,sig,input))return reply(401,login("Kullanıcı adı veya şifre hatalı."));
   attempts.delete(ip);
   const data=(now+ttl*1000)+"."+crypto.randomUUID();
   const mac=new Uint8Array(await crypto.subtle.sign("HMAC",key,enc.encode(scope+data)));
   return redirect(data+"."+Array.from(mac,b=>b.toString(16).padStart(2,"0")).join(""),ttl);
 }
 const token=(req.headers.get("Cookie")||"").split(/;\s*/).find(x=>x.startsWith(cookieName+"="))?.slice(cookieName.length+1)||"";
 const m=/^(\d{13})\.([a-f0-9-]{36})\.([a-f0-9]{64})$/.exec(token);
 if(m && +m[1]>Date.now() && await crypto.subtle.verify("HMAC",key,Uint8Array.from(m[3].match(/../g),v=>parseInt(v,16)),enc.encode(scope+m[1]+"."+m[2]))){
   if(["/ulkeler.json","/free/ulkeler.json","/web.json","/youtube.json"].includes(url.pathname))return null;
   return reply(200,home);
 }
 return ["/ulkeler.json","/free/ulkeler.json","/web.json","/youtube.json"].includes(url.pathname)?reply(401,""):reply(200,login(""));
}
const home = "<!doctype html><html lang=\"tr\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>ECHO TV · Ülkeler</title>\n<style>\n*{box-sizing:border-box}body{margin:auto;max-width:1180px;padding:26px 4vw;background:#091322;color:#f3f8ff;font:16px system-ui}header,section,article,footer{display:flex;align-items:center;gap:12px;flex-wrap:wrap}header{font-weight:850;font-size:21px;letter-spacing:1px}header b{color:#56ecd0}small,footer{color:#a7bacf;font-size:14px}header small{margin-left:auto;font-weight:400;letter-spacing:0}h1{font-size:clamp(29px,4vw,48px);margin:38px 0 6px}p{color:#a7bacf;margin:6px 0 22px}a,button,input{font:inherit;border:1px solid #354965;border-radius:10px;padding:10px 14px;color:inherit;background:#16263b;text-decoration:none;cursor:pointer}a:hover,button:hover{border-color:#56ecd0}section a:first-child{background:#56ecd0;color:#061e25;font-weight:700}input{width:100%;margin:26px 0 8px;cursor:text;padding:15px}main{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,300px),1fr));gap:12px;margin:12px 0}article{padding:18px;background:#111e31;border:1px solid #253951;border-radius:15px}article div{flex:1}article small{display:block;margin-top:3px}article img{width:36px;border-radius:3px}article footer{width:100%;margin-top:5px}footer a,footer button{flex:1;text-align:center;padding:9px;color:#c6e8ff}footer a{color:#56ecd0}aside{font-size:14px;color:#a7bacf} nav{display:flex;gap:6px;margin:26px 0 0;padding:5px;border:1px solid #293d54;border-radius:15px;background:#0e1b2c;width:fit-content}nav a{background:transparent;border-color:transparent;font-weight:700;padding:10px 24px}nav a.active{background:#56ecd0;color:#061e25}h1{margin-top:24px}main h2{grid-column:1/-1;font-size:19px;color:#a7bacf;margin:18px 0 0}article div{min-width:120px}header form{margin:0}nav{max-width:100%;flex-wrap:wrap}nav a{font-size:14px;padding:12px 16px}select{font:inherit;background:#16263b;color:white;padding:11px;border:1px solid #354965;border-radius:10px;max-width:100%}article{overflow-wrap:anywhere}iframe{display:block;width:min(100%,850px);aspect-ratio:16/9;border:0;margin:15px auto}section+div:not(:empty){margin-top:20px}@media(max-width:680px){nav{display:grid;grid-template-columns:1fr 1fr;width:100%;text-align:center}nav a{padding:10px 4px}header small{display:none}header{justify-content:space-between}}</style>\n<header><span>ECHO <b>TV</b></span><small>6 saatte bir güncelleme</small><form action='/cikis' method='post'><button>Çıkış yap</button></form></header>\n<nav><a href=\"/\">ECHO TV</a><a href=\"/?free=1\">FREE TV</a><a href=\"/?web=1\">WEB TV</a><a href=\"/?youtube=1\">YOUTUBE LIVE</a></nav><h1>Ülke ve bölge listeleri</h1><p id=\"info\">Listeler yükleniyor…</p>\n<section><a href=\"/tumulkeler.m3u\" download>Ülkelere göre gruplu M3U ↓</a><a href=\"/dunya.m3u\" download>Dünya M3U ↓</a></section>\n<input id=\"search\" type=\"search\" placeholder=\"Ülke adı veya koduyla ara\" aria-label=\"Ülke ara\">\n<aside id=\"status\" role=\"status\"></aside><main></main>\n<aside>Türkiye ve Almanya kendi kaynak listelerini kullanır. Diğer listeler dünya listesinden ayrılır.</aside>\n<script>\nconst $=s=>document.querySelector(s),fmt=n=>n.toLocaleString(\"tr-TR\"),norm=v=>v.toLocaleLowerCase(\"tr\").normalize(\"NFD\").replace(/[\\u0300-\\u036f]/g,\"\").replaceAll(\"ı\",\"i\");\nasync function copy(button,url){const label=button.dataset.label||button.textContent;button.dataset.label=label;try{await navigator.clipboard.writeText(url);button.textContent=\"Kopyalandı ✓\";setTimeout(()=>button.textContent=label,1800)}catch{prompt(\"Adresi kopyala\",url)}}\nasync function discover(yt){\n const title=yt?\"YouTube Live\":\"Web TV\",main=$(\"main\"),search=$(\"#search\");\n document.title=title+\" · ECHO TV\";\n $(\"h1\").textContent=title;\n $(\"section\").replaceChildren();\n search.placeholder=\"Kanal veya ülke ara\";\n search.setAttribute(\"aria-label\",search.placeholder);\n $(\"main + aside\").textContent=yt?\"Kaynak Free-TV/IPTV ve varsa YouTube Data API. Yayını YouTube üzerinden açabilirsiniz.\":\"Kaynak iptv-org. Son taramadan sonra yayın durabilir. Bazı yayınlar bölgenizde açılmayabilir.\";\n const response=await fetch(yt?\"/youtube.json\":\"/web.json\");\n if(response.status===401){location.replace(\"/\");return}\n if(!response.ok)throw Error();\n const data=await response.json(),regions=new Intl.DisplayNames([\"tr\"],{type:\"region\"});\n const countries=new Map(),types=new Map(),names={news:\"Haber\",sports:\"Spor\",music:\"Müzik\",kids:\"Çocuk\",general:\"Genel\",movies:\"Film\",religious:\"Din\",documentary:\"Belgesel\",entertainment:\"Eğlence\",education:\"Eğitim\",culture:\"Kültür\",weather:\"Hava durumu\",business:\"Ekonomi\",series:\"Dizi\",animation:\"Animasyon\",comedy:\"Komedi\",travel:\"Gezi\",lifestyle:\"Yaşam\",science:\"Bilim\",legislative:\"Meclis\",outdoor:\"Doğa\",public:\"Kamu\",shop:\"Alışveriş\",auto:\"Otomobil\",classic:\"Klasik\",family:\"Aile\",cook:\"Yemek\",relax:\"Dinlenme\"};\n const rows=data.items.map(([name,cc,url,live,cat,site])=>{\n   const country=/^[a-z]{2}$/.test(cc)?regions.of(cc.toUpperCase()):\"Diğer\";\n   if(cc)countries.set(cc,country);\n   const type=yt?(live?\"Taramada canlı\":\"Kanal bağlantısı\"):(Object.hasOwn(names,cat)?names[cat]:cat);\n   types.set(type,type);\n   return {name,cc,url,live,country,type,site,query:norm([name,country,cc,type].join(\" \"))};\n }).sort((a,b)=>Number(b.live)-Number(a.live)||a.country.localeCompare(b.country,\"tr\")||a.name.localeCompare(b.name,\"tr\"));\n $(\"#info\").textContent=fmt(rows.length)+\" bağlantı · \"+countries.size+\" ülke ve bölge\"+(yt?(data.mode===\"api\"?\" · Son taramada \"+rows.filter(r=>r.live).length+\" canlı\":\" · Canlılık doğrulanmadı\"):\"\");\n const bar=$(\"section\"),make=(tag,txt,parent)=>{const el=document.createElement(tag);el.textContent=txt;parent.append(el);return el};\n function select(label,values){\n   const el=make(\"select\",\"\",bar);el.setAttribute(\"aria-label\",label);el.add(new Option(label,\"\"));\n   for(const [key,value] of [...values].sort((a,b)=>a[1].localeCompare(b[1],\"tr\")))el.add(new Option(value,key));\n   el.onchange=()=>render(true);return el;\n }\n const country=select(\"Tüm ülkeler\",countries),type=select(yt?\"Tüm bağlantılar\":\"Tüm kategoriler\",types);\n const hls=data.hls||{};\n if(yt&&Object.keys(hls).length){\n   const all=make(\"a\",\"VLC · M3U indir\",bar);all.href=\"/youtube-hls.m3u\";all.download=\"\";\n   const ml=make(\"button\",\"M3U liste linki\",bar);ml.onclick=()=>copy(ml,all.href);\n   $(\"#info\").textContent+=\" · \"+new Set(Object.values(hls)).size+\" bağımsız HLS yayını\";\n }\n let list,copyList;\n const batch=yt?make(\"button\",\"Linkleri kopyala\",bar):null;\n if(!yt){\n   list=make(\"a\",\"\",bar);list.download=\"\";\n   copyList=make(\"button\",\"Listeyi kopyala\",bar);\n   copyList.onclick=()=>copy(copyList,list.href);\n }\n const player=document.createElement(\"div\");bar.after(player);\n const more=document.createElement(\"button\");more.textContent=\"Daha fazla göster\";main.after(more);\n let limit=60;\n function linkTo(parent,label,href){\n   try{const u=new URL(href);if(![\"http:\",\"https:\"].includes(u.protocol)||u.username||u.password)return;\n   if(yt&&![\"youtube.com\",\"www.youtube.com\",\"youtu.be\"].includes(u.hostname))return;\n   const a=make(\"a\",label,parent);a.href=u.href;a.target=\"_blank\";a.rel=\"noopener noreferrer\";}catch{}\n }\n function render(reset){\n   if(reset)limit=60;\n   const q=norm(search.value.trim());\n   const hits=rows.filter(x=>(!country.value||x.cc===country.value)&&(!type.value||type.value===x.type)&&x.query.includes(q));\n   if(batch){batch.disabled=!hits.length;batch.textContent=\"Linkleri kopyala (\"+hits.length+\")\";batch.dataset.label=batch.textContent;batch.onclick=()=>copy(batch,hits.map(x=>x.url).join(\"\\n\"))}\n   if(list){list.href=\"/web/\"+(country.value||\"tum\")+\".m3u\";list.textContent=(countries.get(country.value)||\"Dünya\")+\" M3U ↓\"}\n   main.replaceChildren();\n   for(const x of hits.slice(0,limit)){\n     const card=make(\"article\",\"\",main);\n     if(x.cc){const flag=make(\"img\",\"\",card);flag.loading=\"lazy\";flag.alt=x.cc;flag.src=\"https://flagcdn.com/w80/\"+x.cc+\".png\"}\n     const box=make(\"div\",\"\",card);make(\"strong\",x.name,box);make(\"small\",x.country+\" · \"+x.type,box);\n     const footer=make(\"footer\",\"\",card);\n     if(yt){\n       linkTo(footer,\"YouTube’da aç ↗\",x.url);\n       const btn=make(\"button\",\"Linki kopyala\",footer);btn.onclick=()=>copy(btn,x.url);\n       if(Object.hasOwn(hls,x.url)){\n         const hbtn=make(\"button\",\"M3U8 kopyala\",footer);\n         hbtn.onclick=()=>copy(hbtn,location.origin+\"/yt-hls/\"+hls[x.url]+\".m3u8\");\n       }\n       const id=new URL(x.url).searchParams.get(\"v\");\n       if(x.live&&id&&/^[\\w-]{11}$/.test(id))make(\"button\",\"İzle\",footer).onclick=()=>{\n         player.replaceChildren();make(\"button\",\"Kapat\",player).onclick=()=>player.replaceChildren();\n         const frame=make(\"iframe\",\"\",player);frame.title=x.name;frame.allowFullscreen=true;\n         frame.referrerPolicy=\"strict-origin-when-cross-origin\";frame.src=\"https://www.youtube-nocookie.com/embed/\"+id;\n         player.scrollIntoView({block:\"start\"});\n       };\n     }else{\n       if(x.site)linkTo(footer,\"Web sitesi ↗\",x.site);\n       const btn=make(\"button\",\"Linki kopyala\",footer);btn.onclick=()=>copy(btn,location.origin+x.url);\n     }\n   }\n   more.hidden=hits.length<=limit;\n   $(\"#status\").textContent=fmt(hits.length)+\" sonuç\"+(yt?\"\":\" · M3U seçili ülkenin tamamını içerir.\");\n }\n more.onclick=()=>{limit+=60;render(false)};\n search.oninput=()=>render(true);render(true);\n}\n\nconst args=new URLSearchParams(location.search);\nif(args.has('web')||args.has('youtube')){\n const yt=args.has('youtube');\n document.querySelectorAll(\"nav a\")[yt?3:2].className=\"active\";\n discover(yt).catch(()=>$(\"#info\").textContent=\"Liste şu anda alınamadı. Biraz sonra tekrar deneyin.\");\n}else{\nconst free=new URLSearchParams(location.search).has(\"free\");\ndocument.querySelectorAll(\"nav a\")[free?1:0].className=\"active\";\nif(free){\n document.title=\"FREE TV · Ülkeler\";\n $(\"h1\").textContent=\"FREE TV\";\n $(\"section\").innerHTML='<a href=\"/free/tum.m3u\" download>Tüm listeyi indir ↓</a><button id=\"copy\">Linki kopyala</button>';\n $(\"#copy\").onclick=()=>copy($(\"#copy\"),$(\"section a\").href);\n $(\"#search\").placeholder=\"Ülke, ülke kodu veya kategori ara\";\n $(\"main + aside\").textContent=\"Kaynak Free-TV/IPTV · Bazı yayınlar bölgenizde açılmayabilir.\";\n}\n\nfetch(free?\"/free/ulkeler.json\":\"/ulkeler.json\").then(r=>r.json()).then(({total,items,missing})=>{\n$(\"#info\").textContent=items.length+\" ülke ve bölge · Dünya listesinde \"+fmt(total)+\" kanal\";\nif(free){\n const names=new Intl.DisplayNames([\"tr\"],{type:\"region\"});\n const cats={\"Documentaries (AR)\":\"Belgesel · Arapça\",\"Documentaries (EN)\":\"Belgesel · İngilizce\",\"VOD Movies (EN)\":\"Film · İngilizce\",\"Music (EN)\":\"Müzik · İngilizce\",\"News (AR)\":\"Haber · Arapça\",\"News\":\"Haber\",\"Business\":\"Ekonomi\",\"Weather\":\"Hava durumu\",\"News (ES)\":\"Haber · İspanyolca\",\"VOD Italy\":\"İtalya · VOD\"};\n for(const x of items){x.original=x.name;x.name=x.cc?names.of(x.cc.toUpperCase()):(Object.hasOwn(cats,x.name)?cats[x.name]:x.name)}\n items.sort((a,b)=>Number(!a.cc)-Number(!b.cc)||a.name.localeCompare(b.name,\"tr\"));\n const n=items.filter(x=>x.cc).length;\n $(\"#info\").textContent=n+\" ülke ve bölge · \"+(items.length-n)+\" kategori · \"+fmt(total)+\" bağlantı · \"+missing+\" doğrulanamadı\";\n}\nfunction render(){\n const q=norm($(\"#search\").value.trim()),main=$(\"main\");main.replaceChildren();\n let shown=0,last=\"\";for(const x of items){\n if(!norm(x.name+\" \"+x.cc+\" \"+x.slug+\" \"+(x.original||\"\")).includes(q))continue;\n shown++;const section=x.cc?\"Ülkeler ve bölgeler\":\"Kategoriler\";\n if(free&&section!==last){last=section;const title=document.createElement(\"h2\");title.textContent=section;main.append(title)}\n const card=document.createElement(\"article\");\n card.innerHTML='<img loading=\"lazy\" alt=\"\"><div><strong></strong><small></small></div><footer><a download>M3U indir ↓</a><button>Linki kopyala</button></footer>';\n const img=card.querySelector(\"img\");if(!x.cc)img.remove();else img.alt=x.cc.toUpperCase();if(x.cc)img.src=\"https://flagcdn.com/w80/\"+(x.cc===\"uk\"?\"gb\":x.cc)+\".png\";\n card.querySelector(\"strong\").textContent=x.name;\n card.querySelector(\"small\").textContent=fmt(x.count)+(free?\" bağlantı\":\" kanal\");\n const a=card.querySelector(\"a\");a.href=(free?\"/free/\":\"/\")+x.slug+\".m3u\";\n const button=card.querySelector(\"button\");\n button.onclick=async()=>{try{await navigator.clipboard.writeText(a.href);button.textContent=\"Kopyalandı ✓\";setTimeout(()=>button.textContent=\"Linki kopyala\",1800)}catch{prompt(\"Adresi kopyala\",a.href)}};\n main.append(card);\n }\n $(\"#status\").textContent=shown?shown+\" liste\":\"Eşleşme bulunamadı\";\n}\n$(\"#search\").oninput=render;render()\n}).catch(()=>$(\"#info\").textContent=\"Listeler yüklenemedi. Sayfayı yenileyin.\")\n\n}</script></html>";
const source = "https://raw.githubusercontent.com/memet1968konya/tv/master/echo-links/";
const lists = ["turkiye.m3u","almanya.m3u","dunya.m3u"];
const unavailable = () => new Response("Liste henüz hazır değil. Biraz sonra tekrar deneyin.", {status:503,headers:{"Retry-After":"120"}});
export default {
  async fetch(request,env) {
    const url=new URL(request.url);
    if(["/","/ulkeler.json","/free/ulkeler.json","/web.json","/youtube.json","/giris","/cikis"].includes(url.pathname)){
      if(!["GET","POST","HEAD"].includes(request.method))return new Response(null,{status:405});
      const result=await gate(request,env,url);
      if(result)return result;
    }
    if (!["GET","HEAD"].includes(request.method)) return new Response(null,{status:405});
    const {origin,pathname} = new URL(request.url);
    const path = pathname.slice(1);
    const send = (body,type,status=200) => new Response(request.method==="HEAD"?null:body,{
      status, headers:{"Content-Type":type+"; charset=utf-8","Cache-Control":"no-store","X-Content-Type-Options":"nosniff"}
    });

    const alt=/^yt-hls\/([a-z0-9._-]{1,160})\.m3u8$/.exec(path);
    const altData=async()=>{
      const res=await fetch("https://raw.githubusercontent.com/memet1968konya/IPTV/master/worldwide/youtube-hls.json",{cf:{cacheEverything:true,cacheTtl:120}});
      if(!res.ok)throw Error();
      return res.json();
    };
    if(path==="youtube-hls.m3u"||alt){
      try{
        const entries=new Map(Object.values(await altData()));
        if(alt){
          if(!entries.has(alt[1]))return send("Yayın bulunamadı","text/plain",404);
          const target=new URL(entries.get(alt[1]));
          if(!["https:","http:"].includes(target.protocol)||target.username||target.password||target.origin===origin)return unavailable();
          return new Response(null,{status:302,headers:{Location:target.href,"Cache-Control":"no-store","Referrer-Policy":"no-referrer"}});
        }
        const res=await fetch("https://raw.githubusercontent.com/memet1968konya/IPTV/master/worldwide/youtube-hls.m3u",{cf:{cacheEverything:true,cacheTtl:120}});
        if(!res.ok)return unavailable();
        const lines=["#EXTM3U"];
        for(const line of (await res.text()).split(/\r?\n/)){
          const id=line.match(/^#EXTINF:.*? tvg-id="([^"@]+)/)?.[1].toLowerCase();
          if(id&&entries.has(id))lines.push(line,origin+"/yt-hls/"+id+".m3u8");
        }
        if(lines.length<2)return unavailable();
        return new Response(request.method==="HEAD"?null:lines.join("\n")+"\n",{headers:{"Content-Type":"audio/x-mpegurl; charset=utf-8","Content-Disposition":"attachment; filename=youtube-hls.m3u","Cache-Control":"no-store"}});
      }catch{return unavailable()}
    }
    if(path==="youtube.json"||path==="web.json"||path.startsWith("web/")){
      const yt=path==="youtube.json", index=path==="web.json";
      const route=/^web\/kanal\/([a-f0-9]{20})$/.exec(path);
      const file=/^web\/(tum|[a-z]{2})\.m3u$/.exec(path);
      if(!yt&&!index&&!route&&!file)return send("Bulunamadı","text/plain",404);
      try{
        const res=await fetch("https://raw.githubusercontent.com/memet1968konya/IPTV/master/worldwide/"+(yt?"youtube":"web")+".json",{cf:{cacheEverything:true,cacheTtlByStatus:{"200-299":180,"400-599":0}}});
        if(!res.ok)return unavailable();
        if(yt){
          const data=await res.json();
          try{data.hls=Object.fromEntries(Object.entries(await altData()).map(([page,row])=>[page,row[0]]))}catch{}
          return send(JSON.stringify(data),"application/json");
        }
        const rows=await res.json();
        if(route){
          if(!Object.hasOwn(rows,route[1]))return send("Kanal bulunamadı","text/plain",404);
          const target=new URL(rows[route[1]][3]);
          if(!["https:","http:"].includes(target.protocol)||target.username||target.password||target.origin===origin)return unavailable();
          return new Response(null,{status:302,headers:{Location:target.href,"Cache-Control":"no-store","Referrer-Policy":"no-referrer"}});
        }
        const items=[],lines=["#EXTM3U"];
        for(const [id,[name,cc,cat,link,site]] of Object.entries(rows)){
          if(index)items.push([name,cc,"/web/kanal/"+id,false,cat,site]);
          else if(file[1]==="tum"||file[1]===cc){
            const label=name.replace(/[\x00-\x1f"]/g," ");
            lines.push('#EXTINF:-1 tvg-country="'+cc.toUpperCase()+'" group-title="'+cc.toUpperCase()+'",'+label,origin+"/web/kanal/"+id);
          }
        }
        if(index)return send(JSON.stringify({items}),"application/json");
        if(lines.length<2)return send("Liste bulunamadı","text/plain",404);
        return new Response(request.method==="HEAD"?null:lines.join("\n")+"\n",{headers:{"Content-Type":"audio/x-mpegurl; charset=utf-8","Cache-Control":"no-store","Content-Disposition":"attachment; filename=web-"+file[1]+".m3u"}});
      }catch{return unavailable()}
    }
    if(path.startsWith("free/")){
      const channel=/^free\/kanal\/([a-f0-9]{20}(?:-\d+)?)$/.exec(path);
      const file=/^free\/(tum|[a-z]{2}|cat-[a-f0-9]{12})\.m3u$/.exec(path);
      const index=path==="free/ulkeler.json";
      if(!index&&!file&&!channel)return send("Bulunamadı","text/plain",404);
      try {
        const res=await fetch("https://raw.githubusercontent.com/memet1968konya/IPTV/master/free-tv/catalog.json",{cf:{cacheEverything:true,cacheTtlByStatus:{"200-299":180,"400-599":0}}});
        if(!res.ok)return unavailable();
        const data=await res.json();
        if(channel){
          const link=data[channel[1]]?.[3];
          if(!link)return send("Kanal bulunamadı","text/plain",404);
          const target=new URL(link);
          if(!["https:","http:"].includes(target.protocol)||target.username||target.password||target.origin===origin)return unavailable();
          return new Response(null,{status:302,headers:{Location:target.href,"Cache-Control":"no-store","Referrer-Policy":"no-referrer"}});
        }
        const groups=new Map(),lines=["#EXTM3U"];
        let total=0,missing=0;
        for(const [id,[slug,group,info,link]] of Object.entries(data)){
          if(!link){missing++;continue}
          total++;
          if(index){
            if(!groups.has(slug))groups.set(slug,{slug,name:group,cc:slug.length===2?slug:"",count:0});
            groups.get(slug).count++;
          }else if(file[1]==="tum"||file[1]===slug){
            lines.push(info,link.startsWith("rtmp://")?link:origin+"/free/kanal/"+id);
          }
        }
        if(index)return send(JSON.stringify({total,missing,items:[...groups.values()]}),"application/json");
        if(lines.length===1)return send("Liste bulunamadı","text/plain",404);
        return new Response(request.method==="HEAD"?null:lines.join("\n")+"\n",{headers:{"Content-Type":"audio/x-mpegurl; charset=utf-8","Cache-Control":"no-store","Content-Disposition":"attachment; filename=free-"+file[1]+".m3u"}});
      }catch{return unavailable()}
    }
    if (path==="ulkeler.json" || (!lists.includes(path) && /^[a-z0-9-]{2,90}\.m3u$/.test(path))) {
      try {
        const index=path==="ulkeler.json";
        const res=await fetch("https://raw.githubusercontent.com/memet1968konya/tv/master/echo-countries/"+(index?"index.json":path),{cf:{cacheEverything:true,cacheTtl:120}});
        if(res.status===404)return send("Liste bulunamadı","text/plain",404);
        if(!res.ok)return unavailable();
        if(index)return send(await res.text(),"application/json");
        const playlist=request.method==="HEAD"?null:(await res.text()).replace(/^https?:\/\/[^/\s]+\/(world|de|tr)\//gm,(_,zone)=>origin+"/"+zone+"/");
        return new Response(playlist,{headers:{"Content-Type":"audio/x-mpegurl; charset=utf-8","Content-Disposition":"attachment; filename="+path,"Cache-Control":"no-store"}});
      }catch{return unavailable()}
    }
    const route = /^(tr|de|world)\/([a-z0-9][a-z0-9._-]{0,150})$/.exec(path);
    if (!route && !lists.includes(path)) return send("Bulunamadı","text/plain",404);
    try {
      const file = route ? route[1]+".json" : path;
      const res = await fetch(source+file,{cf:{cacheEverything:true,cacheTtlByStatus:{"200-299":120,"400-599":0}}});
      if (!res.ok) return unavailable();
      if (!route) {
        const text = await res.text();
        if (!text.startsWith("#EXTM3U") || !text.includes("@@ECHO_ORIGIN@@/")) return unavailable();
        return send(text.replaceAll("@@ECHO_ORIGIN@@/",origin+"/"),"audio/x-mpegurl");
      }
      const map = await res.json();
      if (!Object.hasOwn(map,route[2])) return send("Kanal bulunamadı","text/plain",404);
      const target = new URL(map[route[2]]);
      if (!["https:","http:"].includes(target.protocol) || target.username || target.password || target.origin===origin) return unavailable();
      return new Response(null,{status:302,headers:{Location:target.href,"Cache-Control":"no-store","Referrer-Policy":"no-referrer"}});
    } catch { return unavailable(); }
  }
};

