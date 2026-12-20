import { DurableObject } from "cloudflare:workers";
const owner="5648724515", json=(x,status=200)=>Response.json(x,{status,headers:{"Cache-Control":"no-store"}});
const hash=async s=>Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(s))),x=>x.toString(16).padStart(2,"0")).join("");
export default {async fetch(r,e){
 const path=new URL(r.url).pathname;
 if(path==="/install.plist" && r.method==="GET"){
  const q=new URL(r.url).searchParams;
  const port=Number(q.get("p")),key=q.get("k")||"",bid=q.get("b")||"";
  if(!Number.isInteger(port)||port<1024||port>65535||!/^[a-f0-9-]{36}$/.test(key)||!/^[a-zA-Z0-9.-]{3,160}$/.test(bid))return json({},400);
  const local="http://127.0.0.1:"+port+"/"+key+".ipa";
  return new Response('<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>items</key><array><dict><key>assets</key><array><dict><key>kind</key><string>software-package</string><key>url</key><string>'+local+'</string></dict></array><key>metadata</key><dict><key>bundle-identifier</key><string>'+bid+'</string><key>bundle-version</key><string>481032</string><key>kind</key><string>software</string><key>title</key><string>UnityTok</string></dict></dict></array></dict></plist>',{headers:{"Content-Type":"application/xml","Cache-Control":"no-store"}});
 }
 if(path==="/telegram"){
  if(!e.HOOK || r.headers.get("X-Telegram-Bot-Api-Secret-Token")!==e.HOOK)return json({},403);
 }else if(!(await e.LIMIT.limit({key:r.headers.get("cf-connecting-ip")||"unknown"})).success)return json({},429);
 if(!["/latest","/login","/me","/profile","/publish","/reviews","/review","/pin","/vote","/deleteReview","/privacy","/telegram"].includes(path))return json({},404);
 if(path!=="/latest" && r.method!=="POST")return json({},405);
 if(Number(r.headers.get("content-length")||1)>32000)return json({},413);
 return e.DB.getByName("main").fetch(r);
}};
export class Store extends DurableObject{
 async fetch(r){
 const db=this.ctx.storage, path=new URL(r.url).pathname;
 const latest=async()=>await db.get("latest")||{version:"1.1.7",build:200,url:"https://github.com/mendeveloperr/UnityTok-Source/releases/download/v1.1.7/UnityTok-1.1.7-release.ipa",sha:"sha256:46093b356626c1b799af83bea0c6b94200654fda71c3c8fd0e4a54c8e0a85a37"};
 const stable=async()=>{
  const manual=await latest();
  const choose=item=>{
   if(!item)return manual;
   const a=item.version.split(".").map(Number),b=manual.version.split(".").map(Number);
   for(let i=0;i<3;i++)if(a[i]!==b[i])return a[i]>b[i]?item:manual;
   return manual.url===item.url?{...manual,sha:item.sha||manual.sha}:manual;
  };
  const cached=await db.get("cache");
  if(cached && cached.until>Date.now())return json(choose(cached.item));
  try{
   const release=await (await fetch("https://api.github.com/repos/mendeveloperr/UnityTok-Source/releases/latest",{headers:{"User-Agent":"UnityStore"}})).json();
   const v=release.tag_name?.replace(/^v/,"");
   const asset=release.assets?.find(a=>a.name==="UnityTok-"+v+"-release.ipa");
   if(asset && !release.prerelease && /^\d+\.\d+\.\d+$/.test(v)){
    const parts=v.split(".").map(Number);
    const item={version:v,build:200+((parts[0]*100+parts[1]*10+parts[2])-117)*10,url:asset.browser_download_url,sha:asset.digest||""};
    await db.put("cache",{item,until:Date.now()+90000});
    return json(choose(item));
   }
  }catch{}
  return json(choose(cached?.item));
 }
 if(path==="/latest")return stable();
 const b=await r.json().catch(()=>null);
 if(!b||typeof b!=="object")return json({},400);
 const publish=async(build,version,url)=>{
  if(!Number.isSafeInteger(build)||build<1||!/^\d+\.\d+\.\d+$/.test(version)||version.length>32||!/^https:\/\/[a-z0-9.-]+\/\S+$/i.test(url)||url.length>1024)return false;
  await db.put("latest",{build,version,url});return true;
 };
 if(path==="/telegram"){
  const m=b.message;
  if(!m||m.chat.type!=="private"||!m.from)return json({});
  const uid=String(m.from.id),admin=uid===owner;
  if(await db.get("ban:"+uid))return json({});
  const text=(m.text||m.caption||"").trim(),[cmd,id]=text.split(/\s+/);
  const say=async (msg,buttons=[])=>{
   const layout=[...buttons,[{text:"Канал UnityTok",url:"https://t.me/unitytok"},{text:"Сурсы UnityTok",url:"https://github.com/mendeveloperr/UnityTok-Source/tree/main/src"}]];
   const payload={chat_id:uid,text:msg,parse_mode:"HTML",link_preview_options:{is_disabled:true},reply_markup:{inline_keyboard:layout}};
   const resp=await fetch("https://api.telegram.org/bot"+this.env.TOKEN+"/sendMessage",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(payload)});
   return json({},resp.ok?200:502);
  };
  if((cmd==="/start" && id==="ipa")||cmd==="/ipa"){
   const release=await (await stable()).json();
   const key="telegram:ipa:"+release.version;
   if(m.document){
    if(!admin)return json({});
    if(cmd!=="/ipa"||id!==release.version||m.document.file_name!=="UnityTok-"+id+"-release.ipa"||!m.document.file_id)
     return say("Отправь документ UnityTok-"+release.version+"-release.ipa с подписью <code>/ipa "+release.version+"</code>.");
    await db.put(key,{file:m.document.file_id,url:release.url});
    return say("Файл UnityTok "+release.version+" готов к выдаче.");
   }
   const storeRoot="https://github.com/mendeveloperr/UnityStore/releases";
   const cached=await db.get("store:stable");
   let store=cached;
   if(!cached || cached.until<=Date.now()){
    try{
     const response=await fetch("https://api.github.com/repos/mendeveloperr/UnityStore/releases/latest",{
      headers:{"User-Agent":"UnityStore"},signal:AbortSignal.timeout(4000)
     });
     const entry=await response.json();
     const version=entry.tag_name?.replace(/^v/,"");
     if(!entry.draft && !entry.prerelease && /^\d+\.\d+\.\d+$/.test(version)){
      const file=entry.assets?.find(a=>a.name==="UnityStore-"+version+"-release.ipa"||a.name==="UnityStore-"+version+".ipa");
      if(file && file.browser_download_url===storeRoot+"/download/"+entry.tag_name+"/"+file.name){
       store={version,url:file.browser_download_url,until:Date.now()+90000};
       await db.put("store:stable",store);
      }
     }
    }catch{}
   }
   const tokButton={text:"Последняя версия UnityTok",url:"https://github.com/mendeveloperr/UnityTok-Source/releases/latest"};
   const storeButton={text:"Скачать UnityStore"+(store?" "+store.version:""),url:store?.url||storeRoot+"/latest"};
   const item=await db.get(key);
   if(item?.url===release.url && item.file){
    const sent=await fetch("https://api.telegram.org/bot"+this.env.TOKEN+"/sendDocument",{
     method:"POST",headers:{"Content-Type":"application/json"},
     body:JSON.stringify({chat_id:uid,document:item.file,reply_markup:{inline_keyboard:[[tokButton],[storeButton]]},caption:"UnityTok "+release.version+" · Стабильная версия\nСохрани IPA в «Файлы» и подпиши перед установкой."})
    }).catch(()=>null);
    if(sent?.ok)return json({});
   }
   return say("<b>UnityBot</b> · Скачать IPA\n\nВыбери приложение. Для установки IPA потребуется подпись.",[[tokButton],[storeButton]]);
  }
  if(cmd==="/start" && !id){
   const menu=[
    "<b>UnityBot</b> · Главное меню",
    "",
    "<b>Получить код</b> — пришлю одноразовый код для привязки Telegram. Введи его в UnityStore в разделе «Настройки → Аккаунт».",
    "<b>Получить IPA</b> — выбери стабильную версию UnityTok или UnityStore для скачивания.",
    "",
    "<b>Канал UnityTok</b> — новости и анонсы обновлений.",
    "<b>Сурсы UnityTok</b> — исходный код мода на GitHub."
   ].join("\n");
   return say(menu,[[{text:"Получить код",url:"https://t.me/unitytokbot?start=login"},{text:"Получить IPA",url:"https://t.me/unitytokbot?start=ipa"}]]);
  }
  if(cmd==="/start"||cmd==="/login"){
   await db.put("author:"+uid,{name:[m.from.first_name,m.from.last_name].filter(Boolean).join(" ").slice(0,80)||"Участник",username:m.from.username||""});
   const code=crypto.randomUUID().replaceAll("-","").slice(0,12);
   await db.put("otp:"+await hash(code),{uid,until:Date.now()+300000});
   await db.setAlarm(Date.now()+301000);
   return say("<b>UnityStore</b>   ·   Одноразовый код\n\n<code>"+code+"</code>\n\nСкопируй код и введи его в приложении в течение <b>5 минут</b>.\n\nНикому не передавай этот код.",[[{text:"Скопировать код",copy_text:{text:code}}]]);
  }
  if(!admin)return json({});
  const accessGuide=[
   "<b>Бан и разбан</b>",
   "Нужен числовой Telegram ID. В UnityStore он виден в «Настройки → Аккаунт» после привязки. Имя пользователя и телефон не подойдут.",
   "Замени 123456789 на ID пользователя.",
   "Заблокировать\n<code>/ban 123456789</code>",
   "Разблокировать\n<code>/unban 123456789</code>",
   "Бан закрывает вход через бота и доступ к аккаунту в UnityStore. Публичные скачивания остаются доступны."
  ].join("\n\n");
  const releaseGuide=[
   "Чтобы бот выдавал сам IPA, пришли файл UnityTok-1.1.7-release.ipa с подписью <code>/ipa 1.1.7</code>. Подставь номер текущего стабильного релиза. Пока файла нет, бот выдаёт ссылку.",
   "<b>Стабильная версия</b>",
   '1. Открой <a href="https://github.com/mendeveloperr/UnityTok-Source/releases/new">новый релиз GitHub</a>. Для примера 1.1.8 укажи тег <code>v1.1.8</code> и прикрепи <code>UnityTok-1.1.8-release.ipa</code>.',
   "2. Опубликуй как Latest без отметки Pre-release. UnityStore проверяет GitHub автоматически. Подожди до пяти минут и нажми «Настройки → Проверить сейчас».",
   "<b>Ручная публикация</b>",
   "Если автоматическое обновление не появилось, отправь команду. Она меняет ссылку в магазине, файл на GitHub не загружает.",
   "• Сборка — число из CLD_BUILD в src/Core/CLDVersion.h стабильной сборки. Для 1.1.7 это 200, для 1.1.8 запланировано 210.\n• Версия — тег без v.\n• Ссылка — в Assets скопируй адрес самого IPA, не страницы релиза.",
   "Пример для 1.1.8 после публикации",
   "<code>/release 210 | 1.1.8 | https://github.com/mendeveloperr/UnityTok-Source/releases/download/v1.1.8/UnityTok-1.1.8-release.ipa</code>"
  ].join("\n\n");
  if(cmd==="/admin")return say("<b>UnityStore · Управление</b>\n\n"+accessGuide+"\n\n"+releaseGuide);
  if(["/ban","/unban"].includes(cmd) && (!/^[1-9]\d{3,15}$/.test(id)||id===owner||text.split(/\s+/).length!==2))return say(accessGuide);
  if(["/ban","/unban"].includes(cmd)&&/^[1-9]\d{3,15}$/.test(id)&&id!==owner){
   if(cmd==="/ban")await db.put("ban:"+id,true);else await db.delete("ban:"+id);
   return say(cmd==="/ban"?"Пользователь заблокирован в UnityStore.":"Блокировка снята.");
  }
  if(cmd==="/release"){
   const [build,v,url]=text.slice(8).split("|").map(x=>x.trim());
   return say(await publish(Number(build),v||"",url||"")?"Обновление опубликовано.":releaseGuide);
  }
  return json({});
 }
 const listReviews=async viewer=>{
  const rows=await db.list({prefix:"review:",reverse:true,limit:100});
  if(viewer)for(const id of await db.get("mine:"+viewer)||[]){
   if(!rows.has(id)){const item=await db.get(id);if(item)rows.set(id,item);}
  }
  const pins=await db.list({prefix:"pinned:"});
  for(const id of pins.values()){
   if(!rows.has(id)){const item=await db.get(id);if(item)rows.set(id,item);}
  }
  const votes=viewer?await db.list({prefix:"vote:"+viewer+":"}):new Map();
  const items=[...rows].map(([id,row])=>({
   id,stars:row.stars,text:row.text,name:row.name,username:row.hidden?"":row.username,mine:viewer===row.author,
   likes:row.likes||0,dislikes:row.dislikes||0,pinned:row.pinned||0,ownerLiked:!!row.ownerLiked,
   vote:votes.get("vote:"+viewer+":"+id)||0
  }));
  items.sort((a,b)=>b.pinned-a.pinned || b.id.localeCompare(a.id));
  return json({items});
 };
 if(path==="/reviews"&&!r.headers.get("authorization"))return listReviews(null);
 let uid,token;
 if(path==="/login"){
  const key="otp:"+await hash(String(b.code).trim().toLowerCase());
  const entry=await db.transaction(async tx=>{const x=await tx.get(key);if(x)await tx.delete(key);return x});
  if(!entry||entry.until<Date.now())return json({},401);
  uid=entry.uid;token=crypto.randomUUID()+crypto.randomUUID();
 }else{
  const entry=await db.get("session:"+await hash(r.headers.get("authorization")||""));
  if(!entry||entry.until<Date.now())return json({},401);
  uid=entry.uid;
 }
 if(await db.get("ban:"+uid))return json({},403);
 if(token)await db.put("session:"+await hash(token),{uid,until:Date.now()+2592000000});
 if(path==="/login"||path==="/me")return json({uid,admin:uid===owner,token});
 if(path==="/reviews")return listReviews(uid);
 const mine="mine:"+uid;
 const privacy="privacy:"+uid;
 if(path==="/privacy"){
  if(typeof b.hidden!=="boolean")return json({},400);
  await db.transaction(async tx=>{
   await tx.put(privacy,b.hidden);
   for(const key of await tx.get(mine)||[]){
    const row=await tx.get(key);
    if(row)await tx.put(key,{...row,hidden:b.hidden});
   }
  });
  return json({hidden:b.hidden});
 }
 if(["/deleteReview","/vote","/pin"].includes(path)){
  if(typeof b.id!=="string"||!/^review:[0-9]+:[a-f0-9-]{36}$/.test(b.id))return json({},400);
  return db.transaction(async tx=>{
   const row=await tx.get(b.id);
   if(!row)return json({},404);
   if(path==="/pin"){
    if(uid!==owner)return json({},403);
    if(typeof b.pin!=="boolean")return json({},400);
    row.pinned=b.pin?Date.now():0;
    if(b.pin)await tx.put("pinned:"+b.id,b.id);else await tx.delete("pinned:"+b.id);
    await tx.put(b.id,row);
    return json({ok:true});
   }
   if(path==="/vote"){
    if(![-1,0,1].includes(b.vote))return json({},400);
    const key="vote:"+uid+":"+b.id;
    const prev=await tx.get(key)||0;
    row.likes=Math.max(0,(row.likes||0)+Number(b.vote===1)-Number(prev===1));
    row.dislikes=Math.max(0,(row.dislikes||0)+Number(b.vote===-1)-Number(prev===-1));
    if(uid===owner)row.ownerLiked=b.vote===1;
    if(b.vote)await tx.put(key,b.vote);else await tx.delete(key);
    await tx.put(b.id,row);
    return json({ok:true});
   }
   if(uid!==owner&&row.author!==uid)return json({},403);
   await tx.delete("pinned:"+b.id);
   const index="mine:"+row.author;
   await tx.put(index,(await tx.get(index)||[]).filter(key=>key!==b.id));
   await tx.delete(b.id);
   return json({ok:true});
  });
 }
 if(path==="/profile"||path==="/review"){
  let identity=await db.get("author:"+uid);
  if(!identity||path==="/profile"){
   try{
    const reply=await fetch("https://api.telegram.org/bot"+this.env.TOKEN+"/getChat",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({chat_id:uid}),signal:AbortSignal.timeout(3500)});
    const chat=(await reply.json()).result;
    if(chat?.first_name){
     identity={name:[chat.first_name,chat.last_name].filter(Boolean).join(" ").slice(0,80),username:chat.username||""};
     await db.put("author:"+uid,identity);
    }
   }catch{}
  }
  const {name,username}=identity||{name:"Участник",username:""};
  if(path==="/profile")return json({uid,name,username,hidden:(await db.get(privacy))!==false});
  const stars=b.stars,text=typeof b.text==="string"?b.text.trim():"";
  if(!Number.isInteger(stars)||stars<1||stars>5||!text||[...text].length>500)return json({},400);
  const id="review:"+Date.now()+":"+crypto.randomUUID();
  return db.transaction(async tx=>{
   const keys=await tx.get(mine)||[];
   if(keys.length>=2)return json({},409);
   const hidden=(await tx.get(privacy))!==false;
   await tx.put(id,{author:uid,stars,text,name,username,hidden});
   await tx.put(mine,[...keys,id]);
   return json({ok:true});
  });
 }
 if(uid!==owner)return json({},403);
 if(path==="/publish"&&await publish(Number(b.build),String(b.version||""),String(b.url||"")))return json({ok:true});
 return json({},400);
 }
 async alarm(){
  const db=this.ctx.storage;
  for(const prefix of ["otp:","session:"])for(const [k,v] of await db.list({prefix}))if(v.until<Date.now())await db.delete(k);
  await db.setAlarm(Date.now()+3600000);
 }
}
