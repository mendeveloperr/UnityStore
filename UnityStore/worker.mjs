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
 if(!["/latest","/login","/me","/profile","/publish","/telegram"].includes(path))return json({},404);
 if(path!=="/latest" && r.method!=="POST")return json({},405);
 if(Number(r.headers.get("content-length")||1)>32000)return json({},413);
 return e.DB.getByName("main").fetch(r);
}};
export class Store extends DurableObject{
 async fetch(r){
 const db=this.ctx.storage, path=new URL(r.url).pathname;
 const latest=async()=>await db.get("latest")||{version:"1.1.7",build:200,url:"https://github.com/mendeveloperr/UnityTok-Source/releases/download/v1.1.7/UnityTok-1.1.7-release.ipa",sha:"sha256:46093b356626c1b799af83bea0c6b94200654fda71c3c8fd0e4a54c8e0a85a37"};
 if(path==="/latest"){
  const manual=await latest();
  const cached=await db.get("cache");
  if(cached && cached.until>Date.now())return json(manual.build>=cached.item.build?manual:cached.item);
  try{
   const release=await (await fetch("https://api.github.com/repos/mendeveloperr/UnityTok-Source/releases/latest",{headers:{"User-Agent":"UnityStore"}})).json();
   const v=release.tag_name?.replace(/^v/,"");
   const asset=release.assets?.find(a=>a.name==="UnityTok-"+v+"-release.ipa");
   if(asset && !release.prerelease && /^\d+\.\d+\.\d+$/.test(v)){
    const parts=v.split(".").map(Number);
    const item={version:v,build:200+((parts[0]*100+parts[1]*10+parts[2])-117)*10,url:asset.browser_download_url,sha:asset.digest||""};
    await db.put("cache",{item,until:Date.now()+300000});
    if(item.build>manual.build)return json(item);
   }
  }catch{}
  return json(cached && cached.item.build>manual.build?cached.item:manual);
 }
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
  if(cmd==="/avatar"){
   if(id==="reset"){
    await db.delete("avatar:"+uid);
    return say("Снова используется фото профиля Telegram.");
   }
   const photo=m.photo?.find(x=>x.width>=160 && x.file_size<=1048576)||m.photo?.[0];
   if(!photo?.file_id)return say("Отправь фотографию с подписью /avatar. Для возврата к фото Telegram отправь /avatar reset.");
   await db.put("avatar:"+uid,photo.file_id);
   return say("В UnityStore нажми «Обновить профиль». Для отмены отправь /avatar reset.");
  }
  if(cmd==="/start" && !id){
   return say("<b>UnityStore</b>   ·   Вход через Telegram\n\nОткрой <b>Настройки → Аккаунт</b> в UnityStore. Запроси код и вставь его в поле входа.",[[{text:"Получить код",url:"https://t.me/unitytokbot?start=login"}]]);
  }
  if(cmd==="/start"||cmd==="/login"){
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
 if(path==="/profile"){
  const api=async(method,body)=>{
   const response=await fetch("https://api.telegram.org/bot"+this.env.TOKEN+"/"+method,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body),signal:AbortSignal.timeout(3500)});
   return (await response.json()).result;
  };
  const profile={uid};
  const [chat,photos]=await Promise.all([
   api("getChat",{chat_id:uid}).catch(()=>null),
   api("getUserProfilePhotos",{user_id:Number(uid),limit:1}).catch(()=>null)
  ]);
  profile.name=[chat?.first_name,chat?.last_name].filter(Boolean).join(" ");
  profile.username=chat?.username||"";
  const sizes=photos?.photos?.[0]||[];
  const ids=new Set([await db.get("avatar:"+uid),...sizes.map(p=>p.file_id),chat?.photo?.small_file_id,chat?.photo?.big_file_id]);
  for(const id of ids){
   if(!id)continue;
   try{
    const file=await api("getFile",{file_id:id});
    if(!file?.file_path || file.file_size>1048576)continue;
    const r=await fetch("https://api.telegram.org/file/bot"+this.env.TOKEN+"/"+file.file_path,{headers:{"Accept":"image/*","Accept-Encoding":"identity"},redirect:"error",signal:AbortSignal.timeout(3500)});
    if(!r.ok)continue;
    const bytes=new Uint8Array(await r.arrayBuffer());
    if(!bytes.length || bytes.length>1048576)continue;
    let binary="";
    for(let i=0;i<bytes.length;i+=4096)binary+=String.fromCharCode(...bytes.subarray(i,i+4096));
    if(bytes[0]===60)continue;
    profile.photo=btoa(binary);
    break;
   }catch{}
  }
  return json(profile);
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
