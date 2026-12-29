import assert from "node:assert/strict";
import {readFileSync as read} from "node:fs";
const js=read("UnityStore/worker.mjs","utf8").replace(/import .*?;/,"class DurableObject{}");
const {default: worker}=await import("data:text/javascript;base64,"+Buffer.from(js).toString("base64"));
const env={LIMIT:{limit:async()=>({success:true})},DB:{getByName:()=>({fetch:()=>new Response("unexpected")})}};
const query="https://example.org/install.plist?p=12345&k=3069af71-958d-4284-a231-369d89418d9c&b=com.example.app";
const unity=await worker.fetch(new Request(query.replace("com.example.app","com.zhiliaoapp.musically")+"&v=482034"),env);
const manifest=await unity.text();
assert.ok(manifest.includes("<key>bundle-identifier</key><string>com.zhiliaoapp.musically</string>"));
assert.ok(manifest.includes("<key>bundle-version</key><string>482034</string>"));
for(const version of ["482034","1.2.3","1"]){
 const r=await worker.fetch(new Request(query+"&v="+version),env);
 assert.equal(r.status,200);
 assert.ok((await r.text()).includes("<key>bundle-version</key><string>"+version+"</string>"));
}
for(const v of ["<","1.2.3.4","../1","1a"]){
 assert.equal((await worker.fetch(new Request(query+"&v="+encodeURIComponent(v)),env)).status,400);
}
assert.equal((await worker.fetch(new Request(query),env)).status,200);
for(const p of ["reviews","review","vote","deleteReview","pin","privacy"]){
 assert.equal((await worker.fetch(new Request("https://example.org/"+p,{method:"POST"}),env)).status,404);
}
const app=["Store","Install"].map(n=>read("UnityStore/"+n+".swift","utf8")).join("\n");
assert.doesNotMatch(app,/customVersion:/);
assert.ok(app.includes("checkIdentity(against:original,target:credentials.bundle)"));
assert.ok(app.includes("customIdentifier:original.bundle==credentials.bundle"));
const previous=await worker.fetch(new Request(query.replace("com.example.app","com.example.lcsign")+"&v=482034"),env);
assert.ok((await previous.text()).includes("<key>bundle-identifier</key><string>com.example.lcsign</string>"));
assert.ok(app.includes("package.start(bundle:info.bundle,version:info.version)"));
assert.doesNotMatch(app,/ReviewPanel|loadReviews|HistoricalInstall|\.product\b|отзыв/i);
for(const key of ["sidestore","altstore-classic","mobileprovision","pfx","USPrepare","CFBundleVersion","StoreWave","start=login","start=ipa"]) assert.ok(app.includes(key),key);
console.log("Manifest, backwards compatibility, removed endpoints & client checks OK");

assert.doesNotMatch(app,/AccountSheet|\.sheet\(isPresented:\$settings|\.onDisappear\{m.code=/);
for(const expected of ["StoreTabBar","AccountPage","safeAreaInset(edge:.bottom","allowsHitTesting","accessibilityHidden","accountError","accountGeneration","OneTimeCode.parse","store.accent","StoreMethod"])assert.ok(app.includes(expected),expected);
assert.equal((app.match(/InstallView\(model:m\)/g)||[]).length,1);
console.log("Persistent navigation, account state and install methods OK");
