set -eu
dir=$(mktemp -d)
# Compile the same Foundation and C code used in the app, without UIKit.
{
 echo 'import Foundation'
 sed -n '/^typealias DataMap/,/^@MainActor enum Session/{ /^@MainActor enum Session/!p; }' UnityStore/Store.swift
 sed -n '/^struct Credentials {/,/^ static func inspect(/{ /^ static func inspect(/!p; }' UnityStore/Install.swift
 echo '}'
 cat <<'SWIFT'
func read(_ path:String)throws->Data{try Data(contentsOf:URL(fileURLWithPath:path))}
let p12=try read("test.p12")
let profile=try read("profile.cms")
let pair=try Credentials.prepare(p12,profile,"test")
precondition(pair.bundle=="com.zhiliaoapp.musically")
let xml=try PropertyListSerialization.propertyList(from:pair.entitlements,format:nil) as! DataMap
precondition(xml["application-identifier"] as? String=="TEAM.com.zhiliaoapp.musically")
precondition(xml["keychain-access-groups"] as? [String]==["TEAM.com.zhiliaoapp.musically"])
for file in ["exact.cms","prefix.cms"] {
 let compatible=try Credentials.prepare(p12,read(file),"test")
 precondition(compatible.bundle==pair.bundle)
 let rights=try PropertyListSerialization.propertyList(from:compatible.entitlements,format:nil) as! DataMap
 precondition(rights["application-identifier"] as? String=="TEAM.com.zhiliaoapp.musically")
}
precondition(PackageInfo.root+PackageInfo.executable=="Payload/TikTok.app/TikTok")
func fixture(_ id:String,_ build:String,_ version:String)->PackageInfo{
 PackageInfo(file:URL(fileURLWithPath:"fixture.ipa"),bundle:id,version:build,signed:true,shortVersion:version)
}
let original=fixture(pair.bundle,"482034","48.2.0")
try original.checkIdentity(against:original)
for changed in [fixture("other.app","482034","48.2.0"),fixture(pair.bundle,"1","48.2.0"),fixture(pair.bundle,"482034","1.0")]{
 do{try changed.checkIdentity(against:original);fatalError("Accepted modified identity")}catch is StoreError{}
}
let fixed=try Credentials.prepare(p12,read("foreign.cms"),"test")
precondition(fixed.bundle=="com.example.other")
let fixedXML=try PropertyListSerialization.propertyList(from:fixed.entitlements,format:nil) as! DataMap
precondition(fixedXML["application-identifier"] as? String=="TEAM.com.example.other")
precondition(fixedXML["keychain-access-groups"] as? [String]==["TEAM.com.example.other"])
let old="com.example.lcsign"
let scoped=try Credentials.prepare(p12,read("foreignPrefix.cms"),"test",previous:old,previousPrefix:"TEAM")
precondition(scoped.bundle==old)
let wide=try Credentials.prepare(p12,profile,"test",previous:old)
precondition(wide.bundle==old)
try fixture(old,"482034","48.2.0").checkIdentity(against:original,target:scoped.bundle)
for (file,bid,team) in [("foreign.cms",old,"TEAM"),("profile.cms",old,"OTHER"),("profile.cms","a/b","TEAM"),("foreignPrefix.cms","com.examples.id","TEAM")]{
 do{_ = try Credentials.prepare(p12,read(file),"test",previous:bid,previousPrefix:team);fatalError("Accepted conflicting upgrade")}catch is StoreError{}
}
print("LCSign upgrade, explicit and wildcard IDs, prefix, build and path checks passed")
for file in ["expired.cms","store.cms","other.cms","foreignPrefix.cms"] {
 do{_ = try Credentials.prepare(p12,read(file),"test");fatalError("Accepted invalid pair")}
 catch let e as StoreError{print(e.reason)}
}
print("Profile selection, dates, distribution and wildcard tests passed")
SWIFT
} > "$dir/main.swift"
cc -c UnityStore/UnitySigner.c -o "$dir/us.o"
swiftc -import-objc-header UnityStore/UnitySigner.h "$dir/main.swift" "$dir/us.o" -lcrypto -o "$dir/check"
cd "$dir"
for id in a b; do
 openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=test$id" -keyout "$id.key" -out "$id.pem" 2>/dev/null
 openssl x509 -in "$id.pem" -outform DER -out "$id.der"
done
openssl pkcs12 -export -in a.pem -inkey a.key -out test.p12 -passout pass:test
python3 - <<'PY'
import plistlib,datetime
from pathlib import Path
patterns={"exact":"com.zhiliaoapp.musically","prefix":"com.zhiliaoapp.*","foreign":"com.example.other","foreignPrefix":"com.example.*"}
for name in ["profile","expired","store","other",*patterns]:
 certs=[Path("b.der").read_bytes()]
 if name!="other":certs.append(Path("a.der").read_bytes())
 p=dict(Entitlements={"application-identifier":"TEAM.*","keychain-access-groups":["TEAM.*"]},DeveloperCertificates=certs,ExpirationDate=datetime.datetime(2001 if name=="expired" else 2099,1,1))
 p["Entitlements"]["application-identifier"]="TEAM."+patterns.get(name,"*")
 if name!="store":p["ProvisionedDevices"]=["test"]
 Path(name+".plist").write_bytes(plistlib.dumps(p))
PY
for entry in profile expired store other exact prefix foreign foreignPrefix; do
 openssl cms -sign -nodetach -binary -in "$entry.plist" -signer a.pem -inkey a.key -outform DER -out "$entry.cms"
done
./check
