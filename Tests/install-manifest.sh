set -eu
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
{
 echo 'import Foundation'
 sed -n '/^let host=/p; /^struct StoreError:/,/^}/p' UnityStore/Store.swift
 sed -n '/^enum InstallManifest {/,/^}/p' UnityStore/Install.swift
 cat <<'SWIFT'
let key="3069af71-958d-4284-a231-369d89418d9c"
let bundle="com.zhiliaoapp.musically"
let version="482034"
func document(_ url:String,_ bid:String,_ ver:String)throws->Data{
 let item:[String:Any]=["assets":[["kind":"software-package","url":url]],"metadata":["kind":"software","bundle-identifier":bid,"bundle-version":ver]]
 return try PropertyListSerialization.data(fromPropertyList:["items":[item]],format:.xml,options:0)
}
let correct="http://127.0.0.1:12345/"+key+".ipa"
try InstallManifest.validate(document(correct,bundle,version),bundle:bundle,version:version,port:12345,key:key)
for invalid in [try document("https://example.com/evil.ipa",bundle,version),try document(correct,"com.example.wrong",version),try document(correct,bundle,"42"),Data("bad".utf8)]{
 do{try InstallManifest.validate(invalid,bundle:bundle,version:version,port:12345,key:key);fatalError("Accepted invalid manifest")}catch{}
}
print("Installation manifest verification OK")
SWIFT
} > "$dir/check.swift"
swift "$dir/check.swift"
