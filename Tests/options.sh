set -eu
{
 echo 'import Foundation'
 sed -n '/^typealias DataMap/,/^@MainActor enum Session/{ /^@MainActor enum Session/!p; }' UnityStore/Store.swift
 sed -n '/^enum StoreUpdate /,/^}/p; /^struct StableIPA:/,/^}/p; /^struct ArchivedVersion:/,/^}/p' UnityStore/Store.swift
 sed -n '/^struct PaletteValue /,/^}/p' UnityStore/StoreOptions.swift
 sed -n '/^ struct Estimate{/,/^ }$/p' UnityStore/MobileBuild.swift
 cat <<'SWIFT'
func release(_ v:String,_ preview:Bool=false)->DataMap{
 let file="UnityTok-"+v+"-release.ipa"
 let asset:DataMap=["name":file,"size":NSNumber(value:500000000),"digest":"sha256:"+String(repeating:"a",count:64),"browser_download_url":repo+"/releases/download/v"+v+"/"+file]
 return ["tag_name":"v"+v,"assets":[asset],"draft":false,"prerelease":preview]
}
var broken=release("1.1.8")
var asset=(broken["assets"] as! [DataMap])[0]
asset["digest"]="invalid"
broken["assets"]=[asset]
let old=ArchivedVersion.releases([release("1.1.9"),release("1.1.10"),release("1.2.0"),release("1.3.0"),release("1.1.9"),release("1.1.7",true),broken],before:"1.2.0")
precondition(old.map{$0.id}==["1.1.10","1.1.9"])
precondition(old[0].sha256.count==64 && old[0].size==500000000)
let cached=Estimate(download:10,cached:true,compressed:100,free:200000610)
let cold=Estimate(download:100,cached:false,compressed:100,free:200000610)
precondition(cached.enough==true && cold.enough==false)
precondition(PaletteValue(0,0,100).hex=="#FFFFFF")
precondition(PaletteValue(120,100,100).hex=="#00FF00")
precondition(PaletteValue(0,100,100).hex==PaletteValue(360,100,100).hex)
precondition(PaletteValue(0,0,0).lifted)
for h in 0...360{
 let c=PaletteValue(Double(h),100,100)
 precondition(c.hex.count==7)
}
print("Palette, IPA history filters and storage estimates OK")
SWIFT
} | swift -
