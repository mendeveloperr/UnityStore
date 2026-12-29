set -eu
zipfoundation=$(cd "$1" && pwd)
root=$(pwd)
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
mkdir -p "$dir/Sources/Check"
cat > "$dir/Package.swift" <<SWIFT
// swift-tools-version: 5.9
import PackageDescription
let package=Package(name:"MobileRoundTrip",platforms:[.macOS(.v13)],dependencies:[.package(path:"$zipfoundation")],targets:[.executableTarget(name:"Check",dependencies:[.product(name:"ZIPFoundation",package:"ZIPFoundation")])])
SWIFT
{
 sed -n '/^import Foundation$/,/^ @MainActor static func obtain(/{ /^ @MainActor static func obtain(/!p; }' "$root/UnityStore/MobileBuild.swift"
 echo '}'
 sed -n '/^struct StoreError:/,/^}/p' "$root/UnityStore/Store.swift"
 cat <<'SWIFT'
let fixture=URL(fileURLWithPath:CommandLine.arguments[1],isDirectory:true)
let base=fixture.appendingPathComponent("mobile-base.ipa")
let patch=fixture.appendingPathComponent("mobile-patch.zip")
let manifest=try JSONDecoder().decode(MobileBuildManifest.self,from:Data(contentsOf:fixture.appendingPathComponent("mobile-feed.json")))
let output=try MobileBuild.assemble(base:base,patch:patch,manifest:manifest){_,_ in}
try FileManager.default.moveItem(at:output,to:URL(fileURLWithPath:CommandLine.arguments[2]))
for invalid in ["Payload/TikTok.app/../evil","Payload/TikTok.app//evil","/Payload/TikTok.app/a"]{
 do{try MobileBuild.safePath(invalid);fatalError("Accepted unsafe path")}catch{}
}
let broken=FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
try Data([0,1,2]).write(to:broken)
defer{try? FileManager.default.removeItem(at:broken)}
do{_ = try MobileBuild.assemble(base:broken,patch:patch,manifest:manifest){_,_ in};fatalError("Accepted wrong base")}catch{}
print("Mobile assembly and invalid inputs OK")
SWIFT
} > "$dir/Sources/Check/main.swift"
swift run --package-path "$dir" Check "$root/Tests/fixtures" "$dir/out.ipa"
python3 - "$root/Tests/fixtures/mobile-target.ipa" "$dir/out.ipa" <<'PY'
import sys,zipfile,hashlib
with zipfile.ZipFile(sys.argv[1]) as expected, zipfile.ZipFile(sys.argv[2]) as output:
    def tree(z): return {f.filename:hashlib.sha256(z.read(f)).digest() for f in z.infolist() if not f.is_dir()}
    assert tree(expected)==tree(output),'Reconstructed IPA differs from fixture'
print('Reconstructed payload matches target byte-for-byte')
PY
