set -eu
dir=$(mktemp -d)
cat > "$dir/server.py" <<'PY'
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import re, time, sys
from pathlib import Path

data = bytes(range(251))*113
class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass
    def do_GET(self):
        r = self.headers.get("Range")
        if self.path == "/full" or not r:
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        start, stop = map(int, re.fullmatch(r"bytes=(\d+)-(\d+)", r).groups())
        stop = min(stop+1, len(data))
        if start > 0 and self.headers.get("If-Range") != '"stable"':
            self.send_error(412)
            return
        self.send_response(206)
        first = start + (self.path == "/offset")
        self.send_header("Content-Range", f"bytes {first}-{stop-1}/{len(data)}")
        self.send_header("ETag", '"changed"' if start and self.path == "/change" else '"stable"')
        self.send_header("Content-Length", str(stop-start))
        self.end_headers()
        if start == 4096:
            time.sleep(.05)
            if self.path == "/retry":
                stop = start + 2048
        self.wfile.write(data[start:stop])
server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
Path(sys.argv[1]).write_text(str(server.server_port))
server.serve_forever()
PY
python3 "$dir/server.py" "$dir/port" &
pid=$!
trap 'kill "$pid" 2>/dev/null || true' EXIT
for attempt in {1..100}; do
 [ -s "$dir/port" ] && break
 kill -0 "$pid"
 sleep 0.1
done
test -s "$dir/port"
{
 echo 'import Foundation'
 sed -n '/^typealias DataMap/,/^@MainActor enum Session/{ /^@MainActor enum Session/!p; }' UnityStore/Store.swift
 sed -n '/^final class DownloadGauge/,/^}/p; /^enum StoreUpdate /,/^}/p; /^struct StableIPA:/,/^}/p' UnityStore/Store.swift
 cat <<'SWIFT'
@main struct Tests{
 static func main()async throws{
  let file="UnityStore-1.1.10-release.ipa"
  let link="https://github.com/mendeveloperr/UnityStore/releases/download/v1.1.10/"+file
  let release:DataMap=["draft":false,"prerelease":false,"tag_name":"v1.1.10","assets":[["name":file,"browser_download_url":link]]]
  precondition(StoreUpdate.newer(release,than:"1.1.3")?.url==link)
  precondition(StoreUpdate.newer(release,than:"1.1.10")==nil)
  precondition(StoreUpdate.newer(release,than:"1.2.0")==nil)
  precondition(StableIPA.published(release)==nil)
  for key in ["draft","prerelease","assets","tag_name"]{
   var wrong=release
   wrong[key]=true
   precondition(StoreUpdate.newer(wrong,than:"1.1.3")==nil)
  }
  print("Stable update filtering OK")
  let expected=Data((0..<(251*113)).map{UInt8($0%251)})
  for route in ["parts","retry","full","single","offset","change"]{
   let url=URL(string:"http://127.0.0.1:"+CommandLine.arguments[1]+"/"+route)!
   let invalid=route=="offset" || route=="change"
   do{
    let gauge=DownloadGauge(block:4096){_,_ in}
    let path=try await gauge.fetch(url,parallel:route != "single")
    defer{try? FileManager.default.removeItem(at:path)}
    let content=try Data(contentsOf:path)
    precondition(!invalid && content==expected,route)
   }catch{if !invalid{throw error}}
   print("Download check OK",route)
  }
 }
}
SWIFT
} > "$dir/check.swift"
MACOSX_DEPLOYMENT_TARGET=13.0 swiftc -parse-as-library "$dir/check.swift" -o "$dir/check"
"$dir/check" "$(cat "$dir/port")"
