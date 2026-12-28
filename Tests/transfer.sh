set -eu
dir=$(mktemp -d)
cat > "$dir/server.py" <<'PY'
from http.server import BaseHTTPRequestHandler
from socketserver import ThreadingTCPServer
import re, time, sys, subprocess, threading

data = bytes(range(251))*7501
block = 262144
disconnected = False
resumed = False
class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass
    def do_GET(self):
        global disconnected, resumed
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
        if self.path == "/retry" and block <= start < 2*block:
            if not disconnected:
                # Drop the connection once. URLSession can buffer some or all of a short response.
                disconnected = True
                self.wfile.write(data[start:start+block//2])
                self.wfile.flush()
                time.sleep(.15)
                return
            resumed = True
            print("Retry offset", start, flush=True)
        if start == block:
            time.sleep(.05)
        self.wfile.write(data[start:stop])
with ThreadingTCPServer(("127.0.0.1", 0), Handler) as server:
    threading.Thread(target=server.serve_forever, daemon=True).start()
    print("Serving local transfer fixtures", flush=True)
    subprocess.run([sys.argv[1], str(server.server_address[1])], check=True, timeout=90)
    assert disconnected and resumed
    server.shutdown()
PY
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
  let expected=Data((0..<(251*7501)).map{UInt8($0%251)})
  for route in ["parts","retry","full","single","offset","change"]{
   let url=URL(string:"http://127.0.0.1:"+CommandLine.arguments[1]+"/"+route)!
   let invalid=route=="offset" || route=="change"
   do{
    let gauge=DownloadGauge(block:262144){_,_ in}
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
python3 "$dir/server.py" "$dir/check"
