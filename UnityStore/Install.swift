import SwiftUI
import UniformTypeIdentifiers
import ZIPFoundation
import Zsign
import Network
import Security

// Serve the signed archive only on this device. The manifest contains no signing material.
enum InstallManifest {
 static func validate(_ data:Data,bundle:String,version:String,port:UInt16,key:String)throws {
  guard data.count <= 65536,
        let plist=try PropertyListSerialization.propertyList(from:data,format:nil) as? [String:Any],
        let items=plist["items"] as? [[String:Any]],items.count==1,
        let metadata=items[0]["metadata"] as? [String:Any],
        metadata["bundle-identifier"] as? String==bundle,
        metadata["bundle-version"] as? String==version,metadata["kind"] as? String=="software",
        let assets=items[0]["assets"] as? [[String:Any]],assets.count==1,
        assets[0]["kind"] as? String=="software-package",
        assets[0]["url"] as? String=="http://127.0.0.1:\(port)/\(key).ipa" else{
   throw StoreError("Манифест установки не соответствует подписанному UnityTok.")
  }
 }
 static func preflight(_ url:URL,bundle:String,version:String,port:UInt16,key:String)async throws{
  let expected=host+"/install.plist?p=\(port)&k=\(key)&b=\(bundle)&v=\(version)"
  guard let parts=URLComponents(url:url,resolvingAgainstBaseURL:false),parts.scheme=="itms-services",
        parts.queryItems?.first(where:{$0.name=="action"})?.value=="download-manifest",
        parts.queryItems?.first(where:{$0.name=="url"})?.value==expected,
        let manifest=URL(string:expected),manifest.scheme=="https" else{throw StoreError("Некорректная ссылка установки.")}
  var request=URLRequest(url:manifest);request.timeoutInterval=15;request.cachePolicy = .reloadIgnoringLocalCacheData
  let (data,response)=try await URLSession.shared.data(for:request)
  guard (response as? HTTPURLResponse)?.statusCode==200,response.url==manifest else{throw StoreError("Сервер не вернул манифест.")}
  try validate(data,bundle:bundle,version:version,port:port,key:key)
 }
}
final class LocalPackage {
 var onTransfer:((UInt64,UInt64)->Void)?
 private var delivered=IndexSet()
 let file:URL
 let key=UUID().uuidString.lowercased()
 let listener:NWListener
 let queue=DispatchQueue(label:"store.package")
 private final class HeaderDeadline {var finished=false}
 init(_ file:URL)throws{
  self.file=file
  let config=NWParameters.tcp
  config.requiredLocalEndpoint = .hostPort(host:"127.0.0.1",port:.any)
  listener=try NWListener(using:config)
 }
 deinit{listener.cancel()}
 func start(bundle:String,version:String,result:@escaping (URL?)->Void){
  listener.stateUpdateHandler={ [weak self] state in
   guard let self else{return}
   if case .failed = state{result(nil);return}
   guard case .ready=state,let port=self.listener.port else{return}
   let address=host+"/install.plist?p=\(port.rawValue)&k=\(self.key)&b=\(bundle)&v=\(version)"
   let escaped=address.addingPercentEncoding(withAllowedCharacters:.alphanumerics) ?? ""
   result(URL(string:"itms-services://?action=download-manifest&url="+escaped))
  }
  listener.newConnectionHandler={ [weak self] c in
   guard let self else{c.cancel();return}
   let deadline=HeaderDeadline()
   c.start(queue:self.queue)
   self.queue.asyncAfter(deadline:.now()+10){if !deadline.finished{c.cancel()}}
   self.receive(c,Data(),deadline)
  }
  listener.start(queue:queue)
 }
 private func reject(_ c:NWConnection,_ status:String,extra:String=""){
  let response="HTTP/1.1 "+status+"\r\n"+extra+"Content-Length: 0\r\nConnection: close\r\n\r\n"
  c.send(content:Data(response.utf8),completion:.contentProcessed{_ in c.cancel()})
 }
 private func receive(_ c:NWConnection,_ bytes:Data,_ deadline:HeaderDeadline){
  c.receive(minimumIncompleteLength:1,maximumLength:8192){[weak self] chunk,_,end,err in
   guard let self,let chunk,err==nil,bytes.count+chunk.count<=16384 else{deadline.finished=true;c.cancel();return}
   let all=bytes+chunk
   let request=String(decoding:all,as:UTF8.self)
   guard request.contains("\r\n\r\n") else{if end{deadline.finished=true;c.cancel()}else{self.receive(c,all,deadline)};return}
   deadline.finished=true
   let lines=request.components(separatedBy:"\r\n")
   let head=request.hasPrefix("HEAD ")
   guard request.hasPrefix((head ? "HEAD ":"GET ")+"/"+self.key+".ipa HTTP/"),let handle=try? FileHandle(forReadingFrom:self.file) else{self.reject(c,"404 Not Found");return}
   guard let length=try? handle.seekToEnd(),length>0,length<=UInt64(Int.max) else{try? handle.close();self.reject(c,"500 Internal Server Error");return}
   var start:UInt64=0,stop=length-1,range=""
   if let header=lines.first(where:{$0.lowercased().hasPrefix("range:")}){
    let value=header.dropFirst(6).trimmingCharacters(in:.whitespaces)
    let parts=value.lowercased().hasPrefix("bytes=") ? value.dropFirst(6).split(separator:"-",omittingEmptySubsequences:false):[]
    var valid=false
    if parts.count==2{
     if parts[0].isEmpty,let suffix=UInt64(parts[1]),suffix>0{
      start=length-min(length,suffix);valid=true
     }else if let first=UInt64(parts[0]),first<length{
      start=first
      if parts[1].isEmpty{valid=true}
      else if let last=UInt64(parts[1]),last>=start{stop=min(last,length-1);valid=true}
     }
    }
    guard valid else{try? handle.close();self.reject(c,"416 Range Not Satisfiable",extra:"Content-Range: bytes */\(length)\r\n");return}
    range="Content-Range: bytes \(start)-\(stop)/\(length)\r\n"
   }
   do{try handle.seek(toOffset:start)}catch{try? handle.close();c.cancel();return}
   let count=stop-start+1
   let response="HTTP/1.1 "+(range.isEmpty ? "200 OK":"206 Partial Content")+"\r\nContent-Type: application/octet-stream\r\nAccept-Ranges: bytes\r\n"+range+"Content-Length: \(count)\r\nConnection: close\r\n\r\n"
   c.send(content:Data(response.utf8),completion:.contentProcessed{err in
    if head || err != nil{try? handle.close();c.cancel();return}
    self.stream(c,handle,count,length,start)
   })
  }
 }
 func stream(_ c:NWConnection,_ f:FileHandle,_ left:UInt64,_ total:UInt64,_ offset:UInt64){
  guard left>0,let data=try? f.read(upToCount:Int(min(left,262144))),!data.isEmpty else{try? f.close();c.cancel();return}
  c.send(content:data,completion:.contentProcessed{err in
   if err != nil{try? f.close();c.cancel();return}
   let remaining=left-UInt64(data.count)
   let next=offset+UInt64(data.count)
   self.delivered.insert(integersIn:Int(offset)..<Int(next))
   self.onTransfer?(UInt64(self.delivered.count),total)
   if remaining==0{try? f.close();c.send(content:nil,contentContext:.finalMessage,isComplete:true,completion:.contentProcessed{_ in c.cancel()})}
   else{self.stream(c,f,remaining,total,next)}
  })
 }
}

struct Credentials {
 let container:Data
 let temporary:String
 let profile:Data
 let bundle:String
 let entitlements:Data
 let expiry:Date

 static func decodeProfile(_ profile:Data)throws->DataMap {
  guard (1...5000000).contains(profile.count) else{throw StoreError("Проверь размер профиля.")}
  var bytes=[UInt8](repeating:0,count:profile.count)
  let n=profile.withUnsafeBytes{ (p:UnsafeRawBufferPointer) in
   USContent(p.bindMemory(to:UInt8.self).baseAddress,Int32(profile.count),&bytes,Int32(profile.count))
  }
  guard n>0,let plist=try? PropertyListSerialization.propertyList(from:Data(bytes.prefix(Int(n))),format:nil) as? DataMap,
        let expiry=plist["ExpirationDate"] as? Date else{throw StoreError("Не удалось прочитать .mobileprovision. Выбери профиль Apple для iOS.")}
  guard expiry>Date() else{throw StoreError("Профиль истёк "+expiry.formatted(date:.numeric,time:.omitted)+". Выбери новый профиль.")}
  guard plist["ProvisionsAllDevices"] as? Bool == true || (plist["ProvisionedDevices"] as? [String])?.isEmpty == false else{
   throw StoreError("Профиль не разрешает прямую установку. Для личного iPhone нужен профиль разработки или Ad Hoc с этим устройством.")
  }
  return plist
 }

 static func prepare(_ file:Data,_ profile:Data,_ password:String)throws->Credentials {
  let plist=try decodeProfile(profile)
  guard !password.utf8.contains(0),file.count<=5000000,!file.isEmpty else{throw StoreError("Проверь файл и символы в пароле.")}
  guard let certs=plist["DeveloperCertificates"] as? [Data],!certs.isEmpty,
        let expiry=plist["ExpirationDate"] as? Date,
        var ent=plist["Entitlements"] as? DataMap,let app=ent["application-identifier"] as? String,
        let dot=app.firstIndex(of:".") else{throw StoreError("В профиле нет сертификатов или App ID.")}
  let prefix=String(app[...dot]),match=String(app[app.index(after:dot)...])
  let bid=PackageInfo.unityTokID
  // An explicit App ID belongs to the signature. Never rename the IPA to match it.
  guard prefix.count>1,PackageInfo.validBundle(match) || PackageInfo.permits(match,bundle:bid) else{throw StoreError("Некорректный App ID или несовместимый шаблон профиля.")}
  let signingID=PackageInfo.validBundle(match) ? app : prefix+bid
  guard bid != Bundle.main.bundleIdentifier else{
   throw StoreError("Это Bundle ID самого UnityStore. Выбери профиль UnityTok.")
  }
  ent["application-identifier"]=signingID
  if let groups=ent["keychain-access-groups"] as? [String],groups.contains(prefix+"*"){
   ent["keychain-access-groups"]=groups.map{$0==prefix+"*" ? signingID : $0}
  }
  let xml=try PropertyListSerialization.data(fromPropertyList:ent,format:.xml,options:0)
  let secret=UUID().uuidString
  var expired=false
  for cert in certs where !cert.isEmpty {
   var buffer=[UInt8](repeating:0,count:65536)
   let n=file.withUnsafeBytes{ (p:UnsafeRawBufferPointer) in
    cert.withUnsafeBytes{ (q:UnsafeRawBufferPointer) in
     USPrepare(p.bindMemory(to:UInt8.self).baseAddress,Int32(file.count),password,
               q.bindMemory(to:UInt8.self).baseAddress,Int32(cert.count),secret,&buffer,65536)
    }
   }
   switch n {
   case -1:throw StoreError("Формат файла не распознан. Выбери контейнер .p12 или .pfx.")
   case -2:throw StoreError("Не удалось проверить целостность .p12. Проверь пароль, включая пробелы, или заново экспортируй файл.")
   case -3:throw StoreError("В контейнере нет закрытого ключа. Экспортируй сертификат вместе с ключом.")
   case -4:continue
   case -5:expired=true;continue
   case 1...:return Credentials(container:Data(buffer.prefix(Int(n))),temporary:secret,profile:profile,bundle:bid,entitlements:xml,expiry:expiry)
   default:throw StoreError("Не удалось прочитать ключ. Попробуй заново экспортировать .p12 в формате AES-256.")
   }
  }
  throw StoreError(expired ? "Срок действия сертификата ещё не начался или уже истёк. Проверь дату на iPhone." : "Ключ не соответствует сертификатам профиля. Выбери .mobileprovision для этого ключа.")
 }
}

struct PackageInfo {
 static let unityTokID="com.zhiliaoapp.musically"
 static let root="Payload/TikTok.app/"
 static let executable="TikTok"
 let file:URL
 let bundle:String
 let version:String
 let signed:Bool
 let shortVersion:String
 var signingPrefix:String=""
 static func permits(_ pattern:String,bundle:String)->Bool{
  pattern==bundle || pattern=="*" || (pattern.hasSuffix(".*") && bundle.hasPrefix(String(pattern.dropLast())))
 }
 func checkIdentity(against original:PackageInfo)throws{
  guard bundle==Self.unityTokID,bundle==original.bundle,version==original.version,shortVersion==original.shortVersion else{
   throw StoreError("После подписи изменился Bundle ID или версия UnityTok. Установка остановлена.")
  }
 }
 static func validBundle(_ value:String)->Bool {
  (3...160).contains(value.count) && value.range(of:"^[A-Za-z0-9-]+(\\.[A-Za-z0-9-]+)*$",options:.regularExpression) != nil
 }
 static func inspect(_ url:URL,requireSigned:Bool=false,expectedProfile:Data?=nil)throws->PackageInfo {
  let archive=try Archive(url:url,accessMode:.read)
  var total:UInt64=0
  var paths=Set<String>()
  for entry in archive{
   guard entry.type != .symlink,!entry.path.hasPrefix("/"),!entry.path.contains("\\"),
         !entry.path.split(separator:"/").contains(".."),entry.uncompressedSize<3000000000-total,
         paths.insert(entry.path.lowercased()).inserted else{throw StoreError("Неподдерживаемая структура IPA.")}
   total+=entry.uncompressedSize
  }
  func read(_ name:String)throws->Data {
   guard let entry=archive[root+name],entry.uncompressedSize<=5000000 else{throw StoreError("В IPA нет "+name)}
   var data=Data()
   let crc=try archive.extract(entry){data.append($0)}
   guard crc==entry.checksum else{throw StoreError("Файл IPA повреждён.")}
   return data
  }
  guard archive[root+"Frameworks/UnityTok.dylib"] != nil,
        let info=try PropertyListSerialization.propertyList(from:read("Info.plist"),format:nil) as? DataMap,
        let bid=info["CFBundleIdentifier"] as? String,validBundle(bid),
        let version=info["CFBundleVersion"] as? String,
        version.range(of:"^[0-9]{1,12}(\\.[0-9]{1,12}){0,2}$",options:.regularExpression) != nil,
        let short=info["CFBundleShortVersionString"] as? String,!short.isEmpty,
        info["CFBundleExecutable"] as? String == executable,
        archive[root+executable]?.type == .file else{throw StoreError("Выбери исходный IPA UnityTok с модулем и путём "+root+executable+".")}
  guard bid==unityTokID else{throw StoreError("Загруженный IPA содержит другой Bundle ID. Установка остановлена.")}
  var signingPrefix=""
  let embedded=(archive[root+"embedded.mobileprovision"]?.uncompressedSize ?? 0)>0 && (archive[root+"_CodeSignature/CodeResources"]?.uncompressedSize ?? 0)>0
  if requireSigned || expectedProfile != nil {
   guard embedded else{throw StoreError("В файле нет профиля или подписи. Выбери «Подписать» и добавь свой сертификат.")}
   let bytes=try read("embedded.mobileprovision")
   if let expectedProfile,bytes != expectedProfile{throw StoreError("Профиль в готовом IPA отличается от выбранного. Повтори подпись.")}
   let profile=try Credentials.decodeProfile(bytes)
   guard let ent=profile["Entitlements"] as? DataMap,let app=ent["application-identifier"] as? String,let dot=app.firstIndex(of:".") else{throw StoreError("В профиле не найден App ID.")}
   let allowed=String(app[app.index(after:dot)...])
   signingPrefix=String(app[..<dot])
   guard !signingPrefix.isEmpty,validBundle(allowed) || permits(allowed,bundle:bid) else{throw StoreError("App ID в профиле не подходит для этого IPA.")}
  }
  return PackageInfo(file:url,bundle:bid,version:version,signed:embedded,shortVersion:short,signingPrefix:signingPrefix)
 }
}

enum LocalSigner{
 static func sign(_ ipa:URL,_ credentials:Credentials,_ stage:@escaping (String)->Void)throws->PackageInfo{
  let fm=FileManager.default
  let original=try PackageInfo.inspect(ipa)
  if let free=MobileBuild.capacity(){
   let archive=try Archive(url:ipa,accessMode:.read)
   let expanded=archive.reduce(Int64(0)){$0+Int64($1.uncompressedSize)}
   guard free>=2*expanded+100_000_000 else{throw StoreError("Недостаточно места для распаковки и подписи IPA.")}
  }
  guard original.bundle==credentials.bundle else{throw StoreError("Профиль не соответствует исходному IPA.")}
  let dir=fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
  try fm.createDirectory(at:dir,withIntermediateDirectories:true)
  defer{try? fm.removeItem(at:dir)}
  let key=dir.appendingPathComponent("key.p12"), prov=dir.appendingPathComponent("profile.mobileprovision")
  let ent=dir.appendingPathComponent("entitlements.plist")
  try credentials.container.write(to:key,options:.completeFileProtection)
  try credentials.profile.write(to:prov,options:.completeFileProtection)
  try credentials.entitlements.write(to:ent,options:.completeFileProtection)
  let extracted=dir.appendingPathComponent("unpacked")
  stage("Распаковка IPA")
  try fm.unzipItem(at:ipa,to:extracted)
  let payload=extracted.appendingPathComponent("Payload")
  let app=extracted.appendingPathComponent(PackageInfo.root,isDirectory:true)
  stage("Подпись на iPhone")
  guard Zsign.sign(appPath:app.path,provisionPath:prov.path,p12Path:key.path,p12Password:credentials.temporary,
                   entitlementsPath:ent.path,removeProvision:false,completion:{_ in}) else{
   throw StoreError("Ключ и профиль подходят. Не удалось подписать содержимое IPA. Проверь свободное место и исходный файл.")
  }
  guard (try? Data(contentsOf:app.appendingPathComponent("embedded.mobileprovision")))==credentials.profile,
        fm.fileExists(atPath:app.appendingPathComponent("_CodeSignature/CodeResources").path) else{
   throw StoreError("Не удалось встроить выбранный профиль при подписи. Готовый IPA не создан.")
  }
  let signed=dir.appendingPathComponent("signed.ipa")
  stage("Упаковка IPA")
  try fm.zipItem(at:payload,to:signed,shouldKeepParent:true,compressionMethod:.none)
  let info=try PackageInfo.inspect(signed,requireSigned:true,expectedProfile:credentials.profile)
  try info.checkIdentity(against:original)
  let path=fm.temporaryDirectory.appendingPathComponent("UnityTok-signed.ipa")
  if fm.fileExists(atPath:path.path){_ = try fm.replaceItemAt(path,withItemAt:signed)}
  else{try fm.moveItem(at:signed,to:path)}
  return PackageInfo(file:path,bundle:info.bundle,version:info.version,signed:true,shortVersion:info.shortVersion,signingPrefix:info.signingPrefix)
 }
}

private enum Pick:Int,Identifiable {
 case key,profile
 var id:Int{rawValue}
}
struct InstallView:View {
 @ObservedObject var model:Model
 @Environment(\.storeAccent) private var graphite
 @State private var pick:Pick?
 @State private var key:Data?
 @State private var profile:Data?
 @State private var password=""
 @State private var configured=false
 @State private var restored=false
 @State private var status=""
 @State private var error=false
 @State private var server:LocalPackage?
 @State private var transfer:UUID?
 @State private var operation:UUID?
 @State private var lastPacket=Date.distantPast
 @State private var sent:Double?
 @State private var versions:[ArchivedVersion]=[]
 @State private var archive:ArchivedVersion?
 @State private var beta:BetaBuild?
 @State private var betaOwner=""
 @State private var betaItems:[BetaBuild]=[]
 @State private var betaProblem=""
 @State private var loadingBeta=false
 @State private var catalogRetry=0
 @State private var archiveError=false
 @State private var loadingVersions=false
 @State private var estimate:MobileBuild.Estimate?
 @State private var estimateError=""
 @State private var retry=0
 @State private var expiry:Date?
 @State private var profileIssue=""
 @State private var confirmRollback=false
 @Environment(\.scenePhase) private var phase
 private var target:String{beta?.version ?? archive?.id ?? model.version}
 private func bytes(_ value:Int64)->String{ByteCountFormatter.string(fromByteCount:value,countStyle:.file)}
 private var versionMenu:some View{
  VStack(alignment:.leading,spacing:9){
   Menu{
    Button{select(nil)}label:{Label(model.version+" · Последняя",systemImage:archive==nil && beta==nil ? "checkmark":"sparkles")}
    if !versions.isEmpty{
     Section("Предыдущие версии"){
      ForEach(versions){item in
       Button{select(item)}label:{Label(item.id,systemImage:archive?.id==item.id ? "checkmark":"clock.arrow.circlepath")}
      }
     }
    }
   }label:{
    HStack(spacing:10){
     Image(systemName:"clock.arrow.circlepath").foregroundColor(graphite)
     Text("Версия").roundType(15)
     Spacer()
     Text(target.isEmpty ? "…":target).monospacedDigit().foregroundColor(graphite)
     Image(systemName:"chevron.up.chevron.down").roundType(12)
    }.padding(.horizontal,15).frame(minHeight:50).background(surface,in:Capsule())
   }.disabled(model.version.isEmpty)
   if beta != nil{
    Text("Выбрана бета. Сохрани копию настроек перед установкой.").foregroundColor(graphite)
   }else if archiveError{
    Button("Повторить загрузку списка версий"){retry+=1}.foregroundColor(graphite)
   }else if loadingVersions{
    Text("Ищу предыдущие версии…").foregroundColor(muted)
   }else if archive != nil{
    Text("Для отката скачается полный IPA. Сохрани копию настроек UnityTok перед установкой.").foregroundColor(muted)
   }
  }.roundType(13,.medium)
 }
 private func select(_ item:ArchivedVersion?){
  beta=nil;betaOwner="";archive=item;estimate=nil;estimateError="";status="";error=false
 }
 private func detail(_ symbol:String,_ title:String,_ value:String,_ warning:Bool=false)->some View{
  HStack(spacing:8){
   Image(systemName:symbol).foregroundColor(warning ? .orange:graphite).frame(width:20)
   Text(title).foregroundColor(muted)
   Spacer(minLength:4)
   Text(value).multilineTextAlignment(.trailing).foregroundColor(warning ? .orange:.white)
  }.roundType(13,.semibold).fixedSize(horizontal:false,vertical:true)
 }
 private var preflight:some View{
  VStack(alignment:.leading,spacing:10){
   if let expiry{
    detail("calendar","Профиль до",expiry.formatted(date:.numeric,time:.omitted),expiry.timeIntervalSinceNow<604800)
   }else{
    detail("calendar","Профиль",profileIssue.isEmpty ? "Не выбран":"Проверь профиль",!profileIssue.isEmpty)
    if !profileIssue.isEmpty{Text(profileIssue).foregroundColor(.orange)}
   }
   if let e=estimate{
    detail("arrow.down.circle",e.cached ? "Скачать · база в кэше":"Скачать",bytes(e.download))
    detail("internaldrive","Нужно ≈ "+bytes(e.required),e.free.map{bytes($0)+" свободно"} ?? "Нет данных",e.enough==false)
    if let free=e.free,free<e.required{
     Text("По оценке не хватает "+bytes(e.required-free)+". Освободи место перед установкой.").foregroundColor(.orange)
    }
   }else if !estimateError.isEmpty{
    Text(estimateError).foregroundColor(muted)
    Button("Проверить ещё раз"){retry+=1}.foregroundColor(graphite)
   }else if !target.isEmpty{Text("Проверяю размер загрузки и свободное место…").foregroundColor(muted)}
  }.roundType(13,.medium).padding(14).background(canvas,in:RoundedRectangle(cornerRadius:19))
 }
 private func loadVersions()async{
  let latest=model.version
  guard !latest.isEmpty else{return}
  loadingVersions=true;archiveError=false
  do{
   let result=try await ArchivedVersion.load(before:latest)
   guard !Task.isCancelled,latest==model.version else{return}
   versions=result
  }catch{if !Task.isCancelled{archiveError=true}}
  if !Task.isCancelled{loadingVersions=false}
 }
 private func refreshEstimate()async{
  guard !target.isEmpty,!model.installing,phase == .active else{return}
  estimate=nil;estimateError=""
  do{
   if let beta{
    estimate=MobileBuild.Estimate(download:beta.size,cached:false,compressed:beta.size,free:MobileBuild.capacity())
    return
   }
   let result=try await MobileBuild.estimate(version:target,archive:archive)
   try Task.checkCancellation()
   estimate=result
  }catch{if !Task.isCancelled{estimateError=error.localizedDescription}}
 }
 private var ready:Bool{key != nil && profile != nil && !target.isEmpty && (beta==nil || (model.beta && model.uid==betaOwner))}
 private var active:Bool{model.installing || model.busy}
 private var progress:Double?{model.fraction ?? sent}
 private var betaCard:some View {
  Button{model.betaWindow=true}label:{
   HStack(spacing:14){
    Image(systemName:"testtube.2").roundType(23).frame(width:48,height:48).background(graphite,in:Flower()).foregroundColor(ink)
    VStack(alignment:.leading,spacing:4){
     Text("Бета-версии UnityTok").roundType(18)
     Text(beta?.version ?? "Открыть доступные сборки").roundType(14,.medium).foregroundColor(muted)
    }
    Spacer()
    Image(systemName:"chevron.right").foregroundColor(graphite)
   }.card()
  }.disabled(active)
 }
 private var betaSheet:some View {
  ScrollView{
   VStack(alignment:.leading,spacing:16){
    HStack{
     Text("Бета-версии").roundType(26,.heavy)
     Spacer()
     Button("Готово"){model.betaWindow=false}.foregroundColor(graphite)
    }
    Text("Выбери сборку UnityTok. Установка продолжится на главной с твоим сертификатом.").roundType(15,.medium).foregroundColor(muted)
    if loadingBeta{ProgressView().frame(maxWidth:.infinity)}
    else if !betaProblem.isEmpty{Text(betaProblem).foregroundColor(muted)}
    else if betaItems.isEmpty{Text("Пока нет доступных бет.").foregroundColor(muted)}
    ForEach(betaItems){item in
     Button{
      guard model.beta,!active else{return}
      select(nil);betaOwner=model.uid;beta=item;model.betaWindow=false
     }label:{
      HStack{
       VStack(alignment:.leading,spacing:5){
        Text("UnityTok "+item.version).roundType(18)
        Text(bytes(item.size)).roundType(14).foregroundColor(muted)
       }
       Spacer()
       Image(systemName:beta==item ? "checkmark.circle.fill":"arrow.down.circle.fill").roundType(26).foregroundColor(graphite)
      }.card(surface)
     }
    }
    Button("Обновить список"){catalogRetry+=1}.disabled(loadingBeta).foregroundColor(graphite)
   }.padding(20)
  }.background(canvas.ignoresSafeArea()).foregroundColor(.white).buttonStyle(ElasticButton())
   .presentationDetents([.medium,.large]).presentationDragIndicator(.visible)
   .task(id:catalogRetry){
    let owner=model.uid
    guard model.beta,!owner.isEmpty else{return}
    loadingBeta=true;betaItems=[];betaProblem=""
    defer{loadingBeta=false}
    do{
     let response=try await model.call("betas")
     guard !Task.isCancelled,owner==model.uid,model.beta else{return}
     betaItems=(response["items"] as? [DataMap] ?? []).compactMap{BetaBuild($0)}
    }catch{if !Task.isCancelled{betaProblem=error.localizedDescription}}
   }
 }
 var body:some View {
  VStack(alignment:.leading,spacing:12){
   Text("Установка").roundType(22,.heavy).padding(.leading,4)
   if model.beta{betaCard}
   certificate.roundType(15,.medium).card().disabled(active)
   if !status.isEmpty || !model.status.isEmpty || model.installing{
    progressCard.id("transfer")
   }
  }
  .task{
   guard !restored else{return};restored=true
   if let saved=SavedSigningMaterial.load(){
    key=saved.key;profile=saved.profile;password=saved.password;configured=true
   }
  }
  .sheet(isPresented:$model.betaWindow){betaSheet}
  .onChange(of:model.uid){_ in betaItems=[];if beta != nil{select(nil)}}
  .onChange(of:model.beta){canTest in if !canTest{betaItems=[];if beta != nil{select(nil)}}}
  .onChange(of:model.version){_ in versions=[];if beta==nil{select(nil)}}
  .task(id:model.version+"-\(retry)"){await loadVersions()}
  .task(id:target+"-\(retry)-\(phase == .active)-\(model.installing)"){await refreshEstimate()}
  .task(id:profile){
   expiry=nil;profileIssue=""
   guard let data=profile else{return}
   do{
    let date=try await Task.detached{try Credentials.decodeProfile(data)["ExpirationDate"] as? Date}.value
    if !Task.isCancelled{expiry=date}
   }catch{if !Task.isCancelled{profileIssue=error.localizedDescription}}
  }
  .alert("Установить UnityTok "+target+"?",isPresented:$confirmRollback){
   Button("Отмена",role:.cancel){}
   Button("Установить"){if archive != nil || beta != nil{sign()}}
  }message:{Text(beta != nil ? "Это тестовая сборка. Сохрани копию настроек перед установкой." : "Старая версия может не поддерживать новые настройки. Удалять UnityTok заранее не нужно.")}
  .task(id:transfer){
   guard let id=transfer else{return}
   while !Task.isCancelled && transfer==id{
    do{try await Task.sleep(nanoseconds:5_000_000_000)}catch{return}
    if transfer==id && Date().timeIntervalSince(lastPacket)>90{
     fail("iOS не завершила передачу. Повтори установку.");return
    }
   }
  }
  .sheet(item:$pick){choice in StoreFilePicker{url in
   pick=nil
   if let url{receive(url,choice)}
  }}
 }
 private func picker(_ kind:Pick,_ title:String,_ symbol:String,_ selected:Bool=false)->some View {
  Button{pick=kind}label:{
   HStack(spacing:12){
    Image(systemName:selected ? "checkmark.circle.fill":symbol).roundType(20).foregroundColor(graphite).frame(width:24)
    Text(title).roundType(15).multilineTextAlignment(.leading)
    Spacer(minLength:0)
    Image(systemName:"chevron.right").roundType(13).foregroundColor(muted)
   }.padding(.horizontal,14).frame(minHeight:56).background(surface,in:RoundedRectangle(cornerRadius:12))
  }
 }
 var certificate:some View{
  VStack(alignment:.leading,spacing:13){
   Text("UnityTok на iPhone").roundType(19,.heavy)
   versionMenu
   if configured{
    HStack{
     Label("Сертификат сохранён",systemImage:"checkmark.seal.fill").foregroundColor(graphite)
     Spacer()
     Button("Изменить"){configured=false}.foregroundColor(graphite)
    }
   }else{
    VStack(spacing:3){
     picker(.key,key==nil ? "Сертификат .p12 или .pfx":"Заменить сертификат","key.fill",key != nil)
     picker(.profile,profile==nil ? "Профиль .mobileprovision":"Заменить профиль","doc.badge.gearshape",profile != nil)
    }.clipShape(RoundedRectangle(cornerRadius:24))
    SecureField("Пароль сертификата",text:$password).textInputAutocapitalization(.never).autocorrectionDisabled().privacySensitive()
     .padding(16).background(canvas,in:RoundedRectangle(cornerRadius:18))
    Text("Сертификат, профиль и пароль сохраняются только в Keychain на iPhone.").roundType(14,.medium).foregroundColor(muted)
    if key != nil || profile != nil{
     Button("Удалить сертификат"){SavedSigningMaterial.clear();key=nil;profile=nil;password="";configured=false;status=""}
      .foregroundColor(muted)
    }
   }
   if !model.installing{preflight}
   Button{if archive==nil && beta==nil{sign()}else{confirmRollback=true}}label:{
    Label(archive==nil && beta==nil ? "Установить UnityTok":"Установить UnityTok "+target,systemImage:"arrow.down.to.line")
     .roundType(16).frame(maxWidth:.infinity,minHeight:54)
     .foregroundColor(ink).background(graphite,in:Capsule())
   }.disabled(!ready)
  }
 }
 var progressCard:some View{
  VStack(alignment:.leading,spacing:10){
   HStack{
    Image(systemName:error ? "exclamationmark.triangle.fill":active || transfer != nil ? "arrow.down.circle.fill":"info.circle.fill")
    Text(model.status.isEmpty ? status:model.status).roundType(15).fixedSize(horizontal:false,vertical:true)
    Spacer(minLength:0)
    if let value=progress{Text(value,format:.percent.precision(.fractionLength(0))).monospacedDigit().roundType(15)}
   }
   if operation != nil || transfer != nil{
    HStack(spacing:5){
     ForEach(0..<4,id:\.self){i in
      VStack(spacing:7){
       Capsule().fill(i<=model.transferStep ? graphite:muted.opacity(0.28)).frame(height:5)
       Text(["Проверка","Загрузка","Подпись","Установка"][i]).roundType(12,.semibold).lineLimit(1).minimumScaleFactor(0.65)
        .foregroundColor(i==model.transferStep ? graphite:muted)
      }.frame(maxWidth:.infinity)
     }
    }.animation(.easeInOut(duration:0.25),value:model.transferStep)
   }
   if model.installing || transfer != nil || progress != nil{StoreWave(value:progress)}
   if !model.amount.isEmpty{Text(model.amount).roundType(14).foregroundColor(muted)}
   if transfer != nil{Button("Завершить передачу"){stop();status="Передача остановлена"}.frame(minHeight:44)}
  }.foregroundColor(error ? Color(red:1,green:0.76,blue:0.69):graphite).card(surface)
 }
 func stop(){
  server?.listener.cancel()
  transfer=nil;server=nil;model.installing=false;sent=nil;model.setStage("")
 }
 func fail(_ message:String){
  operation=nil;stop();error=true;status=message
 }
 private func receive(_ url:URL,_ choice:Pick){
  stop();model.installing=true;status="Проверка файла";error=false
  Task{
   defer{model.installing=false;try? FileManager.default.removeItem(at:url)}
   do{
    let ext=url.pathExtension.lowercased()
    let isKey=choice == .key
    guard isKey ? ["p12","pfx"].contains(ext):ext=="mobileprovision" else{
     throw StoreError(isKey ? "Выбери .p12 или .pfx.":"Выбери .mobileprovision.")
    }
    let data=try await Task.detached(priority:.userInitiated){()->Data in
     let handle=try FileHandle(forReadingFrom:url);defer{try? handle.close()}
     guard let bytes=try handle.read(upToCount:5_000_001),!bytes.isEmpty,bytes.count<=5_000_000 else{throw StoreError("Проверь размер файла. Максимум 5 МБ.")}
     if !isKey{_ = try Credentials.decodeProfile(bytes)}
     return bytes
    }.value
    if isKey{key=data}else{profile=data}
    configured=false;status=""
   }catch{fail(error.localizedDescription)}
  }
 }
 func sign(){
  UIApplication.shared.sendAction(#selector(UIResponder.resignFirstResponder),to:nil,from:nil,for:nil)
  guard let key,let profile,ready,!active else{return}
  stop();error=false
  let id=UUID(),version=target,secret=password,selected=archive,preview=beta,owner=betaOwner
  operation=id;model.installing=true;status="Проверка сертификата и профиля";model.setStep(0,status)
  Task{
   do{
    let pair=try await Task.detached(priority:.userInitiated){
     try Credentials.prepare(key,profile,secret)
    }.value
    try SavedSigningMaterial(key:key,profile:profile,password:secret).save()
    configured=true
    var chosen=selected
    if let preview{
     model.setStep(0,"Проверка доступа к бете")
     chosen=try await model.betaAsset(preview,owner:owner)
    }
    model.setStep(1,"Проверка пакета")
    let file=try await MobileBuild.obtain(version:version,archive:chosen,stage:{label in
     if operation==id{model.setStep(label.hasPrefix("Сборка") ? 2:1,label)}
    },progress:{done,total in
     if operation==id{model.report(done,total)}
    })
    defer{try? FileManager.default.removeItem(at:file)}
    guard preview==nil || (model.beta && owner==model.uid) else{throw StoreError("Сменился аккаунт или закрыт доступ к бете.")}
    model.setStep(2,"Подготовка подписи")
    let info=try await Task.detached(priority:.userInitiated){
     try LocalSigner.sign(file,pair){message in
      DispatchQueue.main.async{if operation==id{model.setStage(message)}}
     }
    }.value
    operation=nil;model.setStep(3,"")
    install(info)
   }catch{fail(error.localizedDescription)}
  }
 }
 func install(_ info:PackageInfo){
  stop();error=false
  do{
   let package=try LocalPackage(info.file)
   let id=UUID()
   lastPacket=Date();transfer=id;server=package;status="Ожидание подтверждения iOS";model.installing=true
   let serverKey=package.key
   package.onTransfer={bytes,total in
    DispatchQueue.main.async{
     guard transfer==id else{return}
     lastPacket=Date()
     let ratio=Double(bytes)/Double(total)
     if let last=sent,ratio<last+0.005 && ratio<1{return}
     sent=ratio;status="Передача файла в iOS"
     if bytes==total{
      status="Файл передан. Проверь результат установки на экране «Домой»."
      transfer=nil;model.installing=false
      DispatchQueue.main.asyncAfter(deadline:.now()+20){if server?.key==serverKey{stop()}}
     }
    }
   }
   package.start(bundle:info.bundle,version:info.version){url in DispatchQueue.main.async{
    guard transfer==id else{return}
    guard let url,let port=package.listener.port?.rawValue else{fail("Не удалось открыть локальный порт.");return}
    status="Проверка манифеста установки"
    Task{
     do{
      try await InstallManifest.preflight(url,bundle:info.bundle,version:info.version,port:port,key:package.key)
      guard transfer==id else{return}
      lastPacket=Date()
      UIApplication.shared.open(url,options:[:]){ok in
       guard transfer==id,sent==nil else{return}
       if ok{status="Подтверди установку в iOS. Оставь UnityStore открытым."}
       else{fail("iOS не открыла установщик. Повтори установку.")}
      }
     }catch{if transfer==id{fail(error.localizedDescription)}}
    }
   }}
  }catch{fail(error.localizedDescription)}
 }
}
private struct StoreFilePicker:UIViewControllerRepresentable {
 let receive:(URL?)->Void
 func makeCoordinator()->Delegate{Delegate(receive)}
 func makeUIViewController(context:Context)->UIDocumentPickerViewController{
  let view=UIDocumentPickerViewController(forOpeningContentTypes:[.data,.item],asCopy:true)
  view.allowsMultipleSelection=false
  view.delegate=context.coordinator
  return view
 }
 func updateUIViewController(_ controller:UIDocumentPickerViewController,context:Context){}
 final class Delegate:NSObject,UIDocumentPickerDelegate {
  let receive:(URL?)->Void
  init(_ callback:@escaping (URL?)->Void){receive=callback}
  func documentPicker(_ controller:UIDocumentPickerViewController,didPickDocumentsAt urls:[URL]){receive(urls.first)}
  func documentPickerWasCancelled(_ controller:UIDocumentPickerViewController){receive(nil)}
 }
}

struct StoreWave:View {
 @Environment(\.storeAccent) private var graphite
 let value:Double?
 @Environment(\.accessibilityReduceMotion) var reduced
 var body:some View {
  TimelineView(.animation(minimumInterval:1.0/30,paused:reduced || value==1)){frame in
   Canvas{context,size in
    paint(&context,size,frame.date)
   }
  }.frame(height:22).accessibilityLabel("Прогресс").accessibilityValue(progressLabel)
 }
 private var progressLabel:String{
  guard let value else{return "В процессе"}
  return String(Int(value*100))+"%"
 }
 private func paint(_ context:inout GraphicsContext,_ size:CGSize,_ date:Date){
    let time=reduced ? 0:date.timeIntervalSinceReferenceDate.truncatingRemainder(dividingBy:20)
    let mid=size.height/2
    let w=max(1,size.width-6)
    let length=w*CGFloat(max(0,min(1,value ?? 0.32)))
    let oscillation=CGFloat((1.0-cos(time*Double.pi))*0.5)
    let start:CGFloat=value==nil ? (w-length)*oscillation:0
    var line=Path()
    if start>10 {line.move(to:CGPoint(x:3,y:mid));line.addLine(to:CGPoint(x:start-5,y:mid))}
    if start+length+9<w{line.move(to:CGPoint(x:start+length+11,y:mid));line.addLine(to:CGPoint(x:w+3,y:mid))}
    context.stroke(line,with:.color(.white.opacity(0.13)),style:StrokeStyle(lineWidth:4,lineCap:.round))
    var wave=Path()
    for i in 0...max(1,Int(ceil(length))){
     let x=min(CGFloat(i),length)
     let amplitude:CGFloat=value==1 ? 0:min(4,min(x,length-x)*0.7)
     let angle=Double(x)*0.261799388-time*6.283185307
     let y:CGFloat=mid+amplitude*CGFloat(sin(angle))
     let point=CGPoint(x:start+x+3,y:y)
     if i==0{wave.move(to:point)}else{wave.addLine(to:point)}
    }
    context.stroke(wave,with:.color(graphite),style:StrokeStyle(lineWidth:4,lineCap:.round,lineJoin:.round))
    let dot=CGRect(x:w+1,y:mid-2,width:4,height:4)
    context.fill(Path(ellipseIn:dot),with:.color(.white))
 }
}
