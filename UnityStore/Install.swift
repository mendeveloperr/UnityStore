import SwiftUI
import UniformTypeIdentifiers
import ZIPFoundation
import Zsign
import Network
import Security

// Serve the signed archive only on this device. The manifest contains no signing material.
final class LocalPackage {
 var onTransfer:((UInt64,UInt64)->Void)?
 private var delivered=IndexSet()
 let file:URL
 let key=UUID().uuidString.lowercased()
 let listener:NWListener
 let queue=DispatchQueue(label:"store.package")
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
   c.start(queue:self.queue)
   self.receive(c,Data())
  }
  listener.start(queue:queue)
 }
 func receive(_ c:NWConnection,_ bytes:Data){
  c.receive(minimumIncompleteLength:1,maximumLength:8192){[weak self] chunk,_,end,err in
   guard let self,let chunk,err==nil,bytes.count+chunk.count<=16384 else{c.cancel();return}
   let all=bytes+chunk
   let request=String(decoding:all,as:UTF8.self)
   guard request.contains("\r\n\r\n") else{if end{c.cancel()}else{self.receive(c,all)};return}
   let lines=request.components(separatedBy:"\r\n")
   let head=request.hasPrefix("HEAD ")
   guard request.hasPrefix((head ? "HEAD ":"GET ")+"/"+self.key+".ipa HTTP/"),
         let handle=try? FileHandle(forReadingFrom:self.file),let length=try? handle.seekToEnd(),length>0 else{c.cancel();return}
   var start:UInt64=0,stop=length-1,range=""
   if let header=lines.first(where:{$0.lowercased().hasPrefix("range: bytes=")}){
    let parts=header.dropFirst(13).split(separator:"-",omittingEmptySubsequences:false)
    guard parts.count==2,let first=UInt64(parts[0]),first<length else{c.cancel();return}
    start=first;stop=min(stop,UInt64(parts[1]) ?? stop)
    guard stop>=start else{c.cancel();return}
    range="Content-Range: bytes \(start)-\(stop)/\(length)\r\n"
   }
   do{try handle.seek(toOffset:start)}catch{c.cancel();return}
   let count=stop-start+1
   let response="HTTP/1.1 "+(range.isEmpty ? "200 OK":"206 Partial Content")+"\r\nContent-Type: application/octet-stream\r\nAccept-Ranges: bytes\r\n"+range+"Content-Length: \(count)\r\nConnection: close\r\n\r\n"
   c.send(content:Data(response.utf8),completion:.contentProcessed{err in
    if head || err != nil{c.cancel();return}
    self.stream(c,handle,count,length,start)
   })
  }
 }
 func stream(_ c:NWConnection,_ f:FileHandle,_ left:UInt64,_ total:UInt64,_ offset:UInt64){
  guard left>0,let data=try? f.read(upToCount:Int(min(left,262144))),!data.isEmpty else{c.cancel();return}
  c.send(content:data,completion:.contentProcessed{err in
   if err != nil{c.cancel();return}
   let remaining=left-UInt64(data.count)
    let next=offset+UInt64(data.count)
    self.delivered.insert(integersIn:Int(offset)..<Int(next))
    self.onTransfer?(UInt64(self.delivered.count),total)
    if remaining==0{c.send(content:nil,contentContext:.finalMessage,isComplete:true,completion:.contentProcessed{_ in c.cancel()})}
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

 static func prepare(_ file:Data,_ profile:Data,_ password:String,previous:String="",previousPrefix:String="",source:String=PackageInfo.unityTokID)throws->Credentials {
  let plist=try decodeProfile(profile)
  guard !password.utf8.contains(0),file.count<=5000000,!file.isEmpty else{throw StoreError("Проверь файл и символы в пароле.")}
  guard let certs=plist["DeveloperCertificates"] as? [Data],!certs.isEmpty,
        let expiry=plist["ExpirationDate"] as? Date,
        var ent=plist["Entitlements"] as? DataMap,let app=ent["application-identifier"] as? String,
        let dot=app.firstIndex(of:".") else{throw StoreError("В профиле нет сертификатов или App ID.")}
  let prefix=String(app[...dot]),match=String(app[app.index(after:dot)...])
  guard previousPrefix.isEmpty || previousPrefix==String(app[..<dot]) else{
   throw StoreError("Старый IPA подписан с другим префиксом App ID. Выбери профиль, который использовался в LCSign.")
  }
  let requested=previous.trimmingCharacters(in:.whitespacesAndNewlines)
  let bid:String
  if !requested.isEmpty{
   bid=requested
  }else if PackageInfo.permits(match,bundle:source){
   bid=source
  }else if PackageInfo.validBundle(match){
   // A fixed App ID is the only possible identity when using the same profile.
   bid=match
  }else{
   throw StoreError("Профиль допускает несколько ID. Открой «Поверх старой версии» и выбери подписанный IPA из LCSign или укажи его Bundle ID.")
  }
  guard PackageInfo.validBundle(bid),PackageInfo.permits(match,bundle:bid) else{
   throw StoreError("Этот профиль не подходит для Bundle ID "+bid+". Проверь ID и выбери профиль от прежней установки.")
  }
  guard bid != Bundle.main.bundleIdentifier else{
   throw StoreError("Это Bundle ID самого UnityStore. Выбери профиль UnityTok.")
  }
  ent["application-identifier"]=prefix+bid
  if let groups=ent["keychain-access-groups"] as? [String],groups.contains(prefix+"*"){
   ent["keychain-access-groups"]=groups.map{$0==prefix+"*" ? prefix+bid : $0}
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
 func checkIdentity(against original:PackageInfo,target:String?=nil)throws{
  guard bundle==(target ?? original.bundle),version==original.version,shortVersion==original.shortVersion else{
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
   guard permits(allowed,bundle:bid) else{throw StoreError("App ID в профиле не подходит для этого IPA.")}
  }
  return PackageInfo(file:url,bundle:bid,version:version,signed:embedded,shortVersion:short,signingPrefix:signingPrefix)
 }
}

enum LocalSigner{
 static func sign(_ ipa:URL,_ credentials:Credentials,_ stage:@escaping (String)->Void)throws->PackageInfo{
  let fm=FileManager.default
  let original=try PackageInfo.inspect(ipa)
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
                   entitlementsPath:ent.path,customIdentifier:original.bundle==credentials.bundle ? "" : credentials.bundle,
                   removeProvision:false,completion:{_ in}) else{
   throw StoreError("Ключ и профиль подходят. Не удалось подписать содержимое IPA. Проверь свободное место и исходный файл.")
  }
  guard (try? Data(contentsOf:app.appendingPathComponent("embedded.mobileprovision")))==credentials.profile,
        fm.fileExists(atPath:app.appendingPathComponent("_CodeSignature/CodeResources").path) else{
   throw StoreError("Не удалось встроить выбранный профиль при подписи. Готовый IPA не создан.")
  }
  let signed=dir.appendingPathComponent("signed.ipa")
  stage("Упаковка IPA")
  try fm.zipItem(at:payload,to:signed,shouldKeepParent:true,compressionMethod:.deflate)
  let info=try PackageInfo.inspect(signed,requireSigned:true,expectedProfile:credentials.profile)
  try info.checkIdentity(against:original,target:credentials.bundle)
  let path=fm.temporaryDirectory.appendingPathComponent("UnityTok-signed.ipa")
  if fm.fileExists(atPath:path.path){_ = try fm.replaceItemAt(path,withItemAt:signed)}
  else{try fm.moveItem(at:signed,to:path)}
  return PackageInfo(file:path,bundle:info.bundle,version:info.version,signed:true,shortVersion:info.shortVersion,signingPrefix:info.signingPrefix)
 }
}

private enum Pick:Int,Identifiable {
 case key,profile,source,ready,previous
 var id:Int{rawValue}
}
private struct SharedIPA:Identifiable{
 let file:URL
 var id:URL{file}
}
enum StoreMethod:String,CaseIterable{
 case certificate="Сертификат", file="Файл IPA", side="SideStore", alt="AltStore"
 var symbol:String{
  switch self{
   case .certificate:return "signature"
   case .file:return "doc.fill"
   case .side:return "square.stack.3d.up.fill"
   case .alt:return "diamond.fill"
  }
 }
 var tint:Color{
  switch self{
   case .certificate:return StoreTint.mint.color
   case .file:return StoreTint.sky.color
   case .side:return StoreTint.iris.color
   case .alt:return StoreTint.peach.color
  }
 }
}
struct InstallView:View {
 @ObservedObject var model:Model
 @Environment(\.accessibilityReduceMotion) private var reduced
 @Namespace private var methods
 @Environment(\.storeAccent) private var graphite
 @State private var mode=StoreMethod.certificate
 @State private var pick:Pick?
 @State private var shared:SharedIPA?
 @State private var key:Data?
 @State private var profile:Data?
 @State private var password=""
 @State private var previousID=""
 @State private var previousPrefix=""
 @State private var showPrevious=false
 @State private var imported:PackageInfo?
 @State private var result:PackageInfo?
 @State private var status=""
 @State private var error=false
 @State private var server:LocalPackage?
 @State private var transfer:UUID?
 @State private var lastPacket=Date.distantPast
 @State private var sent:Double?
 @State private var instructions=false
 private var motion:Animation{StoreMotion.navigation(reduced)}
 private var ready:Bool{key != nil && profile != nil && (imported != nil || !model.url.isEmpty)}
 private var active:Bool{model.installing || model.busy}
 private var progress:Double?{model.fraction ?? sent}
 var body:some View {
  VStack(alignment:.leading,spacing:12){
   Text("Способ установки").roundType(22,.heavy).padding(.leading,4)
   VStack(spacing:6){
    HStack(spacing:6){method(.certificate);method(.file)}
    HStack(spacing:6){method(.side);method(.alt)}
   }.clipShape(RoundedRectangle(cornerRadius:30,style:.continuous)).disabled(active)
   VStack(alignment:.leading,spacing:13){
    switch mode{
     case .certificate:certificate
     case .side:sideStore
     case .alt:altStore
     case .file:files
    }
   }.roundType(15,.medium).card().disabled(active).id(mode)
    .transition(StoreMotion.enter(reduced))
   if !status.isEmpty || !model.status.isEmpty || model.installing{
    progressCard.id("transfer").transition(StoreMotion.enter(reduced))
   }
   if let result {
    VStack(alignment:.leading,spacing:12){
     Label("IPA для установки",systemImage:"shippingbox.fill").roundType(19)
     Text(result.bundle+" · Сборка "+result.version).roundType(14,.medium).foregroundColor(muted)
     if result.bundle != PackageInfo.unityTokID{
      Text("Для обновления Bundle ID должен совпасть с прежним UnityTok. При другом ID появится отдельное приложение.").roundType(14,.medium).foregroundColor(muted)
     }
     Text(PackageInfo.root+PackageInfo.executable).roundType(13,.medium).foregroundColor(muted)
     Text("iOS проверит подпись. До конца передачи оставь UnityStore открытым. Для манифеста сервер получит App ID, номер сборки, порт и случайный путь. Сам IPA останется на iPhone.").roundType(14,.medium).foregroundColor(muted)
     action("Установить на iPhone","arrow.down.to.line"){install(result)}
     action("Сохранить IPA","square.and.arrow.up",secondary:true){shared=SharedIPA(file:result.file)}
    }.card().disabled(active).transition(StoreMotion.enter(reduced))
   }
  }.animation(motion,value:mode).animation(motion,value:result?.file)
   .animation(motion,value:model.installing)
   .task(id:transfer){
    guard let id=transfer else{return}
    while !Task.isCancelled && transfer==id{
     do{try await Task.sleep(nanoseconds:5_000_000_000)}catch{return}
     if transfer==id && Date().timeIntervalSince(lastPacket)>90{
      fail("iOS не завершила передачу. Повтори попытку или сохрани подписанный IPA.")
      return
     }
    }
   }
   .sheet(item:$pick){choice in StoreFilePicker{url in
    pick=nil
    if let url{receive(url,choice)}
   }}
   .sheet(item:$shared){Share(file:$0.file)}
   .onChange(of:model.selectionID){_ in
    if !model.installing{discardImported();reset()}
   }
   .onChange(of:model.version){_ in
    if !model.installing && imported==nil && transfer==nil{result=nil;status=""}
   }
 }
 func method(_ item:StoreMethod)->some View {
  let selected=mode==item
  return Button{
   guard !selected else{return}
   mode=item
   if transfer==nil{status="";error=false;sent=nil}
  }label:{
   VStack(alignment:.leading,spacing:10){
    HStack{
     Image(systemName:item.symbol).roundType(21,.bold).frame(width:28,height:26)
     Spacer(minLength:0)
     if selected{
      Image(systemName:"checkmark").roundType(13,.heavy).frame(width:26,height:26)
       .foregroundColor(graphite).background(ink,in:Circle())
       .matchedGeometryEffect(id:"chosen",in:methods)
     }
    }
    Text(item.rawValue).roundType(17,.heavy).lineLimit(1).minimumScaleFactor(0.7)
   }.padding(.horizontal,15).padding(.vertical,12).frame(maxWidth:.infinity,alignment:.leading)
    .foregroundColor(selected ? ink:item.tint)
    .background(alignment:.trailing){
     Image(systemName:item.symbol).font(.system(size:76,weight:.bold))
      .foregroundColor((selected ? ink:item.tint).opacity(0.09)).rotationEffect(.degrees(-15)).offset(x:13,y:16)
    }
    .background(selected ? graphite:panel)
    .clipShape(RoundedRectangle(cornerRadius:selected ? 23:12,style:.continuous))
  }.accessibilityAddTraits(selected ? .isSelected:[])
 }
 func action(_ title:String,_ symbol:String,secondary:Bool=false,_ run:@escaping ()->Void)->some View {
  Button(action:run){
   Label(title,systemImage:symbol).roundType(16).multilineTextAlignment(.center)
    .padding(.horizontal,10).frame(maxWidth:.infinity,minHeight:54)
    .foregroundColor(secondary ? graphite:ink).background(secondary ? surface:graphite,in:Capsule())
  }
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
 private var previousInstall:some View{
  DisclosureGroup(isExpanded:$showPrevious){
   VStack(alignment:.leading,spacing:10){
    Text("Если в LCSign менялся Bundle ID, выбери старый подписанный IPA. Из него возьмём только ID и префикс подписи.").roundType(14,.medium).foregroundColor(muted)
    picker(.previous,"Выбрать старый IPA","doc.badge.clock",!previousPrefix.isEmpty)
    if previousPrefix.isEmpty{
     TextField("Bundle ID из LCSign",text:$previousID)
      .textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.asciiCapable)
      .padding(14).background(canvas,in:RoundedRectangle(cornerRadius:16))
      .onChange(of:previousID){_ in if !active{reset()}}
    }else{
     Text(previousID).roundType(15).textSelection(.enabled)
    }
    if !previousID.isEmpty{
     Button("Вернуть автовыбор"){previousID="";previousPrefix="";reset()}.foregroundColor(graphite)
    }
   }.padding(.top,10)
  }label:{Label("Поверх старой версии",systemImage:"arrow.triangle.2.circlepath").roundType(16,.bold)}
 }
 var certificate:some View{
  Group{
   Text("Подпись на iPhone").roundType(19,.heavy)
   VStack(spacing:3){
    picker(.source,imported==nil ? (model.version.isEmpty ? "Выбрать IPA":"UnityTok "+model.version+" · Сменить IPA"):"Файл · "+(imported?.file.lastPathComponent ?? ""),"shippingbox",imported != nil)
    picker(.key,key==nil ? "Сертификат .p12 или .pfx":"Заменить сертификат","key.fill",key != nil)
    picker(.profile,profile==nil ? "Профиль .mobileprovision":"Заменить профиль","doc.badge.gearshape",profile != nil)
   }.clipShape(RoundedRectangle(cornerRadius:24))
   if imported != nil {
    Button("Вернуться к версии из магазина"){discardImported();reset()}.frame(minHeight:44)
   }
   previousInstall
   SecureField("Пароль сертификата",text:$password).textInputAutocapitalization(.never).autocorrectionDisabled().privacySensitive()
    .padding(16).background(canvas,in:RoundedRectangle(cornerRadius:18))
    .overlay(RoundedRectangle(cornerRadius:18).stroke(highlight,lineWidth:1))
   Text("Без пароля оставь поле пустым. Ключ остаётся на iPhone.").roundType(14,.medium).foregroundColor(muted)
   action(imported != nil || model.file != nil ? "Подписать IPA":"Скачать и подписать","signature"){sign()}.disabled(!ready)
   if result==nil{
    Button{pick = .ready}label:{Label("Уже есть подписанный IPA",systemImage:"checkmark.seal").frame(maxWidth:.infinity,minHeight:44)}.foregroundColor(graphite)
   }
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
   if model.installing || transfer != nil || progress != nil{StoreWave(value:progress)}
   if !model.amount.isEmpty{Text(model.amount).roundType(14).foregroundColor(muted)}
   if transfer != nil{Button("Завершить передачу"){stop();status="Передача остановлена"}.frame(minHeight:44)}
  }.foregroundColor(error ? Color(red:1,green:0.76,blue:0.69):graphite).card(surface)
 }
 var sideStore:some View{
  Group{
   Text("SideStore").roundType(21,.heavy)
   Text("Для настроенного SideStore включи LocalDevVPN. Первичная настройка требует компьютера.").foregroundColor(muted)
   action("Открыть в SideStore","arrow.up.forward"){handoff("sidestore")}.disabled(model.url.isEmpty)
   Link("Настроить SideStore",destination:URL(string:"https://docs.sidestore.io/docs/installation/install")!).frame(minHeight:44)
  }
 }
 var altStore:some View{
  Group{
   Text("AltStore Classic").roundType(21,.heavy)
   Text("Оставь AltServer на компьютере включённым. UnityStore не запрашивает пароль Apple ID.").foregroundColor(muted)
   action("Открыть в AltStore","diamond.fill"){handoff("altstore-classic")}.disabled(model.url.isEmpty)
   DisclosureGroup(isExpanded:$instructions.animation(motion)){
    VStack(alignment:.leading,spacing:12){
     Text("Установи AltServer по инструкции для своей системы, подключи iPhone по USB и подтверди доверие к компьютеру.")
     HStack{guideLink("Windows","windows");guideLink("macOS","macos")}
     Text("Выбери Install AltStore в меню AltServer, укажи iPhone и войди через Apple ID. Подтверди доверие к профилю на iPhone. Если iOS попросит, включи режим разработчика.")
     Text("Открой UnityTok через кнопку выше или выбери сохранённый IPA через «+» в My Apps.")
    }.padding(.top,10)
   }label:{Label("Как настроить AltStore",systemImage:"book.closed.fill")}
  }
 }
 var files:some View{
  Group{
   Text("Файл на iPhone").roundType(21,.heavy)
   Text("Выбирай только IPA UnityTok из источника, которому доверяешь. Для своего файла проверяется структура, но не происхождение.").foregroundColor(muted)
   VStack(spacing:3){
    picker(.source,"Выбрать IPA для подписи","doc.badge.plus")
    picker(.ready,"Установить подписанный IPA","checkmark.seal")
   }.clipShape(RoundedRectangle(cornerRadius:24))
   if let imported{action("Поделиться своим IPA","square.and.arrow.up",secondary:true){shared=SharedIPA(file:imported.file)}}
   Divider()
   Text("Из магазина").roundType(19,.heavy)
   action("Сохранить UnityTok "+model.version,"square.and.arrow.up"){exportIPA()}.disabled(model.url.isEmpty)
   if model.historical==nil {
    Link(destination:URL(string:"https://t.me/unitytokbot?start=ipa")!){
     Label("Получить IPA в Telegram",systemImage:"paperplane.fill").roundType(15).frame(maxWidth:.infinity,minHeight:48).background(surface,in:Capsule())
    }
   }
  }
 }
 func handoff(_ scheme:String){
  var c=URLComponents()
  c.scheme=scheme;c.host="install"
  var q=[URLQueryItem(name:"url",value:model.url)]
  if scheme=="altstore-classic",model.digest.hasPrefix("sha256:"){q.append(URLQueryItem(name:"sha256",value:String(model.digest.dropFirst(7))))}
  c.queryItems=q
  guard let url=c.url else{return}
  UIApplication.shared.open(url,options:[:]){ok in
   if !ok{fail("Приложение не открылось. Проверь его установку или сохрани IPA во вкладке «Файл».")}
  }
 }
 func guideLink(_ label:String,_ platform:String)->some View{
  Link(destination:URL(string:"https://faq.altstore.io/altstore-classic/how-to-install-altstore-"+platform)!){
   Label(label,systemImage:"arrow.up.right").roundType(14).frame(maxWidth:.infinity,minHeight:44).background(.white.opacity(0.08),in:Capsule())
  }
 }

 func stop(){
  server?.listener.cancel()
  transfer=nil;server=nil;model.installing=false;sent=nil
 }
 func fail(_ message:String){
  stop();error=true;status=message
 }
 func reset(){
  stop();result=nil;status="";error=false
 }
 func discardImported(){
  if let imported{try? FileManager.default.removeItem(at:imported.file)}
  imported=nil
 }
 private func receive(_ url:URL,_ choice:Pick){
  reset();model.installing=true;status="Проверка файла"
  Task{
   defer{model.installing=false}
   do{
    let ext=url.pathExtension.lowercased()
    if choice == .key || choice == .profile{
     let isKey=choice == .key
     guard isKey ? ["p12","pfx"].contains(ext):ext=="mobileprovision" else{
      throw StoreError(isKey ? "Выбери .p12 или .pfx.":"Выбери .mobileprovision.")
     }
     let data=try await Task.detached(priority:.userInitiated){()->Data in
      defer{try? FileManager.default.removeItem(at:url)}
      let handle=try FileHandle(forReadingFrom:url)
      defer{try? handle.close()}
      guard let data=try handle.read(upToCount:5000001),!data.isEmpty,data.count<=5000000 else{throw StoreError("Проверь размер файла. Максимум 5 МБ.")}
      if !isKey{_ = try Credentials.decodeProfile(data)}
      return data
     }.value
     if isKey{key=data}else{profile=data}
     status=""
    }else{
     guard ext=="ipa" else{throw StoreError("Выбери файл .ipa.")}
     if choice == .previous{
      let old=try await Task.detached(priority:.userInitiated){try PackageInfo.inspect(url,requireSigned:true)}.value
      try? FileManager.default.removeItem(at:url)
      previousID=old.bundle;previousPrefix=old.signingPrefix;showPrevious=true
      status="Для обновления выбран "+old.bundle
      return
     }
     let signed=choice == .ready
     let info=try await Task.detached(priority:.userInitiated){try PackageInfo.inspect(url,requireSigned:signed)}.value
     discardImported()
     imported=info
     if signed{
      result=info;status="В архиве есть профиль. Подтверди установку ниже."
     }else{mode = .certificate;status="Выбран "+url.lastPathComponent}
    }
   }catch{try? FileManager.default.removeItem(at:url);fail(error.localizedDescription)}
  }
 }
 func exportIPA(){
  model.installing=true;status="Подготовка IPA";error=false;sent=nil
  Task{
   defer{model.installing=false}
   do{let file=try await model.obtain();shared=SharedIPA(file:file);status=""}
   catch{fail(error.localizedDescription)}
  }
 }
 func sign(){
  UIApplication.shared.sendAction(#selector(UIResponder.resignFirstResponder),to:nil,from:nil,for:nil)
  guard let key,let profile,ready else{return}
  reset()
  model.installing=true;status="Проверка сертификата и профиля"
  let secret=password
  let prior=previousID,team=previousPrefix,source=imported?.bundle ?? PackageInfo.unityTokID
  Task{
   defer{model.installing=false}
   do{
    let pair=try await Task.detached(priority:.userInitiated){
     try Credentials.prepare(key,profile,secret,previous:prior,previousPrefix:team,source:source)
    }.value
    status="Профиль до "+pair.expiry.formatted(date:.numeric,time:.omitted)
    let file:URL
    if let imported{file=imported.file}else{file=try await model.obtain()}
    let info=try await Task.detached(priority:.userInitiated){try LocalSigner.sign(file,pair){message in
     DispatchQueue.main.async{if model.installing{status=message}}
    }}.value
    self.key=nil;self.profile=nil;password=""
    result=info;status="IPA подписан. Теперь его можно установить."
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
     let ratio=Double(bytes)/Double(total)
     if let last=sent,ratio<last+0.005 && ratio<1{return}
     lastPacket=Date();sent=ratio;status="Передача файла в iOS"
     if bytes==total{
      status="Файл передан. Проверь результат установки на экране «Домой»."
      transfer=nil;model.installing=false
      DispatchQueue.main.asyncAfter(deadline:.now()+20){if server?.key==serverKey{stop()}}
     }
    }
   }
   package.start(bundle:info.bundle,version:info.version){url in DispatchQueue.main.async{
    guard transfer==id else{return}
    guard let url else{fail("Не удалось открыть локальный порт.");return}
    UIApplication.shared.open(url,options:[:]){ok in
     guard transfer==id,sent==nil else{return}
     if ok{status="Подтверди установку в iOS. Оставь UnityStore открытым."}
     else{fail("iOS не открыла установщик. Сохрани IPA через «Файлы».")}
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
