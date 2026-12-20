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
 func start(bundle:String,result:@escaping (URL?)->Void){
  listener.stateUpdateHandler={ [weak self] state in
   guard let self else{return}
   if case .failed = state{result(nil);return}
   guard case .ready=state,let port=self.listener.port else{return}
   let address=host+"/install.plist?p=\(port.rawValue)&k=\(self.key)&b=\(bundle)"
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

enum LocalSigner{
 static func sign(_ ipa:URL,_ p12:Data,_ profile:Data,_ password:String,_ stage:@escaping (String)->Void)throws->(URL,String){
  let fm=FileManager.default
  var imported:CFArray?
  let options=[kSecImportExportPassphrase as String:password]
  guard SecPKCS12Import(p12 as CFData,options as CFDictionary,&imported)==errSecSuccess,
        let pair=(imported as? [[String:Any]])?.first,let raw=pair[kSecImportItemIdentity as String] else{throw StoreError("Проверь пароль и закрытый ключ в .p12.")}
  let identity=raw as! SecIdentity
  var cert:SecCertificate?
  guard SecIdentityCopyCertificate(identity,&cert)==errSecSuccess,let cert,
        let a=profile.range(of:Data("<?xml".utf8)),let b=profile.range(of:Data("</plist>".utf8)),a.lowerBound<b.upperBound,
        let plist=try PropertyListSerialization.propertyList(from:profile[a.lowerBound..<b.upperBound],format:nil) as? DataMap,
        let expires=plist["ExpirationDate"] as? Date,expires>Date(),
        let certificates=plist["DeveloperCertificates"] as? [Data],certificates.contains(SecCertificateCopyData(cert) as Data),
        let ent=plist["Entitlements"] as? DataMap,let identifier=ent["application-identifier"] as? String else{throw StoreError("Профиль просрочен или не соответствует сертификату.")}
  let match=String(identifier.drop(while:{$0 != "."}).dropFirst())
  let bid=match.replacingOccurrences(of:"*",with:match=="*" ? "com.zhiliaoapp.musically":"unitytok")
  guard bid.range(of:"^[A-Za-z0-9.-]{3,160}$",options:.regularExpression) != nil else{throw StoreError("Недопустимый идентификатор профиля.")}
  let dir=fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
  try fm.createDirectory(at:dir,withIntermediateDirectories:true)
  defer{try? fm.removeItem(at:dir)}
  let key=dir.appendingPathComponent("key.p12"), prov=dir.appendingPathComponent("profile.mobileprovision")
  try p12.write(to:key,options:.completeFileProtection)
  try profile.write(to:prov,options:.completeFileProtection)
  let extracted=dir.appendingPathComponent("unpacked")
  try fm.createDirectory(at:extracted,withIntermediateDirectories:true)
  let archive=try Archive(url:ipa,accessMode:.read)
  var total:UInt64=0
  for entry in archive{
   guard entry.type != .symlink,!entry.path.hasPrefix("/"),!entry.path.split(separator:"/").contains(".."),entry.uncompressedSize<3000000000-total else{throw StoreError("Неподдерживаемая структура IPA.")}
   total+=entry.uncompressedSize
  }
  stage("Распаковка IPA")
  try fm.unzipItem(at:ipa,to:extracted)
  let payload=extracted.appendingPathComponent("Payload")
  let app=payload.appendingPathComponent("TikTok.app")
  guard fm.fileExists(atPath:app.appendingPathComponent("Info.plist").path) else{throw StoreError("Нет TikTok.app в архиве.")}
  stage("Подпись приложения")
  guard Zsign.sign(appPath:app.path,provisionPath:prov.path,p12Path:key.path,p12Password:password,customIdentifier:bid,completion:{_ in}) else{throw StoreError("Не удалось подписать приложение. Проверь профиль и сертификат.")}
  let signed=dir.appendingPathComponent("signed.ipa")
  stage("Упаковка IPA")
  try fm.zipItem(at:payload,to:signed,shouldKeepParent:true,compressionMethod:.deflate)
  let path=ipa.deletingLastPathComponent().appendingPathComponent("UnityTok-signed.ipa")
  if fm.fileExists(atPath:path.path){_ = try fm.replaceItemAt(path,withItemAt:signed)}
  else{try fm.moveItem(at:signed,to:path)}
  return (path,bid)
 }
}
struct InstallView:View{
 @Namespace private var methods
 @Environment(\.accessibilityReduceMotion) private var reduced
 private var motion:Animation{StoreMotion.navigation(reduced)}
 @ObservedObject var model:Model
 var archived=false
 @Environment(\.dismiss) var dismiss
 @State private var key:Data?
 @State private var profile:Data?
 @State private var password=""
 @State private var picker=false
 @State private var selectingKey=false
 @State private var working=false
 @State private var status=""
 @State private var signed:URL?
 @State private var sharing=false
 @State private var shareURL:URL?
 @State private var package:LocalPackage?
 @State private var bundle=""
 @State private var sent:Double?
 @State private var job:UUID?
 @State private var mode=0
 @State private var instructions=false
 func method(_ id:Int,_ symbol:String,_ title:String)->some View{
  Button{withAnimation(motion){mode=id;status="";sent=nil;job=nil}}label:{
   VStack(spacing:8){
    Image(systemName:symbol).roundType(21).scaleEffect(mode==id && !reduced ? 1.14:1)
    Text(title).roundType(13).lineLimit(1).minimumScaleFactor(0.7)
   }.frame(maxWidth:.infinity,minHeight:76).foregroundColor(mode==id ? ink:graphite)
    .background{
     if mode==id{
      RoundedRectangle(cornerRadius:22,style:.continuous).fill(graphite).matchedGeometryEffect(id:"method",in:methods)
     }
    }
  }
 }
 func action(_ title:String,_ symbol:String,_ perform:@escaping ()->Void)->some View{
  Button(action:perform){Label(title,systemImage:symbol).roundType(16).frame(maxWidth:.infinity,minHeight:52).foregroundColor(ink).background(graphite,in:Capsule())}
 }
 var body:some View{
  ScrollView{
   VStack(alignment:.leading,spacing:20){
    HStack{
     ProductIcon(size:60)
     VStack(alignment:.leading,spacing:4){
      Text("UnityTok").roundType(24,.heavy)
      Text(model.version).roundType(15).foregroundColor(muted)
     }
     Spacer()
     Button{dismiss()}label:{Image(systemName:"xmark").frame(width:44,height:44).background(panel,in:Circle())}.accessibilityLabel("Закрыть")
    }.arrive(0)
    Text("Подпись и установка").roundType(25,.heavy).arrive(1)
    HStack(spacing:8){method(0,"apple.logo","Apple ID");method(1,"checkmark.seal","Сертификат");method(2,"square.and.arrow.up","Файл")}.padding(5).background(panel,in:RoundedRectangle(cornerRadius:26)).arrive(1)
    if working || !status.isEmpty{
     VStack(alignment:.leading,spacing:12){
      let progress=model.fraction ?? sent
      HStack{
       Text(model.status.isEmpty ? status:model.status).roundType(15)
       Spacer()
       if let value=progress{Text(value,format:.percent.precision(.fractionLength(0))).monospacedDigit().roundType(16)}
      }
      if working || progress != nil{StoreWave(value:progress)}
      if !model.amount.isEmpty{Text(model.amount).foregroundColor(muted).roundType(13)}
     }.card().transition(StoreMotion.enter(reduced))
    }
    ZStack(alignment:.topLeading){
     VStack(alignment:.leading,spacing:16){
     if mode==0{
      Text("Через AltStore Classic").roundType(20)
      Text("AltStore Classic использует Apple ID для подписи приложения на твоём устройстве. Установи AltServer на компьютер и подключи iPhone.")
      Label("UnityStore не получает пароль Apple ID. Вводи его только в проверенной версии AltStore или AltServer.",systemImage:"lock.shield").foregroundColor(muted)
      DisclosureGroup(isExpanded:$instructions.animation(motion)){
       VStack(alignment:.leading,spacing:15){
        guide(1,"Установи AltServer на компьютер. На Windows также понадобится iTunes. Выбери инструкцию для своей системы.")
        HStack(spacing:8){
         guideLink("Windows","windows")
         guideLink("macOS","macos")
        }
        guide(2,"Подключи разблокированный iPhone по USB и подтверди доверие к компьютеру. Для работы по Wi-Fi включи синхронизацию в Finder или iTunes.")
        guide(3,"В меню AltServer выбери Install AltStore и свой iPhone. Введи Apple ID в AltServer для подписи AltStore Classic.")
        guide(4,"Открой «Настройки → Основные → VPN и управление устройством». Проверь профиль своей учётной записи и подтверди доверие. Если iOS требует режим разработчика, включи его в разделе «Конфиденциальность и безопасность» и перезагрузи iPhone.")
        guide(5,"Оставь AltServer запущенным. Вернись сюда и нажми «Открыть в AltStore Classic». Подтверди установку UnityTok. Если ссылка не открывается, сохрани IPA во вкладке «Файл» и выбери его через «+» на вкладке My Apps в AltStore.")
        guide(6,"Следи за сроком действия подписи в My Apps. Обновляй её через Refresh All при доступном AltServer.")
       }.padding(.top,14)
      }label:{Label("Как установить через Apple ID",systemImage:"book.fill").roundType(16)}
      action("Открыть в AltStore Classic","arrow.up.right"){altstore()}
     }else if mode==1{certificate}else{
      Text("Экспорт IPA").roundType(20)
      Text("Сохрани IPA в «Файлы» или отправь в приложение для подписи.").foregroundColor(muted)
      action("Поделиться IPA","square.and.arrow.up"){prepare(false)}
      if !archived{
      Divider()
      Text("Если загрузка прервалась, бот пришлёт IPA или прямую ссылку на стабильную версию.").foregroundColor(muted)
      Link(destination:URL(string:"https://t.me/unitytokbot?start=ipa")!){
       Label("Получить IPA через Telegram",systemImage:"paperplane.fill")
        .roundType(15).multilineTextAlignment(.center).padding(.horizontal,12)
        .frame(maxWidth:.infinity,minHeight:52).foregroundColor(graphite)
        .overlay(Capsule().stroke(graphite.opacity(0.55)))
      }
      }
     }
     }.roundType(15,.medium).card().id(mode)
      .transition(StoreMotion.page(reduced,leading:mode==0)).zIndex(Double(mode)+1)
    }.animation(motion,value:mode).arrive(2)
   }.padding(18).disabled(working).buttonStyle(ElasticButton())
    .animation(motion,value:working || !status.isEmpty)
    .animation(motion,value:signed)
    .animation(motion,value:key != nil)
    .animation(motion,value:profile != nil)
  }.background(Color.black.ignoresSafeArea()).preferredColorScheme(.dark).tint(graphite).foregroundColor(.white)
   .interactiveDismissDisabled(working)
   .sheet(isPresented:$sharing){if let url=shareURL{Share(file:url)}}
   .sheet(isPresented:$picker){
    StoreFilePicker{url in
     picker=false
     guard let url else{return}
     let ext=selectingKey ? "p12":"mobileprovision"
     guard url.pathExtension.lowercased()==ext else{status="Выбери файл ."+ext;return}
     let urls=[url]
     working=true
     status="Импорт файлов…"
     Task{
      defer{working=false}
      do{
       let files=try await Task.detached(priority:.userInitiated){try Self.readFiles(urls)}.value
       if let value=files["p12"]{key=value;password=""}
       if let value=files["mobileprovision"]{profile=value}
       signed=nil;status=""
      }catch{status=error.localizedDescription}
     }
    }
   }
 }
 nonisolated static func readFiles(_ urls:[URL]) throws -> [String:Data]{
  var files=[String:Data]()
  for url in urls{
   let ext=url.pathExtension.lowercased()
   guard ["p12","mobileprovision"].contains(ext),files[ext]==nil else{throw StoreError("Поддерживаются сертификат .p12 и профиль .mobileprovision. Выбери по одному файлу каждого типа.")}
   let access=url.startAccessingSecurityScopedResource()
   defer{if access{url.stopAccessingSecurityScopedResource()}}
   var issue:NSError?
   var contents:Data?
   NSFileCoordinator().coordinate(readingItemAt:url,options:[],error:&issue){local in
    guard let handle=try? FileHandle(forReadingFrom:local) else{return}
    defer{try? handle.close()}
    contents=try? handle.read(upToCount:5000001)
   }
   if let issue{throw issue}
   guard let data=contents,!data.isEmpty,data.count<=5000000 else{throw StoreError("Проверь доступ к файлу и его размер (до 5 МБ). Попробуй сохранить его на iPhone.")}
   files[ext]=data
  }
  return files
 }
 var certificate:some View{
  VStack(alignment:.leading,spacing:14){
   Text("Подпись на iPhone").roundType(20)
   ForEach(["p12","mobileprovision"],id:\.self){ext in
    let ready=ext=="p12" ? key != nil : profile != nil
    Button{selectingKey=ext=="p12";picker=true}label:{
     HStack{Image(systemName:ready ? "checkmark.circle.fill":"folder.fill")
      Text((ready ? "Заменить .":"Выбрать .")+ext).minimumScaleFactor(0.75)
      Spacer();Image(systemName:"chevron.right")
     }.padding(14).background(.white.opacity(0.07),in:RoundedRectangle(cornerRadius:15))
    }
   }
   SecureField("Пароль .p12",text:$password).padding(14).background(.black.opacity(0.4),in:RoundedRectangle(cornerRadius:15))
   Text("Ключ, профиль и пароль обрабатываются на iPhone. Для установки требуется действующий профиль для этого устройства. Подписанный IPA содержит профиль.").font(.footnote)
   action("Скачать и подписать","signature"){prepare(true)}.opacity(key==nil || profile==nil ? 0.4:1).disabled(key==nil || profile==nil)
   if let signed{
    action("Установить на iPhone","iphone"){install(signed)}
    Button("Сохранить подписанный IPA"){shareURL=signed;sharing=true}
    Text("Установщик iOS получит локальный адрес IPA через HTTPS-манифест UnityStore. На сервер передаются идентификатор приложения, порт и одноразовый путь. Оставь магазин открытым до завершения.").font(.footnote)
   }
  }
 }
 func guide(_ number:Int,_ text:String)->some View{
  HStack(alignment:.top,spacing:10){
   Text(String(number)).roundType(14).foregroundColor(ink).frame(width:26,height:26).background(graphite,in:Circle())
   Text(text).roundType(15,.medium).fixedSize(horizontal:false,vertical:true)
  }
 }
 func guideLink(_ label:String,_ platform:String)->some View{
  Link(destination:URL(string:"https://faq.altstore.io/altstore-classic/how-to-install-altstore-"+platform)!){
   Label(label,systemImage:"arrow.up.right").roundType(14).frame(maxWidth:.infinity,minHeight:44).background(.white.opacity(0.08),in:Capsule())
  }
 }
 func altstore(){
  var c=URLComponents(string:"altstore-classic://install")
  var q=[URLQueryItem(name:"url",value:model.url)]
  if model.digest.hasPrefix("sha256:"){q.append(URLQueryItem(name:"sha256",value:String(model.digest.dropFirst(7))))}
  c?.queryItems=q
  guard !model.url.isEmpty,let u=c?.url else{status="Сначала проверь обновления.";return}
  UIApplication.shared.open(u,options:[:]){ok in if !ok{status="Установи AltStore Classic и настрой AltServer или передай IPA через вкладку «Файл»."}}
 }
 func prepare(_ sign:Bool){
  sent=nil;working=true;status="Подготовка IPA"
  Task{
   defer{working=false}
   do{
    if model.file==nil{try await model.download()}
    guard let file=model.file else{throw StoreError("Не удалось открыть IPA")}
    if sign,let key,let profile{
     status="Подпись и упаковка. Не закрывай UnityStore."
     let secret=password;password=""
     let result=try await Task.detached{try LocalSigner.sign(file,key,profile,secret){label in
      DispatchQueue.main.async{if working{status=label}}
     }}.value
     signed=result.0;bundle=result.1;self.key=nil;self.profile=nil;status="IPA подписан"
    }else{shareURL=file;status="";sharing=true}
   }catch{status=error.localizedDescription}
  }
 }
 func install(_ file:URL){
  do{
   let server=try LocalPackage(file);package=server
   let id=UUID();job=id;sent=nil;status="Ожидание подтверждения iOS"
   server.onTransfer={bytes,total in
    DispatchQueue.main.async{
     guard job==id else{return}
     let ratio=Double(bytes)/Double(total)
     if let last=sent,ratio<last+0.005 && ratio<1{return}
     sent=ratio
     status=bytes==total ? "Файл передан. Проверь установку на экране «Домой».":"Передача файла в iOS"
    }
   }
   server.start(bundle:bundle){url in DispatchQueue.main.async{
    guard let url else{status="Не удалось открыть локальный порт.";return}
    UIApplication.shared.open(url,options:[:]){ok in status=ok ? "Подтверди установку в iOS. Если система отклонит установку, сохрани подписанный IPA.":"iOS не открыла установщик. Сохрани подписанный IPA."}
   }}
  }catch{status=error.localizedDescription}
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
    line.move(to:CGPoint(x:3,y:mid));line.addLine(to:CGPoint(x:w+3,y:mid))
    context.stroke(line,with:.color(.white.opacity(0.13)),style:StrokeStyle(lineWidth:4,lineCap:.round))
    var wave=Path()
    for i in 0...max(1,Int(ceil(length))){
     let x=min(CGFloat(i),length)
     let amplitude=min(5,min(x,length-x)*0.7)
     let angle=Double(x)*0.261799388-time*6.283185307
     let y:CGFloat=mid+amplitude*CGFloat(sin(angle))
     let point=CGPoint(x:start+x+3,y:y)
     if i==0{wave.move(to:point)}else{wave.addLine(to:point)}
    }
    context.stroke(wave,with:.color(graphite),style:StrokeStyle(lineWidth:4,lineCap:.round,lineJoin:.round))
    let dot=CGRect(x:start+length,y:mid-3,width:6,height:6)
    context.fill(Path(ellipseIn:dot),with:.color(.white))
 }
}
