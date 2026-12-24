import SwiftUI
import CryptoKit
import Security
typealias DataMap = [String:Any]
let host="https://unitystore-118.nity-ok.workers.dev"
let repo="https://github.com/mendeveloperr/UnityTok-Source"
struct StoreError: LocalizedError {
 let reason:String
 var errorDescription:String? {reason}
 init(_ s:String){reason=s}
}
@MainActor enum Session {
 static var current:String?
 static let query=[kSecClass:kSecClassGenericPassword,kSecAttrService:"UnityStore",kSecAttrAccount:"session"] as [CFString:Any]
 static func read()->String{
  if let current{return current}
  var q=query;q[kSecReturnData]=true
  var result:CFTypeRef?
  guard SecItemCopyMatching(q as CFDictionary,&result)==errSecSuccess,let d=result as? Data else{return ""}
  return String(decoding:d,as:UTF8.self)
 }
 static func save(_ value:String){
  current=value
  SecItemDelete(query as CFDictionary)
  if value.isEmpty{return}
  var q=query;q[kSecValueData]=Data(value.utf8);q[kSecAttrAccessible]=kSecAttrAccessibleWhenUnlockedThisDeviceOnly
  SecItemAdd(q as CFDictionary,nil)
 }
}
final class DownloadGauge:NSObject,URLSessionDownloadDelegate,@unchecked Sendable{
 let notify:(Int64,Int64)->Void
 private var continuation:CheckedContinuation<URL,Error>?
 init(_ notify:@escaping (Int64,Int64)->Void){self.notify=notify}
 func fetch(_ url:URL)async throws->URL{
  try await withCheckedThrowingContinuation{result in
   continuation=result
   let configuration=URLSessionConfiguration.ephemeral
   configuration.timeoutIntervalForRequest=60
   configuration.timeoutIntervalForResource=3600
   let session=URLSession(configuration:configuration,delegate:self,delegateQueue:nil)
   let task=session.downloadTask(with:url)
   task.resume()
   session.finishTasksAndInvalidate()
  }
 }
 func urlSession(_ session:URLSession,downloadTask:URLSessionDownloadTask,didWriteData bytesWritten:Int64,totalBytesWritten:Int64,totalBytesExpectedToWrite:Int64){
  notify(totalBytesWritten,totalBytesExpectedToWrite)
 }
 func urlSession(_ session:URLSession,downloadTask:URLSessionDownloadTask,didFinishDownloadingTo location:URL){
  guard let result=continuation else{return}
  continuation=nil
  do{
   let code=(downloadTask.response as? HTTPURLResponse)?.statusCode ?? 0
   guard code==200 else{throw StoreError("Сервер загрузки вернул HTTP "+String(code))}
   let length=try location.resourceValues(forKeys:[.fileSizeKey]).fileSize ?? 0
   let expected=downloadTask.countOfBytesExpectedToReceive
   guard length>1024,expected<=0 || Int64(length)==expected else{throw StoreError("Файл неполный. Получено "+String(length)+" байт.")}
   let tmp=FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
   try FileManager.default.moveItem(at:location,to:tmp)
   result.resume(returning:tmp)
  }catch{result.resume(throwing:error)}
 }
 func urlSession(_ session:URLSession,task:URLSessionTask,didCompleteWithError error:Error?){
  if let result=continuation{continuation=nil;result.resume(throwing:error ?? StoreError("Загрузка прервана"))}
 }
}
@MainActor final class Model:ObservableObject{
 @Published var installing=false
 @Published var selectionID=0
 @Published var historical:StableIPA?
 @Published var latest=""
 @Published var version=""
 @Published var url=""
 @Published var digest=""
 @Published var uid=""
 @Published var displayName=""
 @Published var username=""
 private var profileDate=Date.distantPast
 func profile(force:Bool=false)async{
  guard !uid.isEmpty,force || Date().timeIntervalSince(profileDate)>300 else{return}
  let requested=uid
  guard let d=try? await call("profile"),requested==uid,d["uid"] as? String==requested else{return}
  displayName=d["name"] as? String ?? ""
  username=d["username"] as? String ?? ""
  profileDate=Date()
 }
 @Published var error=""
 @Published var status=""
 @Published var fraction:Double?
 @Published var amount=""
 private var transfer:UUID?
 func setStage(_ label:String){
  status=label;fraction=nil;amount=""
 }
 func report(_ current:Int64,_ total:Int64){
  let value=total>0 ? min(1,Double(current)/Double(total)):nil
  if let last=fraction,let value,value<last+0.002 && value<1{return}
  fraction=value
  amount=ByteCountFormatter.string(fromByteCount:current,countStyle:.file)
 }
 @Published var code=""
 @Published var build=""
 @Published var name=""
 @Published var link=""
 @Published var signingIn=false
 @Published var admin=false
 @Published var busy=false
 @Published var file:URL?
 func call(_ route:String,_ body:DataMap=[:])async throws->DataMap{
  var r=URLRequest(url:URL(string:host+"/"+route)!)
  r.timeoutInterval=15
  r.cachePolicy = .reloadIgnoringLocalCacheData
  if route != "latest"{
   r.httpMethod="POST";r.setValue("application/json",forHTTPHeaderField:"Content-Type")
   r.setValue(Session.read(),forHTTPHeaderField:"Authorization")
   r.httpBody=try JSONSerialization.data(withJSONObject:body)
  }
  let (d,response)=try await URLSession.shared.data(for:r)
  let c=(response as? HTTPURLResponse)?.statusCode
  guard c==200,let obj=try JSONSerialization.jsonObject(with:d) as? DataMap else{
   if c==401 || c==403{logout()}
   throw StoreError(c==403 ? "Доступ ограничен." : c==401 ? "Введи новый код из бота." : "Ошибка запроса. Проверь данные и подключение.")
  }
  return obj
 }
 func run(_ work:@escaping ()async throws->Void){
  if busy{return};busy=true;error=""
  Task{defer{busy=false};do{try await work()}catch{self.error=error.localizedDescription}}
 }
 func refresh()async throws{
  guard !installing,status.isEmpty,historical==nil else{return}
  let data=try await call("latest")
  guard !installing,historical==nil else{return}
  guard let v=data["version"] as? String,v.range(of:"^[0-9]+[.][0-9]+[.][0-9]+$",options:.regularExpression) != nil,
        let path=data["url"] as? String,URL(string:path)?.scheme=="https" else{throw StoreError("Нет стабильной сборки")}
  latest=v;version=v;url=path;digest=data["sha"] as? String ?? "";file=saved
  if !signingIn && !Session.read().isEmpty{try? await account(false)}
 }
 func signIn(){
  guard !signingIn else{return}
  let raw=code.lowercased()
  guard let range=raw.range(of:"(?<![a-z0-9])[a-f0-9]{12}(?![a-z0-9])",options:.regularExpression) else{
   error="Скопируй 12 символов из сообщения @unitytokbot. Код действует пять минут."
   return
  }
  code=String(raw[range]);signingIn=true;error=""
  Task{
   defer{signingIn=false}
   do{try await account(true)}
   catch{self.error=error.localizedDescription}
  }
 }
 func account(_ login:Bool)async throws{
  let d=try await call(login ? "login":"me",["code":code.trimmingCharacters(in:.whitespacesAndNewlines)])
  if let t=d["token"] as? String{Session.save(t)}
  if uid != d["uid"] as? String{displayName="";username="";profileDate = .distantPast}
  code="";uid=d["uid"] as? String ?? "";admin=d["admin"] as? Bool == true
  Task{await profile(force:login)}
 }
 func logout(){Session.save("");uid="";admin=false;displayName="";username="";profileDate = .distantPast;code=""}
 static var folder:URL {FileManager.default.urls(for:.cachesDirectory,in:.userDomainMask)[0].appendingPathComponent("UnityStoreIPA")}
 var saved:URL?{
  guard !version.isEmpty else{return nil}
  let path=Self.folder.appendingPathComponent("UnityTok-"+version+"-release.ipa")
  return FileManager.default.fileExists(atPath:path.path) ? path:nil
 }
 func choose(_ entry:StableIPA){
  guard !installing else{return}
  selectionID+=1;historical=entry;version=entry.id;url=entry.url;digest=entry.digest;file=saved
 }
 private func verify(_ tmp:URL,_ expected:String)async throws{
  try await Task.detached {
   _ = try PackageInfo.inspect(tmp)
   let f=try FileHandle(forReadingFrom:tmp);defer{try? f.close()}
   guard try f.read(upToCount:4)==Data([80,75,3,4]) else{throw StoreError("Загружен неверный формат")}
   try f.seek(toOffset:0)
   var h=SHA256()
   while let part=try f.read(upToCount:1048576), !part.isEmpty{h.update(data:part)}
   let hex=h.finalize().map{String(format:"%02x",$0)}.joined()
   if !expected.isEmpty && expected != "sha256:"+hex{throw StoreError("Контрольная сумма не совпала")}
  }.value
 }
 func obtain()async throws->URL{
  if let disk=saved {
   setStage("Проверка сохранённого IPA")
   defer{setStage("")}
   do{try await verify(disk,digest);return disk}
   catch{file=nil;try? FileManager.default.removeItem(at:disk)}
  }
  try await download()
  guard let file else{throw StoreError("Нет IPA")}
  return file
 }
 func download()async throws{
  guard let u=URL(string:url),u.scheme=="https" else{throw StoreError("Нет стабильной сборки")}
  let id=UUID()
  let expected=digest,release=version
  transfer=id;setStage("Загрузка UnityTok")
  defer{transfer=nil;setStage("")}
  func attempt()async throws->URL{
  let gauge=DownloadGauge{[weak self] done,total in
   Task{@MainActor in
    guard let self,self.transfer==id else{return}
    self.report(done,total)
   }
  }
  return try await gauge.fetch(u)
  }
  let tmp:URL
  do{tmp=try await attempt()}catch{
   setStage("Повторная загрузка")
   try await Task.sleep(nanoseconds:1_000_000_000)
   tmp=try await attempt()
  }
  defer{try? FileManager.default.removeItem(at:tmp)}
  transfer=nil
  setStage("Проверка SHA-256")
  try await verify(tmp,expected)
  let dir=Self.folder
  try FileManager.default.createDirectory(at:dir,withIntermediateDirectories:true)
  let path=dir.appendingPathComponent("UnityTok-"+release+"-release.ipa")
  if FileManager.default.fileExists(atPath:path.path){_ = try FileManager.default.replaceItemAt(path,withItemAt:tmp)}
  else{try FileManager.default.moveItem(at:tmp,to:path)}
  file=path
 }
}
struct Share:UIViewControllerRepresentable{
 let file:URL
 func makeUIViewController(context:Context)->UIActivityViewController{UIActivityViewController(activityItems:[file],applicationActivities:nil)}
 func updateUIViewController(_ controller:UIActivityViewController,context:Context){}
}

let graphite=Color(red:0.83,green:0.85,blue:0.91)
let surface=Color(red:0.16,green:0.17,blue:0.195)
let canvas=Color(red:0.055,green:0.057,blue:0.068)
let highlight=Color(red:0.26,green:0.28,blue:0.33)
let ink=Color(white:0.075)
let productImage:UIImage = Bundle.main.url(forResource:"unitytok",withExtension:"png").flatMap{UIImage(contentsOfFile:$0.path)} ?? UIImage(systemName:"cube.fill") ?? UIImage()
struct ProductIcon:View {
 let size:CGFloat
 var body:some View {
  Image(uiImage:productImage).renderingMode(.original).resizable().scaledToFit().frame(width:size,height:size)
   .clipShape(RoundedRectangle(cornerRadius:size*0.25,style:.continuous))
   .overlay(RoundedRectangle(cornerRadius:size*0.25,style:.continuous).stroke(.white.opacity(0.13)))
 }
}
let panel=Color(red:0.114,green:0.118,blue:0.137)
let muted=Color(red:0.74,green:0.75,blue:0.79)
private let tg=URL(string:"https://t.me/unitytok")!
extension View{
 func card(_ color:Color=panel)->some View{
  self.padding(18).frame(maxWidth:.infinity,alignment:.leading).background(color,in:RoundedRectangle(cornerRadius:29,style:.continuous))
   .overlay(RoundedRectangle(cornerRadius:29,style:.continuous).stroke(.white.opacity(0.055)))
 }
 func roundType(_ size:CGFloat,_ weight:Font.Weight = .bold)->some View{
  font(.system(size:size,weight:weight,design:.rounded))
 }
}
enum StoreMotion {
 static func navigation(_ reduced:Bool)->Animation {
  reduced ? .easeInOut(duration:0.18) : .spring(response:0.46,dampingFraction:0.78,blendDuration:0.1)
 }
 static func page(_ reduced:Bool,leading:Bool)->AnyTransition {
  if reduced{return .opacity}
  let edge:Edge=leading ? .leading:.trailing
  let anchor:UnitPoint=leading ? .leading:.trailing
  return .asymmetric(
   insertion:.move(edge:edge).combined(with:.scale(scale:0.91,anchor:anchor)).combined(with:.opacity),
   removal:.offset(x:leading ? -85:85).combined(with:.scale(scale:0.93,anchor:anchor)).combined(with:.opacity))
 }
 static let spring = Animation.interactiveSpring(response:0.41,dampingFraction:0.69,blendDuration:0.09)
 static let snap = Animation.interactiveSpring(response:0.32,dampingFraction:0.62,blendDuration:0.07)
 static func enter(_ reduced:Bool)->AnyTransition{
  reduced ? .opacity : .scale(scale:0.94,anchor:.top).combined(with:.offset(y:14)).combined(with:.opacity)
 }
}
struct ElasticButton:ButtonStyle {
 @Environment(\.accessibilityReduceMotion) private var reduced
 @Environment(\.isEnabled) private var enabled
 func makeBody(configuration:Configuration)->some View {
  let down=configuration.isPressed
  return configuration.label
   .contentShape(Rectangle())
   .scaleEffect(x:down && !reduced ? 0.974:1,y:down && !reduced ? 0.924:1)
   .opacity(!enabled ? 0.48 : down ? 0.77:1)
   .animation(reduced ? nil : down ? .easeOut(duration:0.085) : StoreMotion.snap,value:down)
 }
}
private struct CardArrival:ViewModifier {
 @Environment(\.accessibilityReduceMotion) var reduced
 @State private var entered=false
 let index:Int
 func body(content:Content)->some View{
  content
   .opacity(entered || reduced ? 1:0)
   .offset(y:entered || reduced ? 0:18)
   .scaleEffect(x:entered || reduced ? 1:0.95,y:entered || reduced ? 1:0.88,anchor:.top)
   .animation(reduced ? nil:StoreMotion.spring.delay(0.038*Double(index)),value:entered)
   .onAppear{entered=true}
 }
}
extension View {
 func arrive(_ index:Int)->some View{modifier(CardArrival(index:index))}
}

struct Flower:Shape {
 func path(in rect:CGRect)->Path{
  var path=Path()
  let r=min(rect.width,rect.height)*0.5
  for i in 0...240{
   let a=CGFloat(i)*CGFloat.pi/120
   let length=r*(0.94+0.06*cos(10*a))
   let p=CGPoint(x:rect.midX+cos(a)*length,y:rect.midY+sin(a)*length)
   if i==0{path.move(to:p)}else{path.addLine(to:p)}
  }
  path.closeSubpath()
  return path
 }
}
struct BadgeIcon:View {
 let icon:String
 var body:some View {
  Image(systemName:icon).roundType(20).foregroundColor(ink)
   .frame(width:48,height:48).background(graphite,in:Flower())
 }
}
struct Home:View {
 @StateObject private var m=Model()
 @Environment(\.scenePhase) private var phase
 @Environment(\.accessibilityReduceMotion) private var reduced
 @State private var settings=false
 @State private var notes=false
 @State private var publishOpen=false
 private var motion:Animation{StoreMotion.navigation(reduced)}
 var body:some View{
  ScrollViewReader{proxy in
   ScrollView{
    VStack(alignment:.leading,spacing:14){
     HStack{
      Text("UnityStore").roundType(28,.heavy)
      Spacer()
      Button{settings=true}label:{
       Image(systemName:"gearshape.fill").roundType(21).frame(width:48,height:48).background(surface,in:Circle())
      }.accessibilityLabel("Настройки")
     }.id("top").arrive(0)
     hero.arrive(1)
     InstallView(model:m).arrive(2)
     VStack(alignment:.leading,spacing:4){
      DisclosureGroup(isExpanded:$notes.animation(motion)){
       VersionNotes(version:m.version).roundType(15,.medium).foregroundColor(muted).padding(.vertical,12)
       Link("Журнал изменений",destination:URL(string:repo+"/blob/main/CHANGELOG.md")!)
      }label:{Label("Что нового",systemImage:"sparkles").roundType(17)}
       .padding(18).background(panel,in:RoundedRectangle(cornerRadius:18))
      ReleasePicker(latest:m.latest){entry in
       m.choose(entry);withAnimation(motion){proxy.scrollTo("top",anchor:.top)}
      }.padding(18).background(panel,in:RoundedRectangle(cornerRadius:18))
       .disabled(m.installing || m.latest.isEmpty || m.busy)
     }.clipShape(RoundedRectangle(cornerRadius:30)).arrive(3)
     if m.admin{publisher.disabled(m.installing)}
     HStack(spacing:6){
      Link(destination:tg){Label("Канал",systemImage:"paperplane.fill").frame(maxWidth:.infinity,minHeight:48).background(surface,in:Capsule())}
      Link(destination:URL(string:repo+"/tree/main/src")!){Label("Исходники",systemImage:"chevron.left.forwardslash.chevron.right").frame(maxWidth:.infinity,minHeight:48).background(surface,in:Capsule())}
     }.roundType(15).foregroundColor(graphite).arrive(4)
    }.padding(.horizontal,16).padding(.vertical,12)
   }.scrollDismissesKeyboard(.interactively)
    .onChange(of:m.installing){busy in
     if busy{withAnimation(motion){proxy.scrollTo("transfer",anchor:.center)}}
    }
    .refreshable{if !m.busy && !m.installing && m.historical==nil{do{try await m.refresh()}catch{m.error=error.localizedDescription}}}
    .onOpenURL{link in
     if link.host=="update",!m.installing,!m.busy{settings=false;latest();proxy.scrollTo("top",anchor:.top)}
    }
  }.background(canvas.ignoresSafeArea()).preferredColorScheme(.dark)
   .buttonStyle(ElasticButton()).tint(graphite).foregroundColor(.white)
   .sheet(isPresented:$settings){AccountSheet(m:m).presentationDetents([.medium,.large]).presentationDragIndicator(.visible)}
   .alert("UnityStore",isPresented:Binding(get:{!settings && !m.error.isEmpty},set:{if !$0{m.error=""}})){Button("ОК"){m.error=""}}message:{Text(m.error)}
   .task(id:phase == .active){
    guard phase == .active else{return}
    while !Task.isCancelled{
     if !m.busy && !m.installing && !m.signingIn && m.historical==nil{
      do{try await m.refresh()}catch{if !Task.isCancelled && m.version.isEmpty{m.error=error.localizedDescription}}
     }
     do{try await Task.sleep(nanoseconds:120_000_000_000)}catch{return}
    }
   }
 }
 func latest(){
  m.run{
   let previous=m.historical
   m.historical=nil
   do{try await m.refresh();m.selectionID+=1}catch{if previous?.id==m.version{m.historical=previous};throw error}
  }
 }
 var hero:some View{
  HStack(spacing:6){
   VStack(alignment:.leading,spacing:10){
    Text(m.historical==nil ? "СТАБИЛЬНАЯ ВЕРСИЯ":"АРХИВНАЯ ВЕРСИЯ").roundType(11,.heavy).tracking(0.9).lineLimit(1).minimumScaleFactor(0.7)
    Text("UnityTok").roundType(38,.heavy).lineLimit(1).minimumScaleFactor(0.6)
    if m.version.isEmpty{
     Button("Обновить"){latest()}.roundType(15).disabled(m.busy || m.installing)
    }else{
     HStack(spacing:8){
      Text(m.version).roundType(15,.heavy).padding(.horizontal,13).padding(.vertical,6).background(ink,in:Capsule()).foregroundColor(graphite)
      if m.historical != nil{Button("К новой"){latest()}.roundType(14).disabled(m.installing || m.busy)}
      else{Text("mentaldev").roundType(14,.medium).lineLimit(1).minimumScaleFactor(0.7)}
     }
    }
   }.layoutPriority(1)
   Spacer(minLength:0)
   ZStack{
    Flower().fill(highlight.opacity(0.22)).rotationEffect(.degrees(18)).scaleEffect(1.33)
    Flower().fill(ink)
    ProductIcon(size:68)
   }.frame(width:106,height:106).accessibilityHidden(true)
  }.foregroundColor(ink).padding(.vertical,23).padding(.horizontal,20)
   .background(alignment:.trailing){Flower().fill(.white.opacity(0.27)).frame(width:270,height:270).offset(x:105,y:-42)}
   .background(graphite).clipShape(RoundedRectangle(cornerRadius:36,style:.continuous))
 }
 var publisher:some View{
  DisclosureGroup(isExpanded:$publishOpen.animation(motion)){
   VStack(alignment:.leading,spacing:12){
    Text("Укажи новый номер сборки, версию и прямую HTTPS-ссылку на стабильный IPA.").roundType(14,.medium).foregroundColor(muted)
    releaseField("Номер сборки",$m.build).keyboardType(.numberPad)
    releaseField("Версия",$m.name)
    releaseField("HTTPS-ссылка на IPA",$m.link).keyboardType(.URL)
    Button{
     m.run{
      _ = try await m.call("publish",["build":m.build,"version":m.name,"url":m.link])
      try await m.refresh()
      m.error="Обновление опубликовано"
     }
    }label:{
     Label("Опубликовать",systemImage:"arrow.up.circle.fill").frame(maxWidth:.infinity,minHeight:50).foregroundColor(ink).background(graphite,in:Capsule())
    }.disabled(m.busy || Int(m.build)==nil || m.name.isEmpty || !m.link.hasPrefix("https://"))
   }.padding(.top,16)
  }label:{Label("Новый патч",systemImage:"shippingbox.fill").roundType(17)}.card()
 }
 func releaseField(_ hint:String,_ text:Binding<String>)->some View{
  TextField(hint,text:text).textInputAutocapitalization(.never).autocorrectionDisabled().padding(15)
   .background(.white.opacity(0.07),in:RoundedRectangle(cornerRadius:16))
 }

}
struct AccountSheet:View {
 @ObservedObject var m:Model
 @Environment(\.dismiss) var dismiss
 var loginBox:some View{
  VStack(alignment:.leading,spacing:13){
   Text("1. Запроси одноразовый код у бота.").roundType(15,.semibold)
   Link(destination:URL(string:"https://t.me/unitytokbot?start=login")!){
    HStack{Image(systemName:"paperplane.fill");Text("Открыть @unitytokbot");Spacer();Image(systemName:"arrow.up.right")}.padding(14).foregroundColor(graphite).background(graphite.opacity(0.1),in:Capsule())
   }
   Text("2. Вставь код в течение пяти минут.").roundType(15,.semibold)
   TextField("Код из 12 символов",text:$m.code)
    .textContentType(.oneTimeCode).keyboardType(.asciiCapable)
    .textInputAutocapitalization(.never).autocorrectionDisabled().privacySensitive()
    .font(.system(.body,design:.monospaced)).multilineTextAlignment(.center).submitLabel(.done).onSubmit{m.signIn()}
    .padding(.vertical,16).background(Color.black,in:RoundedRectangle(cornerRadius:15))
   Button{
    UIApplication.shared.sendAction(#selector(UIResponder.resignFirstResponder),to:nil,from:nil,for:nil)
    m.signIn()
   }label:{
    HStack{if m.signingIn{ProgressView().tint(ink)};Text(m.signingIn ? "Проверка кода…":"Привязать аккаунт")}
     .roundType(17).frame(maxWidth:.infinity,minHeight:50).foregroundColor(ink).background(graphite,in:Capsule())
   }.disabled(m.signingIn)
  }
 }


 var body:some View{
  ScrollView{
   VStack(alignment:.leading,spacing:16){
    HStack{
     BadgeIcon(icon:"person.fill")
     Text("Аккаунт").roundType(25,.heavy)
     Spacer()
     Button{dismiss()}label:{Image(systemName:"xmark").frame(width:44,height:44).background(surface,in:Circle())}.accessibilityLabel("Готово")
    }
    Text("Привязка Telegram пригодится для будущих функций UnityStore. Скачивать и устанавливать UnityTok можно без аккаунта.").roundType(15,.medium).foregroundColor(muted)
    if m.uid.isEmpty {loginBox.card()}
    else{
     VStack(alignment:.leading,spacing:8){
      Label(m.displayName.isEmpty ? "Telegram привязан":m.displayName,systemImage:"checkmark.seal.fill").roundType(19)
      if !m.username.isEmpty{Text("@"+m.username)}
      Text("ID "+m.uid).textSelection(.enabled).foregroundColor(muted)
      Button("Выйти из аккаунта"){m.logout()}.frame(minHeight:44)
     }.card()
    }
    if !m.error.isEmpty{Text(m.error).roundType(14).foregroundColor(graphite)}
    Text("UnityStore 1.1.1  ·  mentaldev").roundType(13).foregroundColor(muted).frame(maxWidth:.infinity)
   }.padding(20)
  }.background(canvas.ignoresSafeArea()).tint(graphite).foregroundColor(.white).buttonStyle(ElasticButton())
   .preferredColorScheme(.dark).onDisappear{m.code="";m.error=""}
 }

}
@main struct UnityStore:App{var body:some Scene{WindowGroup{Home()}}}
private struct VersionNotes:View {
 let version:String
 @State private var remote=""
 private var lines:[String] {
  let text=remote
  if text.isEmpty{return ["Полный список изменений доступен по ссылке ниже."]}
  let result=text.components(separatedBy:.newlines).filter{!$0.isEmpty}

  return result
 }
 var body:some View {
  VStack(alignment:.leading,spacing:10){
   ForEach(Array(lines.enumerated()),id:\.offset){entry in
    let line=entry.element
    if line.hasPrefix("- "){Text("• "+String(line.dropFirst(2))).fixedSize(horizontal:false,vertical:true)}
    else{Text(line.uppercased()).roundType(15,.heavy).foregroundColor(.white).padding(.top,8)}
   }
  }.task(id:version){
   remote=""
   guard version.first?.isNumber==true,let u=URL(string:"https://raw.githubusercontent.com/mendeveloperr/UnityTok-Source/main/CHANGELOG.md"),
    let (data,_)=try? await URLSession.shared.data(from:u),let text=String(data:data,encoding:.utf8),!Task.isCancelled else{return}
   var found=false,rows=[String]()
   for row in text.components(separatedBy:.newlines){
    let value=row.trimmingCharacters(in:.whitespaces)
    if value.hasPrefix("#"){
     if found{break}
     found=value.drop(while:{$0=="#" || $0==" "})=="UnityTok "+version
    }else if found && !value.isEmpty{rows.append(value)}
   }
   if rows.contains("Добавлено"){remote=rows.joined(separator:"\n")}
  }
 }
}

struct StableIPA:Identifiable{
 let id:String
 let url:String
 let digest:String
 static func published(_ entry:DataMap)->StableIPA?{
  guard entry["draft"] as? Bool == false,entry["prerelease"] as? Bool == false,
        let tag=entry["tag_name"] as? String,
        tag.range(of:"^v?[0-9]+\\.[0-9]+\\.[0-9]+$",options:.regularExpression) != nil else{return nil}
  let version=tag.hasPrefix("v") ? String(tag.dropFirst()):tag
  let file="UnityTok-"+version+"-release.ipa"
  guard let assets=entry["assets"] as? [DataMap],let asset=assets.first(where:{$0["name"] as? String==file}),
        let url=asset["browser_download_url"] as? String,url==repo+"/releases/download/"+tag+"/"+file else{return nil}
  return StableIPA(id:version,url:url,digest:asset["digest"] as? String ?? "")
 }
}
struct ReleasePicker:View{
 let latest:String
 let select:(StableIPA)->Void
 @State private var entries=[StableIPA]()
 @State private var expanded=false
 @State private var loading=false
 @State private var failed=false
 var body:some View{
  DisclosureGroup(isExpanded:$expanded){
   VStack(alignment:.leading,spacing:10){
    if loading{StoreWave(value:nil)}
    else if failed{Button("Повторить загрузку"){Task{await load()}}}
    else if entries.isEmpty{Text("Более ранних стабильных IPA пока нет.")}
    else{
     Text("Выбери версию для установки. Перед откатом сохрани важные данные.")
     ForEach(entries){entry in
      Button{select(entry)}label:{
       HStack{Text("UnityTok "+entry.id);Spacer();Image(systemName:"arrow.up.left.circle.fill")}.padding(14).background(.white.opacity(0.08),in:RoundedRectangle(cornerRadius:16))
      }
     }
    }
   }.padding(.top,10)
  }label:{Label("Предыдущие версии",systemImage:"clock.arrow.circlepath").foregroundColor(.white).roundType(16)}
   .task(id:expanded ? latest:""){if expanded{await load()}}
 }
 func load()async{
  loading=true;failed=false
  defer{loading=false}
  do{
   var result=[StableIPA]()
   for page in 1...10{
    let url=URL(string:"https://api.github.com/repos/mendeveloperr/UnityTok-Source/releases?per_page=100&page="+String(page))!
    let (data,response)=try await URLSession.shared.data(from:url)
    guard (response as? HTTPURLResponse)?.statusCode==200,let rows=try JSONSerialization.jsonObject(with:data) as? [DataMap] else{throw StoreError("GitHub недоступен")}
    for release in rows.compactMap(StableIPA.published) where release.id.compare(latest,options:.numeric) == .orderedAscending{
     if !result.contains(where:{$0.id==release.id}){result.append(release)}
    }
    if rows.count<100{break}
   }
   entries=result.sorted{$0.id.compare($1.id,options:.numeric) == .orderedDescending}
  }catch{failed=true}
 }
}
