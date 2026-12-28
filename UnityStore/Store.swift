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
// URLSession serializes delegate callbacks. Keep one file open and write each
// response at its validated offset, without a second copy of the IPA.
final class DownloadGauge:NSObject,URLSessionDataDelegate,@unchecked Sendable{
 private struct Part{
  let start:Int64
  var end:Int64 // exclusive, -1 for a full response of unknown length
  var written:Int64=0
  var accepted=false
  var retry=false
 }
 private let notify:(Int64,Int64)->Void
 private let path=FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
 private var output:FileHandle?
 private var result:CheckedContinuation<URL,Error>?
 private var parts=[Int:Part]()
 private var asset:URL?
 private var validator:String?
 private var next:Int64=0,total:Int64=0,received:Int64=0,last:Int64=0
 private let block:Int64
 init(block:Int64=24*1024*1024,_ notify:@escaping (Int64,Int64)->Void){
  self.block=block;self.notify=notify
 }
 func fetch(_ url:URL,parallel:Bool)async throws->URL{
  guard FileManager.default.createFile(atPath:path.path,contents:nil) else{throw StoreError("Нет места для IPA.")}
  do{output=try FileHandle(forWritingTo:path)}catch{try? FileManager.default.removeItem(at:path);throw error}
  return try await withCheckedThrowingContinuation{continuation in
   result=continuation
   let config=URLSessionConfiguration.ephemeral
   config.timeoutIntervalForRequest=60
   config.timeoutIntervalForResource=3600
   config.urlCache=nil
   let session=URLSession(configuration:config,delegate:self,delegateQueue:nil)
   start(session,url,Part(start:0,end:parallel ? min(block,4194304):-1))
  }
 }
 private func start(_ session:URLSession,_ url:URL,_ part:Part){
  var request=URLRequest(url:url)
  request.setValue("identity",forHTTPHeaderField:"Accept-Encoding")
  if part.end>0{
   request.setValue("bytes=\(part.start)-\(part.end-1)",forHTTPHeaderField:"Range")
   if let validator{request.setValue(validator,forHTTPHeaderField:"If-Range")}
  }
  let task=session.dataTask(with:request)
  parts[task.taskIdentifier]=part
  task.priority=URLSessionTask.highPriority
  task.resume()
 }
 private func fail(_ session:URLSession,_ error:Error){
  guard let continuation=result else{return}
  result=nil;session.invalidateAndCancel()
  try? output?.close();try? FileManager.default.removeItem(at:path)
  continuation.resume(throwing:error)
 }
 func urlSession(_ session:URLSession,dataTask:URLSessionDataTask,didReceive response:URLResponse,completionHandler:@escaping (URLSession.ResponseDisposition)->Void){
  let id=dataTask.taskIdentifier
  guard result != nil,var part=parts[id],let http=response as? HTTPURLResponse else{completionHandler(.cancel);return}
  let size=http.expectedContentLength
  let tag=http.value(forHTTPHeaderField:"ETag")
  if http.statusCode==200 && part.start==0{
   // A server or proxy ignoring Range has already sent the whole file.
   part.end=size;total=size
  }else if http.statusCode==206,part.end>0,
           let header=http.value(forHTTPHeaderField:"Content-Range"),
           let length=Int64(header.split(separator:"/").last ?? ""),length>1024,length<=3000000000,
           (total==0 || total==length),validator==nil || validator==tag,
           part.start<length,
           header=="bytes \(part.start)-\(min(length,part.end)-1)/\(length)",
           (size<0 || size==min(length,part.end)-part.start){
   part.end=min(length,part.end);total=length
   if part.start==0{
    asset=http.url;next=part.end
    if let tag,tag.hasPrefix("\""){validator=tag}
   }
  }else{
   completionHandler(.cancel)
   fail(session,StoreError("Сервер не подтвердил размер IPA или диапазон загрузки (HTTP \(http.statusCode))."))
   return
  }
  part.accepted=true;parts[id]=part
  completionHandler(.allow)
 }
 func urlSession(_ session:URLSession,dataTask:URLSessionDataTask,didReceive data:Data){
  let id=dataTask.taskIdentifier
  guard result != nil,var part=parts[id],part.accepted,let output else{return}
  let offset=part.start+part.written
  let end=offset+Int64(data.count)
  guard end<=3000000000,part.end<0 || end<=part.end else{fail(session,StoreError("Неверная длина IPA."));return}
  do{
   try output.seek(toOffset:UInt64(offset))
   try output.write(contentsOf:data)
  }catch{fail(session,error);return}
  part.written+=Int64(data.count);parts[id]=part;received+=Int64(data.count)
  if received-last>=524288{last=received;notify(received,total)}
 }
 func urlSession(_ session:URLSession,task:URLSessionTask,didCompleteWithError error:Error?){
  guard let continuation=result,let part=parts.removeValue(forKey:task.taskIdentifier) else{return}
  if error != nil || !part.accepted || (part.end>=0 && part.start+part.written != part.end){
   if let asset,!part.retry,part.start>0,part.start+part.written<part.end{
    start(session,asset,Part(start:part.start+part.written,end:part.end,retry:true))
   }else{fail(session,error ?? StoreError("Загрузка прервана."))}
   return
  }
  if let asset{
   while next<total && parts.count<3{
    let end=min(next+block,total)
    start(session,asset,Part(start:next,end:end));next=end
   }
  }
  guard parts.isEmpty else{return}
  guard received>1024,total<0 || received==total else{fail(session,StoreError("Файл неполный."));return}
  do{try output?.close()}catch{fail(session,error);return}
  result=nil;session.finishTasksAndInvalidate()
  notify(received,received)
  continuation.resume(returning:path)
 }
}
enum OneTimeCode {
 static func parse(_ text:String)->String?{
  let raw=text.lowercased()
  guard let range=raw.range(of:"(?<![a-z0-9])[a-f0-9]{12}(?![a-z0-9])",options:.regularExpression) else{return nil}
  return String(raw[range])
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
 @Published var accountError=""
 private var accountGeneration=0
 private var restoring=false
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
  let generation=accountGeneration
  let (d,response)=try await URLSession.shared.data(for:r)
  if route != "latest",generation != accountGeneration{throw CancellationError()}
  let c=(response as? HTTPURLResponse)?.statusCode
  guard c==200,let obj=try JSONSerialization.jsonObject(with:d) as? DataMap else{
   if (c==401 || c==403) && route != "login" && route != "latest"{logout()}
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

 }
 func restoreAccount() async{
  guard !restoring,!signingIn,!Session.read().isEmpty else{return}
  restoring=true
  defer{restoring=false}
  let generation=accountGeneration
  do{try await account(false,generation:generation)}
  catch{
   if !Task.isCancelled && generation==accountGeneration && uid.isEmpty{
    accountError="Не удалось загрузить профиль. Проверь подключение и повтори."
   }
  }
 }
 func signIn(){
  guard !signingIn else{return}
  guard let value=OneTimeCode.parse(code) else{
   accountError="Вставь код из 12 символов от @unitytokbot."
   return
  }
  accountGeneration+=1
  let generation=accountGeneration
  code=value;signingIn=true;accountError=""
  Task{
   defer{if generation==accountGeneration{signingIn=false}}
   do{try await account(true,generation:generation)}
   catch{if generation==accountGeneration{accountError=error.localizedDescription}}
  }
 }
 private func account(_ login:Bool,generation:Int)async throws{
  let d=try await call(login ? "login":"me",login ? ["code":code]:[:])
  guard generation==accountGeneration else{return}
  guard let id=d["uid"] as? String,!id.isEmpty else{throw StoreError("Профиль не найден.")}
  if login{
   guard let token=d["token"] as? String,!token.isEmpty else{throw StoreError("Запроси новый код.")}
   Session.save(token)
   code=""
  }
  if uid != id{displayName="";username="";profileDate = .distantPast}
  accountError="";uid=id;admin=d["admin"] as? Bool == true
  Task{await profile(force:login)}
 }
 func logout(){
  accountGeneration+=1;signingIn=false;accountError=""
  Session.save("");uid="";admin=false;displayName="";username="";profileDate = .distantPast;code=""
 }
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
  func attempt(parallel:Bool)async throws->URL{
  let gauge=DownloadGauge{[weak self] done,total in
   Task{@MainActor in
    guard let self,self.transfer==id else{return}
    self.report(done,total)
   }
  }
  return try await gauge.fetch(u,parallel:parallel)
  }
  let tmp:URL
  do{tmp=try await attempt(parallel:expected.hasPrefix("sha256:"))}catch{
   try Task.checkCancellation()
   setStage("Повторная загрузка")
   try await Task.sleep(nanoseconds:1_000_000_000)
   tmp=try await attempt(parallel:false)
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
enum StoreTint:Int,CaseIterable {
 case graphite,mint,iris,peach,sky
 var color:Color{
  switch self{
   case .graphite:return Color(red:0.83,green:0.86,blue:0.93)
   case .mint:return Color(red:0.63,green:0.9,blue:0.76)
   case .iris:return Color(red:0.81,green:0.74,blue:1)
   case .peach:return Color(red:1,green:0.76,blue:0.62)
   case .sky:return Color(red:0.61,green:0.82,blue:1)
  }
 }
 var name:String{["Графит","Мята","Сирень","Персик","Небо"][rawValue]}
}
private struct TintKey:EnvironmentKey{static let defaultValue=StoreTint.graphite.color}
extension EnvironmentValues{
 var storeAccent:Color{
  get{self[TintKey.self]}
  set{self[TintKey.self]=newValue}
 }
}
enum StoreTab:Int,CaseIterable{
 case home,settings
 var title:String{self == .home ? "Главная":"Настройки"}
 var symbol:String{self == .home ? "house":"gearshape"}
}
struct StoreTabBar:View{
 @Binding var tab:StoreTab
 @Namespace private var selection
 @Environment(\.accessibilityReduceMotion) private var reduced
 @Environment(\.storeAccent) private var accent
 var body:some View{
  HStack(spacing:4){
   ForEach(StoreTab.allCases,id:\.rawValue){item in
    let selected=tab==item
    Button{
     guard !selected else{return}
     UIApplication.shared.sendAction(#selector(UIResponder.resignFirstResponder),to:nil,from:nil,for:nil)
     withAnimation(StoreMotion.navigation(reduced)){tab=item}
    }label:{
     HStack(spacing:7){
      Image(systemName:item.symbol+(selected ? ".fill":"")).roundType(19,.semibold)
      Text(item.title).roundType(15,.bold).lineLimit(1).minimumScaleFactor(0.75)
     }.frame(maxWidth:.infinity,minHeight:52)
      .foregroundColor(selected ? ink:muted)
      .background{
       if selected{Capsule().fill(accent).matchedGeometryEffect(id:"page",in:selection)}
      }.contentShape(Capsule())
    }.accessibilityAddTraits(selected ? .isSelected:[])
   }
  }.padding(6).background(surface,in:Capsule())
   .overlay(Capsule().stroke(.white.opacity(0.08)))
   .shadow(color:.black.opacity(0.25),radius:12,y:6)
   .frame(maxWidth:460).padding(.horizontal,18).padding(.vertical,7)
   .background(LinearGradient(colors:[canvas.opacity(0),canvas,canvas],startPoint:.top,endPoint:.bottom).ignoresSafeArea(edges:.bottom))
 }
}

enum StoreUpdate {
 static let installed=Bundle.main.object(forInfoDictionaryKey:"CFBundleShortVersionString") as? String ?? "1.1.3"
 static func newer(_ entry:DataMap,than current:String)->StableIPA?{
  guard let item=StableIPA.published(entry,product:"UnityStore",repository:"https://github.com/mendeveloperr/UnityStore"),
        item.id.compare(current,options:.numeric) == .orderedDescending else{return nil}
  return item
 }
 static func latest()async throws->StableIPA?{
  let endpoint=URL(string:"https://api.github.com/repos/mendeveloperr/UnityStore/releases/latest")!
  var request=URLRequest(url:endpoint,cachePolicy:.reloadIgnoringLocalCacheData,timeoutInterval:10)
  request.setValue("UnityStore/"+installed,forHTTPHeaderField:"User-Agent")
  let (bytes,response)=try await URLSession.shared.data(for:request)
  guard (response as? HTTPURLResponse)?.statusCode==200,
        let entry=try JSONSerialization.jsonObject(with:bytes) as? DataMap else{throw StoreError("Обновление недоступно")}
  return newer(entry,than:installed)
 }
}

struct Home:View {
 @StateObject private var m=Model()
 @Environment(\.scenePhase) private var phase
 @Environment(\.accessibilityReduceMotion) private var reduced
 @State private var tab=StoreTab.home
 @State private var update:StableIPA?
 @State private var lastCheck=Date.distantPast
 @State private var dismissed=""
 @Environment(\.openURL) private var openURL
 @AppStorage("store.accent") private var tintID=0
 @State private var notes=false
 @State private var publishOpen=false
 @State private var keyboard=false
 private var graphite:Color{(StoreTint(rawValue:tintID) ?? .graphite).color}
 private var motion:Animation{StoreMotion.navigation(reduced)}
 var body:some View{
  ScrollViewReader{proxy in
   ZStack{
    // Keep the transfer task and the selected local files alive between pages.
    catalog(proxy).opacity(tab == .home ? 1:0)
     .allowsHitTesting(tab == .home).accessibilityHidden(tab != .home)
    if tab == .settings{
     AccountPage(m:m,tintID:$tintID).transition(StoreMotion.page(reduced,leading:false))
    }
   }
   .safeAreaInset(edge:.bottom,spacing:0){
    if !keyboard{StoreTabBar(tab:$tab)}
   }
   .onReceive(NotificationCenter.default.publisher(for:UIResponder.keyboardWillShowNotification)){_ in keyboard=true}
   .onReceive(NotificationCenter.default.publisher(for:UIResponder.keyboardWillHideNotification)){_ in keyboard=false}
   .onOpenURL{link in
    if link.scheme=="unitystore",link.host=="update",!m.installing,!m.busy{
     tab = .home;latest();proxy.scrollTo("top",anchor:.top)
    }
   }
  }
  .background(canvas.ignoresSafeArea()).preferredColorScheme(.dark)
  .buttonStyle(ElasticButton()).tint(graphite).foregroundColor(.white)
  .environment(\.storeAccent,graphite)
  .alert("UnityStore",isPresented:Binding(get:{tab == .home && !m.error.isEmpty},set:{if !$0{m.error=""}})){
   Button("ОК"){m.error=""}
  }message:{Text(m.error)}
  .alert("Новая версия UnityStore",isPresented:Binding(
   get:{update != nil && update?.id != dismissed && phase == .active && !m.installing && !m.busy && m.error.isEmpty && !keyboard},
   set:{if !$0,let update{dismissed=update.id}}),presenting:update){item in
    Button("Скачать IPA"){if let link=URL(string:item.url){openURL(link)}}
    Button("Позже",role:.cancel){}
  }message:{item in Text("Доступна UnityStore "+item.id+". Сейчас установлена "+StoreUpdate.installed+". Скачай IPA и установи его привычным способом.")}
  .task(id:phase == .active){
   guard phase == .active,Date().timeIntervalSince(lastCheck)>900 else{return}
   do{
    let release=try await StoreUpdate.latest()
    try Task.checkCancellation()
    lastCheck=Date();update=release
   }catch{/* An offline update check must not block local installation. */}
  }
  .task(id:phase == .active){
   guard phase == .active else{return}
   await m.restoreAccount()
  }
  .task(id:phase){
   while phase == .active && !Task.isCancelled{
    if !m.busy && !m.installing && m.historical==nil{
     do{try await m.refresh()}catch{if !Task.isCancelled && m.version.isEmpty{m.error=error.localizedDescription}}
    }
    do{try await Task.sleep(nanoseconds:120_000_000_000)}catch{return}
   }
  }
 }
 private func catalog(_ proxy:ScrollViewProxy)->some View{
  ScrollView{
   VStack(alignment:.leading,spacing:18){
    HStack(spacing:9){
     Image(systemName:"bag.fill").roundType(17).frame(width:36,height:36).foregroundColor(ink).background(graphite,in:Flower())
     Text("UnityStore").roundType(25,.heavy)
     Spacer()
     Button{latest()}label:{
      Image(systemName:"arrow.clockwise").roundType(18,.bold).foregroundColor(graphite).frame(width:44,height:44).background(panel,in:Circle())
     }.disabled(m.busy || m.installing).accessibilityLabel("Обновить каталог")
    }.id("top").arrive(0)
    VStack(spacing:5){
     hero
     DisclosureGroup(isExpanded:$notes.animation(motion)){
      VersionNotes(version:m.version).roundType(15,.medium).foregroundColor(muted).padding(.vertical,10)
      Link("Журнал изменений",destination:URL(string:repo+"/blob/main/CHANGELOG.md")!).frame(minHeight:44)
     }label:{Label("Что нового",systemImage:"sparkles").roundType(16)}
      .padding(.horizontal,18).padding(.vertical,15).background(graphite.opacity(0.14),in:RoundedRectangle(cornerRadius:11))
    }.clipShape(RoundedRectangle(cornerRadius:32,style:.continuous)).arrive(1)
    InstallView(model:m).arrive(2)
    ReleasePicker(latest:m.latest){entry in
     m.choose(entry);withAnimation(motion){proxy.scrollTo("top",anchor:.top)}
    }.padding(18).background(panel,in:RoundedRectangle(cornerRadius:24))
     .disabled(m.installing || m.latest.isEmpty || m.busy)
    if m.admin{publisher.disabled(m.installing)}
   }.padding(.horizontal,16).padding(.vertical,12).frame(maxWidth:560).frame(maxWidth:.infinity)
  }.scrollDismissesKeyboard(.interactively)
   .onChange(of:m.installing){busy in
    if busy{withAnimation(motion){proxy.scrollTo("transfer",anchor:.center)}}
   }
   .refreshable{if !m.busy && !m.installing && m.historical==nil{do{try await m.refresh()}catch{m.error=error.localizedDescription}}}
 }
 func latest(){
  m.run{
   let previous=m.historical
   m.historical=nil
   do{try await m.refresh();if previous != nil{m.selectionID+=1}}catch{if previous?.id==m.version{m.historical=previous};throw error}
  }
 }
 var hero:some View{
  HStack(spacing:10){
   VStack(alignment:.leading,spacing:9){
    HStack(spacing:6){
     Circle().fill(ink).frame(width:7,height:7)
     Text(m.historical==nil ? "Стабильная версия":"Архивная версия").roundType(13).lineLimit(1).minimumScaleFactor(0.75)
    }
    Text("UnityTok").roundType(37,.heavy).lineLimit(1).minimumScaleFactor(0.7)
    HStack(spacing:9){
     if m.version.isEmpty{ProgressView().tint(ink);Text("Загрузка…").roundType(14)}
     else{
      Text(m.version).roundType(14,.heavy).monospacedDigit().padding(.horizontal,11).padding(.vertical,5).background(ink,in:Capsule()).foregroundColor(graphite)
      if m.historical != nil{Button("К новой"){latest()}.roundType(14).disabled(m.installing || m.busy)}
      else{Text("mentaldev").roundType(14,.semibold)}
     }
    }.lineLimit(1).minimumScaleFactor(0.7)
   }.layoutPriority(1)
   Spacer(minLength:0)
   ZStack{
    Flower().fill(ink.opacity(0.14)).rotationEffect(.degrees(18)).scaleEffect(1.34)
    Flower().fill(ink)
    ProductIcon(size:65)
   }.frame(width:100,height:100).accessibilityHidden(true)
  }.foregroundColor(ink).padding(.vertical,20).padding(.horizontal,20)
   .background(alignment:.trailing){Flower().fill(.white.opacity(0.27)).frame(width:238,height:238).offset(x:62,y:-11)}
   .background(graphite).clipShape(RoundedRectangle(cornerRadius:12,style:.continuous))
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
struct AccountPage:View{
 @ObservedObject var m:Model
 @Binding var tintID:Int
 @Environment(\.storeAccent) private var accent
 @Environment(\.accessibilityReduceMotion) private var reduced
 @FocusState private var entering:Bool
 @State private var confirmLogout=false
 private var selected:StoreTint{StoreTint(rawValue:tintID) ?? .graphite}
 var body:some View{
  ScrollView{
   VStack(alignment:.leading,spacing:18){
    Text("Настройки").roundType(31,.heavy).frame(minHeight:44).padding(.leading,4)
    VStack(alignment:.leading,spacing:15){
     HStack(spacing:13){
      ZStack{
       Flower().fill(accent)
       Image(systemName:m.uid.isEmpty ? "paperplane.fill":"person.fill.checkmark").roundType(25,.bold).foregroundColor(ink)
      }.frame(width:62,height:62)
      VStack(alignment:.leading,spacing:5){
       Text(m.uid.isEmpty ? "Telegram":m.displayName.isEmpty ? "Telegram привязан":m.displayName)
        .roundType(22,.heavy).lineLimit(2).minimumScaleFactor(0.75)
       if m.uid.isEmpty{Text("Профиль не привязан").roundType(14,.medium).foregroundColor(muted)}
       else{
        Text(m.username.isEmpty ? "ID "+m.uid:"@"+m.username+" · "+m.uid).roundType(14).foregroundColor(muted).textSelection(.enabled)
       }
      }
     }
     if m.uid.isEmpty{loginBox}
     else{
      Button{confirmLogout=true}label:{
       Label("Выйти из аккаунта",systemImage:"rectangle.portrait.and.arrow.right")
        .roundType(15).foregroundColor(accent).frame(maxWidth:.infinity,minHeight:48).background(surface,in:Capsule())
      }
     }
    }.card().arrive(0)
    VStack(alignment:.leading,spacing:15){
     HStack{
      Text("Акцент").roundType(20,.heavy)
      Spacer()
      Text(selected.name).roundType(14).foregroundColor(accent)
     }
     HStack(spacing:2){
      ForEach(StoreTint.allCases,id:\.rawValue){choice in
       Button{
        withAnimation(reduced ? nil:StoreMotion.snap){tintID=choice.rawValue}
       }label:{
        ZStack{
         if choice==selected{
          Flower().fill(choice.color).rotationEffect(.degrees(9))
          Image(systemName:"checkmark").roundType(17,.heavy).foregroundColor(ink)
         }else{Circle().fill(choice.color).padding(5)}
        }.frame(width:44,height:44).frame(maxWidth:.infinity)
       }.accessibilityLabel(choice.name).accessibilityAddTraits(choice==selected ? .isSelected:[])
      }
     }
    }.card().arrive(1)
    VStack(spacing:4){
     resource("Канал UnityTok","paperplane.fill",tg)
     resource("Исходный код UnityTok","chevron.left.forwardslash.chevron.right",URL(string:repo+"/tree/main/src")!)
    }.clipShape(RoundedRectangle(cornerRadius:27,style:.continuous)).arrive(2)
    Text("UnityStore "+StoreUpdate.installed+"  ·  mentaldev").roundType(13).foregroundColor(muted).frame(maxWidth:.infinity)
   }.padding(.horizontal,16).padding(.vertical,12).frame(maxWidth:560).frame(maxWidth:.infinity)
  }.scrollDismissesKeyboard(.interactively)
   .refreshable{await m.restoreAccount()}
   .task{if m.uid.isEmpty{await m.restoreAccount()}else{await m.profile()}}
   .confirmationDialog("Выйти из UnityStore?",isPresented:$confirmLogout,titleVisibility:.visible){
    Button("Выйти",role:.destructive){m.logout()}
    Button("Отмена",role:.cancel){}
   }
 }
 private func resource(_ title:String,_ symbol:String,_ url:URL)->some View{
  Link(destination:url){
   HStack(spacing:12){
    Image(systemName:symbol).foregroundColor(accent).frame(width:24)
    Text(title).roundType(16,.semibold).multilineTextAlignment(.leading)
    Spacer(minLength:0)
    Image(systemName:"arrow.up.right").roundType(14).foregroundColor(muted)
   }.padding(.horizontal,18).frame(minHeight:56).background(panel,in:RoundedRectangle(cornerRadius:11))
  }
 }
 private var loginBox:some View{
  VStack(alignment:.leading,spacing:12){
   Text("Привязка понадобится для будущих функций UnityStore. Установить UnityTok можно без аккаунта.")
    .roundType(15,.medium).foregroundColor(muted).fixedSize(horizontal:false,vertical:true)
   Link(destination:URL(string:"https://t.me/unitytokbot?start=login")!){
    HStack{Image(systemName:"paperplane.fill");Text("Получить код в Telegram");Spacer(minLength:2);Image(systemName:"arrow.up.right")}
     .roundType(15).padding(.horizontal,15).frame(minHeight:50).foregroundColor(accent).background(accent.opacity(0.13),in:Capsule())
   }
   TextField("Код из 12 символов",text:$m.code)
    .focused($entering).textContentType(.oneTimeCode).keyboardType(.asciiCapable)
    .textInputAutocapitalization(.never).autocorrectionDisabled().privacySensitive()
    .font(.system(.body,design:.monospaced)).multilineTextAlignment(.center).submitLabel(.done).onSubmit{submit()}
    .padding(.vertical,15).background(canvas,in:RoundedRectangle(cornerRadius:18))
    .overlay(RoundedRectangle(cornerRadius:18).stroke(entering ? accent:highlight,lineWidth:1.5))
    .disabled(m.signingIn)
    .onChange(of:m.code){_ in if entering{m.accountError=""}}
   if !m.accountError.isEmpty{
    Text(m.accountError).roundType(14).foregroundColor(Color(red:1,green:0.74,blue:0.72)).fixedSize(horizontal:false,vertical:true)
   }else{
    Text("Код действует 5 минут.").roundType(13,.medium).foregroundColor(muted).padding(.leading,5)
   }
   Button{submit()}label:{
    HStack{if m.signingIn{ProgressView().tint(ink)};Text(m.signingIn ? "Проверка кода…":"Привязать профиль")}
     .roundType(17).frame(maxWidth:.infinity,minHeight:52).foregroundColor(ink).background(accent,in:Capsule())
   }.disabled(m.signingIn || m.code.trimmingCharacters(in:.whitespacesAndNewlines).isEmpty)
  }
 }
 private func submit(){entering=false;m.signIn()}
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
   if !rows.isEmpty{remote=rows.joined(separator:"\n")}
  }
 }
}

struct StableIPA:Identifiable{
 let id:String
 let url:String
 let digest:String
 static func published(_ entry:DataMap,product:String="UnityTok",repository:String=repo)->StableIPA?{
  guard entry["draft"] as? Bool == false,entry["prerelease"] as? Bool == false,
        let tag=entry["tag_name"] as? String,
        tag.range(of:"^v?[0-9]+\\.[0-9]+\\.[0-9]+$",options:.regularExpression) != nil else{return nil}
  let version=tag.hasPrefix("v") ? String(tag.dropFirst()):tag
  let file=product+"-"+version+"-release.ipa"
  guard let assets=entry["assets"] as? [DataMap],let asset=assets.first(where:{$0["name"] as? String==file}),
        let url=asset["browser_download_url"] as? String,url==repository+"/releases/download/"+tag+"/"+file else{return nil}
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
    for release in rows.compactMap({StableIPA.published($0)}) where release.id.compare(latest,options:.numeric) == .orderedAscending{
     if !result.contains(where:{$0.id==release.id}){result.append(release)}
    }
    if rows.count<100{break}
   }
   entries=result.sorted{$0.id.compare($1.id,options:.numeric) == .orderedDescending}
  }catch{failed=true}
 }
}
