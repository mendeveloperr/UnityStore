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
final class DownloadGauge:NSObject,URLSessionTaskDelegate,@unchecked Sendable{
 private var observation:NSKeyValueObservation?
 let notify:(Int64,Int64)->Void
 init(_ notify:@escaping (Int64,Int64)->Void){self.notify=notify}
 func urlSession(_ session:URLSession,didCreateTask task:URLSessionTask){
  observation=task.progress.observe(\.completedUnitCount,options:[.initial,.new]){[weak self] value,_ in
   self?.notify(value.completedUnitCount,value.totalUnitCount)
  }
 }
}
@MainActor final class Model:ObservableObject{
 @Published var version=""
 @Published var url=""
 @Published var digest=""
 @Published var uid=""
 @Published var displayName=""
 @Published var username=""
 @Published var photo:UIImage?
 @Published var photoHint=""
 private var profileDate=Date.distantPast
 func profile(force:Bool=false)async{
  guard !uid.isEmpty,force || Date().timeIntervalSince(profileDate)>300 else{return}
  let requested=uid
  for attempt in 0...1{
   if attempt==1{try? await Task.sleep(nanoseconds:950_000_000)}
   guard requested==uid,!Task.isCancelled else{return}
   guard let d=try? await call("profile"),requested==uid,d["uid"] as? String==requested else{continue}
   displayName=d["name"] as? String ?? displayName
   username=d["username"] as? String ?? username
   if let raw=d["photo"] as? String,let data=Data(base64Encoded:raw),let image=UIImage(data:data){
    photoHint="";photo=image;profileDate=Date();return
   }
   if attempt==1{photoHint="Telegram не передал фото. Можно отправить фото боту с подписью /avatar и нажать «Обновить профиль».";profileDate=Date()}
  }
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
  guard status.isEmpty else{return}
  let data=try await call("latest")
  version=data["version"] as? String ?? "";url=data["url"] as? String ?? "";digest=data["sha"] as? String ?? ""
  file=saved
  if !signingIn && !Session.read().isEmpty{try await account(false)}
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
  if uid != d["uid"] as? String{photoHint="";photo=nil;displayName="";username="";profileDate = .distantPast}
  code="";uid=d["uid"] as? String ?? "";admin=d["admin"] as? Bool == true
  Task{await profile(force:login)}
 }
 func logout(){Session.save("");uid="";admin=false;displayName="";username="";photo=nil;profileDate = .distantPast;code=""}
 static var folder:URL {FileManager.default.urls(for:.cachesDirectory,in:.userDomainMask)[0].appendingPathComponent("UnityStoreIPA")}
 var saved:URL?{
  guard !version.isEmpty else{return nil}
  let path=Self.folder.appendingPathComponent("UnityTok-"+version+"-release.ipa")
  return FileManager.default.fileExists(atPath:path.path) ? path:nil
 }
 func clear()throws{
  if FileManager.default.fileExists(atPath:Self.folder.path){try FileManager.default.removeItem(at:Self.folder)}
  file=nil
 }
 func download()async throws{
  guard let u=URL(string:url),u.scheme=="https" else{throw StoreError("Нет стабильной сборки")}
  let id=UUID()
  let expected=digest,release=version
  transfer=id;setStage("Загрузка UnityTok")
  defer{transfer=nil;setStage("")}
  let gauge=DownloadGauge{[weak self] done,total in
   Task{@MainActor in
    guard let self,self.transfer==id else{return}
    self.report(done,total)
   }
  }
  let (tmp,res)=try await URLSession.shared.download(from:u,delegate:gauge)
  transfer=nil
  guard (res as? HTTPURLResponse)?.statusCode==200 else{throw StoreError("Не удалось скачать IPA")}
  setStage("Проверка SHA-256")
  try await Task.detached {
   let f=try FileHandle(forReadingFrom:tmp);defer{try? f.close()}
   guard try f.read(upToCount:4)==Data([80,75,3,4]) else{throw StoreError("Загружен неверный формат")}
   try f.seek(toOffset:0)
   var h=SHA256()
   while let part=try f.read(upToCount:1048576), !part.isEmpty{h.update(data:part)}
   let hex=h.finalize().map{String(format:"%02x",$0)}.joined()
   if !expected.isEmpty && expected != "sha256:"+hex{throw StoreError("Контрольная сумма не совпала")}
  }.value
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

let graphite=Color(white:0.78)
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
let panel=Color(white:0.095)
let muted=Color(white:0.68)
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
struct Home:View{
 @Namespace private var navigation
 @Environment(\.accessibilityReduceMotion) var reduced
 private var motion:Animation{StoreMotion.navigation(reduced)}

 @StateObject var m=Model()
 private enum Page:Int {case store,settings,product,notes}
 @State private var page:Page = .store
 private var settings:Bool{page == .settings}
 private var detail:Bool{page == .product || page == .notes}
 private func navigate(_ destination:Page,openAccount:Bool=false){
  withAnimation(motion){
   if openAccount{account=true}
   page=destination
  }
 }
 private func screen<Content:View>(_ destination:Page,@ViewBuilder content:()->Content)->some View {
  ScrollView{
   VStack(alignment:.leading,spacing:15){content()}
    .padding(.horizontal,16).padding(.top,6).padding(.bottom,24)
  }.scrollDismissesKeyboard(.interactively)
   .frame(maxWidth:.infinity,maxHeight:.infinity)
   .transition(StoreMotion.page(reduced,leading:destination == .store))
   .zIndex(Double(destination.rawValue)+1)
 }
 @State var account=false
 @State var show=false
 @State var install=false
 @State var expanded=true
 @State var help=false
 @AppStorage("store.auto") var auto=true
 @Environment(\.scenePhase) var phase
 var version:String{m.version.isEmpty ? "Проверка…":m.version}
 var body:some View{
  ZStack{
   LinearGradient(colors:[Color(white:0.083),Color(white:0.019)],startPoint:.topLeading,endPoint:.bottomTrailing).ignoresSafeArea()
   VStack(spacing:0){
    header.id(page).transition(reduced ? .opacity:.opacity.combined(with:.offset(y:-14)))
     .padding(.horizontal,16).padding(.vertical,12)
    ZStack(alignment:.top){
     switch page{
     case .store:screen(.store){catalog}
     case .settings:screen(.settings){preferences}
     case .product:screen(.product){product}
     case .notes:screen(.notes){releaseNotes.card().arrive(0);launch.arrive(1)}
     }
    }.clipped().animation(motion,value:page)
    if !detail{
     HStack(spacing:5){
      tab(false,"Магазин","bag.fill")
      tab(true,"Настройки","gearshape.fill")
     }.padding(7).background(.ultraThinMaterial,in:RoundedRectangle(cornerRadius:30)).padding(.horizontal,16).padding(.vertical,8)
      .transition(reduced ? .opacity : .move(edge:.bottom).combined(with:.opacity))
    }
   }.animation(motion,value:page)
  }.buttonStyle(ElasticButton()).preferredColorScheme(.dark).tint(graphite).foregroundStyle(Color.white)
   .alert("UnityStore",isPresented:Binding(get:{!m.error.isEmpty},set:{if !$0{m.error=""}})){Button("ОК"){m.error=""}}message:{Text(m.error)}
   .sheet(isPresented:$install){InstallView(model:m).preferredColorScheme(.dark)}
   .sheet(isPresented:$show){if let url=m.file{Share(file:url)}}
   .onAppear{m.run{try await m.refresh()}}
   .onChange(of:phase){p in if p == .active && auto && !m.signingIn{m.run{try await m.refresh()}}}
   .onOpenURL{url in if url.host=="update"{navigate(.product);m.run{try await m.refresh()}}}
 }
 func tab(_ selected:Bool,_ title:String,_ symbol:String)->some View{
  Button{navigate(selected ? .settings:.store)}label:{
   HStack(spacing:9){Image(systemName:symbol).rotationEffect(.degrees(!reduced && selected && settings ? 60:0)).scaleEffect(!reduced && settings==selected ? 1.14:1);Text(title).lineLimit(1).minimumScaleFactor(0.75)}.frame(maxWidth:.infinity)
    .roundType(15,.heavy).frame(height:52)
    .foregroundColor(settings==selected ? ink:.white).background{
     if settings==selected{
      Capsule().fill(graphite).matchedGeometryEffect(id:"tab",in:navigation)
     }
    }
  }.accessibilityLabel(title)
 }
 var header:some View{
  HStack(spacing:10){
   if detail{
    Button{navigate(.store)}label:{Image(systemName:"arrow.left").frame(width:40,height:44)}.accessibilityLabel("Назад")
    ProductIcon(size:34);Text(page == .notes ? "Что нового":"UnityTok")
   }else if settings{Text("Настройки")}
   else{
    Text("UnityStore").lineLimit(1).minimumScaleFactor(0.66)
   }
   Spacer()
   if m.busy{ProgressView()}
   if !detail && !settings{
    Button{navigate(.settings,openAccount:true)}label:{
     userAvatar(38).frame(width:44,height:44)
    }.accessibilityLabel("Аккаунт")
   }
  }.roundType(26,.heavy)
 }
 func icon(_ n:CGFloat)->some View{ProductIcon(size:n)}
 var author:some View{HStack(spacing:0){Text("mentaldev").roundType(16,.bold).foregroundStyle(LinearGradient(colors:[graphite,Color(white:0.58)],startPoint:.leading,endPoint:.trailing))}}
 var cover:some View{
  StoreCover(detail:detail,version:version)
 }
 private struct StoreCover:View {
  let detail:Bool
  let version:String
  @Environment(\.accessibilityReduceMotion) var reduced
  @State private var unfolded=false
  var body:some View{
  VStack(alignment:.leading,spacing:14){
   HStack{
    Label(version,systemImage:"checkmark.seal.fill").roundType(14).padding(.horizontal,14).padding(.vertical,9).background(ink,in:Capsule())
    Spacer()
    Image(systemName:detail ? "iphone":"arrow.up.right").roundType(19).foregroundColor(ink)
   }
   HStack(spacing:14){
    ProductIcon(size:detail ? 74:92)
     .rotationEffect(.degrees(unfolded || reduced ? 0 : -10))
     .scaleEffect(unfolded || reduced ? 1:0.76)
     .animation(reduced ? nil:StoreMotion.spring.delay(0.055),value:unfolded)
    VStack(alignment:.leading,spacing:4){
     Text("UnityTok").roundType(35,.heavy).minimumScaleFactor(0.65).lineLimit(1)
     Text("mentaldev").roundType(16,.semibold)
    }.foregroundColor(ink)
   }.padding(.top,detail ? 6:42)
   Text("Твоя лента, темы и управление видео.").roundType(16,.medium).foregroundColor(ink)
  }.padding(22).frame(maxWidth:.infinity,alignment:.leading)
   .background{
    ZStack{
     LinearGradient(colors:[Color(white:0.93),Color(white:0.63)],startPoint:.topLeading,endPoint:.bottomTrailing)
     GeometryReader{geo in
      ForEach(0..<9,id:\.self){i in
       RoundedRectangle(cornerRadius:52).stroke(.white.opacity(0.32),lineWidth:2)
        .frame(width:210,height:210).rotationEffect(.degrees(Double(i)*(unfolded || reduced ? 6:1)+(detail ? 38:16)))
        .position(x:geo.size.width-20,y:12)
        .animation(reduced ? nil:StoreMotion.spring.delay(Double(i)*0.019),value:unfolded)
      }
     }
    }
   }.clipShape(RoundedRectangle(cornerRadius:36,style:.continuous)).onAppear{unfolded=true}
 }
 }
 var launch:some View{
  Button{install=true}label:{
   HStack(spacing:14){
    Image(systemName:m.file==nil ? "arrow.down":"checkmark").roundType(21).foregroundColor(ink).frame(width:48,height:48).background(graphite,in:Circle())
    VStack(alignment:.leading,spacing:4){
     Text(m.file==nil ? "Установить UnityTok":"Продолжить установку").roundType(17)
     Text(m.file==nil ? "Выбрать способ":"IPA уже загружен").roundType(14,.medium).foregroundColor(muted)
    }
    Spacer();Image(systemName:"chevron.right")
   }.padding(14).background(Color(white:0.14),in:RoundedRectangle(cornerRadius:26))
  }.disabled(m.url.isEmpty || m.busy)
 }
 func tile(_ symbol:String,_ title:String,_ subtitle:String)->some View{
  VStack(alignment:.leading,spacing:5){
   Image(systemName:symbol).roundType(22).padding(.bottom,19)
   Text(title).roundType(17).lineLimit(1).minimumScaleFactor(0.7)
   Text(subtitle).roundType(13,.medium).foregroundColor(muted)
  }.card()
 }
 @ViewBuilder var catalog:some View{
   Button{navigate(.product)}label:{cover}.buttonStyle(ElasticButton()).arrive(0)
   launch.arrive(1)
   HStack(spacing:10){
    Button{navigate(.notes)}label:{tile("sparkles","Что нового",version)}.arrive(2)
    Link(destination:tg){tile("paperplane.fill","Telegram","@unitytok")}.arrive(3)
   }.buttonStyle(ElasticButton())
   Link(destination:URL(string:repo+"/tree/main/src")!){
    HStack{Image(systemName:"chevron.left.forwardslash.chevron.right");Text("Исходники UnityTok");Spacer();Image(systemName:"arrow.up.right")}.roundType(15).padding(18).foregroundColor(graphite)
   }
 }
 @ViewBuilder var product:some View{
  cover.arrive(0)
  launch.arrive(1)
  VStack(alignment:.leading,spacing:10){
   Text("Описание").roundType(19)
   Text("Настрой ленту TikTok под себя. Выбирай оформление, меняй скорость видео и сохраняй ролики и фотографии. Мод уже встроен в IPA. Выбери установку через AltStore Classic, свой сертификат или экспорт IPA.").roundType(16,.medium).foregroundColor(muted)
  }.card().arrive(2)
  HStack(spacing:10){
   Link(destination:tg){Label("Telegram",systemImage:"paperplane.fill").padding(.horizontal,16).frame(height:44).overlay(Capsule().stroke(graphite.opacity(0.55)))}
   Link(destination:URL(string:repo+"/tree/main/src")!){Label("Исходники",systemImage:"chevron.left.forwardslash.chevron.right").padding(.horizontal,16).frame(height:44).overlay(Capsule().stroke(graphite.opacity(0.55)))}
  }.roundType(15).foregroundColor(graphite).minimumScaleFactor(0.8)
  DisclosureGroup(isExpanded:$expanded.animation(motion)){
   releaseNotes.transition(StoreMotion.enter(reduced))
  }label:{Text("Что нового").roundType(19)}.card().animation(motion,value:expanded)
 }
 var releaseNotes:some View{
   VStack(alignment:.leading,spacing:9){
    Text("UnityTok "+version)
    VersionNotes(version:version)
    Link("История версий",destination:URL(string:repo+"/blob/main/CHANGELOG.md")!)
   }.roundType(15,.medium).foregroundColor(muted).frame(maxWidth:.infinity,alignment:.leading).padding(.top,6)
 }
 func title(_ text:String)->some View{Text(text.uppercased()).roundType(13,.heavy).tracking(1.6).foregroundColor(muted).padding(.leading,12).padding(.top,9)}
 func row(_ symbol:String,_ text:String,_ caption:String="")->some View{
  HStack(spacing:13){
   Image(systemName:symbol).frame(width:46,height:46).foregroundColor(ink).background(graphite,in:RoundedRectangle(cornerRadius:17))
   VStack(alignment:.leading,spacing:3){Text(text).roundType(17);if !caption.isEmpty{Text(caption).roundType(14,.medium).foregroundColor(muted)}}
  }
 }
 func userAvatar(_ size:CGFloat)->some View{
  ZStack{
   Circle().fill(graphite.opacity(0.13))
   if let photo=m.photo{
    Image(uiImage:photo).renderingMode(.original).resizable().scaledToFill().frame(width:size,height:size)
   }else if !m.displayName.isEmpty{
    Text(m.displayName.split(separator:" ").prefix(2).map{String($0.prefix(1))}.joined().uppercased()).roundType(size*0.36).foregroundColor(graphite)
   }else{Image(systemName:m.uid.isEmpty ? "paperplane.fill":"person.fill").roundType(size*0.43).foregroundColor(graphite)}
  }.frame(width:size,height:size).clipShape(Circle()).overlay(Circle().stroke(graphite.opacity(0.22)))
 }
 var identity:some View{
  VStack(alignment:.leading,spacing:16){
   Button{withAnimation(motion){account.toggle()}}label:{
    HStack(spacing:14){
     userAvatar(58)
     VStack(alignment:.leading,spacing:5){
      Text(m.uid.isEmpty ? "Войти через Telegram":m.displayName.isEmpty ? "Telegram":m.displayName).roundType(19).lineLimit(2)
      Text(m.uid.isEmpty ? "Привязать аккаунт":m.username.isEmpty ? "ID "+m.uid:"@"+m.username).roundType(14,.medium).foregroundColor(muted)
     }
     Spacer()
     Image(systemName:"chevron.down").rotationEffect(.degrees(account ? 180:0)).foregroundColor(muted)
    }.contentShape(Rectangle())
   }.buttonStyle(ElasticButton())
   if account{
    VStack(alignment:.leading,spacing:14){
    Divider()
    if m.uid.isEmpty{loginBox}else{
     if !m.photoHint.isEmpty{Text(m.photoHint).roundType(13,.medium).foregroundColor(muted)}
     HStack{Label(m.admin ? "Администратор":"Аккаунт привязан",systemImage:"checkmark.seal.fill").foregroundColor(graphite);Spacer();Text("ID "+m.uid).foregroundColor(muted)}.roundType(13)
     HStack{
      Button("Обновить профиль"){Task{await m.profile(force:true)}}.tint(graphite)
      Spacer()
      Button("Выйти",role:.destructive){m.logout()}.tint(.red)
     }.buttonStyle(.bordered)
    }
    }.transition(StoreMotion.enter(reduced))
   }
  }.card().animation(motion,value:m.uid).animation(motion,value:account)
 }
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
 @ViewBuilder var preferences:some View{
  title("Аккаунт")
  identity.arrive(0)
  if m.admin{
   title("Управление")
   VStack(spacing:12){
    TextField("Номер сборки",text:$m.build).keyboardType(.numberPad)
    TextField("Версия",text:$m.name)
    TextField("HTTPS-ссылка на IPA",text:$m.link).textInputAutocapitalization(.never)
    Button("Опубликовать"){m.run{_ = try await m.call("publish",["build":m.build,"version":m.name,"url":m.link]);try await m.refresh();m.error="Обновление опубликовано"}}
   }.textFieldStyle(.roundedBorder).card()
  }
  title("Установка")
  Button{install=true}label:{row("signature","Подпись и установка","Apple ID, сертификат или IPA").card()}.arrive(1)
  title("Обновления")
  VStack(alignment:.leading,spacing:16){
   Toggle(isOn:$auto){row("bell.fill","Автопроверка","При возврате в магазин")}.tint(graphite)
   Divider()
   Button{m.run{try await m.refresh();m.error="Доступна версия "+version}}label:{row("arrow.clockwise","Проверить сейчас")}.disabled(m.busy)
  }.card().arrive(2)
  title("Хранилище")
  Button{do{try m.clear()}catch{m.error=error.localizedDescription}}label:{
   row("trash","Очистить загрузки",m.file==nil ? "Нет текущей загрузки":"UnityTok "+version).card()
  }.disabled(m.busy)
  title("Помощь")
  DisclosureGroup(isExpanded:$help.animation(motion)){Text("Подпись нужна, чтобы iOS могла проверить приложение. Для Apple ID требуется AltStore Classic и AltServer. Для подписи на устройстве выбери свой .p12 и подходящий .mobileprovision.").foregroundColor(muted).padding(.top,8)}label:{row("signature","Как подписать IPA")}.card()
  title("О приложении")
  Link(destination:URL(string:"https://github.com/mendeveloperr/UnityStore")!){row("info.circle","UnityStore 1.0.8","mentaldev · Исходный код").card()}
 }
}
@main struct UnityStore:App{var body:some Scene{WindowGroup{Home()}}}

private struct VersionNotes:View {
 let version:String
 @State private var remote=""
 private let bundled="""
Добавлено
- В настройках можно выбрать сетку или список. В сетке каждая функция открывается на отдельной странице с описанием. Чтобы вернуться на шаг назад, смахните вправо.
- В TikTok UI появились собственные вкладки, фон и графитовый акцент. Каждая дизайн-система запоминает свой цвет.
- Можно выбрать стиль и темп анимаций, включить парение карточек, настроить интенсивность и затухание размытия в движении.
- «Следующая часть» распознаёт номер серии в описании и доступных субтитрах. В конце ролика кнопка ведёт к продолжению у автора или запускает поиск TikTok по названию и номеру следующей части.
- При входе в профиль аватар плавно раскрывается. У значка настроек UnityTok теперь та же форма и анимация, что у аватара.
- Для удержания видео можно выбрать скорость от 2× до 5× с шагом 0,5×. В меню видео доступны два ряда скоростей. Максимальная скорость зависит от плеера.
- В «Что нового» можно раскрыть историю каждой версии и посмотреть число активных установок за 30 дней. Участие в подсчёте добровольное.
- Подписи и значки репостов можно окрашивать в цвет акцента. Приветствие при обновлении открывает список изменений.

Исправлено
- Шапка настроек прокручивается вместе со страницей. Переключатель вида находится рядом с заголовком. Уменьшены отступы до функций.
- Кнопки нижней панели повторяют её скругление. Верхние вкладки можно прокрутить, если они не помещаются на экране.
- Полоса перемотки остаётся видимой. Её, шрифт, тактильную отдачу, интенсивность перелистывания, регион и иконку паузы можно отключать без потери настроек.
- В новом виде профиля уточнено положение аватара. Описание и вкладки объединены в одну карточку.
- Динамический фон и Ambient быстрее реагируют на смену ролика. Описание видео раскрывается прямо в ленте.
- Панель гирлянды, новогоднее поздравление и клавиатура код-пароля учитывают выбранное оформление.
"""
 private var lines:[String] {
  let text=remote.isEmpty && version=="1.1.7" ? bundled:remote
  if text.isEmpty{return ["Полный список изменений доступен по ссылке ниже."]}
  var result=text.components(separatedBy:.newlines).filter{!$0.isEmpty}
  if !result.contains("Удалено"){result += ["Удалено","- Нет удалений."]}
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
