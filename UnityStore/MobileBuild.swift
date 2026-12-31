import Foundation
import CryptoKit
import ZIPFoundation
import Security

struct MobileBuildManifest: Decodable {
 struct Asset: Decodable { let size:Int64; let sha256:String; let url:URL }
 let schema:Int
 let version:String
 let base:Asset
 let patch:Asset
}
private struct MobilePatch: Decodable {
 struct Identity:Decodable { let size:Int64; let sha256:String }
 struct File:Decodable {
  struct Block:Decodable { let offset:UInt64?; let blob:String?; let length:UInt64 }
  let path:String
  let size:UInt64
  let sha256:String
  let mode:Int
  let action:String
  let source:String?
  let blob:String?
  let blocks:[Block]?
 }
 let schema:Int
 let version:String
 let base:Identity
 let files:[File]
}

enum MobileBuild {
 private static let maxTotal:UInt64=2_999_999_999
 private static let blockLimit:UInt64=256*1024
 private static let fm=FileManager.default
 private static func check(_ condition:Bool,_ message:String)throws {
  guard condition else{throw StoreError(message)}
 }
 private static func hashOK(_ value:String)->Bool {
  value.count==64 && value.utf8.allSatisfy{(48...57).contains($0)||(97...102).contains($0)}
 }
 static func safePath(_ path:String)throws {
  let parts=path.split(separator:"/",omittingEmptySubsequences:false)
  try check(!path.contains("\\") && !path.contains(":") && !path.unicodeScalars.contains(where:{$0.value<32}) && parts.count>=3 && parts[0]=="Payload" && parts[1].hasSuffix(".app") && parts.allSatisfy{!$0.isEmpty && $0 != "." && $0 != ".."},"Недопустимый путь в пакете изменений.")
 }
 private static func blobPath(_ path:String)throws {
  try check(path.range(of:"^data/[0-9]+/(full|[0-9]+)$",options:.regularExpression) != nil,"Недопустимый блок пакета.")
 }
 static func verify(_ file:URL,size:Int64,sha256:String)throws {
  try check(size>=0 && hashOK(sha256),"Некорректная контрольная сумма.")
  let actual=(try fm.attributesOfItem(atPath:file.path)[.size] as? NSNumber)?.int64Value
  try check(actual==size,"Размер файла отличается от манифеста.")
  let reader=try FileHandle(forReadingFrom:file);defer{try? reader.close()}
  var h=SHA256()
  while let part=try reader.read(upToCount:1024*1024),!part.isEmpty {h.update(data:part)}
  try check(h.finalize().map{String(format:"%02x",$0)}.joined()==sha256,"Контрольная сумма SHA-256 не совпадает.")
 }
 private static func extract(_ archive:Archive,_ name:String,_ to:URL,maximum:UInt64)throws {
  guard let entry=archive[name],entry.type == .file,entry.uncompressedSize<=maximum else{throw StoreError("Файл отсутствует или повреждён: "+name)}
  let crc=try archive.extract(entry,to:to)
  try check(crc==entry.checksum,"Ошибка проверки ZIP.")
 }
 private static func index(_ archive:Archive)throws {
  var names=Set<String>()
  var count=0
  for entry in archive{
   count+=1
   let p=entry.path.hasSuffix("/") ? String(entry.path.dropLast()):entry.path
   try check(count<100000 && !p.isEmpty && !p.contains("\\") && !p.contains(":") && !p.split(separator:"/",omittingEmptySubsequences:false).contains(where:{$0.isEmpty || $0=="." || $0==".."}) && names.insert(p.precomposedStringWithCanonicalMapping.lowercased()).inserted && entry.type != .symlink,"Недопустимая структура ZIP.")
  }
 }
 static func assemble(base:URL,patch:URL,manifest:MobileBuildManifest,progress:(Int64,Int64)->Void)throws->URL {
  try verify(base,size:manifest.base.size,sha256:manifest.base.sha256)
  try verify(patch,size:manifest.patch.size,sha256:manifest.patch.sha256)
  let b=try Archive(url:base,accessMode:.read)
  let p=try Archive(url:patch,accessMode:.read)
  try index(b);try index(p)
  guard let doc=p["manifest.json"],doc.type == .file,doc.uncompressedSize<=20_000_000 else{throw StoreError("Манифест пакета отсутствует.")}
  var bytes=Data()
  let crc=try p.extract(doc){bytes.append($0)}
  try check(crc==doc.checksum,"Манифест повреждён.")
  let change=try JSONDecoder().decode(MobilePatch.self,from:bytes)
  try check(change.schema==1 && change.version==manifest.version && change.base.sha256==manifest.base.sha256 && change.base.size==manifest.base.size && !change.files.isEmpty && change.files.count<=40000,"Пакет не соответствует выбранной версии.")
  var paths=Set<String>()
  var total:UInt64=0
  for row in change.files{
   try safePath(row.path)
   try check(row.path.hasPrefix("Payload/TikTok.app/") && paths.insert(row.path.precomposedStringWithCanonicalMapping.lowercased()).inserted && hashOK(row.sha256) && row.mode>=0 && row.mode<=511 && row.size<=maxTotal-total,"Некорректный состав приложения.")
   total+=row.size
  }
  for path in paths{
   var parts=path.split(separator:"/")
   while parts.count>2{parts.removeLast();try check(!paths.contains(parts.joined(separator:"/")),"Конфликт путей пакета.")}
  }
  let tmp=fm.temporaryDirectory.appendingPathComponent("unity-build-"+UUID().uuidString,isDirectory:true)
  try fm.createDirectory(at:tmp,withIntermediateDirectories:true)
  defer{try? fm.removeItem(at:tmp)}
  let tree=tmp.appendingPathComponent("tree",isDirectory:true)
  try fm.createDirectory(at:tree,withIntermediateDirectories:true)
  if let free=try? tmp.resourceValues(forKeys:[.volumeAvailableCapacityForImportantUsageKey]).volumeAvailableCapacityForImportantUsage{
   try check(free>=Int64(total)*3+100_000_000,"Недостаточно места для сборки и подписи.")
  }
  var done:UInt64=0
  for row in change.files{
   try Task.checkCancellation()
   let dst=tree.appendingPathComponent(row.path)
   try fm.createDirectory(at:dst.deletingLastPathComponent(),withIntermediateDirectories:true)
   let scratch=tmp.appendingPathComponent("source")
   let blockFile=tmp.appendingPathComponent("block")
   switch row.action{
   case "copy":
    guard let source=row.source,row.blob==nil,row.blocks==nil else{throw StoreError("Некорректная операция.")}
    try safePath(source)
    try extract(b,source,dst,maximum:row.size)
   case "replace":
    guard let blob=row.blob,row.blocks==nil,row.source==nil else{throw StoreError("Некорректная операция.")}
    try blobPath(blob)
    try extract(p,blob,dst,maximum:row.size)
   case "delta":
    guard let source=row.source,let blocks=row.blocks,!blocks.isEmpty,blocks.count<=Int(row.size/blockLimit)+1,row.blob==nil else{throw StoreError("Некорректная дельта.")}
    try safePath(source)
    try extract(b,source,scratch,maximum:maxTotal)
    defer{try? fm.removeItem(at:scratch)}
    let i=try FileHandle(forReadingFrom:scratch);defer{try? i.close()}
    let sourceSize=try i.seekToEnd()
    try check(fm.createFile(atPath:dst.path,contents:nil),"Не удалось создать файл.")
    let o=try FileHandle(forWritingTo:dst);defer{try? o.close()}
    var written:UInt64=0
    for block in blocks{
     try check(block.length>0 && block.length<=blockLimit && block.length<=row.size-written,"Некорректный размер блока.")
     if let offset=block.offset{
      try check(block.blob==nil && offset<=sourceSize && block.length<=sourceSize-offset,"Блок выходит за границы базы.")
      try i.seek(toOffset:offset)
      guard let data=try i.read(upToCount:Int(block.length)),data.count==Int(block.length) else{throw StoreError("Не удалось прочитать блок.")}
      try o.write(contentsOf:data)
     }else{
      guard let blob=block.blob else{throw StoreError("Отсутствует блок изменений.")}
      try blobPath(blob)
      try extract(p,blob,blockFile,maximum:block.length)
      defer{try? fm.removeItem(at:blockFile)}
      let data=try Data(contentsOf:blockFile)
      try check(data.count==Int(block.length),"Некорректный размер блока.")
      try o.write(contentsOf:data)
     }
     written+=block.length
    }
    try check(written==row.size,"Дельта не завершена.")
    try o.synchronize()
   default: throw StoreError("Неизвестный тип изменений.")
   }
   try verify(dst,size:Int64(row.size),sha256:row.sha256)
   try fm.setAttributes([.posixPermissions:row.mode],ofItemAtPath:dst.path)
   done+=row.size;progress(Int64(done),Int64(total))
  }
  let out=fm.temporaryDirectory.appendingPathComponent("UnityTok-assembly-"+UUID().uuidString+".ipa")
  do{
   try fm.zipItem(at:tree.appendingPathComponent("Payload"),to:out,shouldKeepParent:true,compressionMethod:.none)
   return out
  }catch{try? fm.removeItem(at:out);throw error}
 }
 struct Estimate{
  let download:Int64
  let cached:Bool
  let required:Int64
  let free:Int64?
  var enough:Bool?{free.map{$0>=required}}
  init(download:Int64,cached:Bool,compressed:Int64,free:Int64?){
   self.download=download;self.cached=cached;self.free=free
   // Budget for the assembled IPA, uncompressed tree and signed IPA.
   required=download+compressed*6+200_000_000
  }
 }
 static func capacity()->Int64?{
  try? fm.temporaryDirectory.resourceValues(forKeys:[.volumeAvailableCapacityForImportantUsageKey]).volumeAvailableCapacityForImportantUsage
 }
 static func basePath(_ manifest:MobileBuildManifest)->URL{
  fm.urls(for:.cachesDirectory,in:.userDomainMask)[0].appendingPathComponent("MobileBase",isDirectory:true).appendingPathComponent(manifest.base.sha256+".ipa")
 }
 static func estimate(version:String,archive:ArchivedVersion?)async throws->Estimate{
  if let archive{
   return Estimate(download:archive.size,cached:false,compressed:archive.size,free:capacity())
  }
  let m=try await loadManifest(version)
  let path=basePath(m)
  let cached=(try? verify(path,size:m.base.size,sha256:m.base.sha256)) != nil
  return Estimate(download:m.patch.size+(cached ? 0:m.base.size),cached:cached,compressed:m.base.size+m.patch.size,free:capacity())
 }
 static func loadManifest(_ version:String)async throws->MobileBuildManifest{
  try check(version.range(of:"^[0-9]+\\.[0-9]+\\.[0-9]+$",options:.regularExpression) != nil,"Нет версии UnityTok.")
  let release="https://github.com/mendeveloperr/UnityTok-Source/releases/download/"
  let releasePath=release+"v"+version+"/UnityTok-"+version+"-mobile"
  guard let url=URL(string:releasePath+".json") else{throw StoreError("Нет ссылки на пакет.")}
  var request=URLRequest(url:url);request.timeoutInterval=30;request.cachePolicy = .reloadIgnoringLocalCacheData
  let (data,response)=try await URLSession.shared.data(for:request)
  try check((response as? HTTPURLResponse)?.statusCode==200 && data.count<=65536,"Для этой версии ещё нет пакета сборки.")
  let manifest=try JSONDecoder().decode(MobileBuildManifest.self,from:data)
  try check(manifest.schema==1 && manifest.version==version && hashOK(manifest.base.sha256) && hashOK(manifest.patch.sha256) && manifest.base.size>0 && manifest.patch.size>0 && manifest.base.size<Int64(maxTotal) && manifest.patch.size<Int64(maxTotal) && manifest.base.url.absoluteString==release+"mobile-base-"+manifest.base.sha256+"/TikTok-base.ipa" && manifest.patch.url.absoluteString==releasePath+".zip","Некорректный пакет официального релиза.")
  return manifest
 }
 @MainActor static func obtain(version:String,archive:ArchivedVersion?,stage:@escaping(String)->Void,progress:@escaping(Int64,Int64)->Void)async throws->URL{
  func fetch(_ asset:MobileBuildManifest.Asset,_ label:String)async throws->URL{
   var last:Error=StoreError("Не удалось скачать пакет.")
   for attempt in 0..<2{
    try Task.checkCancellation()
    do{
     stage(attempt==0 ? label : "Повторная загрузка · "+label)
     let gauge=DownloadGauge{done,total in DispatchQueue.main.async{progress(done,total)}}
     let file=try await gauge.fetch(asset.url,parallel:attempt==0)
     stage("Проверка целостности файла")
     do{try await Task.detached{try verify(file,size:asset.size,sha256:asset.sha256)}.value;return file}
     catch{try? fm.removeItem(at:file);throw error}
    }catch{last=error}
   }
   throw last
  }
  if let archive{
   try check(archive.id==version,"Версия изменилась. Выбери её ещё раз.")
   let asset=MobileBuildManifest.Asset(size:archive.size,sha256:archive.sha256,url:archive.url)
   return try await fetch(asset,"Загрузка UnityTok "+version)
  }
  stage("Проверка состава обновления")
  let manifest=try await loadManifest(version)
  let base=basePath(manifest)
  try fm.createDirectory(at:base.deletingLastPathComponent(),withIntermediateDirectories:true)
  stage("Проверка базовой IPA")
  let cached=(try? await Task.detached{try verify(base,size:manifest.base.size,sha256:manifest.base.sha256)}.value) != nil
  if !cached{
   let file=try await fetch(manifest.base,"Загрузка базовой IPA")
   defer{try? fm.removeItem(at:file)}
   if fm.fileExists(atPath:base.path){try fm.removeItem(at:base)}
   try fm.moveItem(at:file,to:base)
  }
  let patch=try await fetch(manifest.patch,"Загрузка изменений UnityTok")
  defer{try? fm.removeItem(at:patch)}
  stage("Сборка UnityTok на iPhone")
  return try await Task.detached(priority:.userInitiated){
   try assemble(base:base,patch:patch,manifest:manifest){done,total in DispatchQueue.main.async{progress(done,total)}}
  }.value
 }
}

struct SavedSigningMaterial: Codable {
 let key:Data
 let profile:Data
 let password:String
 private static let query=[kSecClass:kSecClassGenericPassword,kSecAttrService:"UnityStore.Signing",kSecAttrAccount:"certificate"] as [CFString:Any]
 static func load()->Self?{
  var q=query;q[kSecReturnData]=true;q[kSecMatchLimit]=kSecMatchLimitOne
  var result:CFTypeRef?
  guard SecItemCopyMatching(q as CFDictionary,&result)==errSecSuccess,let data=result as? Data else{return nil}
  return try? JSONDecoder().decode(Self.self,from:data)
 }
 func save()throws{
  let data=try JSONEncoder().encode(self)
  let updated=SecItemUpdate(Self.query as CFDictionary,[kSecValueData:data] as CFDictionary)
  if updated==errSecSuccess{return}
  guard updated==errSecItemNotFound else{throw StoreError("Не удалось сохранить сертификат в Keychain.")}
  var q=Self.query;q[kSecValueData]=data;q[kSecAttrAccessible]=kSecAttrAccessibleWhenUnlockedThisDeviceOnly
  guard SecItemAdd(q as CFDictionary,nil)==errSecSuccess else{throw StoreError("Не удалось сохранить сертификат в Keychain.")}
 }
 static func clear(){SecItemDelete(query as CFDictionary)}
}
