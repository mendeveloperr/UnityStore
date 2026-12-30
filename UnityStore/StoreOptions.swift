import SwiftUI

struct PaletteValue {
 let red:Double,green:Double,blue:Double
 let lifted:Bool
 init(_ hue:Double,_ saturation:Double,_ brightness:Double){
  let h=max(0,min(hue,360))/60
  let s=max(0,min(saturation,100))/100
  let v=max(0,min(brightness,100))/100
  func channel(_ offset:Double)->Double{
   let k=(h+offset).truncatingRemainder(dividingBy:6)
   return v*(1-s*max(0,min(k,4-k,1)))
  }
  let r=channel(5),g=channel(3),b=channel(1)
  // Bring dark selections up to a legible contrast on the store's dark cards.
  func luminance(_ t:Double)->Double{
   func linear(_ x:Double)->Double{
    let c=x+(1-x)*t
    return c<=0.04045 ? c/12.92 : pow((c+0.055)/1.055,2.4)
   }
   return 0.2126*linear(r)+0.7152*linear(g)+0.0722*linear(b)
  }
  var t=0.0
  if luminance(0)<0.34{
   var low=0.0,high=1.0
   for _ in 0..<12{
    let mid=(low+high)/2
    if luminance(mid)<0.34{low=mid}else{high=mid}
   }
   t=high
  }
  lifted=t>0
  red=r+(1-r)*t;green=g+(1-g)*t;blue=b+(1-b)*t
 }
 var hex:String{String(format:"#%02X%02X%02X",Int((red*255).rounded()),Int((green*255).rounded()),Int((blue*255).rounded()))}
}
extension PaletteValue {
 var color:Color{Color(red:red,green:green,blue:blue)}
}

struct AccentPanel:View{
 @Binding var tintID:Int
 @Binding var hue:Double
 @Binding var saturation:Double
 @Binding var brightness:Double
 @Environment(\.accessibilityReduceMotion) private var reduced
 private var custom:PaletteValue{PaletteValue(hue,saturation,brightness)}
 private func select(_ id:Int){
  withAnimation(reduced ? nil:StoreMotion.snap){tintID=id}
 }
 var body:some View{
  VStack(alignment:.leading,spacing:14){
   HStack{
    Text("Акцент").roundType(20,.heavy)
    Spacer()
    if let preset=StoreTint(rawValue:tintID){
     Text(preset.name).roundType(14).foregroundColor(preset.color)
    }else{Text(custom.hex).font(.system(.subheadline,design:.monospaced)).foregroundColor(custom.color)}
   }
   LazyVGrid(columns:Array(repeating:GridItem(.flexible(),spacing:2),count:5),spacing:5){
    ForEach(StoreTint.allCases,id:\.rawValue){choice in
     Button{select(choice.rawValue)}label:{
      ZStack{
       if choice.rawValue==tintID{
        Flower().fill(choice.color).rotationEffect(.degrees(9))
        Image(systemName:"checkmark").roundType(17,.heavy).foregroundColor(ink)
       }else{Circle().fill(choice.color).padding(5)}
      }.frame(width:44,height:44).frame(maxWidth:.infinity).contentShape(Rectangle())
     }.accessibilityLabel(choice.name).accessibilityAddTraits(choice.rawValue==tintID ? .isSelected:[])
    }
   }
   Button{select(-1)}label:{
    HStack{
     Image(systemName:"slider.horizontal.3")
     Text("Свой цвет").roundType(16)
     Spacer()
     Circle().fill(custom.color).frame(width:28,height:28)
      .overlay{if tintID == -1{Image(systemName:"checkmark").roundType(13,.heavy).foregroundColor(ink)}}
    }.padding(.horizontal,16).frame(minHeight:52).background(surface,in:Capsule())
   }.accessibilityAddTraits(tintID == -1 ? .isSelected:[])
   if tintID == -1{
    let base=Color(hue:hue/360,saturation:1,brightness:1)
    control("Оттенок",$hue,360,"°",(0...12).map{Color(hue:Double($0)/12,saturation:1,brightness:1)})
    control("Насыщенность",$saturation,100,"%",[.white,base])
    control("Яркость",$brightness,100,"%",[.black,Color(hue:hue/360,saturation:saturation/100,brightness:1)])
    if custom.lifted{Text("Цвет осветлён для читаемости текста и значков.").roundType(13,.medium).foregroundColor(muted)}
   }
  }
 }
 private func control(_ title:String,_ value:Binding<Double>,_ maximum:Double,_ unit:String,_ colors:[Color])->some View{
  VStack(spacing:4){
   HStack{Text(title);Spacer();Text("\(Int(value.wrappedValue))"+unit).monospacedDigit().foregroundColor(muted)}.roundType(14,.medium)
   Slider(value:value,in:0...maximum,step:1).tint(.clear)
    .background{Capsule().fill(LinearGradient(colors:colors,startPoint:.leading,endPoint:.trailing)).frame(height:10)}
    .accessibilityLabel(title).accessibilityValue("\(Int(value.wrappedValue))"+unit)
  }
 }
}
