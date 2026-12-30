// filter-check-rust: check a host from check-host.net + Globalping Iran nodes,
// with Iran filtering detection. Zero external crates; HTTPS via system curl.
use std::collections::BTreeMap;
use std::io::{self, IsTerminal, Write};
use std::net::IpAddr;
use std::process::Command;
use std::time::{Duration, Instant};

const VERSION: &str = "0.2.0";
const API: &str = "https://check-host.net";
const GP_API: &str = "https://api.globalping.io/v1";

// ---------- colors ----------
fn c(code: &str, s: &str) -> String {
    static TTY: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    let tty=*TTY.get_or_init(|| io::stdout().is_terminal());
    if !tty || std::env::var_os("NO_COLOR").is_some() { s.to_string() }
    else { format!("\x1b[{}m{}\x1b[0m", code, s) }
}
fn green(s:&str)->String{c("32",s)} fn red(s:&str)->String{c("31",s)}
fn yellow(s:&str)->String{c("33",s)} fn cyan(s:&str)->String{c("36",s)}
fn bold(s:&str)->String{c("1",s)} fn dim(s:&str)->String{c("2",s)}
fn magenta(s:&str)->String{c("35",s)}

// ---------- minimal JSON ----------
#[derive(Debug, Clone, PartialEq)]
enum Json { Null, Bool(bool), Num(f64), Str(String), Arr(Vec<Json>), Obj(Vec<(String, Json)>) }
impl Json {
    fn get(&self, k: &str) -> Option<&Json> {
        if let Json::Obj(m) = self { m.iter().find(|(n,_)| n==k).map(|(_,v)| v) } else { None }
    }
    fn as_str(&self) -> Option<&str> { if let Json::Str(s)=self {Some(s)} else {None} }
    fn as_arr(&self) -> Option<&Vec<Json>> { if let Json::Arr(a)=self {Some(a)} else {None} }
    fn as_num(&self) -> Option<f64> { if let Json::Num(n)=self {Some(*n)} else {None} }
    fn is_null(&self) -> bool { matches!(self, Json::Null) }
}
struct P<'a> { b: &'a [u8], i: usize }
impl<'a> P<'a> {
    fn ws(&mut self){ while self.i<self.b.len() && matches!(self.b[self.i], b' '|b'\t'|b'\n'|b'\r'){self.i+=1;} }
    fn val(&mut self) -> Result<Json,String> {
        self.ws(); if self.i>=self.b.len(){return Err("eof".into())}
        match self.b[self.i] {
            b'{' => { self.i+=1; let mut m=Vec::new(); self.ws();
                if self.i<self.b.len() && self.b[self.i]==b'}'{self.i+=1;return Ok(Json::Obj(m));}
                loop { let k=match self.val()?{Json::Str(s)=>s,_=>return Err("key".into())};
                    self.ws(); if self.i>=self.b.len()||self.b[self.i]!=b':'{return Err(":".into())} self.i+=1;
                    let v=self.val()?; m.push((k,v)); self.ws();
                    if self.i<self.b.len()&&self.b[self.i]==b','{self.i+=1;continue;}
                    if self.i<self.b.len()&&self.b[self.i]==b'}'{self.i+=1;break;}
                    return Err("}".into()); }
                Ok(Json::Obj(m)) }
            b'[' => { self.i+=1; let mut a=Vec::new(); self.ws();
                if self.i<self.b.len() && self.b[self.i]==b']'{self.i+=1;return Ok(Json::Arr(a));}
                loop { a.push(self.val()?); self.ws();
                    if self.i<self.b.len()&&self.b[self.i]==b','{self.i+=1;continue;}
                    if self.i<self.b.len()&&self.b[self.i]==b']'{self.i+=1;break;}
                    return Err("]".into()); }
                Ok(Json::Arr(a)) }
            b'"' => Ok(Json::Str(self.string()?)),
            b't' => { self.lit("true")?; Ok(Json::Bool(true)) }
            b'f' => { self.lit("false")?; Ok(Json::Bool(false)) }
            b'n' => { self.lit("null")?; Ok(Json::Null) }
            _ => { let st=self.i;
                while self.i<self.b.len() && matches!(self.b[self.i], b'0'..=b'9'|b'-'|b'+'|b'.'|b'e'|b'E'){self.i+=1;}
                std::str::from_utf8(&self.b[st..self.i]).map_err(|e|e.to_string())?
                    .parse::<f64>().map(Json::Num).map_err(|e|e.to_string()) }
        }
    }
    fn lit(&mut self, s:&str)->Result<(),String>{
        if self.b[self.i..].starts_with(s.as_bytes()){self.i+=s.len();Ok(())}else{Err(s.into())}}
    fn string(&mut self)->Result<String,String>{
        self.i+=1; let mut out=String::new();
        while self.i<self.b.len(){
            let ch=self.b[self.i]; self.i+=1;
            match ch {
                b'"'=>return Ok(out),
                b'\\'=>{ if self.i>=self.b.len(){break;} let e=self.b[self.i]; self.i+=1;
                    match e { b'n'=>out.push('\n'), b't'=>out.push('\t'), b'r'=>out.push('\r'),
                        b'u'=>{ if self.i+4<=self.b.len(){
                            let h=std::str::from_utf8(&self.b[self.i..self.i+4]).unwrap_or("0");
                            self.i+=4;
                            if let Some(ch)=u32::from_str_radix(h,16).ok().and_then(char::from_u32){out.push(ch);}
                        }}
                        _=>out.push(e as char), } }
                _=>{ // utf8 passthrough
                    let mut buf=vec![ch];
                    while self.i<self.b.len() && (self.b[self.i]&0xC0)==0x80 {buf.push(self.b[self.i]);self.i+=1;}
                    out.push_str(&String::from_utf8_lossy(&buf)); }
            }
        }
        Err("unterminated string".into())
    }
}
fn parse_json(s:&str)->Result<Json,String>{ P{b:s.as_bytes(),i:0}.val() }

// ---------- HTTP via curl ----------
fn curl_get(url:&str)->Result<String,String>{ curl_get_timeout(url,30) }
fn curl_get_timeout(url:&str, secs:u64)->Result<String,String>{
    let timeout=secs.to_string();
    let ua=format!("filter-check-rust/{}",VERSION);
    let out=Command::new("curl")
        .args(["-sS","--max-time",&timeout,"-H","Accept: application/json","-A",&ua,url])
        .output().map_err(|e| format!("cannot run curl ({}). Install curl: apt install curl", e))?;
    if !out.status.success(){
        return Err(format!("curl failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}
fn curl_post_json(url:&str, body:&str)->Result<(u16,String),String>{
    let ua=format!("filter-check-rust/{}",VERSION);
    let out=Command::new("curl")
        .args(["-sS","--max-time","60","-w","\n%{http_code}","-H","Content-Type: application/json",
               "-H","Accept: application/json","-A",&ua,"-d",body,url])
        .output().map_err(|e| format!("cannot run curl ({}). Install curl: apt install curl", e))?;
    let text=String::from_utf8_lossy(&out.stdout).to_string();
    let (body,code)=match text.rsplit_once('\n'){
        Some((b,c)) if c.trim().chars().all(|x|x.is_ascii_digit()) && !c.trim().is_empty()
            => (b.to_string(), c.trim().parse::<u16>().unwrap_or(0)),
        _=>(text,0) };
    if !out.status.success() && code==0{
        return Err(format!("curl failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok((code,body))
}
fn curl_get_status(url:&str)->Result<(u16,String),String>{
    let ua=format!("filter-check-rust/{}",VERSION);
    let out=Command::new("curl")
        .args(["-sS","--max-time","60","-w","\n%{http_code}","-H","Accept: application/json","-A",&ua,url])
        .output().map_err(|e| format!("cannot run curl ({})", e))?;
    let text=String::from_utf8_lossy(&out.stdout).to_string();
    match text.rsplit_once('\n'){
        Some((b,c)) if c.trim().chars().all(|x|x.is_ascii_digit()) && !c.trim().is_empty()
            => Ok((c.trim().parse::<u16>().unwrap_or(0), b.to_string())),
        _=>Ok((0,text)) }
}
fn json_escape(s:&str)->String{ s.replace('\\',"\\\\").replace('"',"\\\"") }
fn urlenc(s:&str)->String{
    let mut o=String::new();
    for b in s.bytes(){ match b { b'A'..=b'Z'|b'a'..=b'z'|b'0'..=b'9'|b'-'|b'_'|b'.'|b'~'|b':' => o.push(b as char),
        _=>o.push_str(&format!("%{:02X}",b)) } }
    o
}

// ---------- nodes ----------
#[derive(Clone,Debug)]
struct Node{ id:String, cc:String, country:String, city:String }
impl Node{ fn is_iran(&self)->bool{ self.cc=="ir" } }
fn fetch_nodes()->Result<Vec<Node>,String>{
    let body=curl_get(&format!("{}/nodes/hosts",API))?;
    let j=parse_json(&body)?;
    let nodes=j.get("nodes").ok_or("no nodes in response")?;
    let mut v=Vec::new();
    if let Json::Obj(m)=nodes{
        for (id,info) in m{
            let loc=info.get("location").and_then(|l|l.as_arr());
            let g=|i:usize| loc.and_then(|a|a.get(i)).and_then(|x|x.as_str()).unwrap_or("?").to_string();
            v.push(Node{id:id.clone(),cc:g(0),country:g(1),city:g(2)});
        }
    }
    v.sort_by(|a,b| a.cc.cmp(&b.cc).then(a.id.cmp(&b.id)));
    if v.is_empty(){return Err("node list empty".into())}
    Ok(v)
}

// ---------- API check ----------
fn run_check(kind:&str, host:&str, nodes:&[Node])->Result<BTreeMap<String,Json>,String>{
    let mut url=format!("{}/check-{}?host={}",API,kind,urlenc(host));
    for n in nodes{ url.push_str(&format!("&node={}",urlenc(&n.id))); }
    let body=curl_get(&url)?;
    let j=parse_json(&body).map_err(|e|format!("bad API response ({}): {}",e,&body[..body.len().min(200)]))?;
    if let Some(err)=j.get("error").and_then(|e|e.as_str()){
        if err.contains("limit") {
            return Err("RATE LIMIT (limit_exceeded): check-host.net is throttling us. Wait a few minutes and try again; use Iran-only / sample scope to use fewer requests.".into());
        }
        return Err(format!("API error: {}",err));
    }
    let rid=j.get("request_id").and_then(|r|r.as_str()).ok_or("no request_id in API response")?.to_string();
    // poll results
    let deadline=Instant::now()+Duration::from_secs(60);
    loop{
        std::thread::sleep(Duration::from_millis(2000));
        let rb=curl_get(&format!("{}/check-result/{}",API,rid))?;
        let rj=parse_json(&rb)?;
        let mut map=BTreeMap::new(); let mut pending=0;
        if let Json::Obj(m)=&rj{
            for (k,v) in m{ if v.is_null(){pending+=1;} map.insert(k.clone(),v.clone()); }
        }
        if pending==0 || Instant::now()>deadline { return Ok(map); }
        print!("\r  {} waiting for {} node(s)...   ", dim("…"), pending); io::stdout().flush().ok();
    }
}

// ---------- result interpretation ----------
#[derive(Clone,Default)]
struct Cell{ ok:Option<bool>, text:String }
fn ping_cell(v:&Json)->Cell{
    // [[ ["OK",0.044,"ip"], ["TIMEOUT",3.0], ... ]]
    let outer=match v.as_arr().and_then(|a|a.first()).and_then(|x|x.as_arr()){Some(a)=>a.clone(),None=>return Cell{ok:Some(false),text:"no reply".into()}};
    if outer.is_empty() || outer[0].is_null(){ return Cell{ok:Some(false),text:"DNS fail".into()}; }
    let mut oks=Vec::new(); let mut total=0;
    for p in &outer{ if let Some(a)=p.as_arr(){ total+=1;
        if a.first().and_then(|x|x.as_str())==Some("OK"){ if let Some(t)=a.get(1).and_then(|x|x.as_num()){oks.push(t*1000.0);} } } }
    if oks.is_empty(){ return Cell{ok:Some(false),text:format!("timeout 0/{}",total)}; }
    let avg=oks.iter().sum::<f64>()/oks.len() as f64;
    let loss=100.0*(total-oks.len()) as f64/total.max(1) as f64;
    Cell{ok:Some(loss<100.0), text:format!("{:.0}ms loss{:.0}%",avg,loss)}
}
fn dns_cell(v:&Json)->(Cell,Vec<String>){
    let first=v.as_arr().and_then(|a|a.first()).cloned().unwrap_or(Json::Null);
    let mut ips=Vec::new();
    if let Some(a)=first.get("A").and_then(|x|x.as_arr()){
        for ip in a{ if let Some(s)=ip.as_str(){ips.push(s.to_string());} }
    }
    if ips.is_empty(){ (Cell{ok:Some(false),text:"no A record".into()},ips) }
    else if ips.iter().any(|i|i.starts_with("10.10.34.")) {
        (Cell{ok:Some(false),text:format!("{} FILTER",ips[0])},ips) }
    else { let t=ips[0].clone(); (Cell{ok:Some(true),text:t},ips) }
}
fn tcp_cell(v:&Json)->Cell{
    let first=v.as_arr().and_then(|a|a.first()).cloned().unwrap_or(Json::Null);
    if let Some(t)=first.get("time").and_then(|x|x.as_num()){
        Cell{ok:Some(true),text:format!("open {:.0}ms",t*1000.0)}
    } else if let Some(e)=first.get("error").and_then(|x|x.as_str()){
        Cell{ok:Some(false),text:e.to_string()}
    } else { Cell{ok:Some(false),text:"no result".into()} }
}
fn http_cell(v:&Json)->Cell{
    let a=v.as_arr().and_then(|x|x.first()).and_then(|x|x.as_arr()).cloned().unwrap_or_default();
    if a.is_empty(){ return Cell{ok:Some(false),text:"no result".into()}; }
    let ok=a.first().and_then(|x|x.as_num()).unwrap_or(0.0)>0.5;
    let code=a.get(3).and_then(|x|x.as_str()).unwrap_or("-");
    let t=a.get(1).and_then(|x|x.as_num()).unwrap_or(0.0)*1000.0;
    let msg=a.get(2).and_then(|x|x.as_str()).unwrap_or("");
    if ok||code!="-" { Cell{ok:Some(true),text:format!("{} {:.0}ms",code,t)} }
    else { Cell{ok:Some(false),text:msg.to_string()} }
}
fn udp_cell(v:&Json)->Cell{
    // format varies; treat any time/address as ok, error string as fail
    let s=format!("{:?}",v);
    let first=v.as_arr().and_then(|a|a.first()).cloned().unwrap_or(Json::Null);
    if let Some(e)=first.get("error").and_then(|x|x.as_str()){ return Cell{ok:Some(false),text:e.to_string()}; }
    if first.get("time").is_some() || s.contains("\"OK\"") { return Cell{ok:Some(true),text:"reply".into()}; }
    Cell{ok:None,text:"unknown".into()}
}

// ---------- host validation ----------
fn validate_host(raw:&str)->Result<String,String>{
    let mut h=raw.trim().to_string();
    for scheme in ["https://","http://"]{ if let Some(rest)=h.strip_prefix(scheme){ h=rest.to_string(); } }
    if let Some(i)=h.find('/'){ h.truncate(i); }
    if h.starts_with('[') && h.ends_with(']'){ h=h[1..h.len()-1].to_string(); }
    if h.is_empty(){ return Err("empty host".into()); }
    if h.starts_with('-'){ return Err("host must not start with '-'".into()); }
    if h.chars().any(|ch| ch.is_whitespace()){ return Err("host must not contain spaces".into()); }
    if h.parse::<IpAddr>().is_ok(){ return Ok(h); } // IPv4 or IPv6
    if h.contains(':'){ return Err("host must not contain a port - pass the port separately".into()); }
    if !h.chars().all(|ch| ch.is_ascii_alphanumeric()||matches!(ch,'-'|'.'|'_' )){
        return Err("host contains invalid characters (expected IP or domain)".into());
    }
    if h.starts_with('.')||h.ends_with('.')&&h.len()>1 && h[..h.len()-1].ends_with('.'){ return Err("invalid domain".into()); }
    Ok(h.trim_end_matches('.').to_string())
}
fn host_port(host:&str,port:u16)->String{
    if host.contains(':'){ format!("[{}]:{}",host,port) } else { format!("{}:{}",host,port) }
}

// ---------- this server's public IP ----------
fn parse_public_ip(body:&str)->Option<String>{
    body.split_whitespace().find_map(|tok|tok.parse::<IpAddr>().ok().map(|ip|ip.to_string()))
}
fn detect_public_ip()->Result<String,String>{
    let mut last=String::new();
    for url in ["https://api.ipify.org","https://icanhazip.com","https://ifconfig.me/ip"]{
        match curl_get_timeout(url,10){
            Ok(body)=>{ if let Some(ip)=parse_public_ip(&body){return Ok(ip);}
                        last=format!("{} returned no IP",url); }
            Err(e)=>last=e,
        }
    }
    Err(format!("could not detect this server's public IP ({}) - enter an IP/domain manually",last))
}
/// Empty input = this server's public IP (shown before the check).
/// Note: behind NAT this is the NAT egress IP, and on IPv6-only setups it
/// may be an IPv6 address; it may differ from your tunnel/listen IP.
fn resolve_host_input(raw:&str)->Result<String,String>{
    if raw.trim().is_empty(){
        println!("{} detecting this server's public IP...",cyan("→"));
        let ip=detect_public_ip()?;
        println!("{} this server's public IP: {} {}",green("✓"),bold(&ip),
            dim("(auto-detected; behind NAT this is the egress IP)"));
        return Ok(ip);
    }
    validate_host(raw)
}

// ---------- full check + table + verdict ----------
#[derive(Clone,PartialEq)]
enum Scope{ All, Sample, IranOnly }
fn pick_nodes(all:&[Node], scope:&Scope)->Vec<Node>{
    let iran:Vec<Node>=all.iter().filter(|n|n.is_iran()).cloned().collect();
    match scope{
        Scope::IranOnly=>iran,
        Scope::All=>all.to_vec(),
        Scope::Sample=>{
            let mut v=iran;
            // one node per country, up to 14 world nodes, spread out
            let mut seen=std::collections::HashSet::new(); let mut world=Vec::new();
            for n in all{ if !n.is_iran() && seen.insert(n.cc.clone()){ world.push(n.clone()); } }
            let step=(world.len()/14).max(1);
            for n in world.iter().step_by(step).take(14){ v.push(n.clone()); }
            v
        }
    }
}

// ---------- ordered tables ----------
#[derive(Clone)]
struct TableCell{ text:String, kind:u8 } // 0 plain 1 green 2 red 3 yellow 4 magenta 5 dim 6 cyan 7 bold
fn tc(text:impl Into<String>)->TableCell{ TableCell{text:text.into(),kind:0} }
fn tc_kind(text:impl Into<String>,kind:u8)->TableCell{ TableCell{text:text.into(),kind} }
fn tc_cell(c:&Cell)->TableCell{
    TableCell{text:c.text.clone(),kind:match c.ok{Some(true)=>1,Some(false)=>2,None=>3}}
}
#[derive(Clone)]
enum TableRow{ Section(String,u8), Cells(Vec<TableCell>) }
fn terminal_width()->usize{
    if let Ok(v)=std::env::var("COLUMNS"){
        if let Ok(n)=v.trim().parse::<usize>(){ if n>=60{return n.min(160);} }
    }
    if io::stdout().is_terminal(){
        if let Ok(out)=Command::new("tput").arg("cols").output(){
            if let Ok(n)=String::from_utf8_lossy(&out.stdout).trim().parse::<usize>(){
                if n>=60{return n.min(160);}
            }
        }
    }
    120
}
fn wrap_text(text:&str,width:usize)->Vec<String>{
    if width==0{return vec![String::new()];}
    let mut lines=Vec::new(); let mut cur=String::new();
    for word in text.split_whitespace(){
        let mut w=word.to_string();
        while w.chars().count()>width{
            if !cur.is_empty(){lines.push(cur);cur=String::new();}
            lines.push(w.chars().take(width).collect());
            w=w.chars().skip(width).collect();
        }
        if cur.is_empty(){cur=w;}
        else if cur.chars().count()+1+w.chars().count()<=width{cur.push(' ');cur.push_str(&w);}
        else{lines.push(cur);cur=w;}
    }
    if !cur.is_empty()||lines.is_empty(){lines.push(cur);}
    lines
}
fn fit_widths(headers:&[&str],rows:&[TableRow],term:usize)->Vec<usize>{
    let n=headers.len();
    let overhead=3*n+1;
    let avail=term.saturating_sub(overhead).max(n*6);
    let mut widths:Vec<usize>=headers.iter().map(|h|h.chars().count()).collect();
    for row in rows{ if let TableRow::Cells(cells)=row{
        for (i,c) in cells.iter().enumerate().take(n){
            widths[i]=widths[i].max(c.text.chars().count());
        }
    }}
    // cap very wide columns; wrapping handles the rest (no truncation)
    for w in widths.iter_mut(){ *w=(*w).min(38); }
    let mins:Vec<usize>=headers.iter().enumerate()
        .map(|(i,h)|widths[i].min(h.chars().count().max(7))).collect();
    while widths.iter().sum::<usize>()>avail{
        let Some((i,_))=widths.iter().enumerate()
            .filter(|(i,w)|**w>mins[*i]).max_by_key(|(_,w)|**w) else{break};
        widths[i]-=1;
    }
    // grow toward terminal width, widest first, but cap growth so small
    // tables (e.g. 3-column summary) do not stretch absurdly wide
    let caps:Vec<usize>=widths.iter().map(|w|(*w+12).min(44)).collect();
    let mut order:Vec<usize>=(0..n).collect();
    order.sort_by_key(|i|std::cmp::Reverse(widths[*i]));
    let mut k=0;
    while widths.iter().sum::<usize>()<avail && order.iter().any(|i|widths[*i]<caps[*i]){
        let i=order[k%order.len()];
        if widths[i]<caps[i]{widths[i]+=1;}
        k+=1;
        if k>avail*4{break;}
    }
    widths
}
fn paint(kind:u8,s:&str)->String{
    match kind{1=>green(s),2=>red(s),3=>yellow(s),4=>magenta(s),5=>dim(s),6=>cyan(s),7=>bold(s),_=>s.to_string()}
}
fn render_table_width(title:Option<(&str,u8)>,headers:&[&str],rows:&[TableRow],term:usize)->String{
    let widths=fit_widths(headers,rows,term);
    let total:usize=widths.iter().sum::<usize>()+3*headers.len()+1;
    let border=|l:&str,m:&str,r:&str|{
        let parts:Vec<String>=widths.iter().map(|w|"─".repeat(w+2)).collect();
        dim(&format!("{}{}{}",l,parts.join(m),r))
    };
    let mut out=String::new();
    if let Some((t,kind))=title{
        out.push_str(&format!("
{}
",paint(kind,&bold(&format!("┌─ {} {}",t,"─".repeat(total.saturating_sub(t.chars().count()+4)))))));
    }
    out.push_str(&border("┌","┬","┐")); out.push('\n');
    let head:Vec<String>=headers.iter().enumerate().map(|(i,h)|{
        let pad=widths[i].saturating_sub(h.chars().count());
        format!(" {}{} ",bold(&cyan(h))," ".repeat(pad))
    }).collect();
    out.push_str(&format!("{}{}{}
",dim("│"),head.join(&dim("│")),dim("│")));
    out.push_str(&border("├","┼","┤")); out.push('\n');
    let inner=total-4;
    for (ri,row) in rows.iter().enumerate(){
        match row{
            TableRow::Section(text,kind)=>{
                let pad=inner.saturating_sub(text.chars().count());
                out.push_str(&format!("{} {}{} {}
",dim("│"),paint(*kind,&bold(text))," ".repeat(pad),dim("│")));
            }
            TableRow::Cells(cells)=>{
                let wrapped:Vec<Vec<String>>=(0..headers.len()).map(|i|
                    wrap_text(cells.get(i).map(|c|c.text.as_str()).unwrap_or(""),widths[i])).collect();
                let height=wrapped.iter().map(|v|v.len()).max().unwrap_or(1);
                for line in 0..height{
                    let parts:Vec<String>=(0..headers.len()).map(|i|{
                        let txt=wrapped[i].get(line).cloned().unwrap_or_default();
                        let pad=widths[i].saturating_sub(txt.chars().count());
                        let kind=cells.get(i).map(|c|c.kind).unwrap_or(0);
                        format!(" {}{} ",paint(kind,&txt)," ".repeat(pad))
                    }).collect();
                    out.push_str(&format!("{}{}{}
",dim("│"),parts.join(&dim("│")),dim("│")));
                }
            }
        }
        if ri+1<rows.len(){ out.push_str(&border("├","┼","┤")); out.push('\n'); }
    }
    out.push_str(&border("└","┴","┘")); out.push('\n');
    out
}
fn print_table(title:Option<(&str,u8)>,headers:&[&str],rows:&[TableRow]){
    print!("{}",render_table_width(title,headers,rows,terminal_width()));
}
fn ratio_kind(ok:usize,total:usize)->u8{
    if total==0{3}else if ok*2>=total{1}else if ok==0{2}else{3}
}
struct Summary{ iran_ok:usize, iran_total:usize, world_ok:usize, world_total:usize }
fn summarize(nodes:&[Node], cells:&BTreeMap<String,Cell>)->Summary{
    let mut s=Summary{iran_ok:0,iran_total:0,world_ok:0,world_total:0};
    for n in nodes{ if let Some(c)=cells.get(&n.id){ if let Some(ok)=c.ok{
        if n.is_iran(){s.iran_total+=1; if ok{s.iran_ok+=1;}}
        else{s.world_total+=1; if ok{s.world_ok+=1;}}
    }}}
    s
}
/// Returns (text, kind) kind: 0=good/green 1=warn/yellow 2=bad/red
fn compute_verdict(scope:&Scope, summaries:&[(String,Summary)], dns_poison:bool)->(String,u8){
    let iran_total:usize=summaries.iter().map(|(_,s)|s.iran_total).max().unwrap_or(0);
    if *scope==Scope::IranOnly{
        if iran_total==0{ return ("Inconclusive (no Iran node data)".into(),1); }
        let mut ok_signals=0; let mut zero_signals=0; let mut partial=0;
        for (_,s) in summaries{
            if s.iran_total==0{continue;}
            if s.iran_ok*2>=s.iran_total{ok_signals+=1;}
            else if s.iran_ok==0{zero_signals+=1;}
            else{partial+=1;}
        }
        if dns_poison{ return ("FILTERED in Iran (DNS filter-page answers from Iran nodes; Iran-only run)".into(),2); }
        if ok_signals>0 && zero_signals==0 && partial==0{
            return ("Reachable from Iran nodes (Iran-only run, no world comparison)".into(),0); }
        if ok_signals==0 && partial==0 && zero_signals>0{
            return ("Not reachable from Iran nodes (may be filtered or down - run a world sample to compare)".into(),2); }
        if ok_signals+partial>0{
            return ("Partially reachable from Iran nodes (some checks pass, others fail)".into(),1); }
        return ("Inconclusive (not enough Iran data)".into(),1);
    }
    if iran_total==0{ return ("Inconclusive (no Iran node data - cannot judge Iran filtering)".into(),1); }
    let mut filtered=0; let mut reachable=0; let mut down=0;
    for (_,s) in summaries{
        if s.world_total>0 && s.world_ok*2>=s.world_total{
            if s.iran_total>0 && s.iran_ok*4<=s.iran_total{filtered+=1;}
            else if s.iran_total>0 && s.iran_ok*2>=s.iran_total{reachable+=1;}
        } else if s.world_total>0 && s.world_ok==0 && s.iran_ok==0{down+=1;}
    }
    if dns_poison{filtered+=1;}
    if filtered>0 && reachable==0{
        ("FILTERED in Iran (reachable from world, blocked from Iran nodes)".into(),2)
    } else if filtered>0{
        ("PARTIALLY FILTERED in Iran (some checks blocked from Iran, others pass)".into(),1)
    } else if reachable>0{
        ("Reachable from Iran and world".into(),0)
    } else if down>0{
        ("Down everywhere (not filtering - host itself unreachable)".into(),2)
    } else { ("Inconclusive (not enough data)".into(),1) }
}
fn full_check(host:&str, ports:&[u16], scope:&Scope, use_globalping:bool)->Result<(),String>{
    println!("\n{} fetching node list...",cyan("→"));
    let all=fetch_nodes()?;
    let nodes=pick_nodes(&all,scope);
    let iran_n=nodes.iter().filter(|n|n.is_iran()).count();
    println!("{} {} nodes selected ({} Iran, {} world) for {}",
        green("✓"),nodes.len(),iran_n,nodes.len()-iran_n,bold(host));

    let mut results:BTreeMap<String,BTreeMap<String,Cell>>=BTreeMap::new();
    let mut dns_ips:BTreeMap<String,Vec<String>>=BTreeMap::new();

    let mut jobs:Vec<(String,String)>=vec![
        ("ping".into(),host.into()),("dns".into(),host.into()),("http".into(),host.into())];
    for p in ports{ jobs.push((format!("tcp:{}",p),host_port(host,*p))); }
    if let Some(p)=ports.first(){ jobs.push((format!("udp:{}",p),host_port(host,*p))); }

    let mut missing:Vec<String>=Vec::new();
    for (label,target) in &jobs{
        let kind=label.split(':').next().unwrap();
        print!("{} {} {} ... ",cyan("→"),bold(label),dim(target)); io::stdout().flush().ok();
        match run_check(kind,target,&nodes){
            Ok(map)=>{
                let mut cells=BTreeMap::new();
                for (id,v) in &map{
                    let cell=match kind{
                        "ping"=>ping_cell(v),
                        "dns"=>{let (c,ips)=dns_cell(v); dns_ips.insert(id.clone(),ips); c}
                        "tcp"=>tcp_cell(v), "http"=>http_cell(v), "udp"=>udp_cell(v),
                        _=>Cell::default(),
                    };
                    cells.insert(id.clone(),cell);
                }
                let ok=cells.values().filter(|c|c.ok==Some(true)).count();
                println!("{} {}/{} ok",green("✓"),ok,cells.len());
                results.insert(label.clone(),cells);
            }
            Err(e)=>{ println!("\n{} {}: {}",red("✗"),label,e);
                missing.push(label.clone());
                if e.contains("RATE LIMIT"){
                    // stop launching new jobs, but keep completed results
                    let idx=jobs.iter().position(|(l,_)|l==label).unwrap_or(0);
                    for (l,_) in &jobs[idx+1..]{ missing.push(l.clone()); }
                    println!("{} rate limit hit - showing results from completed checks only",yellow("⚠"));
                    break;
                } }
        }
        std::thread::sleep(Duration::from_millis(1200)); // be gentle with the API
    }

    // ordered table: Iran section first (magenta), then world (cyan)
    let mut ordered=nodes.clone();
    ordered.sort_by_key(|n| if n.is_iran(){0}else{1});
    let main_tcp=format!("tcp:{}",ports.first().copied().unwrap_or(443));
    let tcp_header=format!("TCP:{}",ports.first().copied().unwrap_or(443));
    let mut rows:Vec<TableRow>=Vec::new();
    let mut section_iran=false; let mut section_world=false;
    for n in &ordered{
        if n.is_iran() && !section_iran{
            rows.push(TableRow::Section(format!("IRAN NODES ({})",iran_n),4)); section_iran=true;
        }
        if !n.is_iran() && !section_world{
            rows.push(TableRow::Section(format!("WORLD NODES ({})",nodes.len()-iran_n),6)); section_world=true;
        }
        let get=|k:&str| results.get(k).and_then(|m|m.get(&n.id)).cloned().unwrap_or(Cell{ok:None,text:"-".into()});
        rows.push(TableRow::Cells(vec![
            tc_kind(format!("{} {}",n.cc.to_uppercase(),n.id.replace(".node.check-host.net","")),
                    if n.is_iran(){4}else{6}),
            tc(format!("{}, {}",n.city,n.country)),
            tc_cell(&get("ping")), tc_cell(&get("dns")),
            tc_cell(&get(&main_tcp)), tc_cell(&get("http")),
        ]));
    }
    if rows.is_empty(){ rows.push(TableRow::Cells(vec![tc("no nodes"),tc("-"),tc("-"),tc("-"),tc("-"),tc("-")])); }
    print_table(Some((&format!("Results for {}",host),6)),
        &["Node","Location","Ping","DNS (A)",&tcp_header,"HTTP"],&rows);

    // DNS poisoning: only the filter-page range is a hard signal.
    // A different Iran answer can be legit GeoDNS/CDN, so it is info only.
    let mut world_ips=std::collections::HashSet::new();
    for n in &nodes{ if !n.is_iran(){ if let Some(ips)=dns_ips.get(&n.id){ for i in ips{world_ips.insert(i.clone());} } } }
    let mut poison=Vec::new(); let mut dns_diff=Vec::new();
    for n in &nodes{ if n.is_iran(){ if let Some(ips)=dns_ips.get(&n.id){
        for i in ips{
            if i.starts_with("10.10.34."){ poison.push(format!("{} -> {} (Iran filter page IP)",n.id,i)); }
            else if !world_ips.is_empty() && !world_ips.contains(i){
                dns_diff.push(format!("{} -> {} (different answer, may be GeoDNS/CDN)",n.id,i)); }
        }
    }}}

    // verdict + summary table for every completed check
    println!("
{}",bold("═══ Filtering verdict ═══"));
    if !missing.is_empty(){
        println!("{} checks not run / failed: {}",yellow("⚠"),missing.join(", "));
    }
    let mut summaries:Vec<(String,Summary)>=Vec::new();
    let mut summary_rows:Vec<TableRow>=Vec::new();
    for (label,_) in &jobs{
        if let Some(cells)=results.get(label){
            let s=summarize(&nodes,cells);
            summary_rows.push(TableRow::Cells(vec![
                tc_kind(label.clone(),7),
                tc_kind(format!("{}/{} ok",s.iran_ok,s.iran_total),ratio_kind(s.iran_ok,s.iran_total)),
                tc_kind(format!("{}/{} ok",s.world_ok,s.world_total),ratio_kind(s.world_ok,s.world_total)),
            ]));
            if ["ping","dns","http"].contains(&label.as_str()) || *label==main_tcp{
                summaries.push((label.clone(),s));
            }
        }
    }
    if !summary_rows.is_empty(){
        print_table(Some(("Check summary (Iran vs world)",4)),
            &["Check","Iran","World"],&summary_rows);
    }
    if !poison.is_empty(){
        println!("{} DNS poisoning suspected:",red("⚠"));
        for p in &poison{ println!("   {}",red(p)); }
    }
    if !dns_diff.is_empty(){
        println!("{} DNS answers differ from world sample (info only, not counted as poisoning):",yellow("ℹ"));
        for p in &dns_diff{ println!("   {}",yellow(p)); }
    }
    // Globalping Iran (eyeball + datacenter), separate section, feeds final verdict
    let mut gp_verdict:Option<(String,u8)>=None;
    if use_globalping{
        let gp_port=ports.first().copied().unwrap_or(443);
        let (gp_probes,gp_notes)=globalping_iran(host,gp_port);
        print_globalping_table(&gp_probes,gp_port);
        let (e_ok,e_total)=gp_counts(&gp_probes,true);

        let (d_ok,d_total)=gp_counts(&gp_probes,false);
        let (ep_ok,ep_total)=gp_signal(&gp_probes,true,"ping");
        println!("{} eyeball HTTPS {}/{} · eyeball ping {}/{} · datacenter HTTPS {}/{} ok",
            cyan("•"),e_ok,e_total,ep_ok,ep_total,d_ok,d_total);
        println!("{}",dim("Probes are picked per measurement, so rows merge by network and some cells may be '-'."));
        for n in &gp_notes{ println!("{} {}",yellow("⚠"),n); }
        println!("{}",dim("Note: Globalping has no raw TCP check; HTTPS covers TCP+TLS reachability."));
        gp_verdict=gp_home_verdict(&gp_probes);
    }
    let (vtext,vkind)=compute_verdict(scope,&summaries,!poison.is_empty());
    let (ftext,fkind)=match &gp_verdict{
        Some((gt,gk)) if *gk>vkind => (format!("{} | check-host: {}",gt,vtext),*gk),
        Some((gt,_)) => (format!("{} | {}",vtext,gt),vkind),
        None => (vtext,vkind),
    };
    let verdict=match fkind{ 0=>green(&bold(&ftext)),1=>yellow(&bold(&ftext)),_=>red(&bold(&ftext)) };
    println!("\n{} {}",bold("Verdict:"),verdict);
    println!("{}",dim("Note: ICMP ping is often blocked by hosts/firewalls even when TCP works - trust TCP/HTTP more."));
    Ok(())
}


// ---------- Globalping (Iran only) ----------
#[derive(Clone,Default)]
struct GpProbe{ city:String, network:String, eyeball:bool,
    ping:Cell, dns:Cell, http:Cell, dns_ips:Vec<String> }
fn gp_measurement(kind:&str, host:&str, port:u16)->Result<Json,String>{
    // Iran only: prefer eyeball/residential (7) + a few datacenter (3) for contrast.
    gp_measurement_loc(kind,host,port,
        r#"[{"magic":"IR+eyeball-network","limit":7},{"magic":"IR+datacenter-network","limit":3}]"#)
}
fn gp_measurement_loc(kind:&str, host:&str, port:u16, locations:&str)->Result<Json,String>{
    let opts=match kind{
        "ping"=>r#","measurementOptions":{"packets":3}"#.to_string(),
        "dns"=>r#","measurementOptions":{"query":{"type":"A"}}"#.to_string(),
        "http"=>format!(r#","measurementOptions":{{"port":{},"protocol":"{}","request":{{"method":"HEAD","path":"/"}}}}"#,
            port, if port==80 {"HTTP"} else {"HTTPS"}),
        _=>String::new(),
    };
    let body=format!(r#"{{"type":"{}","target":"{}","locations":{}{}}}"#,
        kind, json_escape(host), locations, opts);
    let (code,resp)=curl_post_json(&format!("{}/measurements",GP_API),&body)?;
    if code==429{ return Err("RATE LIMIT (429): Globalping anonymous limit hit. Wait a while or use --no-globalping.".into()); }
    let j=parse_json(&resp).map_err(|e|format!("bad Globalping response ({}): {}",e,&resp[..resp.len().min(200)]))?;
    if code>=400{
        let msg=j.get("error").and_then(|e|e.get("message")).and_then(|m|m.as_str())
            .or_else(||j.get("message").and_then(|m|m.as_str())).unwrap_or("unknown error");
        return Err(format!("Globalping API error {}: {}",code,msg));
    }
    let id=j.get("id").and_then(|i|i.as_str()).ok_or("no measurement id from Globalping")?.to_string();
    let deadline=Instant::now()+Duration::from_secs(90);
    loop{
        std::thread::sleep(Duration::from_millis(2500));
        let (code,rb)=curl_get_status(&format!("{}/measurements/{}",GP_API,id))?;
        if code==429{ return Err("RATE LIMIT (429) while polling Globalping.".into()); }
        let rj=parse_json(&rb)?;
        let status=rj.get("status").and_then(|s|s.as_str()).unwrap_or("");
        if status=="finished" || Instant::now()>deadline{ return Ok(rj); }
        print!("\r  {} Globalping {} running...   ",dim("…"),kind); io::stdout().flush().ok();
    }
}
fn gp_probe_info(entry:&Json)->(String,String,bool){
    let probe=entry.get("probe").cloned().unwrap_or(Json::Null);
    let city=probe.get("city").and_then(|x|x.as_str()).unwrap_or("?").to_string();
    let network=probe.get("network").and_then(|x|x.as_str()).unwrap_or("?").to_string();
    let tags=probe.get("tags").and_then(|t|t.as_arr()).cloned().unwrap_or_default();
    let eyeball=tags.iter().any(|t|t.as_str()==Some("eyeball-network"));
    (city,network,eyeball)
}
fn gp_ping_cell(result:&Json)->Cell{
    if result.get("status").and_then(|s|s.as_str())!=Some("finished"){
        return Cell{ok:Some(false),text:result.get("status").and_then(|s|s.as_str()).unwrap_or("failed").into()}; }
    if let Some(stats)=result.get("stats"){
        let loss=stats.get("loss").and_then(|x|x.as_num()).unwrap_or(100.0);
        let avg=stats.get("avg").and_then(|x|x.as_num());
        if loss>=100.0 || avg.is_none(){ return Cell{ok:Some(false),text:"timeout".into()}; }
        return Cell{ok:Some(true),text:format!("{:.0}ms loss{:.0}%",avg.unwrap(),loss)};
    }
    Cell{ok:None,text:"unknown".into()}
}
fn gp_dns_cell(result:&Json)->(Cell,Vec<String>){
    let mut ips=Vec::new();
    if let Some(ans)=result.get("answers").and_then(|a|a.as_arr()){
        for a in ans{
            if let Some(addr)=a.get("address").and_then(|x|x.as_str()){ ips.push(addr.to_string()); }
            else if let Some(d)=a.get("data").and_then(|x|x.as_str()){
                if d.parse::<IpAddr>().is_ok(){ ips.push(d.to_string()); } }
        }
    }
    if ips.is_empty(){
        // fall back to rawOutput dig-style lines
        if let Some(raw)=result.get("rawOutput").and_then(|x|x.as_str()){
            for tok in raw.split_whitespace(){
                if tok.parse::<std::net::Ipv4Addr>().is_ok(){ ips.push(tok.to_string()); } }
        }
    }
    if result.get("status").and_then(|s|s.as_str())!=Some("finished") || ips.is_empty(){
        return (Cell{ok:Some(false),text:"no A record".into()},ips); }
    if ips.iter().any(|i|i.starts_with("10.10.34.")){
        return (Cell{ok:Some(false),text:format!("{} FILTER",ips[0])},ips); }
    let t=ips[0].clone(); (Cell{ok:Some(true),text:t},ips)
}
fn gp_http_cell(result:&Json)->Cell{
    if result.get("status").and_then(|s|s.as_str())!=Some("finished"){
        let raw=result.get("rawOutput").and_then(|x|x.as_str()).unwrap_or("failed");
        let first=raw.lines().next().unwrap_or("failed");
        return Cell{ok:Some(false),text:first.chars().take(40).collect()}; }
    let code=result.get("statusCode").and_then(|x|x.as_num());
    let total=result.get("timings").and_then(|t|t.get("total")).and_then(|x|x.as_num());
    match code{
        Some(c)=>Cell{ok:Some(true),text:format!("{:.0} {:.0}ms",c,total.unwrap_or(0.0))},
        None=>Cell{ok:None,text:"unknown".into()},
    }
}
/// Run ping+dns+http from Iran probes. Partial failures are kept, not fatal.
fn globalping_iran(host:&str, port:u16)->(Vec<GpProbe>,Vec<String>){
    let mut probes:Vec<GpProbe>=Vec::new();
    let mut notes=Vec::new();
    let is_ip=host.parse::<IpAddr>().is_ok();
    let mut kinds=vec!["ping"];
    if !is_ip{ kinds.push("dns"); } else { notes.push("dns skipped (host is an IP)".into()); }
    kinds.push("http");
    for kind in kinds{
        print!("{} Globalping Iran {} {} ... ",cyan("→"),bold(kind),dim(host)); io::stdout().flush().ok();
        match gp_measurement(kind,host,port){
            Ok(j)=>{
                let results=j.get("results").and_then(|r|r.as_arr()).cloned().unwrap_or_default();
                let mut ok=0;
                for (i,entry) in results.iter().enumerate(){
                    let (city,network,eyeball)=gp_probe_info(entry);
                    let result=entry.get("result").cloned().unwrap_or(Json::Null);
                    // match existing row by network+eyeball+occurrence, else append
                    let idx=probes.iter().position(|p|p.network==network && p.eyeball==eyeball
                        && match kind{"ping"=>p.ping.text.is_empty(),"dns"=>p.dns.text.is_empty(),_=>p.http.text.is_empty()});
                    let idx=match idx{ Some(x)=>x, None=>{ probes.push(GpProbe{city,network,eyeball,..Default::default()}); probes.len()-1 } };
                    let _=i;
                    match kind{
                        "ping"=>{ probes[idx].ping=gp_ping_cell(&result); if probes[idx].ping.ok==Some(true){ok+=1;} }
                        "dns"=>{ let (c,ips)=gp_dns_cell(&result); probes[idx].dns=c; probes[idx].dns_ips=ips;
                                 if probes[idx].dns.ok==Some(true){ok+=1;} }
                        _=>{ probes[idx].http=gp_http_cell(&result); if probes[idx].http.ok==Some(true){ok+=1;} }
                    }
                }
                println!("{} {}/{} ok",green("✓"),ok,results.len());
            }
            Err(e)=>{ println!("\n{} Globalping {}: {}",red("✗"),kind,e);
                notes.push(format!("globalping {} failed",kind));
                if e.contains("RATE LIMIT"){ notes.push("globalping rate limit - remaining Globalping checks skipped".into()); break; } }
        }
        std::thread::sleep(Duration::from_millis(1000));
    }
    for p in &mut probes{
        if p.ping.text.is_empty(){p.ping=Cell{ok:None,text:"-".into()};}
        if p.dns.text.is_empty(){p.dns=Cell{ok:None,text:"-".into()};}
        if p.http.text.is_empty(){p.http=Cell{ok:None,text:"-".into()};}
    }
    probes.sort_by_key(|p| if p.eyeball{0}else{1});
    (probes,notes)
}
fn gp_signal(probes:&[GpProbe], eyeball:bool, which:&str)->(usize,usize){
    let (mut ok,mut total)=(0,0);
    for p in probes.iter().filter(|p|p.eyeball==eyeball){
        let cell=match which{"ping"=>&p.ping,"dns"=>&p.dns,_=>&p.http};
        if let Some(v)=cell.ok{ total+=1; if v{ok+=1;} }
    }
    (ok,total)
}
fn gp_counts(probes:&[GpProbe], eyeball:bool)->(usize,usize){ gp_signal(probes,eyeball,"http") }

fn print_globalping_table(probes:&[GpProbe],port:u16){
    let https=format!("HTTPS:{}",port);
    let mut rows:Vec<TableRow>=Vec::new();
    let mut section_eye=false; let mut section_dc=false;
    for p in probes{
        if p.eyeball && !section_eye{
            rows.push(TableRow::Section("IRAN EYEBALL / HOME NETWORKS".into(),4)); section_eye=true;
        }
        if !p.eyeball && !section_dc{
            rows.push(TableRow::Section("IRAN DATACENTER".into(),6)); section_dc=true;
        }
        rows.push(TableRow::Cells(vec![
            tc(p.network.clone()), tc(p.city.clone()),
            tc_kind(if p.eyeball{"eyeball"}else{"datacenter"},if p.eyeball{4}else{5}),
            tc_cell(&p.ping), tc_cell(&p.dns), tc_cell(&p.http),
        ]));
    }
    if rows.is_empty(){
        rows.push(TableRow::Cells(vec![tc("no Globalping Iran probe results"),tc("-"),tc("-"),tc("-"),tc("-"),tc("-")]));
    }
    print_table(Some(("Globalping Iran",3)),
        &["Network","City","Type","Ping","DNS (A)",&https],&rows);
}
/// (text,kind) home-user verdict from Globalping, None if no data.
/// HTTPS failing while ping passes is NOT proof of filtering (the host may
/// simply not serve HTTPS, as with tunnel endpoints) - it only becomes a
/// filtering verdict when datacenter probes pass HTTPS and eyeball do not.
fn gp_home_verdict(probes:&[GpProbe])->Option<(String,u8)>{
    let (eh_ok,eh_total)=gp_signal(probes,true,"http");
    let (ep_ok,ep_total)=gp_signal(probes,true,"ping");
    let (dh_ok,dh_total)=gp_signal(probes,false,"http");
    let (dp_ok,dp_total)=gp_signal(probes,false,"ping");
    if eh_total==0 && ep_total==0 && dh_total==0 && dp_total==0{ return None; }
    let poison=probes.iter().any(|p|p.dns_ips.iter().any(|i|i.starts_with("10.10.34.")));
    if poison{ return Some(("FILTERED for Iran home users (Globalping DNS filter-page answers)".into(),2)); }
    let eyeball_http_pass=eh_total>0 && eh_ok*2>=eh_total;
    let eyeball_http_blocked=eh_total>=2 && eh_ok*4<=eh_total;
    let dc_http_pass=dh_total>0 && dh_ok*2>=dh_total;
    let eyeball_ping_pass=ep_total>0 && ep_ok*2>=ep_total;
    if eyeball_http_blocked && dc_http_pass{
        return Some(("FILTERED for Iran home users (eyeball HTTPS blocked, datacenter HTTPS passes)".into(),2)); }
    if eyeball_http_pass{
        return Some(("Reachable from Iran home networks (Globalping eyeball HTTPS)".into(),0)); }
    if eyeball_ping_pass && eyeball_http_blocked{
        return Some(("Ping reachable from Iran home networks, HTTPS fails there and on datacenter probes too (host may not serve HTTPS, or SNI filtering - compare check-host TCP/world)".into(),1)); }
    if eyeball_ping_pass{
        return Some(("Reachable from Iran home networks (Globalping eyeball ping)".into(),0)); }
    if ep_total>=2 && ep_ok*4<=ep_total && dp_total>0 && dp_ok*2>=dp_total{
        return Some(("FILTERED for Iran home users (eyeball ping blocked, datacenter ping passes)".into(),2)); }
    if ep_total>0 || eh_total>0{
        return Some(("Partially reachable from Iran home networks (Globalping eyeball probes)".into(),1)); }
    None
}

// ---------- shaping check (menu option / CLI `shaping`) ----------
// Packet loss + jitter from check-host ping (4 pings/node), Iran vs world,
// plus one Globalping MTR from an Iran eyeball probe. Indication only:
// loss/jitter can suggest shaping/throttling, they cannot prove it and
// they do not measure upload/download speed.
#[derive(Clone,Default,Debug)]
struct PingStats{ sent:usize, received:usize, rtts:Vec<f64> }
impl PingStats{
    fn loss_pct(&self)->f64{ if self.sent==0{0.0}else{100.0*(self.sent-self.received) as f64/self.sent as f64} }
    fn avg(&self)->Option<f64>{ if self.rtts.is_empty(){None}else{Some(self.rtts.iter().sum::<f64>()/self.rtts.len() as f64)} }
    /// Mean absolute difference between consecutive replies (ms).
    fn jitter(&self)->Option<f64>{
        if self.rtts.len()<2{return None;}
        let d:Vec<f64>=self.rtts.windows(2).map(|w|(w[1]-w[0]).abs()).collect();
        Some(d.iter().sum::<f64>()/d.len() as f64)
    }
}
fn ping_stats(v:&Json)->Option<PingStats>{
    let outer=v.as_arr().and_then(|a|a.first()).and_then(|x|x.as_arr())?;
    if outer.is_empty() || outer[0].is_null(){ return None; } // DNS fail, no pings sent
    let mut st=PingStats::default();
    for p in outer{ if let Some(a)=p.as_arr(){ st.sent+=1;
        if a.first().and_then(|x|x.as_str())==Some("OK"){
            st.received+=1;
            if let Some(t)=a.get(1).and_then(|x|x.as_num()){ st.rtts.push(t*1000.0); }
        } } }
    if st.sent==0{None}else{Some(st)}
}
#[derive(Default,Debug)]
struct GroupStats{ nodes:usize, sent:usize, received:usize, jitter_nodes:usize, jitter_sum:f64 }
impl GroupStats{
    fn loss_pct(&self)->f64{ if self.sent==0{0.0}else{100.0*(self.sent-self.received) as f64/self.sent as f64} }
    fn jitter(&self)->Option<f64>{ if self.jitter_nodes==0{None}else{Some(self.jitter_sum/self.jitter_nodes as f64)} }
}
fn group_stats<'a>(stats:impl Iterator<Item=&'a PingStats>)->GroupStats{
    let mut g=GroupStats::default();
    for st in stats{ g.nodes+=1; g.sent+=st.sent; g.received+=st.received;
        if let Some(j)=st.jitter(){ g.jitter_nodes+=1; g.jitter_sum+=j; } }
    g
}
/// Warning text when Iran looks shaped while world is clean, else None.
/// World clean = loss <=10% and jitter <=15ms (or no jitter data).
/// Iran shaped = loss >25%, or jitter >30ms and at least 3x world jitter.
fn shaping_warning(iran:&GroupStats, world:&GroupStats)->Option<String>{
    if iran.nodes==0 || world.nodes==0{ return None; }
    let world_clean=world.loss_pct()<=10.0 && world.jitter().map(|j|j<=15.0).unwrap_or(true);
    if !world_clean{ return None; }
    let ij=iran.jitter().unwrap_or(0.0); let wj=world.jitter().unwrap_or(0.0);
    if iran.loss_pct()>25.0{
        return Some(format!("possible shaping/throttling (indication, not proof): Iran ping loss {:.0}% vs world {:.0}%",
            iran.loss_pct(),world.loss_pct()));
    }
    if ij>30.0 && ij>=3.0*wj.max(1.0){
        return Some(format!("possible shaping/throttling (indication, not proof): Iran ping jitter {:.0}ms vs world {:.0}ms",
            ij,wj));
    }
    None
}
fn shaping_check(host:&str)->Result<(),String>{
    banner();
    println!("\n{}",bold(&format!("┌─ Shaping check for {} ─────────────────────────────",host)));
    println!("{}",dim("Loss/jitter from check-host ping (Iran vs world) + MTR from one Iran eyeball probe."));
    println!("{}",dim("Indication only - this does not measure upload/download speed."));
    // --- loss/jitter ---
    let all=fetch_nodes()?;
    let nodes=pick_nodes(&all,&Scope::Sample);
    print!("{} ping {} ... ",cyan("→"),dim(host)); io::stdout().flush().ok();
    match run_check("ping",host,&nodes){
        Ok(results)=>{
            println!("{}",green("✓"));
            let mut iran_stats:Vec<(Node,PingStats)>=Vec::new();
            let mut world_stats:Vec<(Node,PingStats)>=Vec::new();
            for n in &nodes{
                if let Some(v)=results.get(&n.id){
                    if let Some(st)=ping_stats(v){
                        if n.is_iran(){iran_stats.push((n.clone(),st));}
                        else{world_stats.push((n.clone(),st));}
                    }
                }
            }
            let mut rows:Vec<TableRow>=Vec::new();
            let add_section=|rows:&mut Vec<TableRow>,title:&str,kind:u8,data:&[(Node,PingStats)]|{
                rows.push(TableRow::Section(title.to_string(),kind));
                if data.is_empty(){
                    rows.push(TableRow::Cells(vec![tc("no ping data"),tc("-"),tc("-"),tc("-"),tc("-")]));
                }
                for (n,st) in data{
                    let k=if st.loss_pct()>25.0{2}else if st.loss_pct()>0.0{3}else{1};
                    rows.push(TableRow::Cells(vec![
                        tc_kind(format!("{} {}",n.cc.to_uppercase(),n.id.split('.').next().unwrap_or(&n.id)),kind),
                        tc(format!("{}, {}",n.city,n.country)),
                        tc_kind(st.avg().map(|a|format!("{:.0}ms",a)).unwrap_or("timeout".into()),k),
                        tc_kind(format!("{:.0}% ({}/{})",st.loss_pct(),st.received,st.sent),k),
                        tc_kind(st.jitter().map(|j|format!("{:.0}ms",j)).unwrap_or("-".into()),k),
                    ]));
                }
            };
            add_section(&mut rows,&format!("IRAN NODES ({})",iran_stats.len()),4,&iran_stats);
            add_section(&mut rows,&format!("WORLD NODES ({})",world_stats.len()),6,&world_stats);
            print_table(Some(("Packet loss / jitter (check-host ping)",6)),
                &["Node","Location","Avg","Loss","Jitter"],&rows);
            let ig=group_stats(iran_stats.iter().map(|(_,s)|s));
            let wg=group_stats(world_stats.iter().map(|(_,s)|s));
            println!("\nIran : {} nodes, loss {:.0}% ({}/{}), jitter {}",
                ig.nodes,ig.loss_pct(),ig.received,ig.sent,
                ig.jitter().map(|j|format!("{:.0}ms",j)).unwrap_or("-".into()));
            println!("World: {} nodes, loss {:.0}% ({}/{}), jitter {}",
                wg.nodes,wg.loss_pct(),wg.received,wg.sent,
                wg.jitter().map(|j|format!("{:.0}ms",j)).unwrap_or("-".into()));
            match shaping_warning(&ig,&wg){
                Some(w)=>println!("\n{} {}",yellow("⚠"),yellow(&bold(&w))),
                None=>println!("\n{}",green("No shaping indication from loss/jitter (Iran vs world).")),
            }
        }
        Err(e)=>println!("\n{} ping: {} (loss/jitter skipped, MTR still runs)",red("✗"),e),
    }
    // --- MTR from one Iran eyeball probe ---
    println!("\n{}",bold("┌─ MTR from Iran (Globalping, 1 eyeball probe) ─────────────"));
    print!("{} Globalping Iran mtr {} ... ",cyan("→"),dim(host)); io::stdout().flush().ok();
    let mtr=gp_measurement_loc("mtr",host,443,r#"[{"magic":"IR+eyeball-network","limit":1}]"#)
        .or_else(|e|{
            if e.contains("RATE LIMIT"){ return Err(e); }
            println!("\n{} eyeball MTR failed ({}), trying datacenter probe",yellow("⚠"),e);
            gp_measurement_loc("mtr",host,443,r#"[{"magic":"IR+datacenter-network","limit":1}]"#)
        });
    match mtr{
        Ok(j)=>{
            println!("{}",green("✓"));
            let results=j.get("results").and_then(|r|r.as_arr()).cloned().unwrap_or_default();
            if results.is_empty(){ println!("{}",yellow("  no MTR probe results")); }
            for entry in &results{
                let (city,network,eyeball)=gp_probe_info(entry);
                println!("Probe: {} ({}, {})",network,city,if eyeball{"eyeball"}else{"datacenter"});
                let result=entry.get("result").cloned().unwrap_or(Json::Null);
                print_mtr(&result);
            }
        }
        Err(e)=>println!("\n{} MTR: {}",red("✗"),e),
    }
    Ok(())
}
fn print_mtr(result:&Json){
    let hops=result.get("hops").and_then(|h|h.as_arr()).cloned().unwrap_or_default();
    if hops.is_empty(){
        if let Some(raw)=result.get("rawOutput").and_then(|x|x.as_str()){
            if !raw.trim().is_empty(){ println!("{}",raw.trim()); return; }
        }
        println!("{}",yellow("  no hop data (probe may have failed)"));
        return;
    }
    let mut rows:Vec<TableRow>=Vec::new();
    let mut losses:Vec<f64>=Vec::new();
    for (i,hop) in hops.iter().enumerate(){
        let addr=hop.get("resolvedAddress").and_then(|x|x.as_str())
            .or_else(||hop.get("resolvedHostname").and_then(|x|x.as_str()))
            .unwrap_or("*").to_string();
        let stats=hop.get("stats");
        let loss=stats.and_then(|s|s.get("loss")).and_then(|x|x.as_num());
        let avg=stats.and_then(|s|s.get("avg")).and_then(|x|x.as_num());
        let best=stats.and_then(|s|s.get("min")).and_then(|x|x.as_num());
        losses.push(loss.unwrap_or(0.0));
        let k=match loss{Some(l) if l>=50.0=>2,Some(l) if l>0.0=>3,_=>1};
        rows.push(TableRow::Cells(vec![
            tc((i+1).to_string()), tc(addr),
            tc_kind(loss.map(|l|format!("{:.0}%",l)).unwrap_or("-".into()),k),
            tc_kind(avg.map(|a|format!("{:.0}ms",a)).unwrap_or("-".into()),k),
            tc_kind(best.map(|a|format!("{:.0}ms",a)).unwrap_or("-".into()),k),
        ]));
    }
    print_table(Some(("MTR hops from Iran",4)),
        &["Hop","Address","Loss","Avg","Best"],&rows);
    let final_loss=*losses.last().unwrap_or(&0.0);
    if final_loss>=25.0{
        if let Some(start)=losses.iter().position(|l|*l>=25.0){
            println!("{} loss starts at hop {} and continues to the target ({:.0}% at final hop) - shaping/filtering likely at or before that hop",
                yellow("⚠"),start+1,final_loss);
        }
    } else if losses.iter().any(|l|*l>=25.0){
        println!("{}",dim("Note: mid-path loss that recovers by the final hop is usually ICMP rate-limiting on routers, not shaping."));
    } else {
        println!("{}",green("No significant loss along the MTR path."));
    }
}

// ---------- menu / CLI ----------
fn prompt(label:&str)->String{
    print!("{} ",cyan(label)); io::stdout().flush().ok();
    let mut s=String::new(); io::stdin().read_line(&mut s).ok(); s.trim().to_string()
}
fn prompt_host()->Option<String>{
    match resolve_host_input(&prompt("Host (Enter = this server's public IP):")){
        Ok(h)=>Some(h),
        Err(e)=>{println!("{} {}",red("✗"),e);None}
    }
}
fn banner(){
    println!("
{}",cyan("╔══════════════════════════════════════════════════╗"));
    println!("{}",cyan(&format!("║        filter-check-rust  v{:<22}║",VERSION)));
    println!("{}",cyan("║ Ping/DNS/TCP/HTTP/UDP world+Iran + Globalping IR ║"));
    println!("{}",cyan("║  + Iran filtering verdict + shaping/MTR check    ║"));
    println!("{}",cyan("╚══════════════════════════════════════════════════╝"));
}
fn menu(){
    banner();
    let mut use_globalping=true;
    loop{
        println!("
{}",bold("Menu"));
        println!("  {} Full check (ping+DNS+TCP+HTTP+UDP, all nodes)",green("1)"));
        println!("  {} Full check (Iran + world sample, gentler on rate limit)",green("2)"));
        println!("  {} Iran nodes only",green("3)"));
        println!("  {} Shaping check (loss/jitter + MTR from Iran)",green("4)"));
        println!("  {} Globalping Iran checks: {} (toggle)",green("5)"),if use_globalping{green("ON")}else{red("OFF")});
        println!("  {} Uninstall",yellow("6)"));
        println!("  {} Exit",red("0)"));
        let choice=prompt("Choice:");
        match choice.as_str(){
            "1"|"2"|"3"=>{
                let Some(host)=prompt_host() else{continue};
                let p=prompt("Extra port (Enter = 443,80,8443 only):");
                let mut ports=vec![443,80,8443];
                if !p.is_empty(){ match p.parse::<u16>(){
                    Ok(n) if n>0=>{ if !ports.contains(&n){ports.insert(0,n);} }
                    _=>{println!("{} invalid port: {}",red("✗"),p);continue;} } }
                let scope=match choice.as_str(){"1"=>Scope::All,"3"=>Scope::IranOnly,_=>Scope::Sample};
                if let Err(e)=full_check(&host,&ports,&scope,use_globalping){ println!("{} {}",red("✗"),e); }
            }
            "4"=>{ let Some(host)=prompt_host() else{continue};
                   if let Err(e)=shaping_check(&host){ println!("{} {}",red("✗"),e); } }
            "5"=>{ use_globalping=!use_globalping;
                   println!("Globalping Iran checks {}",if use_globalping{"ON"}else{"OFF"}); }
            "6"=>{ uninstall(); return; }
            "0"|""=>return,
            _=>println!("{}",yellow("Invalid choice")),
        }
    }
}
fn uninstall(){
    let exe=std::env::current_exe().unwrap_or_default();
    println!("This removes the filter-check binary at {}",exe.display());
    if prompt("Type DELETE to confirm:")=="DELETE"{
        match std::fs::remove_file(&exe){
            Ok(_)=>println!("{}",green("Removed. (No config files were created.)")),
            Err(e)=>println!("{} {} - remove manually: sudo rm {}",red("✗"),e,exe.display()),
        }
    } else { println!("Cancelled."); }
}
fn usage(){
    println!("filter-check-rust v{} - host + Iran filtering checker",VERSION);
    println!("Usage:");
    println!("  filter-check                      interactive menu");
    println!("  filter-check check [host] [port] [--all|--iran] [--no-globalping]");
    println!("                       full check (default: Iran+world sample + Globalping Iran;");
    println!("                       no host = this server's public IP, auto-detected)");
    println!("  filter-check globalping [host] [port]   Globalping Iran probes only");
    println!("  filter-check shaping [host]    loss/jitter (Iran vs world) + MTR from Iran");
    println!("                       (no host = this server's public IP)");
    println!("  filter-check nodes                list check-host.net nodes");
    println!("  filter-check uninstall");
}
/// Parse `[host] [port] [flags...]`; host omitted/empty = auto public IP.
fn parse_host_port_flags(args:&[String])->Result<(String,Vec<u16>,Scope,bool),String>{
    let mut host:Option<String>=None;
    let mut ports=vec![443,80,8443];
    let mut scope=Scope::Sample;
    let mut use_globalping=true;
    for a in args{
        match a.as_str(){
            "--all"=>scope=Scope::All,
            "--iran"=>scope=Scope::IranOnly,
            "--no-globalping"=>use_globalping=false,
            "--globalping"=>use_globalping=true,
            _ if a.starts_with("--")=>return Err(format!("unknown flag: {}",a)),
            _=>{
                if host.is_some(){
                    match a.parse::<u16>(){
                        Ok(n) if n>0=>{ if !ports.contains(&n){ports.insert(0,n);} }
                        _=>return Err(format!("invalid port or extra argument: {}",a)),
                    }
                } else if a.chars().all(|c|c.is_ascii_digit()){
                    // bare number first = port, host stays auto
                    match a.parse::<u16>(){
                        Ok(n) if n>0=>{ if !ports.contains(&n){ports.insert(0,n);} }
                        _=>return Err(format!("invalid port: {}",a)),
                    }
                } else {
                    host=Some(validate_host(a)?);
                }
            }
        }
    }
    let host=match host{ Some(h)=>h, None=>resolve_host_input("")? };
    Ok((host,ports,scope,use_globalping))
}
fn main(){
    let args:Vec<String>=std::env::args().skip(1).collect();
    match args.first().map(|s|s.as_str()){
        None=>menu(),
        Some("--help")|Some("-h")|Some("help")=>usage(),
        Some("--version")|Some("-V")=>println!("filter-check-rust {}",VERSION),
        Some("check")=>{
            banner();
            let (host,ports,scope,use_globalping)=match parse_host_port_flags(&args[1..]){
                Ok(v)=>v, Err(e)=>{eprintln!("{} {}",red("✗"),e);std::process::exit(2);}};
            if let Err(e)=full_check(&host,&ports,&scope,use_globalping){ eprintln!("{} {}",red("✗"),e); std::process::exit(1); }
        }
        Some("globalping")=>{
            banner();
            let (host,ports,_,_)=match parse_host_port_flags(&args[1..]){
                Ok(v)=>v, Err(e)=>{eprintln!("{} {}",red("✗"),e);std::process::exit(2);}};
            let port=ports.first().copied().unwrap_or(443);
            let (probes,notes)=globalping_iran(&host,port);
            print_globalping_table(&probes,port);
            for n in &notes{ println!("{} {}",yellow("⚠"),n); }
            if let Some((t,k))=gp_home_verdict(&probes){
                let v=match k{0=>green(&bold(&t)),1=>yellow(&bold(&t)),_=>red(&bold(&t))};
                println!("
{} {}",bold("Verdict:"),v);
            }
        }
        Some("shaping")=>{
            let (host,_,_,_)=match parse_host_port_flags(&args[1..]){
                Ok(v)=>v, Err(e)=>{eprintln!("{} {}",red("✗"),e);std::process::exit(2);}};
            if let Err(e)=shaping_check(&host){ eprintln!("{} {}",red("✗"),e); std::process::exit(1); }
        }
        Some("nodes")=>match fetch_nodes(){
            Ok(v)=>{ for n in &v{ println!("{:<38} {} {}, {}",n.id,n.cc.to_uppercase(),n.city,n.country); }
                     println!("{} nodes total, {} Iran",v.len(),v.iter().filter(|n|n.is_iran()).count()); }
            Err(e)=>eprintln!("{} {}",red("✗"),e),
        }
        Some("uninstall")=>uninstall(),
        Some(other)=>{ eprintln!("unknown command: {}",other); usage(); std::process::exit(2); }
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test] fn json_parse(){
        let j=parse_json(r#"{"a":[1,2.5,"x",null,true],"b":{"c":"d"}}"#).unwrap();
        assert_eq!(j.get("b").unwrap().get("c").unwrap().as_str(),Some("d"));
        assert_eq!(j.get("a").unwrap().as_arr().unwrap().len(),5);
    }
    fn summ(io:usize,it:usize,wo:usize,wt:usize)->(String,Summary){
        ("x".into(),Summary{iran_ok:io,iran_total:it,world_ok:wo,world_total:wt}) }
    #[test] fn verdict_iran_only(){
        let (t,_)=compute_verdict(&Scope::IranOnly,&[summ(8,8,0,0)],false);
        assert!(t.contains("Reachable from Iran"),"{}",t);
        let (t,_)=compute_verdict(&Scope::IranOnly,&[summ(0,8,0,0)],false);
        assert!(t.contains("Not reachable from Iran"),"{}",t);
        let (t,_)=compute_verdict(&Scope::IranOnly,&[summ(0,0,0,0)],false);
        assert!(t.contains("no Iran node data"),"{}",t);
    }
    #[test] fn verdict_zero_iran_not_reachable(){
        let (t,_)=compute_verdict(&Scope::Sample,&[summ(0,0,14,14)],false);
        assert!(t.contains("no Iran node data"),"{}",t);
        assert!(!t.contains("Reachable from Iran and world"));
    }
    #[test] fn verdict_filtered_and_geodns(){
        // world ok, iran blocked => filtered; dns_diff alone (poison=false) adds nothing
        let (t,_)=compute_verdict(&Scope::Sample,&[summ(0,8,13,14)],false);
        assert!(t.starts_with("FILTERED"),"{}",t);
        let (t,_)=compute_verdict(&Scope::Sample,&[summ(8,8,13,14)],false);
        assert!(t.starts_with("Reachable"),"{}",t);
        let (t,_)=compute_verdict(&Scope::Sample,&[summ(8,8,13,14)],true);
        assert!(t.contains("FILTERED"),"{}",t);
    }
    #[test] fn host_validation(){
        assert_eq!(validate_host("https://example.com/path").unwrap(),"example.com");
        assert_eq!(validate_host("[2001:db8::1]").unwrap(),"2001:db8::1");
        assert!(validate_host("example.com:2053").is_err());
        assert!(validate_host("-oProxyCommand=x").is_err());
        assert!(validate_host("exa mple.com").is_err());
        assert_eq!(host_port("2001:db8::1",443),"[2001:db8::1]:443");
        assert_eq!(host_port("example.com",443),"example.com:443");
    }
    #[test] fn dns_filter_page(){
        let v=parse_json(r#"[{"A":["10.10.34.35"],"AAAA":[],"TTL":60}]"#).unwrap();
        let (c,ips)=dns_cell(&v); assert_eq!(c.ok,Some(false)); assert_eq!(ips[0],"10.10.34.35");
        let v=parse_json(r#"[{"A":["1.2.3.4"],"AAAA":[],"TTL":60}]"#).unwrap();
        assert_eq!(dns_cell(&v).0.ok,Some(true));
    }
    #[test] fn gp_parse_and_home_verdict(){
        let ping=parse_json(r#"{"status":"finished","stats":{"avg":80.5,"loss":0}}"#).unwrap();
        assert_eq!(gp_ping_cell(&ping).ok,Some(true));
        let dns=parse_json(r#"{"status":"finished","answers":[{"address":"10.10.34.35"}]}"#).unwrap();
        let (c,ips)=gp_dns_cell(&dns); assert_eq!(c.ok,Some(false)); assert_eq!(ips[0],"10.10.34.35");
        let http=parse_json(r#"{"status":"finished","statusCode":200,"timings":{"total":120}}"#).unwrap();
        assert_eq!(gp_http_cell(&http).ok,Some(true));
        let mk=|eyeball:bool,ok:bool| GpProbe{city:"Tehran".into(),network:"x".into(),eyeball,
            http:Cell{ok:Some(ok),text:"x".into()},..Default::default()};
        let probes=vec![mk(true,false),mk(true,false),mk(true,false),mk(false,true),mk(false,true)];
        let (t,k)=gp_home_verdict(&probes).unwrap();
        assert_eq!(k,2); assert!(t.contains("home users"),"{}",t);
        let probes=vec![mk(true,true),mk(true,true)];
        assert_eq!(gp_home_verdict(&probes).unwrap().1,0);
        // ping passes, HTTPS fails everywhere = warn, not filtered (tunnel endpoint)
        let mk2=|eyeball:bool| GpProbe{city:"Tehran".into(),network:"x".into(),eyeball,
            ping:Cell{ok:Some(true),text:"x".into()},http:Cell{ok:Some(false),text:"x".into()},
            ..Default::default()};
        let probes=vec![mk2(true),mk2(true),mk2(true),mk2(false),mk2(false)];
        assert_eq!(gp_home_verdict(&probes).unwrap().1,1);
        assert!(gp_home_verdict(&[]).is_none());
    }
    #[test] fn loss_jitter_shaping(){
        let v=parse_json(r#"[[["OK",0.080,"1.2.3.4"],["OK",0.120],["TIMEOUT",3.0],["OK",0.080]]]"#).unwrap();
        let st=ping_stats(&v).unwrap();
        assert_eq!((st.sent,st.received),(4,3));
        assert_eq!(st.loss_pct(),25.0);
        assert_eq!(st.jitter(),Some(40.0)); // |120-80|,|80-120| mean
        assert!(ping_stats(&parse_json("[[null]]").unwrap()).is_none());
        let mk=|sent:usize,recv:usize,jit:Option<f64>|{
            let mut g=GroupStats::default(); g.nodes=8; g.sent=sent; g.received=recv;
            if let Some(j)=jit{ g.jitter_nodes=8; g.jitter_sum=j*8.0; } g };
        // Iran 50% loss, world clean => warning
        assert!(shaping_warning(&mk(32,16,Some(5.0)),&mk(56,56,Some(3.0))).unwrap().contains("shaping"));
        // Iran loss exactly 25% => no warning (threshold is >25)
        assert!(shaping_warning(&mk(32,24,Some(5.0)),&mk(56,56,Some(3.0))).is_none());
        // high Iran jitter, world clean => warning
        assert!(shaping_warning(&mk(32,32,Some(60.0)),&mk(56,56,Some(5.0))).is_some());
        // world also lossy => no warning (host/path problem, not Iran shaping)
        assert!(shaping_warning(&mk(32,16,Some(5.0)),&mk(56,28,Some(3.0))).is_none());
        // clean both => none; no Iran data => none
        assert!(shaping_warning(&mk(32,32,Some(4.0)),&mk(56,56,Some(3.0))).is_none());
        let mut empty=GroupStats::default(); empty.nodes=0;
        assert!(shaping_warning(&empty,&mk(56,56,Some(3.0))).is_none());
    }

    #[test] fn table_borders_wrap_no_truncation(){
        let rows=vec![
            TableRow::Section("IRAN NODES (1)".into(),4),
            TableRow::Cells(vec![tc("IR ir1"),tc("Tehran, Iran"),tc("89ms loss0%"),
                tc("5.75.151.227"),tc("open 81ms"),tc("Connection reset by peer")]),
            TableRow::Section("WORLD NODES (1)".into(),6),
            TableRow::Cells(vec![tc("DE de1"),tc("Nuremberg, Germany"),tc("1ms loss0%"),
                tc("5.75.151.227"),tc("open 1ms"),tc("200 12ms")]),
        ];
        let out=render_table_width(Some(("Results for example.com",6)),
            &["Node","Location","Ping","DNS (A)","TCP:443","HTTP"],&rows,100);
        for line in out.lines(){ assert!(line.chars().count()<=100,"too wide: {}",line); }
        assert!(out.contains("┌")&&out.contains("┼")&&out.contains("┘"));
        assert!(out.contains("Node")&&out.contains("Location")&&out.contains("TCP:443"));
        assert!(out.contains("IRAN NODES")&&out.contains("WORLD NODES"));
        assert!(out.contains("Nuremberg")&&out.contains("Germany")); // wrapped, not truncated
        assert!(!out.contains('…'));
        // narrow terminal still fits
        let out=render_table_width(None,&["Node","Location","Ping","DNS (A)","TCP:443","HTTP"],&rows,80);
        for line in out.lines(){ assert!(line.chars().count()<=80,"too wide: {}",line); }
        // small summary table must not stretch to full terminal width
        let rows=vec![TableRow::Cells(vec![tc("ping"),tc("7/8 ok"),tc("13/14 ok")])];
        let out=render_table_width(None,&["Check","Iran","World"],&rows,120);
        for line in out.lines(){ assert!(line.chars().count()<90,"summary too wide: {}",line); }
    }
    #[test] fn public_ip_parse_and_cli_args(){
        assert_eq!(parse_public_ip("203.0.113.7\n").unwrap(),"203.0.113.7");
        assert_eq!(parse_public_ip("ip: 2001:db8::1 done").unwrap(),"2001:db8::1");
        assert!(parse_public_ip("no address here").is_none());
        let (h,ports,scope,gp)=parse_host_port_flags(
            &["example.com".into(),"2053".into(),"--iran".into(),"--no-globalping".into()]).unwrap();
        assert_eq!(h,"example.com"); assert_eq!(ports[0],2053);
        assert!(scope==Scope::IranOnly); assert!(!gp);
        assert!(parse_host_port_flags(&["example.com".into(),"0".into()]).is_err());
        assert!(parse_host_port_flags(&["example.com".into(),"--bogus".into()]).is_err());
    }
    #[test] fn ping_parse(){
        let v=parse_json(r#"[[["OK",0.044,"1.2.3.4"],["TIMEOUT",3.0]]]"#).unwrap();
        let c=ping_cell(&v); assert_eq!(c.ok,Some(true)); assert!(c.text.contains("44ms"));
    }
}
