#!/usr/bin/env node
// Feeds live ATM / ISO 8583 traffic into ndc-parser-editor.html. No dependencies; needs Node 18+.
// It only observes: relay mode forwards every byte unchanged, and captured data is kept in memory, never written to disk.
'use strict';
const http=require('http'), net=require('net'), fs=require('fs'), path=require('path'), crypto=require('crypto'), {spawn}=require('child_process');
const PAGE=path.join(__dirname,'..','ndc-parser-editor.html');
const core=/\/\/ ===== CORE[\s\S]*?\/\/ ===== END CORE =====/.exec(fs.readFileSync(PAGE,'utf8'))[0];
const {StreamAssembler,PcapReader,toHex}=new Function(core+'\nreturn {StreamAssembler,PcapReader,toHex};')();
const IDLE=400, KEEP=5000;

const HELP=`Usage:
  node live/bridge.js watch <file>                     Follow an Echo Mirage traffic log or pcap log
  node live/bridge.js capture --port 2903              Capture with Wireshark's tshark
  node live/bridge.js relay --listen 127.0.0.1:2903 --target HOST:PORT
                                                       Sit between terminal and host, forwarding unchanged
Options:
  --ui-port 8583     Port for the parser page (always on 127.0.0.1)
  --interface NAME   Interface for capture (list them with: tshark -D)
  --from-start       With watch: also read what is already in the file
`;
function fail(msg){console.error(msg);process.exit(1);}
function parseArgs(argv){
  const o={_:[]};
  for(let i=0;i<argv.length;i++){
    if(!argv[i].startsWith('--')) o._.push(argv[i]);
    else if(argv[i]==='--from-start'||argv[i]==='--help') o[argv[i].slice(2)]=true;
    else{if(argv[i+1]===undefined)fail(`${argv[i]} needs a value`);o[argv[i].slice(2)]=argv[++i];}
  }
  return o;
}
function hostPort(s,name){
  const m=/^(.+):(\d{1,5})$/.exec(s||''); if(!m||+m[2]<1||+m[2]>65535) fail(`${name} must look like HOST:PORT`);
  return {host:m[1].replace(/^\[|\]$/g,''),port:+m[2]};
}

// ----- Page and event stream. Local only: random key in the URL, and the Host header is checked against DNS rebinding. -----
const key=crypto.randomBytes(16).toString('hex'), clients=new Set(), history=[]; let nextId=1;
const send=(res,e)=>res.write(`id: ${e.id}\ndata: ${JSON.stringify(e)}\n\n`);
function publish(e){
  e={id:nextId++,time:Date.now(),...e}; history.push(e); if(history.length>KEEP) history.shift();
  clients.forEach(c=>send(c,e));
}
function serve(port,label){
  const srv=http.createServer((req,res)=>{
    const u=new URL(req.url,'http://127.0.0.1'), p=srv.address().port;
    if(req.method!=='GET'||![`127.0.0.1:${p}`,`localhost:${p}`].includes(req.headers.host)||u.searchParams.get('k')!==key){res.writeHead(403).end('Open the full address printed by bridge.js');return;}
    const base={'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','X-Frame-Options':'DENY'};
    if(u.pathname==='/'){res.writeHead(200,{...base,'Content-Type':'text/html; charset=utf-8'});res.end(fs.readFileSync(PAGE));}
    else if(u.pathname==='/events'){
      res.writeHead(200,{...base,'Content-Type':'text/event-stream'});
      res.write(`event: source\ndata: ${JSON.stringify(label)}\n\n`);
      const last=+req.headers['last-event-id']||0; history.filter(e=>e.id>last).forEach(e=>send(res,e));
      clients.add(res); req.on('close',()=>clients.delete(res));
    }else res.writeHead(404,base).end();
  });
  srv.on('error',e=>fail(e.code==='EADDRINUSE'?`Port ${port} is in use. Choose another with --ui-port.`:e.message));
  srv.listen(port,'127.0.0.1',()=>console.log(`Open http://127.0.0.1:${srv.address().port}/?k=${key}`));
}

// ----- Sources -----
function stream(peer){
  let time, timer; const a=new StreamAssembler(b=>publish({time:time||Date.now(),peer,hex:toHex(b)}));
  return {feed(bytes,t){time=t;a.feed(bytes);clearTimeout(timer);timer=setTimeout(()=>a.flush(),IDLE);},end(){clearTimeout(timer);a.flush();}};
}
function pcapSink(port){
  let reader=new PcapReader(); const flows=new Map();
  return chunk=>{for(const p of reader.push(chunk)){
    if(port&&!new RegExp(`:${port}( |$)`).test(p.flow)) continue;
    if(!flows.has(p.flow)) flows.set(p.flow,stream(p.flow));
    flows.get(p.flow).feed(p.data,p.time);
  }};
}
function textSink(utf16){
  const dec=new TextDecoder(utf16?'utf-16le':'utf-8'); let text='', timer;
  const flush=()=>{if(text.trim())publish({text});text='';};
  return chunk=>{
    text+=dec.decode(chunk,{stream:true}); clearTimeout(timer);
    // Release finished blocks now; the last one may still be growing.
    const cut=text.lastIndexOf('TCP:'); if(cut>0&&text.slice(0,cut).trim()){publish({text:text.slice(0,cut)});text=text.slice(cut);}
    timer=setTimeout(flush,IDLE);
  };
}
function watch(file,fromStart){
  let pos=0, sink=null, first=true, waiting=false;
  const tick=()=>{
    let fd;
    try{
      fd=fs.openSync(file,'r'); const size=fs.fstatSync(fd).size;
      if(size<pos){pos=0;sink=null;}            // file was cleared or replaced
      if(!sink&&size>=4){
        const h=Buffer.alloc(24), n=fs.readSync(fd,h,0,24,0);
        if(h.readUInt32BE(0)===0x0A0D0D0A) fail('This is a pcapng file. Save it as classic pcap instead.');
        if(PcapReader.matches(h)){
          if(n<24) return;
          sink=pcapSink(); sink(h); pos=24;
        }else sink=textSink(h[0]===0xFF&&h[1]===0xFE);
        if(first&&!fromStart) pos=size;
      }
      first=false;
      while(sink&&pos<size){const b=Buffer.alloc(Math.min(size-pos,1<<20)), n=fs.readSync(fd,b,0,b.length,pos);if(!n)break;pos+=n;sink(b.subarray(0,n));}
    }catch(e){
      if(e.code==='ENOENT'){first=false;if(!waiting){waiting=true;console.log(`Waiting for ${file} to appear`);}}
      else if(e.code!=='EBUSY') console.error(`Cannot read ${file}: ${e.message}`);
    }finally{if(fd!==undefined)fs.closeSync(fd);}
  };
  tick(); setInterval(tick,300);
}
function capture(port,iface){
  const exe=[process.env.TSHARK,'C:/Program Files/Wireshark/tshark.exe'].find(p=>p&&fs.existsSync(p))||'tshark';
  const child=spawn(exe,[...(iface?['-i',iface]:[]),'-f',`tcp port ${port}`,'-F','pcap','-w','-','-q'],{stdio:['ignore','pipe','inherit']});
  const sink=pcapSink(port);
  child.stdout.on('data',b=>{try{sink(b);}catch(e){fail(e.message);}});
  child.on('error',()=>fail('tshark was not found. Install Wireshark, or set TSHARK to its path.'));
  child.on('exit',c=>fail(`tshark stopped (code ${c}).`));
  process.on('exit',()=>child.kill());
}
function relay(listen,target){
  if(!['127.0.0.1','localhost','::1'].includes(listen.host)) console.log(`Note: ${listen.host}:${listen.port} accepts connections from other machines.`);
  const srv=net.createServer(client=>{
    const host=net.connect(target), a=`${client.remoteAddress}:${client.remotePort}`, b=`${target.host}:${target.port}`;
    const up=stream(`${a} → ${b}`), down=stream(`${b} → ${a}`);
    client.on('data',d=>up.feed(d)); host.on('data',d=>down.feed(d));
    client.pipe(host); host.pipe(client);
    client.on('close',()=>{up.end();host.destroy();}); host.on('close',()=>{down.end();client.destroy();});
    client.on('error',()=>{}); host.on('error',e=>console.error(`Host connection: ${e.message}`));
  });
  srv.on('error',e=>fail(`Cannot listen on ${listen.host}:${listen.port}: ${e.message}`));
  srv.listen(listen.port,listen.host,()=>console.log(`Relaying ${listen.host}:${listen.port} to ${target.host}:${target.port}`));
}

process.on('SIGINT',()=>process.exit(0)); process.on('SIGTERM',()=>process.exit(0));
const o=parseArgs(process.argv.slice(2)), mode=o._[0], uiPort=o['ui-port']===undefined?8583:+o['ui-port'];
if(o.help||!mode){console.log(HELP);process.exit(o.help?0:1);}
if(!Number.isInteger(uiPort)||uiPort<0||uiPort>65535) fail('--ui-port must be a port number');
if(mode==='watch'){if(!o._[1])fail('Give the log file to follow.');serve(uiPort,path.basename(o._[1]));watch(o._[1],o['from-start']);}
else if(mode==='capture'){if(!/^\d{1,5}$/.test(o.port||''))fail('Give the TCP port with --port.');serve(uiPort,`port ${o.port}`);capture(o.port,o.interface);}
else if(mode==='relay'){const l=hostPort(o.listen,'--listen'),t=hostPort(o.target,'--target');serve(uiPort,`relay to ${t.host}:${t.port}`);relay(l,t);}
else fail(HELP);
