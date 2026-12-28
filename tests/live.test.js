const test=require('node:test'), assert=require('node:assert/strict'), fs=require('fs'), os=require('os'), net=require('net'), http=require('http'), path=require('path'), {spawn}=require('child_process');
const root=path.join(__dirname,'..'), src=/\/\/ ===== CORE[\s\S]*?\/\/ ===== END CORE =====/.exec(fs.readFileSync(path.join(root,'ndc-parser-editor.html'),'utf8'))[0];
const C=new Function(src+'\nreturn {EXAMPLES,unshow,fromHex,toHex,FRAMES,readPcapFile,parseInput,StreamAssembler};')();
const E=C.EXAMPLES['ISO 8583'], frame=t=>{const p=C.unshow(t);return Buffer.from([...C.FRAMES[0].write(p.length),...p]);};
const A=frame(E['Sign-on (0800)']()), B=frame(E['Echo test (0800)']()), hex=b=>C.toHex([...b]);
const tmp=fs.mkdtempSync(path.join(os.tmpdir(),'ndc-')); test.after(()=>fs.rmSync(tmp,{recursive:true,force:true}));
const wait=ms=>new Promise(r=>setTimeout(r,ms));
async function until(f){for(let i=0;i<60;i++){if(f())return;await wait(100);}assert.fail('timed out');}
async function bridge(t,...args){
  const p=spawn(process.execPath,[path.join(root,'live/bridge.js'),...args,'--ui-port','0']); t.after(()=>p.kill());
  let out=''; p.stdout.on('data',d=>out+=d); p.stderr.on('data',d=>out+=d);
  await until(()=>/k=\w+/.test(out)); const url=/http\S+/.exec(out)[0], events=[];
  const get=(u,headers={})=>new Promise(r=>http.get(u,{headers},r).on('error',()=>{}));
  const res=await get(url.replace('/?','/events?')); let buf=''; res.on('error',()=>{});
  res.on('data',d=>{buf+=d;let i;while((i=buf.indexOf('\n\n'))>=0){const m=/^data: (\{.*)$/m.exec(buf.slice(0,i));if(m)events.push(JSON.parse(m[1]));buf=buf.slice(i+2);}});
  t.after(()=>res.destroy());
  return {url,get,events,out:()=>out};
}
function pcap(packets){
  const h=Buffer.alloc(24); h.writeUInt32LE(0xA1B2C3D4,0); h.writeUInt32LE(65535,16); h.writeUInt32LE(1,20);
  return Buffer.concat([h,...packets.map(({sp,dp,seq,data})=>{
    const b=Buffer.alloc(54); b[12]=8; b[14]=0x45; b.writeUInt16BE(40+data.length,16); b[23]=6; b.set([192,0,2,1],26); b.set([192,0,2,2],30);
    b.writeUInt16BE(sp,34); b.writeUInt16BE(dp,36); b.writeUInt32BE(seq,38); b[46]=0x50;
    const r=Buffer.alloc(16); r.writeUInt32LE(1700000000,0); r.writeUInt32LE(54+data.length,8); r.writeUInt32LE(54+data.length,12);
    return Buffer.concat([r,b,data]);
  })]);
}
const packets=[{sp:5000,dp:9000,seq:1,data:A.subarray(0,20)},{sp:5000,dp:9000,seq:21,data:Buffer.concat([A.subarray(20),B])},{sp:5000,dp:9000,seq:21,data:Buffer.concat([A.subarray(20),B])}];

test('stream split anywhere gives the same messages',()=>{
  const all=Buffer.concat([A,B]);
  for(let i=1;i<all.length;i++){const got=[],s=new C.StreamAssembler(b=>got.push(hex(b)));s.feed(all.subarray(0,i));s.feed(all.subarray(i));assert.deepEqual(got,[hex(A),hex(B)]);}
});
test('pcap: split segments joined, retransmission dropped',()=>{
  assert.deepEqual(C.readPcapFile(pcap(packets)).map(x=>hex(x.bytes)),[hex(A),hex(B)]);
});
test('relay forwards bytes unchanged and reports both directions',async t=>{
  let got=Buffer.alloc(0); const host=net.createServer(s=>s.on('error',()=>{}).on('data',d=>{got=Buffer.concat([got,d]);if(got.length===A.length)s.write(B);})); t.after(()=>host.close());
  await new Promise(r=>host.listen(0,'127.0.0.1',r));
  const free=await new Promise(r=>{const s=net.createServer().listen(0,'127.0.0.1',()=>{const p=s.address().port;s.close(()=>r(p));});});
  const b=await bridge(t,'relay','--listen',`127.0.0.1:${free}`,'--target',`127.0.0.1:${host.address().port}`);
  await until(()=>/Relaying/.test(b.out()));
  let back=Buffer.alloc(0); const c=net.connect(free,'127.0.0.1'); c.on('error',()=>{}); t.after(()=>c.destroy()); c.on('data',d=>back=Buffer.concat([back,d]));
  c.write(A.subarray(0,10)); await wait(50); c.write(A.subarray(10));
  await until(()=>b.events.length===2);
  assert.equal(hex(got),hex(A)); assert.equal(hex(back),hex(B)); assert.deepEqual(b.events.map(e=>e.hex),[hex(A),hex(B)]);
});
test('watch follows a text log, including one that is cleared',async t=>{
  const f=path.join(tmp,'traffic.log'); fs.writeFileSync(f,'old content\n');
  const b=await bridge(t,'watch',f); await wait(500);
  const block=x=>{let s=`TCP:Sent ${x.length} bytes to 192.0.2.1:9000\n`;for(let i=0;i<x.length;i+=16)s+=i.toString(16).padStart(4,'0')+': '+[...x.subarray(i,i+16)].map(v=>C.toHex([v])).join(' ')+'\n';return s;};
  const codes=()=>b.events.flatMap(e=>C.parseInput(e.text).messages.map(m=>m.summary));
  fs.appendFileSync(f,block(A)); await until(()=>codes().length===1);
  fs.writeFileSync(f,''); await wait(500); fs.appendFileSync(f,block(B)); await until(()=>codes().length===2);
  assert.match(codes()[0],/Sign on/); assert.match(codes()[1],/Echo test/);
});
test('watch follows a growing pcap',async t=>{
  const f=path.join(tmp,'live.pcap'), p=pcap(packets); fs.writeFileSync(f,p.subarray(0,24));
  const b=await bridge(t,'watch',f); await wait(500);
  fs.appendFileSync(f,p.subarray(24,70)); await wait(400); fs.appendFileSync(f,p.subarray(70));
  await until(()=>b.events.length===2); assert.deepEqual(b.events.map(e=>e.hex),[hex(A),hex(B)]);
});
test('page and events need the key and a local Host header',async t=>{
  const b=await bridge(t,'watch',path.join(tmp,'none.log')), code=async(u,h)=>{const r=await b.get(u,h);r.resume();return r.statusCode;};
  assert.equal(await code(b.url),200); assert.equal(await code(b.url.split('?')[0]),403);
  assert.equal(await code(b.url.replace('/?','/events?').slice(0,-1)),403); assert.equal(await code(b.url,{host:'evil.example'}),403);
});
