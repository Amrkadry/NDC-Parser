// Run: node --test
const test=require('node:test'), assert=require('node:assert/strict'), fs=require('fs'), path=require('path');
const html=fs.readFileSync(path.join(__dirname,'..','ndc-parser-editor.html'),'utf8');
const src=/\/\/ ===== CORE[\s\S]*?\/\/ ===== END CORE =====/.exec(html)[0];
const C=new Function(src+'\n;return {parseInput,rebuild,buildIso,parseTlv,fromHex,toHex,show,unshow,exportView,EXAMPLES,ENCS,EX_PAN,FRAMES,composeIso,draftFrom,stampDraft,luhn,money};')();
const one=t=>{const r=C.parseInput(t);assert.equal(r.failed.length,0,'unrecognised input');assert.equal(r.messages.length,1);return r.messages[0];};
const de=(m,n)=>m.fields.find(f=>f.de===n);
const idx=(m,n)=>m.fields.findIndex(f=>f.de===n);
const dump=(b,colon=':')=>{let s='';for(let i=0;i<b.length;i+=16){const r=b.slice(i,i+16);s+=i.toString(16).padStart(4,'0')+colon+' '+r.map(x=>C.toHex([x])).join(' ').padEnd(49)+' '+r.map(x=>x>31&&x<127?String.fromCharCode(x):'.').join('')+'\n';}return s;};

for(const [proto,group] of Object.entries(C.EXAMPLES)) for(const [name,make] of Object.entries(group))
  test(`example: ${proto} ${name}`,()=>{
    const m=one(make());
    assert.equal(m.protocol,proto); assert.deepEqual(m.warnings,[]);
    // Re-encoding every field from its text must reproduce the original bytes.
    const all=Object.fromEntries(m.fields.map((f,i)=>[i,f.text]));
    assert.equal(C.toHex(C.rebuild(m,all)),C.toHex(m.bytes));
  });

test('every encoding decodes to the same values',()=>{
  const v={2:C.EX_PAN,3:'011000',4:'000000010000',11:'000123',22:'051',28:'D00000100',32:'12345678901',35:C.EX_PAN+'D0000201000000000',41:'ATM00001',52:'1122334455667788',70:'301',128:'AABBCCDDEEFF0011'};
  for(const enc of C.ENCS){
    const m=one(C.toHex(C.buildIso('0200',v,enc)));
    assert.deepEqual(m.warnings,[],JSON.stringify(enc));
    for(const k in v) assert.equal(de(m,+k).text,v[k],`${JSON.stringify(enc)} DE${k}`);
  }
});
test('BASE24 message with lost trailing spaces',()=>{
  const m=one('   '+C.EXAMPLES['ISO 8583']['BASE24 withdrawal (ISO header)']().trimEnd());
  assert.match(m.summary,/Cash withdrawal · 100\.00 EGP/); assert.equal(m.headerLabel,'BASE24 header');
  assert.match(m.warnings[0],/DE102: 12 characters missing/); assert.equal(de(m,41).text,'TESTATM         ');
});
test('editing a variable field updates its length and the frame length',()=>{
  const p=C.buildIso('0200',{2:C.EX_PAN,3:'011000',4:'000000010000',11:'000001',102:'123'});
  const m=one(C.toHex([...C.FRAMES[0].write(p.length),...p]));
  const b=C.rebuild(m,{[idx(m,102)]:'1234567'}); assert.equal(b[0]*256+b[1],b.length-2);
  assert.equal(de(one(C.toHex(b)),102).text,'1234567');
  assert.throws(()=>C.rebuild(m,{[idx(m,4)]:'1'}),/exactly 12/);
  assert.throws(()=>C.rebuild(m,{[idx(m,4)]:'00000000000A'}),/numeric/);
});
test('hex dump: short last row does not swallow the ASCII column',()=>{
  const p=C.unshow('11\\x1C001\\x1C\\x1C\\x1C1:\\x1C\\x1C\\x1C\\x1C000000001000'), b=[...C.FRAMES[0].write(p.length),...p];
  assert.notEqual(b.length%16,0);
  for(const t of [`TCP:Sent ${b.length} bytes to 192.0.2.1:9000\n`+dump(b),dump(b),dump(b,' ')]) assert.deepEqual(one(t).bytes,b);
});
test('several messages: log blocks, text lines and frames in one segment',()=>{
  const E=C.EXAMPLES['ISO 8583'], a=E['Sign-on (0800)'](), z=E['Echo test (0800)']();
  assert.equal(C.parseInput(a+'\n'+z).messages.length,2);
  const f=t=>{const p=C.unshow(t);return [...C.FRAMES[0].write(p.length),...p];};
  assert.equal(C.parseInput(C.toHex([...f(a),...f(z)])).messages.length,2);
  assert.equal(C.parseInput(`TCP:Sent 99 bytes to 192.0.2.1:1\n${dump(f(a))}\nTCP:Received 99 bytes from 192.0.2.1:1\n${dump(f(z))}`).messages.length,2);
  assert.equal(C.parseInput(a+'\nISO005000077garbage').failed.length,1);
});
test('binary bytes in an NDC field survive editing another field',()=>{
  const m=one('313 11C'.replace(/ /g,'')+'3030311C1C1C313A1C1C1C1C3130301CFF00801C'), b=C.rebuild(m,{8:'200'});
  assert.ok(C.toHex(b).includes('1CFF00801C')); assert.throws(()=>C.rebuild(m,{8:'\\x1C'}),/FS/);
});
test('NDC direction comes from the message class',()=>{
  assert.equal(one('10<FS>001<FS><FS>1').type,'Terminal Command'); assert.equal(one('12<FS>001<FS><FS>G2<FS>2000').type,'Unsolicited Status');
  assert.equal(one('4<FS>001<FS><FS>133').dir,'Host → ATM');
});
test('EMV: BCD amount, TVR bits, multi-byte tags and malformed data',()=>{
  const t=C.parseTlv(C.fromHex('9F02060000000100005F2A020818950580800400009F34030203005F2403301231DF81010101'));
  const d=k=>t.find(x=>x.tag===k).decoded;
  assert.equal(d('9F02'),'100.00 EGP'); assert.equal(d('95'),'Offline data auth not performed, Card/terminal versions differ, Online PIN entered');
  assert.match(d('9F34'),/^Online PIN/); assert.ok(t.find(x=>x.tag==='DF8101')); assert.equal(C.parseTlv([0x9F,0x02,0x06,0]),null);
});
test('three-decimal and zero-decimal currencies',()=>{assert.equal(C.money('000000001500','414'),'1.500 KWD');assert.equal(C.money('000000001500','392'),'1500 JPY');});
test('masked export leaks no card, PIN or account data',()=>{
  for(const g of Object.values(C.EXAMPLES)) for(const make of Object.values(g)){
    const j=JSON.stringify(C.exportView(one(make()),true));
    for(const s of [C.EX_PAN,C.toHex(C.unshow(C.EX_PAN)),'1122334455667788"','8877665544332211','0000TESTACCT0001']) if(s!=='1122334455667788"'||!j.includes('9F26')) assert.ok(!j.includes(s),s);
  }
});
test('trailing field cut off before another optional field',()=>{
  const b=C.show(C.buildIso('0200',{3:'311000',4:'000000000000',11:'000001',102:'123'.padEnd(28),103:' '.repeat(28)},C.ENCS[0],'BASE24','ISO005000077'));
  const m=one(b.slice(0,-30).trimEnd()); assert.equal(m.bad,false); assert.match(m.warnings.join(),/DE102: .*DE103/s);
  const copy=C.composeIso(C.draftFrom(m)); assert.deepEqual(copy.errors,{}); assert.equal(copy.msg.bitmap,m.bitmap);
  assert.equal(C.toHex(C.rebuild(m)),C.toHex(m.bytes));
  assert.equal(C.rebuild(m,{[idx(m,11)]:'000002'}).length,m.bytes.length+25);
});
test('BASE24 balances, tagged private data and mini-statement',()=>{
  const row=(t,d,a,x)=>'0000'+t+d.padEnd(13)+(t==='DR'?'-':'+')+a+x+'20300115'+'000000';
  const m=one(C.show(C.buildIso('0210',{3:'941000',4:'000000000000',11:'000001',39:'00',44:'4000000012345000000010000',48:'001018TestPrintedReceipt',49:'818',
    54:'1002818+0000000100001001818-000000012345',125:'02'+row('DR','Test fee','000000001110','D')+row('CR','Test deposit','000000222200','C')},C.ENCS[0],'BASE24','ISO005000077')));
  assert.deepEqual(m.warnings,[]);
  assert.deepEqual(de(m,44).notes,['Ledger balance: 123.45 EGP','Available balance: 100.00 EGP']);
  assert.deepEqual(de(m,48).notes,['Tag 001: TestPrintedReceipt']);
  assert.deepEqual(de(m,54).notes,['Available balance: 100.00 EGP','Ledger balance: -123.45 EGP']);
  assert.deepEqual(m.statement.rows[1],{type:'Credit',description:'Test deposit',amount:'2222.00 EGP',date:'2030-01-15'});
});
test('headings label messages, and responses pair with their requests',()=>{
  const b=(mti,ex)=>C.show(C.buildIso(mti,{3:'011000',4:'000000010000',7:'0115090000',11:'000009',...ex}));
  const r=C.parseInput('1- Cash withdrawal:\nRequest:\n'+b('0200',{})+'\nResponse:\n'+b('0210',{39:'00',4:'000000020000'})+'\nRequest Parser:\n');
  assert.equal(r.failed.length,0); assert.equal(r.messages[0].label,'1- Cash withdrawal / Request');
  assert.equal(r.messages[0].pair,1); assert.equal(r.messages[1].pair,0); assert.match(r.messages[1].warnings[0],/request in DE4$/);
});
const draft=(fields,x={})=>({mti:'0200',fields:Object.entries(fields).map(([de,value])=>({de:+de,value})),enc:C.ENCS[0],dialect:'standard',header:'',frame:null,rawEmv:false,...x});
test('builder: every ISO example copies into a draft and builds back byte for byte',()=>{
  for(const [name,make] of Object.entries(C.EXAMPLES['ISO 8583'])){
    const m=one(make()), r=C.composeIso(C.draftFrom(m));
    assert.deepEqual(r.errors,{},name); assert.equal(C.toHex(r.msg.bytes),C.toHex(m.bytes),name);
  }
});
test('builder: adding and removing fields updates the bitmap',()=>{
  const d=draft({3:'011000',11:'000001'}), bm=()=>C.composeIso(d).msg.bitmap;
  assert.equal(bm(),'2020000000000000');
  d.fields.push({de:102,value:'123'}); assert.equal(bm(),'A0200000000000000000000004000000');
  d.fields=d.fields.filter(f=>f.de!==102&&f.de!==3); assert.equal(bm(),'0020000000000000');
  assert.equal(C.show(C.composeIso(d).msg.bytes),'02000020000000000000000001');
  d.fields=[]; assert.match(C.composeIso(d).errors.message,/at least one/);
});
test('builder: pads short fixed fields and reports bad values',()=>{
  const r=C.composeIso(draft({4:'10000',41:'ATM1',102:''}));
  assert.deepEqual(r.errors,{}); assert.equal(de(r.msg,4).text,'000000010000'); assert.equal(de(r.msg,41).text,'ATM1    ');
  const e=C.composeIso(draft({3:'',4:'12A',2:'1'.repeat(20),28:'100',52:'XYZ'})).errors;
  assert.deepEqual(Object.keys(e),['2','3','4','28','52']); assert.ok(C.composeIso(draft({3:'1'},{mti:'9999'})).errors.mti);
});
test('builder: every encoding, header and prefix gives a message that reads back the same',()=>{
  const f={2:C.EX_PAN,3:'011000',4:'000000010000',11:'000123',35:C.EX_PAN+'D0000201000000000',41:'ATM00001',52:'1122334455667788',55:'9F02060000000100005F2A020818',102:'123'};
  for(const enc of C.ENCS) for(const header of ['','ISO005000077','\\x60\\x00\\x01\\x00\\x00']) for(const frame of [null,...C.FRAMES.flatMap(x=>[{...x,incl:false},{...x,incl:true}])]){
    const x={enc,header,frame,dialect:header[0]==='I'?'BASE24':'standard',rawEmv:enc.bmp==='bin'}, r=C.composeIso(draft(f,x)), at=JSON.stringify(x);
    assert.deepEqual(r.errors,{},at); assert.equal(r.msg.emv.length,2,at);
    const m=one(C.toHex(r.msg.bytes)); assert.deepEqual(m.warnings,[],at);
    assert.deepEqual(m.fields.map(y=>[y.de,y.text]),r.msg.fields.map(y=>[y.de,y.text]),at);
  }
});
test('builder: time stamp fills only the fields that are present',()=>{
  const d=draft({7:'',11:'',12:'',3:'011000'}); C.stampDraft(d,new Date(Date.UTC(2030,0,5,6,7,8)),'42');
  assert.equal(d.fields.find(f=>f.de===7).value,'0105060708'); assert.equal(d.fields.find(f=>f.de===11).value,'000042'); assert.equal(d.fields.length,4);
  assert.deepEqual(C.composeIso(d).errors,{});
});
test('sample data is not valid: cards fail Luhn and expiry dates are impossible',()=>{
  assert.equal(C.luhn(C.EX_PAN),false);
  for(const g of Object.values(C.EXAMPLES)) for(const [name,make] of Object.entries(g)){
    const m=one(make());
    for(const t of m.fields.map(f=>f.text)) for(const x of t.matchAll(/(\d{12,19})[=D](\d{4})/g)){assert.equal(C.luhn(x[1]),false,name);assert.equal(x[2],'0000',name);}
    const pan=de(m,2); if(pan) assert.equal(C.luhn(pan.text),false,name);
  }
});
test('junk is rejected, and random input never throws',()=>{
  assert.equal(C.parseInput('hello world').messages.length,0); assert.equal(C.parseInput('').messages.length,0);
  let x=1; const r=()=>(x=x*48271%2147483647)%256;
  const base=C.buildIso('0200',{2:C.EX_PAN,3:'011000',4:'000000010000',11:'000001',55:'9F0206'});
  for(let i=0;i<400;i++){const b=base.slice(0,r()%base.length+1);b[r()%b.length]=r();C.parseInput(C.toHex(b));C.parseInput(C.toHex(Array.from({length:r()%60+1},r)));}
});
