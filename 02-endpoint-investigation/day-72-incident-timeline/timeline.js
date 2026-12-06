// Synthetic normalized Windows events only. Relative times in seconds.
function analyze(events){const sorted=[...events].sort((a,b)=>a.t-b.t);return sorted.filter(e=>e.event===4688).map(e=>{const same=x=>x.host===e.host&&x.boot===e.boot&&x.session===e.session&&x.sid===e.sid&&x.t<=e.t&&e.t-x.t<=3600;const logons=sorted.filter(x=>x.event===4624&&same(x));if(!e.session||!e.sid||!e.host||!e.boot)return {t:e.t,status:"missing"};if(logons.length!==1)return {t:e.t,status:logons.length?"ambiguous":"unmatched"};const l=logons[0];const privileges=sorted.some(x=>x.event===4672&&same(x)&&Math.abs(x.t-l.t)<=5);const review=e.parent==="winword.exe"&&e.child==="powershell.exe";return {t:e.t,status:"matched",logonType:l.type,privilegesAssigned:privileges,review};});}
const fixture=[
  {
    "host": "LAB",
    "boot": "B1",
    "session": "S1",
    "sid": "fictional-A",
    "event": 4688,
    "t": 20,
    "parent": "winword.exe",
    "child": "powershell.exe"
  },
  {
    "host": "LAB",
    "boot": "B1",
    "session": "S1",
    "sid": "fictional-A",
    "event": 4688,
    "t": 25,
    "parent": "explorer.exe",
    "child": "notepad.exe"
  },
  {
    "host": "LAB",
    "boot": "B1",
    "session": "S1",
    "sid": "fictional-A",
    "event": 4672,
    "t": 11
  },
  {
    "host": "LAB",
    "boot": "B1",
    "session": "S1",
    "sid": "fictional-A",
    "event": 4624,
    "t": 10,
    "type": 2
  },
  {
    "host": "OTHER",
    "boot": "B1",
    "session": "S1",
    "sid": "fictional-A",
    "event": 4688,
    "t": 30,
    "parent": "winword.exe",
    "child": "powershell.exe"
  },
  {
    "host": "LAB",
    "boot": "B1",
    "session": "",
    "sid": "fictional-A",
    "event": 4688,
    "t": 31,
    "parent": "winword.exe",
    "child": "powershell.exe"
  },
  {
    "host": "LAB",
    "boot": "B2",
    "session": "S1",
    "sid": "fictional-A",
    "event": 4688,
    "t": 32,
    "parent": "winword.exe",
    "child": "powershell.exe"
  },
  {
    "host": "LAB",
    "boot": "B1",
    "session": "S1",
    "sid": "fictional-B",
    "event": 4688,
    "t": 33,
    "parent": "winword.exe",
    "child": "powershell.exe"
  }
];
const cases=[["sorted timeline",[{"host":"LAB","boot":"B1","session":"S1","sid":"fictional-A","event":4688,"t":20,"parent":"winword.exe","child":"powershell.exe"},{"host":"LAB","boot":"B1","session":"S1","sid":"fictional-A","event":4688,"t":25,"parent":"explorer.exe","child":"notepad.exe"},{"host":"LAB","boot":"B1","session":"S1","sid":"fictional-A","event":4672,"t":11},{"host":"LAB","boot":"B1","session":"S1","sid":"fictional-A","event":4624,"t":10,"type":2},{"host":"OTHER","boot":"B1","session":"S1","sid":"fictional-A","event":4688,"t":30,"parent":"winword.exe","child":"powershell.exe"},{"host":"LAB","boot":"B1","session":"","sid":"fictional-A","event":4688,"t":31,"parent":"winword.exe","child":"powershell.exe"},{"host":"LAB","boot":"B2","session":"S1","sid":"fictional-A","event":4688,"t":32,"parent":"winword.exe","child":"powershell.exe"},{"host":"LAB","boot":"B1","session":"S1","sid":"fictional-B","event":4688,"t":33,"parent":"winword.exe","child":"powershell.exe"}],a=>a.length===6&&a[0].t===20],
["review chain",[{"host":"LAB","boot":"B1","session":"S1","sid":"fictional-A","event":4688,"t":20,"parent":"winword.exe","child":"powershell.exe"},{"host":"LAB","boot":"B1","session":"S1","sid":"fictional-A","event":4688,"t":25,"parent":"explorer.exe","child":"notepad.exe"},{"host":"LAB","boot":"B1","session":"S1","sid":"fictional-A","event":4672,"t":11},{"host":"LAB","boot":"B1","session":"S1","sid":"fictional-A","event":4624,"t":10,"type":2},{"host":"OTHER","boot":"B1","session":"S1","sid":"fictional-A","event":4688,"t":30,"parent":"winword.exe","child":"powershell.exe"},{"host":"LAB","boot":"B1","session":"","sid":"fictional-A","event":4688,"t":31,"parent":"winword.exe","child":"powershell.exe"},{"host":"LAB","boot":"B2","session":"S1","sid":"fictional-A","event":4688,"t":32,"parent":"winword.exe","child":"powershell.exe"},{"host":"LAB","boot":"B1","session":"S1","sid":"fictional-B","event":4688,"t":33,"parent":"winword.exe","child":"powershell.exe"}],a=>a[0].review===true],
["privilege context",[{"host":"LAB","boot":"B1","session":"S1","sid":"fictional-A","event":4688,"t":20,"parent":"winword.exe","child":"powershell.exe"},{"host":"LAB","boot":"B1","session":"S1","sid":"fictional-A","event":4688,"t":25,"parent":"explorer.exe","child":"notepad.exe"},{"host":"LAB","boot":"B1","session":"S1","sid":"fictional-A","event":4672,"t":11},{"host":"LAB","boot":"B1","session":"S1","sid":"fictional-A","event":4624,"t":10,"type":2},{"host":"OTHER","boot":"B1","session":"S1","sid":"fictional-A","event":4688,"t":30,"parent":"winword.exe","child":"powershell.exe"},{"host":"LAB","boot":"B1","session":"","sid":"fictional-A","event":4688,"t":31,"parent":"winword.exe","child":"powershell.exe"},{"host":"LAB","boot":"B2","session":"S1","sid":"fictional-A","event":4688,"t":32,"parent":"winword.exe","child":"powershell.exe"},{"host":"LAB","boot":"B1","session":"S1","sid":"fictional-B","event":4688,"t":33,"parent":"winword.exe","child":"powershell.exe"}],a=>a[0].privilegesAssigned===true],
["routine chain",[{"host":"LAB","boot":"B1","session":"S1","sid":"fictional-A","event":4688,"t":20,"parent":"winword.exe","child":"powershell.exe"},{"host":"LAB","boot":"B1","session":"S1","sid":"fictional-A","event":4688,"t":25,"parent":"explorer.exe","child":"notepad.exe"},{"host":"LAB","boot":"B1","session":"S1","sid":"fictional-A","event":4672,"t":11},{"host":"LAB","boot":"B1","session":"S1","sid":"fictional-A","event":4624,"t":10,"type":2},{"host":"OTHER","boot":"B1","session":"S1","sid":"fictional-A","event":4688,"t":30,"parent":"winword.exe","child":"powershell.exe"},{"host":"LAB","boot":"B1","session":"","sid":"fictional-A","event":4688,"t":31,"parent":"winword.exe","child":"powershell.exe"},{"host":"LAB","boot":"B2","session":"S1","sid":"fictional-A","event":4688,"t":32,"parent":"winword.exe","child":"powershell.exe"},{"host":"LAB","boot":"B1","session":"S1","sid":"fictional-B","event":4688,"t":33,"parent":"winword.exe","child":"powershell.exe"}],a=>a[1].review===false],
["cross host",[{"host":"LAB","boot":"B1","session":"S1","sid":"fictional-A","event":4688,"t":20,"parent":"winword.exe","child":"powershell.exe"},{"host":"LAB","boot":"B1","session":"S1","sid":"fictional-A","event":4688,"t":25,"parent":"explorer.exe","child":"notepad.exe"},{"host":"LAB","boot":"B1","session":"S1","sid":"fictional-A","event":4672,"t":11},{"host":"LAB","boot":"B1","session":"S1","sid":"fictional-A","event":4624,"t":10,"type":2},{"host":"OTHER","boot":"B1","session":"S1","sid":"fictional-A","event":4688,"t":30,"parent":"winword.exe","child":"powershell.exe"},{"host":"LAB","boot":"B1","session":"","sid":"fictional-A","event":4688,"t":31,"parent":"winword.exe","child":"powershell.exe"},{"host":"LAB","boot":"B2","session":"S1","sid":"fictional-A","event":4688,"t":32,"parent":"winword.exe","child":"powershell.exe"},{"host":"LAB","boot":"B1","session":"S1","sid":"fictional-B","event":4688,"t":33,"parent":"winword.exe","child":"powershell.exe"}],a=>a[2].status==="unmatched"],
["missing session",[{"host":"LAB","boot":"B1","session":"S1","sid":"fictional-A","event":4688,"t":20,"parent":"winword.exe","child":"powershell.exe"},{"host":"LAB","boot":"B1","session":"S1","sid":"fictional-A","event":4688,"t":25,"parent":"explorer.exe","child":"notepad.exe"},{"host":"LAB","boot":"B1","session":"S1","sid":"fictional-A","event":4672,"t":11},{"host":"LAB","boot":"B1","session":"S1","sid":"fictional-A","event":4624,"t":10,"type":2},{"host":"OTHER","boot":"B1","session":"S1","sid":"fictional-A","event":4688,"t":30,"parent":"winword.exe","child":"powershell.exe"},{"host":"LAB","boot":"B1","session":"","sid":"fictional-A","event":4688,"t":31,"parent":"winword.exe","child":"powershell.exe"},{"host":"LAB","boot":"B2","session":"S1","sid":"fictional-A","event":4688,"t":32,"parent":"winword.exe","child":"powershell.exe"},{"host":"LAB","boot":"B1","session":"S1","sid":"fictional-B","event":4688,"t":33,"parent":"winword.exe","child":"powershell.exe"}],a=>a[3].status==="missing"],
["cross boot",[{"host":"LAB","boot":"B1","session":"S1","sid":"fictional-A","event":4688,"t":20,"parent":"winword.exe","child":"powershell.exe"},{"host":"LAB","boot":"B1","session":"S1","sid":"fictional-A","event":4688,"t":25,"parent":"explorer.exe","child":"notepad.exe"},{"host":"LAB","boot":"B1","session":"S1","sid":"fictional-A","event":4672,"t":11},{"host":"LAB","boot":"B1","session":"S1","sid":"fictional-A","event":4624,"t":10,"type":2},{"host":"OTHER","boot":"B1","session":"S1","sid":"fictional-A","event":4688,"t":30,"parent":"winword.exe","child":"powershell.exe"},{"host":"LAB","boot":"B1","session":"","sid":"fictional-A","event":4688,"t":31,"parent":"winword.exe","child":"powershell.exe"},{"host":"LAB","boot":"B2","session":"S1","sid":"fictional-A","event":4688,"t":32,"parent":"winword.exe","child":"powershell.exe"},{"host":"LAB","boot":"B1","session":"S1","sid":"fictional-B","event":4688,"t":33,"parent":"winword.exe","child":"powershell.exe"}],a=>a[4].status==="unmatched"],
["different identity",[{"host":"LAB","boot":"B1","session":"S1","sid":"fictional-A","event":4688,"t":20,"parent":"winword.exe","child":"powershell.exe"},{"host":"LAB","boot":"B1","session":"S1","sid":"fictional-A","event":4688,"t":25,"parent":"explorer.exe","child":"notepad.exe"},{"host":"LAB","boot":"B1","session":"S1","sid":"fictional-A","event":4672,"t":11},{"host":"LAB","boot":"B1","session":"S1","sid":"fictional-A","event":4624,"t":10,"type":2},{"host":"OTHER","boot":"B1","session":"S1","sid":"fictional-A","event":4688,"t":30,"parent":"winword.exe","child":"powershell.exe"},{"host":"LAB","boot":"B1","session":"","sid":"fictional-A","event":4688,"t":31,"parent":"winword.exe","child":"powershell.exe"},{"host":"LAB","boot":"B2","session":"S1","sid":"fictional-A","event":4688,"t":32,"parent":"winword.exe","child":"powershell.exe"},{"host":"LAB","boot":"B1","session":"S1","sid":"fictional-B","event":4688,"t":33,"parent":"winword.exe","child":"powershell.exe"}],a=>a[5].status==="unmatched"],
["ambiguous",[{"host":"LAB","boot":"B1","session":"S1","sid":"fictional-A","event":4624,"t":10,"type":2},{"host":"LAB","boot":"B1","session":"S1","sid":"fictional-A","event":4624,"t":12,"type":2},{"host":"LAB","boot":"B1","session":"S1","sid":"fictional-A","event":4688,"t":20,"parent":"winword.exe","child":"powershell.exe"}],a=>a[0].status==="ambiguous"],
["future logon",[{"host":"LAB","boot":"B1","session":"S1","sid":"fictional-A","event":4624,"t":21,"type":2},{"host":"LAB","boot":"B1","session":"S1","sid":"fictional-A","event":4688,"t":20,"parent":"winword.exe","child":"powershell.exe"}],a=>a[0].status==="unmatched"],
["no privilege event",[{"host":"LAB","boot":"B1","session":"S1","sid":"fictional-A","event":4624,"t":10,"type":2},{"host":"LAB","boot":"B1","session":"S1","sid":"fictional-A","event":4688,"t":20,"parent":"winword.exe","child":"powershell.exe"}],a=>a[0].privilegesAssigned===false],
["stale logon",[{"host":"LAB","boot":"B1","session":"S1","sid":"fictional-A","event":4624,"t":10,"type":2},{"host":"LAB","boot":"B1","session":"S1","sid":"fictional-A","event":4688,"t":4000,"parent":"winword.exe","child":"powershell.exe"}],a=>a[0].status==="unmatched"]];
for(const [name,input,check] of cases){if(!check(analyze(input)))throw Error(name);console.log("PASS "+name);}
console.log(JSON.stringify(analyze(fixture),null,2));
