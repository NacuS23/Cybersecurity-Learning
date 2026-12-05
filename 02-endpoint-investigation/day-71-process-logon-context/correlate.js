// Fictional normalized records only; times are seconds on a shared timeline.
function classify(p,logs){if(!p.host||!p.id)return "missing";const m=logs.filter(l=>l.host===p.host&&l.id===p.id&&l.time<=p.time&&p.time-l.time<=3600);return m.length===1?"matched":m.length>1?"ambiguous":"unmatched"}
const logs = [
  {
    "host": "LAB",
    "id": "1",
    "time": 100,
    "type": 5
  },
  {
    "host": "LAB",
    "id": "2",
    "time": 200,
    "type": 2
  },
  {
    "host": "LAB",
    "id": "3",
    "time": 300,
    "type": 10
  },
  {
    "host": "LAB",
    "id": "3",
    "time": 301,
    "type": 10
  }
];
const processes = [
  {
    "host": "LAB",
    "id": "1",
    "time": 110
  },
  {
    "host": "LAB",
    "id": "2",
    "time": 220
  },
  {
    "host": "LAB",
    "id": "3",
    "time": 310
  },
  {
    "host": "LAB",
    "id": "4",
    "time": 400
  },
  {
    "host": "OTHER",
    "id": "1",
    "time": 110
  },
  {
    "host": "LAB",
    "id": "2",
    "time": 190
  },
  {
    "host": "LAB",
    "id": "",
    "time": 400
  }
];
const expected = ["matched","matched","ambiguous","unmatched","unmatched","unmatched","missing"];
const actual = processes.map(p => classify(p, logs));
if (JSON.stringify(actual) !== JSON.stringify(expected)) throw Error("Test failed");
console.log(JSON.stringify(actual));
