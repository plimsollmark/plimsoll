package sessionkit

import (
	"encoding/json"
	"testing"
)

// pairDriver runs PairJS on the machine's node between a Unix-socket server (the broker's
// stand-in) and a TCP client (the guest's), as the docker forwarder uses it: guest
// connections accepted by guestServer, plimsoll's side dialed. argv[1] is the case. It
// prints one JSON line.
const pairDriver = `const net=require("node:net"),fs=require("node:fs"),os=require("node:os"),path=require("node:path");
` + PairJS + `
const mode=process.argv[1];
const sock=path.join(fs.mkdtempSync(path.join(os.tmpdir(),"pairjs-")),"s.sock");
const limit=setTimeout(()=>{console.log(JSON.stringify({error:"timed out"}));process.exit(3)},20000);
const done=v=>{clearTimeout(limit);console.log(JSON.stringify(v));process.exit(0)};
const SIZE=8<<20,body=Buffer.alloc(SIZE,120);
let serverSawEnd=false,serverClosed=false;
const srv=net.createServer({allowHalfOpen:true},s=>{s.on("error",()=>{});s.on("close",()=>{serverClosed=true});
  if(mode==="slow")s.once("data",()=>s.end(body));
  if(mode==="halfclose")s.on("end",()=>{serverSawEnd=true;s.end(body)});
  if(mode==="reset"){const more=()=>{while(!s.destroyed&&s.write(Buffer.alloc(65536,121)));};s.on("drain",more);s.once("data",more)}
  if(mode==="refuse")s.once("data",()=>{s.pause();s.end("HTTP/1.1 413 Payload Too Large\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");setTimeout(()=>s.destroy(),300)});
  s.resume()});
srv.listen(sock,()=>{const fwd=guestServer(g=>pair(g,net.connect(sock)));
fwd.listen(0,"127.0.0.1",()=>{const port=fwd.address().port;
const round=(slow,halfClose,cb)=>{const c=net.connect(port,"127.0.0.1",()=>{c.write("GET /x HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n");if(halfClose)c.end()});
  let n=0;c.on("data",d=>{n+=d.length;if(slow){c.pause();setTimeout(()=>c.resume(),1)}});
  c.on("error",e=>cb({n,error:e.code}));c.on("end",()=>cb({n}))};
if(mode==="slow"){const got=[];const next=()=>{if(got.length===5)return done({got,want:SIZE});round(true,false,r=>{got.push(r.n);next()})};next()}
if(mode==="halfclose")round(false,true,r=>done({got:r.n,want:SIZE,serverSawEnd}));
if(mode==="reset"){const c=net.connect(port,"127.0.0.1",()=>c.write("GET /x HTTP/1.1\r\n\r\n"));
  c.once("data",()=>{c.resetAndDestroy();const t0=Date.now();const poll=()=>{if(serverClosed)return done({serverClosed});
    if(Date.now()-t0>5000)return done({serverClosed});setTimeout(poll,20)};poll()})}
if(mode==="refuse"){const c=net.connect(port,"127.0.0.1");let answer="",sent=false,ended=false;
  const check=()=>{if(sent&&ended)done({answer:answer.split("\r\n")[0]})};
  c.on("data",d=>{answer+=d});c.on("end",()=>{ended=true;check()});c.on("error",()=>{ended=true;sent=true;check()});
  c.write(Buffer.concat([Buffer.from("POST /x HTTP/1.1\r\nHost: h\r\nContent-Length: "+(32<<20)+"\r\nConnection: close\r\n\r\n"),Buffer.alloc(32<<20,122)]),()=>{sent=true;check()})}
})});`

func runPairDriver(t *testing.T, mode string, into any) {
	t.Helper()
	var answer json.RawMessage
	realNodeAnswer(t, &answer, "-e", pairDriver, mode)
	var failed struct{ Error string }
	if err := json.Unmarshal(answer, &failed); err != nil || failed.Error != "" {
		t.Fatalf("pair driver %s: %s (%v)", mode, answer, err)
	}
	if err := json.Unmarshal(answer, into); err != nil {
		t.Fatalf("pair driver %s: unparseable %q: %v", mode, answer, err)
	}
}

// A reader that pauses after every piece gets every byte of an 8 MiB answer whose server
// ends its stream right after writing it, as the broker does for "Connection: close". On
// host node the pairing PairJS replaced lost no byte here either (0 of 20 on node v26,
// 2026-11-28); the docker tests in package sandbox are the ones that run it in the image's
// node, where it lost the tail.
func TestPairJSPassesTheWholeAnswerToASlowReader(t *testing.T) {
	t.Parallel()
	var got struct {
		Got  []int `json:"got"`
		Want int   `json:"want"`
	}
	runPairDriver(t, "slow", &got)
	if len(got.Got) != 5 {
		t.Fatalf("rounds = %v, want 5", got.Got)
	}
	for i, n := range got.Got {
		if n != got.Want {
			t.Errorf("round %d received %d of %d bytes with a clean end of stream", i, n, got.Want)
		}
	}
}

// A guest that half-closes after its request still gets the whole answer, and the
// half-close reaches the server: a side's end of stream is passed on, not turned into a cut.
// The relays PairJS replaced accepted without allowHalfOpen and destroyed both sockets once
// the guest's side closed, so the guest got nothing.
func TestPairJSPassesAHalfCloseOnAndStillDeliversTheAnswer(t *testing.T) {
	t.Parallel()
	var got struct {
		Got          int  `json:"got"`
		Want         int  `json:"want"`
		ServerSawEnd bool `json:"serverSawEnd"`
	}
	runPairDriver(t, "halfclose", &got)
	if !got.ServerSawEnd {
		t.Error("the server never saw the guest's end of stream")
	}
	if got.Got != got.Want {
		t.Errorf("the guest received %d of %d bytes after it half-closed", got.Got, got.Want)
	}
}

// A guest that resets its connection in the middle of an answer ends plimsoll's side too,
// so a broker connection (one of a bounded number) is not held open writing to no one.
func TestPairJSClosesPlimsollsSideWhenTheGuestResets(t *testing.T) {
	t.Parallel()
	var got struct {
		ServerClosed bool `json:"serverClosed"`
	}
	runPairDriver(t, "reset", &got)
	if !got.ServerClosed {
		t.Error("the server's connection was still open 5 s after the guest reset its side")
	}
}

// A server that answers a large upload before reading it (as the broker refuses an
// upload over a route's limit) and then closes: the guest, which sends its whole body
// before it reads, gets to the end of its upload and reads the answer. What the guest
// sends after plimsoll's side has closed is read and dropped; left unread, the guest's
// writes would block and the call would hang until the run's time limit.
func TestPairJSLetsAGuestFinishAnUploadTheServerRefused(t *testing.T) {
	t.Parallel()
	var got struct {
		Answer string `json:"answer"`
	}
	runPairDriver(t, "refuse", &got)
	if got.Answer != "HTTP/1.1 413 Payload Too Large" {
		t.Errorf("the guest's answer began %q, want the server's 413", got.Answer)
	}
}
