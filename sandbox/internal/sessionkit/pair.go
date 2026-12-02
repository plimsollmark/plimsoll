package sessionkit

// PairJS defines the one way plimsoll's in-sandbox relays take a guest's connection and
// join it to plimsoll's side (the docker forwarder's connection to the broker's socket, the
// OpenShell relay's connection dialed in through the gateway): guestServer(f), the server
// that accepts guest connections, and pair(g, u), which passes bytes both ways between a
// guest connection g and plimsoll's connection u. The script that includes it has bound
// net to node:net. guestServer accepts with allowHalfOpen, so a guest's half-close is
// passed on as a half-close and the guest's side stays open for what plimsoll's side still
// sends. (Whether an answer then comes is the server's choice: Go's HTTP server, which
// serves the broker, cancels a request whose client half-closes.)
//
// Each direction is passed on with pipe, which ends the destination once its source has
// ended, after the destination has written what it holds: a side's end of stream becomes
// the other side's end of stream, never a cut. When a side closes, the other is destroyed
// only if the closed side's stream had not ended (an error or a reset: what it sent is
// incomplete, so nothing of it is worth finishing). If the closed side's stream had ended,
// the other side keeps writing what it holds and ends on its own; what it still receives
// has nowhere to go and is read and dropped, so its peer's writes never block on it (a
// guest that sends a whole upload before it reads the broker's early refusal). The drop
// resumes the stream itself: unpipe leaves it paused, and a "data" listener added to a
// paused stream does not start it (TestPairJSLetsAGuestFinishAnUploadTheServerRefused).
//
// The relay it replaced destroyed both sockets when either closed. A broker answers a
// request that says "Connection: close" (Python's urllib always says it) and closes at
// once, and the tail of a large answer still held for a slow reader was then thrown away
// while the guest saw a clean end of stream: measured on 2026-11-28 with an 8 MiB answer
// and a reader pausing 1 ms per piece, 6 of 100 rounds under runc lost 4,611 to 55,523
// bytes. TestPairJSPassesTheWholeAnswerToASlowReader runs it against host node, and the
// docker providers' tests run it in their images.
const PairJS = `function guestServer(f){return net.createServer({allowHalfOpen:true},f)}
function pair(g,u){const gone=(x,y)=>{if(!x.readableEnded){y.destroy();return}y.unpipe(x);y.on("data",()=>{});y.resume()};
g.on("error",()=>{});u.on("error",()=>{});g.on("close",()=>gone(g,u));u.on("close",()=>gone(u,g));g.pipe(u);u.pipe(g)}`
