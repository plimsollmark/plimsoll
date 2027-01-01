package remotehttp

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

// An app's id is the address of a page on the app's own site (a client metadata document),
// and at sign-in that page is read and must say what the table in this server says of the
// app. Only the two ids in the table are ever read: nothing a caller typed chooses an
// address, a host or a path. Nothing of a page is kept, only whether the last read accepted
// it and until when that stands.
const (
	// pageTimeLimit bounds one whole read: the name lookup, the connection, the answer's
	// headers and its body. A sign-in is a person waiting at a browser, and an app's page
	// is a small static file, so five seconds is long for a healthy site and short for a
	// person. It also bounds connecting and the TLS handshake, each by itself: Go's
	// transport lets a connection attempt go on after its request has run out of time.
	pageTimeLimit = 5 * time.Second
	// pageSizeLimit is the most a page may hold. The two apps' pages are under 1 KiB;
	// 64 KiB leaves room for keys and long lists without reading an answer of any size.
	pageSizeLimit = 64 << 10
	// verdictLife is how long an accepted page goes unread, whatever its own headers say: a
	// page that changes for the worse is noticed by the first sign-in at most five minutes
	// later, and a busy hour reads it twelve times at most. (The client metadata document
	// draft, version 00, section 4.4, lets a server set its own bounds.)
	verdictLife = 5 * time.Minute
	// pageFloor is the shortest time between a read that was refused, or that failed, and the
	// next read of that app's page. Without it whoever sends sign-in requests could keep such
	// a page always being read, and the owner's own sign-in always told to come back. It is a
	// limit on reads only: the refusal is not given again meanwhile (the draft forbids keeping
	// one), a sign-in is told to come back in this same time.
	pageFloor = 5 * time.Second
)

// Why a page, or its read, was refused: fixed words, written to the audit trail after
// "authorize_refused_page_". Nothing of the page or of the request is ever written.
const (
	pageBusy          = "busy"           // another read of this app's page is in flight
	pageHeld          = "held"           // the last read was refused or failed under pageFloor ago
	pageStopped       = "stopped"        // the server was disabled, reset or closed meanwhile
	pageAddress       = "address"        // the host's address is not a public one
	pageSlow          = "slow"           // the whole read took longer than the time limit
	pageUnreachable   = "unreachable"    // no answer: the name, the connection or its certificate
	pageRedirected    = "redirected"     // the answer points elsewhere; no redirect is followed
	pageSiteBusy      = "site_busy"      // the site answered that it cannot serve now: 429, or 500 to 599
	pageStatus        = "status"         // any other answer than 200
	pageType          = "type"           // not served as application/json
	pageSize          = "size"           // larger than the size limit
	pageJSON          = "json"           // not one JSON object
	pageClientID      = "client_id"      // its client_id is not the id it was read at
	pageName          = "name"           // no client_name
	pageReturnAddress = "return_address" // its redirect_uris lack the app's return address
	pageMethod        = "method"         // how it says it asks for a token is not by "none", or is by a shared secret
	pageSecret        = "secret"         // it carries a client_secret, or when one ends
)

var errNotPublic = errors.New("not a public address")

// door is how a page's host is reached and whom to believe there. The zero door is the
// real one: the host the id names, at a public address, under the system's certificate
// authorities. Only this package's tests make another, to reach a local stand-in for the
// two sites; no setting, variable or request can.
type door struct {
	dialTo string                // an address dialed in place of every page's host
	roots  *x509.CertPool        // the authorities believed for its certificate
	allow  func(netip.Addr) bool // replaces publicAddress
}

// pages reads and checks the apps' pages. One read of an app's page is in flight at a time,
// so at most one per app in all (two), whatever arrives; a sign-in that finds its app's
// page being read is told to come back and does not wait.
type pages struct {
	client *http.Client
	dialer *net.Dialer // the client's
	limit  time.Duration
	now    func() time.Time
	mu     sync.Mutex
	last   map[string]verdict // by app key: whether the last read of its page accepted it
	busy   map[string]bool    // by app key: a read of its page is in flight
}

// verdict is what a read of an app's page found: an accepted page needs no read until its
// time, and one that was not accepted gets none until then. It stands only under the
// generation it was found in, so a disable or an owner reset forgets it.
type verdict struct {
	accepted   bool
	until      time.Time
	generation uint64
}

// newPages builds the one client that reads pages. It is no other client's: it takes no
// proxy from the environment (a new Transport has none), holds no cookie jar, sends no
// credential, follows no redirect, keeps no connection for a later read, and refuses in
// the dialer itself, after the name is looked up and before a connection is made, any
// address that is not public, so a name that resolves to a loopback, private or link-local
// address is not reached.
func newPages(d door) *pages {
	allow := d.allow
	if allow == nil {
		allow = publicAddress
	}
	dialer := &net.Dialer{Timeout: pageTimeLimit, Control: func(_, address string, _ syscall.RawConn) error {
		to, err := netip.ParseAddrPort(address)
		if err != nil || !allow(to.Addr()) {
			return errNotPublic
		}
		return nil
	}}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if d.dialTo != "" {
				address = d.dialTo
			}
			return dialer.DialContext(ctx, network, address)
		},
		TLSClientConfig:        &tls.Config{RootCAs: d.roots, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:    pageTimeLimit,
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 16 << 10,
	}
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &pages{client: client, dialer: dialer, limit: pageTimeLimit, now: time.Now, last: map[string]verdict{}, busy: map[string]bool{}}
}

// stands returns an app's last verdict, if it still holds. The caller holds p.mu.
func (p *pages) stands(a app, generation uint64) (accepted, found bool) {
	v, found := p.last[a.key]
	return v.accepted, found && v.generation == generation && p.now().Before(v.until)
}

// fresh reports whether an app's page was accepted recently enough to need no read.
func (p *pages) fresh(a app, generation uint64) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	accepted, found := p.stands(a, generation)
	return found && accepted
}

// check says why an app's page is refused, or "" when it is accepted: by reading it, unless
// its last verdict stands. still is asked once the read is over: when it says no (the owner
// disabled or reset the server meanwhile) the verdict is dropped, whatever the page said. A
// read that the server's own stop ended is no verdict either, and is not kept. The caller
// holds no lock and no request slot.
func (p *pages) check(ctx context.Context, a app, generation uint64, still func() bool) string {
	p.mu.Lock()
	if accepted, found := p.stands(a, generation); found {
		p.mu.Unlock()
		if accepted {
			return ""
		}
		return pageHeld
	}
	if p.busy[a.key] {
		p.mu.Unlock()
		return pageBusy
	}
	p.busy[a.key] = true
	limit := p.limit
	p.mu.Unlock()
	reason := pageStopped
	defer func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		delete(p.busy, a.key)
		if reason == pageStopped {
			return
		}
		stands := pageFloor
		if reason == "" {
			stands = verdictLife
		}
		p.last[a.key] = verdict{accepted: reason == "", until: p.now().Add(stands), generation: generation}
	}()
	body, refusal := p.read(ctx, a.id, limit)
	if refusal == "" {
		refusal = pageSays(body, a)
	}
	if still() {
		reason = refusal
	}
	return reason
}

// read is the one outbound request this package makes: a GET of an app's id, which is a
// constant of the table, with nothing of any caller in it. The request is the one both
// sites were seen to answer on 2027-01-01 (HTTP/1.1, the client library's own User-Agent,
// Accept: application/json); each answered 200 as application/json.
func (p *pages) read(ctx context.Context, address string, limit time.Duration) ([]byte, string) {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	fault := func(err error) string {
		switch {
		case errors.Is(err, errNotPublic):
			return pageAddress
		case errors.Is(ctx.Err(), context.DeadlineExceeded):
			return pageSlow
		case ctx.Err() != nil:
			return pageStopped
		}
		return pageUnreachable
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, pageUnreachable
	}
	request.Header.Set("Accept", "application/json")
	response, err := p.client.Do(request)
	if err != nil {
		return nil, fault(err)
	}
	defer response.Body.Close()
	if response.StatusCode >= 300 && response.StatusCode < 400 {
		return nil, pageRedirected
	}
	if response.StatusCode == http.StatusTooManyRequests || response.StatusCode >= 500 && response.StatusCode < 600 {
		return nil, pageSiteBusy
	}
	if response.StatusCode != http.StatusOK {
		return nil, pageStatus
	}
	if kind, _, err := mime.ParseMediaType(response.Header.Get("Content-Type")); err != nil || kind != "application/json" {
		return nil, pageType
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, pageSizeLimit+1))
	if err != nil {
		return nil, fault(err)
	}
	if len(body) > pageSizeLimit {
		return nil, pageSize
	}
	return body, ""
}

// pageSays checks what an app's page must say, and returns why it does not, or "". The
// page must be one JSON object whose client_id is the id it was read at, that has a
// client_name, that lists the app's own return address in redirect_uris, that asks for a
// token with no secret ("none": the code and its proof key bind the exchange), and that
// carries no client_secret, which a page anyone can read cannot hold. Where
// token_endpoint_auth_methods_supported is present it must be a list that holds "none", and a
// token_endpoint_auth_method beside it must be in the list; that member counts alone only
// where the list is absent. Member names are matched exactly. Every other member is ignored,
// and nothing is returned from the page: the name the owner is shown and the return address
// are the table's.
func pageSays(body []byte, a app) string {
	var members map[string]json.RawMessage
	if json.Unmarshal(body, &members) != nil || members == nil {
		return pageJSON
	}
	// A member of another type than the one it must have reads as empty.
	text := func(name string) string {
		var s string
		if json.Unmarshal(members[name], &s) != nil {
			return ""
		}
		return s
	}
	list := func(name string) []string {
		var l []string
		if json.Unmarshal(members[name], &l) != nil || slices.Contains(l, "") {
			return nil
		}
		return l
	}
	has := func(name string) bool { _, ok := members[name]; return ok }
	const method, methods = "token_endpoint_auth_method", "token_endpoint_auth_methods_supported"
	ways := []string{text(method)}
	if has(methods) {
		ways = list(methods)
	}
	shared := func(way string) bool { return strings.HasPrefix(way, "client_secret") }
	switch {
	case text("client_id") != a.id:
		return pageClientID
	case text("client_name") == "":
		return pageName
	case !slices.Contains(list("redirect_uris"), a.redirect):
		return pageReturnAddress
	case has("client_secret") || has("client_secret_expires_at"):
		return pageSecret
	case !slices.Contains(ways, "none"), has(method) && !slices.Contains(ways, text(method)), slices.ContainsFunc(ways, shared):
		return pageMethod
	}
	return ""
}

// publicAddress reports whether an address is one a public site can have. IPv4: anything
// outside the blocks IANA's special-purpose registry lists as not globally reachable, and
// outside multicast. IPv6: global unicast space (2000::/3) outside the special blocks in
// it; every other IPv6 address is refused, which includes the translation prefix
// 64:ff9b::/96, since what it reaches is an IPv4 address this function never saw. An
// IPv4-mapped IPv6 address is judged as its IPv4 address. (Registries read 2027-01-01.)
func publicAddress(a netip.Addr) bool {
	if !a.IsValid() || a.Zone() != "" {
		return false
	}
	a = a.Unmap()
	blocked := special4
	if a.Is6() {
		if !global6.Contains(a) {
			return false
		}
		blocked = special6
	}
	for _, block := range blocked {
		if block.Contains(a) {
			return false
		}
	}
	return true
}

func prefixes(blocks ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(blocks))
	for i, b := range blocks {
		out[i] = netip.MustParsePrefix(b)
	}
	return out
}

var (
	special4 = prefixes("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4")
	global6  = netip.MustParsePrefix("2000::/3")
	special6 = prefixes("2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20")
)
