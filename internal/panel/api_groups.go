package panel

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/engine"
	"github.com/Sir-MmD/dns-ui/internal/match"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

type groupOut struct {
	*store.Group
	Queries int64 `json:"queries_24h"`
}

func (w *webServer) listGroups(rw http.ResponseWriter, r *http.Request) {
	gs, err := w.p.DB.Groups()
	if err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	counts := map[int64]int64{}
	rows, err := w.p.DB.R.Query(`SELECT group_id, SUM(n) FROM roll_dns WHERE minute>=? AND group_id<>0 GROUP BY group_id`, time.Now().Add(-24*time.Hour).Unix())
	if err == nil {
		for rows.Next() {
			var id, n int64
			rows.Scan(&id, &n)
			counts[id] = n
		}
		rows.Close()
	}
	out := make([]groupOut, 0, len(gs))
	for _, g := range gs {
		out = append(out, groupOut{g, counts[g.ID]})
	}
	writeJSON(rw, out)
}

// Clash is one Layer 4 port that another group (or this server) already uses on a pool IP.
type Clash struct {
	Row    int        `json:"row"`
	Mine   store.Port `json:"mine"`
	Theirs store.Port `json:"theirs"`
	Group  string     `json:"group"`
	Pool   string     `json:"pool"`
}

// PoolState is one pool IP of the target with what would collide on it.
type PoolState struct {
	IP      string  `json:"ip"`
	Groups  int     `json:"groups"`
	Clashes []Clash `json:"clashes"`
}

// GroupCheck is the answer of the collision check.
type GroupCheck struct {
	OK                bool              `json:"ok"`
	Error             string            `json:"error,omitempty"`
	Warning           string            `json:"warning,omitempty"`
	Pool              string            `json:"pool,omitempty"` // the primary pool IP that would be used
	FreePools         []string          `json:"free_pools,omitempty"`
	IsolationCapacity int               `json:"isolation_capacity"`
	Pools             []PoolState       `json:"pools"`
	Alt               map[string]string `json:"alt"` // other node id -> a free pool IP there
	Invalid           []int             `json:"invalid,omitempty"`
}

// reserved lists the ports this server itself uses on its main address.
func (p *Panel) reserved(n *store.Node) []store.Port {
	out := []store.Port{{Proto: "tcp", From: 22}}
	if n.L7 {
		out = append(out, store.Port{Proto: "tcp", From: 80}, store.Port{Proto: "tcp", From: 443})
	}
	if n.Local {
		gen := config.LoadGeneral(p.DB)
		out = append(out, store.Port{Proto: "tcp", From: gen.Port})
		for _, l := range config.LoadDNS(p.DB).Listeners {
			if !l.Enabled {
				continue
			}
			switch l.Proto {
			case "udp", "doq":
				out = append(out, store.Port{Proto: "udp", From: l.Port})
			case "tcp", "dot":
				out = append(out, store.Port{Proto: "tcp", From: l.Port})
			case "doh":
				if l.Port != 0 {
					out = append(out, store.Port{Proto: "tcp", From: l.Port})
				}
			}
		}
	} else if n.APIPort > 0 {
		out = append(out, store.Port{Proto: "tcp", From: n.APIPort})
	}
	return out
}

func portValid(p store.Port) bool {
	return (p.Proto == "tcp" || p.Proto == "udp" || p.Proto == "both") && p.From >= 1 && p.From <= 65535 && (p.To == 0 || (p.To >= p.From && p.To <= 65535))
}

// check runs the Layer 4 collision check for g (g.ID is excluded from the others).
func (p *Panel) check(g *store.Group) (*GroupCheck, error) {
	out := &GroupCheck{Alt: map[string]string{}, Pools: []PoolState{}}
	all, err := p.DB.Groups()
	if err != nil {
		return nil, err
	}
	nodes, err := p.DB.Nodes()
	if err != nil {
		return nil, err
	}
	var target *store.Node
	for _, n := range nodes {
		if n.ID == g.NodeID {
			target = n
		}
	}
	if target == nil {
		return nil, errors.New("choose where to forward to")
	}
	var valid []store.Port
	for i, pt := range g.Ports {
		if portValid(pt) {
			valid = append(valid, pt)
		} else {
			out.Invalid = append(out.Invalid, i)
		}
	}
	clashesOn := func(n *store.Node, ip string) []Clash {
		var cs []Clash
		for _, o := range all {
			if o.ID == g.ID || o.Layer != "L4" || o.NodeID != n.ID || o.PoolIP != ip {
				continue
			}
			for _, theirs := range o.Ports {
				for i, mine := range g.Ports {
					if portValid(mine) && mine.Overlaps(theirs) {
						cs = append(cs, Clash{Row: i, Mine: mine, Theirs: theirs, Group: o.Name, Pool: ip})
					}
				}
			}
		}
		if ip == n.Addr {
			for _, theirs := range p.reserved(n) {
				for i, mine := range g.Ports {
					if portValid(mine) && mine.Overlaps(theirs) {
						cs = append(cs, Clash{Row: i, Mine: mine, Theirs: theirs, Group: "this server", Pool: ip})
					}
				}
			}
		}
		return cs
	}
	used := func(n *store.Node, ip string) int {
		c := 0
		for _, o := range all {
			if o.ID != g.ID && o.Layer == "L4" && o.NodeID == n.ID && o.PoolIP == ip {
				c++
			}
		}
		return c
	}
	free := func(n *store.Node) []PoolState {
		var fs []PoolState
		for _, ip := range n.Pool {
			fs = append(fs, PoolState{IP: ip, Groups: used(n, ip), Clashes: clashesOn(n, ip)})
		}
		return fs
	}
	out.Pools = free(target)
	for _, n := range nodes {
		if n.ID == target.ID || !n.Enabled || !n.L4 {
			continue
		}
		for _, ps := range free(n) {
			if len(ps.Clashes) == 0 {
				out.Alt[fmt.Sprint(n.ID)] = ps.IP
				break
			}
		}
	}
	if len(valid) == 0 {
		if len(g.Ports) == 0 {
			out.Error = "Add at least one port."
		} else {
			out.Error = "Enter a port between 1 and 65535."
		}
		return out, nil
	}
	if len(out.Invalid) > 0 {
		out.Error = "Each port must be between 1 and 65535, and \"to\" must not be lower than the port."
		return out, nil
	}
	if !target.L4 {
		out.Error = target.Name + " does not forward Layer 4."
		return out, nil
	}
	if len(target.Pool) == 0 {
		out.Error = target.Name + " has no pool IPs. Add one on the Nodes page."
		return out, nil
	}
	if !g.PoolAuto && g.PoolIP != "" {
		for _, ps := range out.Pools {
			if ps.IP == g.PoolIP {
				out.Pool = ps.IP
				out.OK = len(ps.Clashes) == 0
				if !out.OK {
					out.Error = "Port collision on " + ps.IP + "."
				}
				return out, nil
			}
		}
		out.Error = g.PoolIP + " is not a pool IP of " + target.Name + "."
		return out, nil
	}
	// auto: keep the current IP while it is free, else the free IP with the fewest groups
	cands := []PoolState{}
	for _, ps := range out.Pools {
		if len(ps.Clashes) == 0 {
			cands = append(cands, ps)
		}
	}
	if len(cands) == 0 {
		out.Error = "Port collision: every pool IP of " + target.Name + " already has one of these ports."
		return out, nil
	}
	sort.SliceStable(cands, func(i, j int) bool { return cands[i].Groups < cands[j].Groups })
	out.Pool = cands[0].IP
	for _, c := range cands {
		out.FreePools = append(out.FreePools, c.IP)
	}
	out.IsolationCapacity = len(cands)
	if out.IsolationCapacity == 1 && (len(g.Domains) > 1 || len(g.Geosite) > 0 || hasWildcardOrRegex(g.Domains)) {
		out.Warning = "Only 1 pool IP available on this server: two concurrent game destinations on the same port cannot be isolated on a single IPv4. Add more routable pool IPs for multi-destination strict isolation."
	}
	if g.ID != 0 {
		if cur, err := p.DB.Group(g.ID); err == nil && cur.NodeID == g.NodeID {
			for _, c := range cands {
				if c.IP == cur.PoolIP {
					out.Pool = c.IP
				}
			}
		}
	}
	out.OK = true
	return out, nil
}

func hasWildcardOrRegex(doms []string) bool {
	for _, d := range doms {
		if strings.Contains(d, "*") || strings.HasPrefix(d, "regexp:") || strings.HasPrefix(strings.ToLower(d), "domain:") {
			return true
		}
	}
	return false
}

func (w *webServer) checkGroupAPI(rw http.ResponseWriter, r *http.Request) {
	var g store.Group
	if err := readJSON(r, &g); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	c, err := w.p.check(&g)
	if err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	writeJSON(rw, c)
}

// validateGroup cleans a group from the editor and fills in its pool IP.
func (p *Panel) validateGroup(g *store.Group) error {
	g.Name = strings.TrimSpace(g.Name)
	if g.Name == "" {
		return errors.New("enter a name")
	}
	seen := map[string]bool{}
	var doms []string
	for _, d := range g.Domains {
		d = strings.TrimSpace(d)
		if !strings.HasPrefix(d, "regexp:") {
			d = strings.ToLower(d)
		}
		if d == "" || seen[d] {
			continue
		}
		if strings.HasPrefix(d, "geosite:") {
			g.Geosite = append(g.Geosite, strings.TrimPrefix(d, "geosite:"))
			continue
		}
		if ok, why := match.Valid(d); !ok {
			return fmt.Errorf("%s: %s", d, why)
		}
		seen[d] = true
		doms = append(doms, d)
	}
	g.Domains = doms
	if g.Domains == nil {
		g.Domains = []string{}
	}
	site := p.Geo.Get().Site
	var geo []string
	gseen := map[string]bool{}
	for _, c := range g.Geosite {
		c = strings.ToLower(strings.TrimSpace(c))
		if c == "" || gseen[c] {
			continue
		}
		if !site.Has(c) {
			return fmt.Errorf("geosite:%s is not in geosite.dat", c)
		}
		gseen[c] = true
		geo = append(geo, c)
	}
	g.Geosite = geo
	if g.Geosite == nil {
		g.Geosite = []string{}
	}
	if len(g.Domains) == 0 && len(g.Geosite) == 0 {
		return errors.New("add at least one domain or geo category")
	}
	if g.Layer == "DIRECT_CDN" {
		g.CDNProfile = strings.ToLower(strings.TrimSpace(g.CDNProfile))
		if g.CDNProfile == "" {
			return errors.New("choose a Direct CDN profile")
		}
		ccfg := config.LoadCDN(p.DB)
		if _, ok := ccfg.Profiles[g.CDNProfile]; !ok {
			return fmt.Errorf("CDN profile %q does not exist", g.CDNProfile)
		}
		// Keep a valid node_id FK (local node) while Layer == DIRECT_CDN guarantees zero proxying.
		if g.NodeID == 0 {
			if ln, err := p.DB.LocalNode(); err == nil {
				g.NodeID = ln.ID
			}
		}
		if _, err := p.DB.Node(g.NodeID); err != nil {
			if ln, lerr := p.DB.LocalNode(); lerr == nil {
				g.NodeID = ln.ID
			} else {
				return errors.New("local server node not found")
			}
		}
		g.Ports, g.PoolIP, g.L7IngressIPv4 = []store.Port{}, "", ""
		return nil
	}
	g.CDNProfile = ""
	n, err := p.DB.Node(g.NodeID)
	if err != nil {
		return errors.New("choose where to forward to")
	}
	switch g.Layer {
	case "L7":
		if !n.L7 {
			return fmt.Errorf("%s does not forward Layer 7", n.Name)
		}
		g.Ports, g.PoolIP = []store.Port{}, ""
		g.L7IngressIPv4 = strings.TrimSpace(g.L7IngressIPv4)
		if g.L7IngressIPv4 != "" {
			a, err := netip.ParseAddr(g.L7IngressIPv4)
			if err != nil || !a.Is4() || !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || netip.MustParsePrefix("100.64.0.0/10").Contains(a) || netip.MustParsePrefix("240.0.0.0/4").Contains(a) {
				return errors.New("L7 ingress must be a public IPv4 address")
			}
			if !n.Local {
				return errors.New("L7 ingress is currently supported only by this server")
			}
			if !config.LoadGeneral(p.DB).Whitelist {
				return errors.New("enable the client whitelist before adding an L7 ingress")
			}
			if p.Engine == nil || !p.Engine.ProxyIngressReady(a) {
				return errors.New("configure the local trusted PROXY v2 ingress listeners first")
			}
			g.L7IngressIPv4 = a.String()
		}
	case "L4":
		g.L7IngressIPv4 = ""
		c, err := p.check(g)
		if err != nil {
			return err
		}
		if !c.OK {
			return errors.New(c.Error)
		}
		g.PoolIP = c.Pool
		iso := strings.ToLower(strings.TrimSpace(g.L4Isolation))
		if iso == "" {
			if g.ID == 0 {
				iso = engine.L4ModeStrict // default strict for newly created L4 groups
			} else {
				iso = engine.L4ModeLegacy
			}
		}
		if iso != engine.L4ModeStrict && iso != engine.L4ModeLegacy {
			return errors.New("l4_isolation must be strict or legacy")
		}
		g.L4Isolation = iso
		ov := strings.ToLower(strings.TrimSpace(g.L4Overflow))
		if ov == "" {
			ov = engine.L4OverflowFail
		}
		if ov != engine.L4OverflowFail && ov != engine.L4OverflowDirect {
			return errors.New("l4_overflow must be fail or direct")
		}
		g.L4Overflow = ov
		// Validate explicit multi-IP L4 pools against target node's configured pool.
		if len(g.L4Pools) > 0 {
			nodePoolSet := map[string]bool{}
			for _, ip := range n.Pool {
				nodePoolSet[ip] = true
			}
			var clean []string
			seen := map[string]bool{}
			for _, ip := range g.L4Pools {
				ip = strings.TrimSpace(ip)
				if !nodePoolSet[ip] {
					return fmt.Errorf("%s is not a pool IP of %s", ip, n.Name)
				}
				if !seen[ip] {
					seen[ip] = true
					clean = append(clean, ip)
				}
			}
			g.L4Pools = clean
		} else if g.L4Isolation == engine.L4ModeStrict && g.PoolAuto && len(c.FreePools) > 0 {
			g.L4Pools = c.FreePools
		} else if g.PoolIP != "" {
			g.L4Pools = []string{g.PoolIP}
		}
		for i := range g.Ports {
			if g.Ports[i].To == g.Ports[i].From {
				g.Ports[i].To = 0
			}
		}
	default:
		return errors.New("choose Layer 7, Layer 4 or Direct CDN")
	}
	return nil
}

func (w *webServer) getGroup(rw http.ResponseWriter, r *http.Request) {
	g, err := w.p.DB.Group(pathID(r))
	if err != nil {
		writeErr(rw, 404, "no such group")
		return
	}
	var n int64
	w.p.DB.R.QueryRow(`SELECT COALESCE(SUM(n),0) FROM roll_dns WHERE minute>=? AND group_id=?`, time.Now().Add(-24*time.Hour).Unix(), g.ID).Scan(&n)
	writeJSON(rw, groupOut{g, n})
}

func (w *webServer) saveGroup(rw http.ResponseWriter, r *http.Request) {
	var input struct {
		store.Group
		Ingress     *string  `json:"l7_ingress_ipv4"`
		CDNProfile  *string  `json:"cdn_profile"`
		L4Isolation *string  `json:"l4_isolation"`
		L4Overflow  *string  `json:"l4_overflow"`
		L4Pools     []string `json:"l4_pools"`
	}
	if err := readJSON(r, &input); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	g := input.Group
	id := pathID(r)
	g.ID = id
	var before *store.Group
	if id != 0 {
		var err error
		if before, err = w.p.DB.Group(id); err != nil {
			writeErr(rw, 404, "no such group")
			return
		}
		g.Position, g.Created = before.Position, before.Created
		g.L7IngressIPv4 = before.L7IngressIPv4
		g.CDNProfile = before.CDNProfile
		g.L4Isolation = before.L4Isolation
		g.L4Overflow = before.L4Overflow
		if input.L4Pools == nil {
			g.L4Pools = before.L4Pools
		}
	}
	if input.Ingress != nil {
		g.L7IngressIPv4 = *input.Ingress
	}
	if input.CDNProfile != nil {
		g.CDNProfile = *input.CDNProfile
	}
	if input.L4Isolation != nil {
		g.L4Isolation = *input.L4Isolation
	}
	if input.L4Overflow != nil {
		g.L4Overflow = *input.L4Overflow
	}
	if input.L4Pools != nil {
		g.L4Pools = input.L4Pools
	}
	if err := w.p.validateGroup(&g); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	if err := w.p.DB.SaveGroup(&g); err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	w.p.Rebuild()
	if before == nil {
		w.audit(r, "change", "DNS group added", g.Name+", "+g.Layer, "saved")
	} else {
		w.audit(r, "change", "DNS group changed", groupDiff(before, &g), "saved")
	}
	writeJSON(rw, g)
}

// groupDiff describes what changed, for the audit log.
func groupDiff(a, b *store.Group) string {
	var parts []string
	setDiff := func(label string, x, y []string) {
		in := map[string]bool{}
		for _, v := range x {
			in[v] = true
		}
		out := map[string]bool{}
		for _, v := range y {
			out[v] = true
		}
		var add, rm []string
		for _, v := range y {
			if !in[v] {
				add = append(add, label+v)
			}
		}
		for _, v := range x {
			if !out[v] {
				rm = append(rm, label+v)
			}
		}
		if len(add) > 0 {
			parts = append(parts, "added "+strings.Join(add, " "))
		}
		if len(rm) > 0 {
			parts = append(parts, "removed "+strings.Join(rm, " "))
		}
	}
	setDiff("", a.Domains, b.Domains)
	setDiff("geosite:", a.Geosite, b.Geosite)
	if a.Name != b.Name {
		parts = append(parts, "renamed from "+a.Name)
	}
	if a.Layer != b.Layer {
		parts = append(parts, "layer "+a.Layer+" to "+b.Layer)
	}
	if a.NodeID != b.NodeID {
		parts = append(parts, "new forward target")
	}
	if a.PoolIP != b.PoolIP && b.PoolIP != "" {
		parts = append(parts, "pool IP "+b.PoolIP)
	}
	if a.L7IngressIPv4 != b.L7IngressIPv4 {
		parts = append(parts, "L7 ingress "+b.L7IngressIPv4)
	}
	if a.CDNProfile != b.CDNProfile {
		parts = append(parts, "CDN profile "+b.CDNProfile)
	}
	if a.Enabled != b.Enabled {
		if b.Enabled {
			parts = append(parts, "enabled")
		} else {
			parts = append(parts, "disabled")
		}
	}
	if len(parts) == 0 {
		parts = append(parts, "saved")
	}
	return b.Name + ": " + strings.Join(parts, ", ")
}

func (w *webServer) toggleGroup(rw http.ResponseWriter, r *http.Request) {
	var in struct {
		Enabled bool `json:"enabled"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	g, err := w.p.DB.Group(pathID(r))
	if err != nil {
		writeErr(rw, 404, "no such group")
		return
	}
	if in.Enabled && g.Layer != "DIRECT_CDN" {
		n, err := w.p.DB.Node(g.NodeID)
		if err != nil {
			writeErr(rw, 400, "the server this group forwards to is gone: edit the group first")
			return
		}
		if (g.Layer == "L7" && !n.L7) || (g.Layer == "L4" && !n.L4) {
			writeErr(rw, 400, n.Name+" does not serve "+g.Layer+" any more: edit the group first")
			return
		}
	}
	g.Enabled = in.Enabled
	if err := w.p.DB.SaveGroup(g); err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	w.p.Rebuild()
	state := "disabled"
	if in.Enabled {
		state = "enabled"
	}
	w.audit(r, "change", "DNS group changed", g.Name+": "+state, "saved")
	writeJSON(rw, g)
}

func (w *webServer) deleteGroup(rw http.ResponseWriter, r *http.Request) {
	g, err := w.p.DB.Group(pathID(r))
	if err != nil {
		writeErr(rw, 404, "no such group")
		return
	}
	if err := w.p.DB.DeleteGroup(g.ID); err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	// clients that listed this group no longer need it
	if cs, err := w.p.DB.Clients(); err == nil {
		for _, c := range cs {
			keep := c.Groups[:0]
			for _, id := range c.Groups {
				if id != g.ID {
					keep = append(keep, id)
				}
			}
			if len(keep) != len(c.Groups) {
				c.Groups = keep
				w.p.DB.SaveClient(c)
			}
		}
	}
	w.p.Rebuild()
	w.audit(r, "change", "DNS group deleted", g.Name, "saved")
	writeJSON(rw, map[string]bool{"ok": true})
}

func (w *webServer) orderGroups(rw http.ResponseWriter, r *http.Request) {
	var in struct {
		IDs []int64 `json:"ids"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	for i, id := range in.IDs {
		w.p.DB.W.Exec(`UPDATE groups SET position=? WHERE id=?`, i+1, id)
	}
	w.p.Rebuild()
	writeJSON(rw, map[string]bool{"ok": true})
}

// groupOverlaps returns read-only priority shadowing warnings between enabled DNS groups
// without altering group order or priority.
func (w *webServer) groupOverlaps(rw http.ResponseWriter, r *http.Request) {
	gs, err := w.p.DB.Groups()
	if err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	names := map[int64]string{}
	var mg []match.Group
	for _, g := range gs {
		names[g.ID] = g.Name
		if !g.Enabled {
			continue
		}
		mg = append(mg, match.Group{ID: g.ID, Domains: g.Domains, Geosite: g.Geosite})
	}
	var site = w.p.Geo.Get().Site
	raw := match.DetectOverlaps(mg, site)
	type overlapOut struct {
		match.Overlap
		HigherGroupName string `json:"higher_group_name"`
		LowerGroupName  string `json:"lower_group_name"`
	}
	out := make([]overlapOut, 0, len(raw))
	for _, ov := range raw {
		out = append(out, overlapOut{
			Overlap:         ov,
			HigherGroupName: names[ov.HigherGroup],
			LowerGroupName:  names[ov.LowerGroup],
		})
	}
	writeJSON(rw, map[string]any{"overlaps": out, "count": len(out)})
}

// geoSites lists every geosite.dat category for the group editor search.
func (w *webServer) geoSites(rw http.ResponseWriter, r *http.Request) {
	f := w.p.Geo.Get()
	writeJSON(rw, map[string]any{"version": f.Version, "sites": f.Site.Categories()})
}

// parse helpers shared by the node and client editors
func validIPOrPrefix(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked().String(), true
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Unmap().String(), true
	}
	return s, false
}
