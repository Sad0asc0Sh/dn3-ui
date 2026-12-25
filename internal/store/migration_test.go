package store

import (
	"database/sql"
	"path/filepath"
	"testing"
)

func TestBaselineMigrationsFreshAndUpgrade(t *testing.T) {
	t.Run("fresh_db_reaches_v3_and_is_idempotent", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "fresh.db")
		d, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		var v int
		if err := d.R.QueryRow(`SELECT COALESCE(MAX(v),0) FROM schema_version`).Scan(&v); err != nil {
			t.Fatal(err)
		}
		if v != len(migrations) || v < 3 {
			t.Fatalf("schema_version=%d want=%d (>=3)", v, len(migrations))
		}
		d.Close()

		// Re-open must be idempotent.
		d2, err := Open(path)
		if err != nil {
			t.Fatalf("reopen failed: %v", err)
		}
		defer d2.Close()
		var v2 int
		if err := d2.R.QueryRow(`SELECT COALESCE(MAX(v),0) FROM schema_version`).Scan(&v2); err != nil {
			t.Fatal(err)
		}
		if v2 != v {
			t.Fatalf("reopen version changed: got %d want %d", v2, v)
		}
	})

	t.Run("upgrade_from_v2_preserves_groups_and_adds_l7_ingress_v3", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "v2.db")
		raw, err := sql.Open("sqlite", dsn(path))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := raw.Exec(`CREATE TABLE schema_version (v INTEGER NOT NULL)`); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 2; i++ {
			if _, err := raw.Exec(migrations[i]); err != nil {
				t.Fatalf("apply v%d: %v", i+1, err)
			}
			if _, err := raw.Exec(`INSERT INTO schema_version(v) VALUES (?)`, i+1); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := raw.Exec(`INSERT INTO nodes(id,name,local,enabled,addr,l7,l4,pool,joined,created) VALUES(1,'This server',1,1,'144.31.139.228',1,1,'["144.31.139.228"]',1,1700000000)`); err != nil {
			t.Fatal(err)
		}
		if _, err := raw.Exec(`INSERT INTO groups(id,name,enabled,position,domains,geosite,layer,node_id,pool_ip,pool_auto,ports,created,updated) VALUES(5,'Supercell - TCP 9339',1,1,'["game.brawlstarsgame.com"]','[]','L4',1,'144.31.139.228',1,'[{"proto":"tcp","from":9339}]',1700000000,1700000000)`); err != nil {
			t.Fatal(err)
		}
		raw.Close()

		d, err := Open(path)
		if err != nil {
			t.Fatalf("upgrade Open failed: %v", err)
		}
		defer d.Close()

		var v int
		if err := d.R.QueryRow(`SELECT COALESCE(MAX(v),0) FROM schema_version`).Scan(&v); err != nil {
			t.Fatal(err)
		}
		if v < 3 {
			t.Fatalf("expected schema >= 3 after upgrade, got %d", v)
		}

		// Existing v2 group must survive untouched with empty l7_ingress_ipv4.
		g5, err := d.Group(5)
		if err != nil {
			t.Fatalf("existing group lost: %v", err)
		}
		if g5.Name != "Supercell - TCP 9339" || g5.Layer != "L4" || g5.L7IngressIPv4 != "" || len(g5.Ports) != 1 || g5.Ports[0].From != 9339 {
			t.Fatalf("existing group corrupted after v3 migration: %+v", g5)
		}

		// New v3 group with l7_ingress_ipv4 must persist cleanly.
		g3 := &Group{Name: "YouTube via Iran", Enabled: true, Layer: "L7", NodeID: 1, L7IngressIPv4: "87.107.128.233", Geosite: []string{"youtube"}}
		if err := d.SaveGroup(g3); err != nil {
			t.Fatalf("save v3 group failed: %v", err)
		}
		got, err := d.Group(g3.ID)
		if err != nil || got.L7IngressIPv4 != "87.107.128.233" {
			t.Fatalf("read v3 group=%+v err=%v", got, err)
		}

		// Migration #5: pre-existing L4 group migrated safely to legacy, while new strict L4 group persists multi-IP pools.
		if g5.L4Isolation != "legacy" || g5.L4Overflow != "fail" {
			t.Fatalf("migrated v2 L4 group should default to legacy/fail for backward compatibility, got %q/%q", g5.L4Isolation, g5.L4Overflow)
		}
		gIso := &Group{
			Name:        "Supercell Isolated",
			Enabled:     true,
			Layer:       "L4",
			NodeID:      1,
			PoolIP:      "144.31.139.228",
			L4Pools:     []string{"144.31.139.228", "144.31.139.229"},
			L4Isolation: "strict",
			L4Overflow:  "fail",
			Ports:       []Port{{Proto: "tcp", From: 9339}},
		}
		if err := d.SaveGroup(gIso); err != nil {
			t.Fatalf("save v5 strict L4 group failed: %v", err)
		}
		gotIso, err := d.Group(gIso.ID)
		if err != nil || gotIso.L4Isolation != "strict" || len(gotIso.L4Pools) != 2 {
			t.Fatalf("read v5 strict L4 group=%+v err=%v", gotIso, err)
		}
	})
}

// Releasing v0.4.3 on an existing v0.4.2 DB must not turn formerly direct
// downloads into proxied ones, or modify any of the established L4/L7 groups.
func TestRetireExperimentalCDNFromV5(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v5.db")
	raw, err := sql.Open("sqlite", dsn(path))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec("CREATE TABLE schema_version (v INTEGER NOT NULL)"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		if _, err := raw.Exec(migrations[i]); err != nil {
			t.Fatalf("v%d: %v", i+1, err)
		}
		if _, err := raw.Exec("INSERT INTO schema_version(v) VALUES (?)", i+1); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := raw.Exec(`INSERT INTO nodes(id,name,local,enabled,addr,l7,l4,pool,joined,created) VALUES(1,'This server',1,1,'203.0.113.1',1,1,'["203.0.113.1"]',1,1);
	INSERT INTO groups(id,name,enabled,position,domains,geosite,layer,node_id,created,updated,l7_ingress_ipv4) VALUES(3,'Existing L7',1,1,'["www.example.com"]','[]','L7',1,1,1,'203.0.113.2');
	INSERT INTO groups(id,name,enabled,position,domains,geosite,layer,node_id,created,updated,pool_ip,l4_isolation,l4_overflow,l4_pools,ports) VALUES(5,'Existing L4',1,2,'["game.example.com"]','[]','L4',1,1,1,'203.0.113.1','strict','fail','["203.0.113.1"]','[{"proto":"tcp","from":9339}]');
	INSERT INTO groups(id,name,enabled,position,domains,geosite,layer,node_id,created,updated,cdn_profile) VALUES(15,'Xbox Pilot',1,3,'["assets1.xboxlive.com"]','[]','DIRECT_CDN',1,1,1,'xbox-pilot'),(16,'Disabled Pilot',0,4,'["tlu.dl.delivery.mp.microsoft.com"]','[]','DIRECT_CDN',1,1,1,'xbox-pilot');
	INSERT INTO clients(id,name,enabled,ips,all_groups,group_ids,created) VALUES(1,'test',1,'["203.0.113.5"]',0,'[3,5,15]',1);
	INSERT INTO settings(key,value) VALUES('cdn','{"profiles":{"xbox-pilot":{"rollout_mode":"active"}}}'),('general','{"whitelist":true}');`); err != nil {
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}
	for pass := 0; pass < 2; pass++ {
		d, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		var version, oldConfig int
		if err := d.R.QueryRow("SELECT MAX(v) FROM schema_version").Scan(&version); err != nil || version != 6 {
			t.Fatalf("schema: %d %v", version, err)
		}
		if err := d.R.QueryRow("SELECT count(*) FROM settings WHERE key='cdn'").Scan(&oldConfig); err != nil || oldConfig != 0 {
			t.Fatalf("obsolete config: %d %v", oldConfig, err)
		}
		l7, err := d.Group(3)
		if err != nil || !l7.Enabled || l7.Layer != "L7" || l7.L7IngressIPv4 != "203.0.113.2" || l7.Position != 1 {
			t.Fatalf("L7 changed: %+v %v", l7, err)
		}
		l4, err := d.Group(5)
		if err != nil || !l4.Enabled || l4.Layer != "L4" || l4.L4Isolation != "strict" || len(l4.L4Pools) != 1 || len(l4.Ports) != 1 || l4.Ports[0].From != 9339 || l4.Position != 2 {
			t.Fatalf("L4 changed: %+v %v", l4, err)
		}
		for _, tc := range []struct {
			id           int64
			name, domain string
		}{{15, "[retired] Xbox Pilot", "assets1.xboxlive.com"}, {16, "[retired] Disabled Pilot", "tlu.dl.delivery.mp.microsoft.com"}} {
			g, err := d.Group(tc.id)
			if err != nil || g.Enabled || g.Layer != "L7" || g.Name != tc.name || len(g.Domains) != 1 || g.Domains[0] != tc.domain {
				t.Fatalf("retired group unsafe: %+v %v", g, err)
			}
		}
		var groups, general string
		if err := d.R.QueryRow("SELECT group_ids FROM clients WHERE id=1").Scan(&groups); err != nil || groups != "[3,5,15]" {
			t.Fatalf("client changed: %q %v", groups, err)
		}
		if err := d.R.QueryRow("SELECT value FROM settings WHERE key='general'").Scan(&general); err != nil || general != `{"whitelist":true}` {
			t.Fatalf("settings changed: %q %v", general, err)
		}
		d.Close()
	}
}
