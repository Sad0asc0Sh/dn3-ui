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

		// Migration #4: DIRECT_CDN group with cdn_profile persists cleanly alongside existing groups.
		gCDN := &Group{Name: "Xbox Download Direct CDN", Enabled: true, Layer: "DIRECT_CDN", NodeID: 1, CDNProfile: "xbox-pilot", Domains: []string{"assets1.xboxlive.com"}}
		if err := d.SaveGroup(gCDN); err != nil {
			t.Fatalf("save v4 DIRECT_CDN group failed: %v", err)
		}
		gotCDN, err := d.Group(gCDN.ID)
		if err != nil || gotCDN.Layer != "DIRECT_CDN" || gotCDN.CDNProfile != "xbox-pilot" {
			t.Fatalf("read v4 DIRECT_CDN group=%+v err=%v", gotCDN, err)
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
