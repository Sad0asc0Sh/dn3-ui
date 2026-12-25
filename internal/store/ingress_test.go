package store

import (
	"path/filepath"
	"testing"
)

func TestIngressGroupPersistence(t *testing.T) {
	d, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	n := &Node{Name: "test-local", Local: true, Enabled: true, L7: true}
	if err := d.SaveNode(n); err != nil {
		t.Fatal(err)
	}
	g := &Group{Name: "test", Enabled: true, Layer: "L7", NodeID: n.ID, L7IngressIPv4: "198.51.100.8"}
	if err := d.SaveGroup(g); err != nil {
		t.Fatal(err)
	}
	v, err := d.Group(g.ID)
	if err != nil || v.L7IngressIPv4 != g.L7IngressIPv4 {
		t.Fatalf("group=%v err=%v", v, err)
	}
	g.L7IngressIPv4 = ""
	if err := d.SaveGroup(g); err != nil {
		t.Fatal(err)
	}
	v, err = d.Group(g.ID)
	if err != nil || v.L7IngressIPv4 != "" {
		t.Fatalf("group=%v err=%v", v, err)
	}
}
