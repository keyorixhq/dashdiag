package source

import (
	"strings"
	"testing"
)

const hostile = "a\x1b]0;T\x07b\u202ec\u009bd\re\nf\tg"
const cleaned = "a]0;Tbcd" + "e\nf\tg"

type treeLeaf struct {
	Name string
	Tags []string
	N    int
}

type treeNode struct {
	Title    string
	Leaf     treeLeaf
	LeafPtr  *treeLeaf
	Leaves   []treeLeaf
	ByName   map[string]string
	ByStruct map[string]treeLeaf
	Any      any
	Arr      [2]string
	Next     *treeNode
	hidden   string
}

func TestSanitizeText_KeepsLinesAndTabs(t *testing.T) {
	if got := SanitizeText(hostile); got != cleaned {
		t.Fatalf("got %q want %q", got, cleaned)
	}
	if got := SanitizeText("plain\nmulti\tline ünï"); got != "plain\nmulti\tline ünï" {
		t.Fatalf("clean text changed: %q", got)
	}
	if got := SanitizeText("bad\xffbyte"); got != "bad\uFFFDbyte" {
		t.Fatalf("invalid UTF-8 not replaced: %q", got)
	}
}

func TestSanitizeTree_EveryShape(t *testing.T) {
	n := treeNode{
		Title:    hostile,
		Leaf:     treeLeaf{Name: hostile, Tags: []string{hostile}},
		LeafPtr:  &treeLeaf{Name: hostile},
		Leaves:   []treeLeaf{{Name: hostile}},
		ByName:   map[string]string{hostile: hostile},
		ByStruct: map[string]treeLeaf{"k": {Name: hostile}},
		Any:      treeLeaf{Name: hostile},
		Arr:      [2]string{hostile, "ok"},
		hidden:   hostile,
	}
	cyc := &treeNode{Title: hostile}
	cyc.Next = cyc // cycle
	n.Next = cyc
	out, err := SanitizeTree(n)
	if err != nil {
		t.Fatal(err)
	}
	g := out.(treeNode)
	for name, s := range map[string]string{
		"Title": g.Title, "Leaf.Name": g.Leaf.Name, "Leaf.Tags": g.Leaf.Tags[0], "LeafPtr": g.LeafPtr.Name,
		"Leaves": g.Leaves[0].Name, "ByStruct": g.ByStruct["k"].Name, "Any": g.Any.(treeLeaf).Name, "Arr": g.Arr[0],
	} {
		if s != cleaned {
			t.Errorf("%s not sanitized: %q", name, s)
		}
	}
	if g.ByName[cleaned] != cleaned || len(g.ByName) != 1 {
		t.Errorf("map key/value not sanitized: %#v", g.ByName)
	}
	if g.hidden != hostile {
		t.Errorf("unexported field is not reachable and must be left alone")
	}
	if n.Title != hostile || n.Leaf.Name != hostile {
		t.Errorf("a value argument must not be mutated")
	}
}

func TestSanitizeTree_PointerInPlace(t *testing.T) {
	p := &treeLeaf{Name: hostile, Tags: []string{hostile, "x"}}
	out, err := SanitizeTree(p)
	if err != nil || out.(*treeLeaf) != p {
		t.Fatalf("pointer must be returned as is: %v", err)
	}
	if p.Name != cleaned || p.Tags[0] != cleaned || p.Tags[1] != "x" {
		t.Fatalf("not sanitized in place: %#v", p)
	}
}

func TestSanitizeTree_MapAndNil(t *testing.T) {
	out, err := SanitizeTree(map[string]any{"k" + hostile: []string{hostile}, "n": 3})
	if err != nil {
		t.Fatal(err)
	}
	m := out.(map[string]any)
	if s, ok := m["k"+cleaned].([]string); !ok || s[0] != cleaned || m["n"] != 3 {
		t.Fatalf("got %#v", m)
	}
	if o, err := SanitizeTree(nil); o != nil || err != nil {
		t.Fatalf("nil: %v %v", o, err)
	}
	var np *treeLeaf
	if _, err := SanitizeTree(np); err != nil {
		t.Fatalf("nil pointer: %v", err)
	}
	if o, _ := SanitizeTree(42); o != 42 {
		t.Fatalf("non-string value changed: %v", o)
	}
}

func TestSanitizeTree_TooDeepFailsClosed(t *testing.T) {
	root := &treeNode{Title: hostile}
	cur := root
	for range 200 {
		cur.Next = &treeNode{Title: hostile}
		cur = cur.Next
	}
	out, err := SanitizeTree(root)
	if err == nil || out != nil {
		t.Fatalf("a value nested past the limit must be refused, got out=%v err=%v", out, err)
	}
	if !strings.Contains(err.Error(), "deeper") {
		t.Fatalf("unexpected error: %v", err)
	}
}
