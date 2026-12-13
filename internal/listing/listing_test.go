package listing

import (
	"strings"
	"testing"
)

func TestIconFor(t *testing.T) {
	cases := map[string]string{
		"a.PY": "python_icon.svg", "x.tar": "archive_icon.svg", "my_exploit": "exploit_icon.svg",
		"none": iconDefault, "pic.HEIC": "image_icon.svg",
	}
	for n, want := range cases {
		if got := IconFor(n, false); got != want {
			t.Errorf("IconFor(%q)=%q want %q", n, got, want)
		}
	}
	if IconFor("x.py", true) != iconDir {
		t.Error("dir icon")
	}
}

func TestIconsEmbedded(t *testing.T) {
	for _, i := range byExt {
		if _, err := Icons().Open(i); err != nil {
			t.Errorf("icon %s not embedded: %v", i, err)
		}
	}
}

func TestRenderEscapes(t *testing.T) {
	out, err := Render("/d/", []Entry{
		{Name: "<script>alert(1)</script>"},
		{Name: "a?b#c.txt", Size: 2048},
		{Name: "x:y"},
		{Name: "sub", IsDir: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	if strings.Contains(s, "<script>alert") {
		t.Error("unescaped name")
	}
	for _, want := range []string{`href="a%3Fb%23c.txt"`, `href="./x:y"`, `href="sub/"`, "2.0 KiB", `href="../"`} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %s in:\n%s", want, s)
		}
	}
	if strings.Index(s, "sub/") > strings.Index(s, "a%3Fb") {
		t.Error("dirs should sort first")
	}
}
