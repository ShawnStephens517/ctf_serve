package listing

import (
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/shawnstephens517/ctf_serve/web"
)

var t0 = time.Date(2026, 12, 13, 20, 50, 0, 0, time.UTC)

func TestIconFor(t *testing.T) {
	cases := map[string]string{
		"a.PY": "code", "x.tar": "archive", "my_exploit": "bolt",
		"none": iconDefault, "pic.HEIC": "image", "run.sh": "sh", "a.exe": "exe", "d.iso": "disk",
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

func TestSpriteHasEveryIcon(t *testing.T) {
	b, err := web.Templates.ReadFile("templates/sprite.svg")
	if err != nil {
		t.Fatal(err)
	}
	icons := map[string]bool{iconDir: true, iconDefault: true, "up": true}
	for _, v := range byExt {
		icons[v] = true
	}
	icons["bolt"] = true
	for i := range icons {
		if !strings.Contains(string(b), `id="i-`+i+`"`) {
			t.Errorf("sprite lacks symbol %q", i)
		}
	}
}

func evil() []Entry {
	return []Entry{
		{Name: "<script>alert(1)</script>", ModTime: t0},
		{Name: "a?b#c.txt", Size: 2048, ModTime: t0},
		{Name: "x:y", ModTime: t0},
		{Name: "sub", IsDir: true, ModTime: t0},
		{Name: `q"'><img src=x onerror=alert(1)>.txt`, ModTime: t0},
	}
}

func TestRenderModernEscapesAndLinks(t *testing.T) {
	out, err := Render(Params{Path: "/d/", Entries: evil(), Theme: ThemeDark})
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	if strings.Contains(s, "<script>alert") || strings.Contains(s, "<img src=x") {
		t.Error("unescaped name")
	}
	for _, want := range []string{`href="a%3Fb%23c.txt"`, `href="./x:y"`, `href="sub/"`, "2.0 KiB", `href="../"`,
		`class="theme-dark"`, `href="a%3Fb%23c.txt?hash=sha256"`, `data-size="2048"`} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %s in:\n%s", want, s)
		}
	}
	if strings.Index(s, "sub/") > strings.Index(s, "a%3Fb") {
		t.Error("dirs should sort first")
	}
}

// The strict CSP forbids inline script/style; make sure the page never needs them.
func TestModernHasNoInlineCode(t *testing.T) {
	out, _ := Render(Params{Path: "/", Entries: []Entry{{Name: "a.txt", Size: 1, ModTime: t0}, {Name: "d", IsDir: true}}, Theme: ThemeLight})
	s := string(out)
	for _, bad := range []string{"<style", " style=", "<script>", "javascript:"} {
		if strings.Contains(s, bad) {
			t.Errorf("page contains %q", bad)
		}
	}
	if m := regexp.MustCompile(`(?i)\son[a-z]+=`).FindString(s); m != "" {
		t.Errorf("inline event handler %q", m)
	}
	// every <script> must be an external same-origin file
	for _, m := range regexp.MustCompile(`<script[^>]*>`).FindAllString(s, -1) {
		if !strings.Contains(m, `src="/.ctf_serve/assets/app.js?v=`) {
			t.Errorf("unexpected script tag %s", m)
		}
	}
}

func TestCSP(t *testing.T) {
	m := CSP(ThemeDark)
	for _, want := range []string{"default-src 'none'", "script-src 'self'", "style-src 'self'", "frame-ancestors 'none'"} {
		if !strings.Contains(m, want) {
			t.Errorf("CSP lacks %q: %s", want, m)
		}
	}
	if strings.Contains(m, "unsafe") {
		t.Error("CSP must not use unsafe-*")
	}
	if c := CSP(ThemeNginx); strings.Contains(c, "script-src") || strings.Contains(c, "style-src") {
		t.Errorf("classic CSP should allow nothing: %s", c)
	}
}

func TestRenderNginx(t *testing.T) {
	out, err := Render(Params{Path: "/d/", Entries: evil(), Theme: ThemeNginx})
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	for _, want := range []string{"<h1>Index of /d/</h1><hr><pre>", `<a href="../">../</a>`, `<a href="sub/">sub/</a>`,
		"13-Dec-2026 20:50", "</pre><hr></body>"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in:\n%s", want, s)
		}
	}
	if strings.Contains(s, "<script>alert") || strings.Contains(s, "<img src=x") || strings.Contains(s, "<link") {
		t.Errorf("bad markup:\n%s", s)
	}
}

func TestRenderApache(t *testing.T) {
	out, err := Render(Params{Path: "/d/e/", Entries: evil(), Theme: ThemeApache, Host: "10.0.0.5", Port: "8080"})
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	for _, want := range []string{"<title>Index of /d/e</title>", `<a href="/d/">Parent Directory</a>`, `href="?C=N;O=D"`,
		"<address>Apache/2.4.58 (Ubuntu) Server at 10.0.0.5 Port 8080</address>", "2.0K", "2026-12-13 20:50"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in:\n%s", want, s)
		}
	}
	if strings.Contains(s, "<script>alert") || strings.Contains(s, "<img src=x") {
		t.Error("unescaped name")
	}
	out, _ = Render(Params{Path: "/", Entries: nil, Theme: ThemeApache, Signature: "Apache/2.4.1 (Debian)", Host: "h", Port: "80"})
	if !strings.Contains(string(out), "Apache/2.4.1 (Debian) Server at h Port 80") || strings.Contains(string(out), "Parent Directory") {
		t.Errorf("signature/root: %s", out)
	}
}

func TestSort(t *testing.T) {
	es := []Entry{
		{Name: "b", Size: 10, ModTime: t0}, {Name: "a", Size: 30, ModTime: t0.Add(time.Hour)},
		{Name: "c", Size: 20, ModTime: t0.Add(-time.Hour)}, {Name: "z", IsDir: true},
	}
	order := func(key, ord string) string {
		cp := append([]Entry(nil), es...)
		sortEntries(cp, key, ord)
		var b strings.Builder
		for _, e := range cp {
			b.WriteString(e.Name)
		}
		return b.String()
	}
	for _, c := range []struct{ k, o, want string }{
		{"name", "asc", "zabc"}, {"name", "desc", "zcba"}, {"size", "asc", "zbca"},
		{"size", "desc", "zacb"}, {"date", "asc", "zcba"}, {"date", "desc", "zabc"},
	} {
		if got := order(c.k, c.o); got != c.want {
			t.Errorf("%s/%s = %s, want %s", c.k, c.o, got, c.want)
		}
	}
}

func TestParseSort(t *testing.T) {
	cases := []struct {
		q    string
		k, o string
	}{
		{"", "name", "asc"}, {"sort=size&order=desc", "size", "desc"}, {"C=M;O=D", "name", "asc"},
		{"C=S&O=D", "size", "desc"}, {"sort=evil&order=x", "name", "asc"},
	}
	for _, c := range cases {
		v, _ := url.ParseQuery(c.q)
		if k, o := ParseSort(v); k != c.k || o != c.o {
			t.Errorf("%q -> %s/%s, want %s/%s", c.q, k, o, c.k, c.o)
		}
	}
}

func TestAssetsEmbeddedAndSmall(t *testing.T) {
	for name, max := range map[string]int{"assets/app.js": 40 << 10, "assets/app.css": 20 << 10} {
		b, err := web.Assets.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if len(b) == 0 || len(b) > max {
			t.Errorf("%s is %d bytes (budget %d)", name, len(b), max)
		}
	}
	if AssetVersion() == "" {
		t.Error("no asset version")
	}
}

func TestZipLink(t *testing.T) {
	es := []Entry{{Name: "a.txt", Size: 1}}
	on, _ := Render(Params{Path: "/x/", Entries: es, Zip: true})
	off, _ := Render(Params{Path: "/x/", Entries: es})
	empty, _ := Render(Params{Path: "/x/", Zip: true})
	if !strings.Contains(string(on), `href="?zip"`) || strings.Contains(string(off), "?zip") || strings.Contains(string(empty), "?zip") {
		t.Error("zip link placement wrong")
	}
	for _, th := range []string{ThemeNginx, ThemeApache} {
		if b, _ := Render(Params{Path: "/x/", Entries: es, Zip: true, Theme: th}); strings.Contains(string(b), "zip") {
			t.Errorf("%s page must stay a classic index", th)
		}
	}
}
