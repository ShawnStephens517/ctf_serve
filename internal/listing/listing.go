// Package listing renders HTML directory indexes from embedded assets.
//
// Themes: dark (default), light and auto use the modern page (embedded CSS,
// one small script, inline SVG sprite). nginx and apache reproduce the real
// autoindex markup of those servers and use no CSS or script at all.
package listing

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"html/template"
	"io/fs"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/shawnstephens517/ctf_serve/web"
)

// AssetBase is the URL prefix under which the embedded CSS and JS are served.
const AssetBase = "/.ctf_serve/assets/"

// Theme names.
const (
	ThemeDark   = "dark"
	ThemeLight  = "light"
	ThemeAuto   = "auto"
	ThemeNginx  = "nginx"
	ThemeApache = "apache"
)

// Themes lists every valid theme name.
var Themes = []string{ThemeDark, ThemeLight, ThemeAuto, ThemeNginx, ThemeApache}

// DefaultApacheSignature is shown in the Apache footer when no Server header
// has been configured.
const DefaultApacheSignature = "Apache/2.4.58 (Ubuntu)"

var (
	tmplModern = parse("modern.html")
	tmplNginx  = parse("nginx.html")
	tmplApache = parse("apache.html")
	sprite     = template.HTML(mustRead(web.Templates, "templates/sprite.svg")) // #nosec G203 -- embedded static asset
	assetVer   = computeVer()
)

func parse(name string) *template.Template {
	return template.Must(template.ParseFS(web.Templates, "templates/"+name))
}

func mustRead(fsys fs.FS, name string) []byte {
	b, err := fs.ReadFile(fsys, name)
	if err != nil {
		panic(fmt.Sprintf("embedded %s missing: %v", name, err))
	}
	return b
}

func computeVer() string {
	h := sha256.New()
	h.Write(mustRead(web.Assets, "assets/app.js"))
	h.Write(mustRead(web.Assets, "assets/app.css"))
	return hex.EncodeToString(h.Sum(nil))[:12]
}

// Assets returns the embedded CSS/JS filesystem rooted at the asset directory.
func Assets() fs.FS {
	sub, err := fs.Sub(web.Assets, "assets")
	if err != nil {
		panic(fmt.Sprintf("embedded assets missing: %v", err))
	}
	return sub
}

// AssetVersion is a short content hash used to cache-bust asset URLs.
func AssetVersion() string { return assetVer }

// CSP returns the Content-Security-Policy for a listing page in theme.
// The modern page needs only same-origin script, style and fetch (hashing);
// classic pages are static HTML and allow nothing.
func CSP(theme string) string {
	const tail = "; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
	if theme == ThemeNginx || theme == ThemeApache {
		return "default-src 'none'" + tail
	}
	return "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'" + tail
}

// Icon names map to symbols in templates/sprite.svg.
const (
	iconDir     = "dir"
	iconDefault = "file"
)

var byExt = map[string]string{
	".txt": "text", ".md": "text", ".log": "text", ".csv": "text", ".json": "code", ".xml": "code",
	".pdf": "text", ".doc": "text", ".docx": "text", ".xls": "text", ".xlsx": "text", ".ppt": "text", ".pptx": "text",
	".go": "code", ".py": "code", ".rs": "code", ".js": "code", ".ts": "code", ".c": "code", ".h": "code",
	".cpp": "code", ".cs": "code", ".java": "code", ".rb": "code", ".php": "code", ".yaml": "code", ".yml": "code",
	".sh": "sh", ".bash": "sh", ".ps1": "sh", ".bat": "sh", ".cmd": "sh",
	".exe": "exe", ".dll": "exe", ".elf": "exe", ".bin": "exe", ".msi": "exe", ".so": "exe", ".dmg": "exe",
	".tar": "archive", ".tgz": "archive", ".gz": "archive", ".zip": "archive", ".7z": "archive", ".rar": "archive", ".xz": "archive", ".bz2": "archive",
	".iso": "disk", ".vmdk": "disk", ".ova": "disk", ".ovf": "disk", ".qcow": "disk", ".qcow2": "disk", ".img": "disk",
	".jpg": "image", ".jpeg": "image", ".png": "image", ".gif": "image", ".svg": "image", ".webp": "image", ".heic": "image",
}

// IconFor picks a sprite symbol name for a directory entry.
func IconFor(name string, isDir bool) string {
	if isDir {
		return iconDir
	}
	if i, ok := byExt[strings.ToLower(path.Ext(name))]; ok {
		return i
	}
	if strings.Contains(strings.ToLower(name), "exploit") {
		return "bolt"
	}
	return iconDefault
}

// Entry is one row in a listing.
type Entry struct {
	Name    string
	IsDir   bool
	Size    int64
	ModTime time.Time
}

// Params describes the page to render.
type Params struct {
	Path    string // URL path with trailing slash, e.g. "/a/b/"
	Entries []Entry
	Theme   string
	Sort    string // name, size or date; see ParseSort
	Order   string // asc or desc
	// Used by the apache footer only.
	Signature string
	Host      string
	Port      string
	// Zip adds a "download as zip" link (modern themes only).
	Zip bool
}

// ParseSort reads the sort order from a query. It accepts ?sort=name|size|date
// with ?order=asc|desc, and the Apache form ?C=N|S|M;O=A|D. Anything else
// yields the default (name, ascending).
func ParseSort(q url.Values) (key, order string) {
	key, order = "name", "asc"
	switch q.Get("sort") {
	case "size":
		key = "size"
	case "date":
		key = "date"
	}
	switch q.Get("C") {
	case "S":
		key = "size"
	case "M":
		key = "date"
	}
	if q.Get("order") == "desc" || q.Get("O") == "D" {
		order = "desc"
	}
	return key, order
}

func sortEntries(es []Entry, key, order string) {
	byName := func(a, b Entry) int {
		return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	}
	sort.SliceStable(es, func(i, j int) bool {
		a, b := es[i], es[j]
		if a.IsDir != b.IsDir {
			return a.IsDir // folders always first
		}
		c := 0
		switch key {
		case "size":
			c = cmp.Compare(a.Size, b.Size)
		case "date":
			c = a.ModTime.Compare(b.ModTime)
		default:
			c = byName(a, b)
		}
		if c != 0 {
			if order == "desc" {
				return c > 0
			}
			return c < 0
		}
		return byName(a, b) < 0 // ties: name ascending
	})
}

// relHref is a relative URL for name; url.URL.String adds "./" when the first
// segment contains a colon so it is not parsed as a scheme.
func relHref(name, rawQuery string) string {
	u := url.URL{Path: name, RawQuery: rawQuery}
	return u.String()
}

// Render writes the index page. All names are escaped by html/template and
// links are percent-encoded.
func Render(p Params) ([]byte, error) {
	if p.Sort == "" {
		p.Sort, p.Order = "name", "asc"
	}
	es := append([]Entry(nil), p.Entries...)
	sortEntries(es, p.Sort, p.Order)
	parent := p.Path != "/"
	var b bytes.Buffer
	var err error
	switch p.Theme {
	case ThemeNginx:
		err = tmplNginx.Execute(&b, nginxPage(p, es, parent))
	case ThemeApache:
		err = tmplApache.Execute(&b, apachePage(p, es, parent))
	default:
		err = tmplModern.Execute(&b, modernPage(p, es, parent))
	}
	if err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// ---- modern ----

type modernRow struct {
	Name, Href, HashHref, Icon, Size, Date, ISO string
	Dir                                         string
	Bytes, Unix                                 int64
	IsDir                                       bool
}

type head struct{ Key, Label, Class, Href, Aria, Arrow string }
type crumb struct{ Name, Href string }

type modernPageData struct {
	Theme, Path, AssetBase, Ver string
	Sprite                      template.HTML
	Crumbs                      []crumb
	Heads                       []head
	Parent                      bool
	Rows                        []modernRow
	Zip                         bool
}

func sortHref(key, curKey, curOrder string) (href, aria, arrow string) {
	order := "asc"
	aria = "none"
	if key == curKey {
		if curOrder == "asc" {
			order, aria, arrow = "desc", "ascending", "▲"
		} else {
			aria, arrow = "descending", "▼"
		}
	}
	return "?sort=" + key + "&order=" + order, aria, arrow
}

func modernPage(p Params, es []Entry, parent bool) modernPageData {
	d := modernPageData{Theme: p.Theme, Path: p.Path, AssetBase: AssetBase, Ver: assetVer, Sprite: sprite, Parent: parent, Zip: p.Zip}
	if d.Theme == "" {
		d.Theme = ThemeDark
	}
	d.Crumbs = crumbs(p.Path)
	for _, h := range []struct{ k, l, c string }{{"name", "Name", "c-name"}, {"size", "Size", "c-size"}, {"date", "Modified (UTC)", "c-date"}} {
		href, aria, arrow := sortHref(h.k, p.Sort, p.Order)
		d.Heads = append(d.Heads, head{Key: h.k, Label: h.l, Class: h.c, Href: href, Aria: aria, Arrow: arrow})
	}
	for _, e := range es {
		name, size := e.Name, humanSize(e.Size)
		r := modernRow{Icon: IconFor(e.Name, e.IsDir), IsDir: e.IsDir, Dir: "0", Bytes: e.Size, Unix: e.ModTime.Unix()}
		if e.IsDir {
			name += "/"
			size, r.Dir, r.Bytes = "", "1", 0
		} else {
			r.HashHref = relHref(name, "hash=sha256")
		}
		r.Name, r.Href, r.Size = name, relHref(name, ""), size
		if !e.ModTime.IsZero() {
			u := e.ModTime.UTC()
			r.Date, r.ISO = u.Format("2006-01-02 15:04"), u.Format(time.RFC3339)
		}
		d.Rows = append(d.Rows, r)
	}
	return d
}

// crumbs builds absolute links for each segment: "/a/b/" -> "/", "a/", "b/".
func crumbs(urlPath string) []crumb {
	out := []crumb{{Name: "/", Href: "/"}}
	acc := "/"
	for _, seg := range strings.Split(strings.Trim(urlPath, "/"), "/") {
		if seg == "" {
			continue
		}
		acc += seg + "/"
		u := url.URL{Path: acc}
		out = append(out, crumb{Name: seg + "/", Href: u.String()})
	}
	return out
}

// ---- nginx ----

type nginxRow struct{ Href, Display, Pad, Date, Size string }
type nginxPageData struct {
	Path   string
	Parent bool
	Rows   []nginxRow
}

func nginxPage(p Params, es []Entry, parent bool) nginxPageData {
	d := nginxPageData{Path: p.Path, Parent: parent}
	for _, e := range es {
		name := e.Name
		if e.IsDir {
			name += "/"
		}
		disp := name
		if r := []rune(disp); len(r) > 50 {
			disp = string(r[:47]) + "..>"
		}
		pad := 51 - len([]rune(disp))
		if pad < 1 {
			pad = 1
		}
		date, size := "-", "-"
		if !e.ModTime.IsZero() {
			date = e.ModTime.UTC().Format("02-Jan-2006 15:04")
		}
		if !e.IsDir {
			size = strconv.FormatInt(e.Size, 10)
		}
		d.Rows = append(d.Rows, nginxRow{
			Href: relHref(name, ""), Display: disp, Pad: strings.Repeat(" ", pad),
			Date: date, Size: strings.Repeat(" ", max(20-len(size), 1)) + size,
		})
	}
	return d
}

// ---- apache ----

type apacheRow struct{ Href, Display, Date, Size string }
type apachePageData struct {
	Path, ParentHref, Signature, Host, Port string
	NameHref, DateHref, SizeHref            string
	Parent                                  bool
	Rows                                    []apacheRow
}

func apachePage(p Params, es []Entry, parent bool) apachePageData {
	title := p.Path
	if title != "/" {
		title = strings.TrimSuffix(title, "/")
	}
	sig := p.Signature
	if sig == "" {
		sig = DefaultApacheSignature
	}
	d := apachePageData{Path: title, Parent: parent, Signature: sig, Host: p.Host, Port: p.Port}
	if parent {
		pu := url.URL{Path: path.Dir(strings.TrimSuffix(p.Path, "/"))}
		d.ParentHref = pu.String()
		if !strings.HasSuffix(d.ParentHref, "/") {
			d.ParentHref += "/"
		}
	}
	toggle := func(c string) string {
		o := "A"
		if p.Order == "asc" && ((c == "N" && p.Sort == "name") || (c == "M" && p.Sort == "date") || (c == "S" && p.Sort == "size")) {
			o = "D"
		}
		return "?C=" + c + ";O=" + o
	}
	d.NameHref, d.DateHref, d.SizeHref = toggle("N"), toggle("M"), toggle("S")
	for _, e := range es {
		name := e.Name
		size := apacheSize(e.Size)
		if e.IsDir {
			name += "/"
			size = "  - "
		}
		disp := name
		if r := []rune(disp); len(r) > 23 {
			disp = string(r[:20]) + "..>"
		}
		date := ""
		if !e.ModTime.IsZero() {
			date = e.ModTime.UTC().Format("2006-01-02 15:04")
		}
		d.Rows = append(d.Rows, apacheRow{Href: relHref(name, ""), Display: disp, Date: date, Size: size})
	}
	return d
}

func apacheSize(n int64) string {
	if n < 1024 {
		return strconv.FormatInt(n, 10)
	}
	f, unit := float64(n), "K"
	f /= 1024
	for _, u := range []string{"M", "G", "T"} {
		if f < 1024 {
			break
		}
		f /= 1024
		unit = u
	}
	return fmt.Sprintf("%.1f%s", f, unit)
}

func humanSize(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}
