// Package listing renders HTML directory indexes from embedded assets.
package listing

import (
	"bytes"
	"fmt"
	"html/template"
	"io/fs"
	"net/url"
	"path"
	"sort"
	"strings"

	"github.com/shawnstephens517/ctf_serve/web"
)

// IconBase is the URL prefix under which embedded icons are served.
const IconBase = "/.ctf_serve/icons/"

var tmpl = template.Must(template.ParseFS(web.FS, "index.html"))

const (
	iconDir     = "folder-open-regular.svg"
	iconDefault = "file_empty_icon.svg"
)

var byExt = map[string]string{
	".json": "json_icon.svg", ".txt": "file-lines-regular.svg", ".md": "file-lines-regular.svg",
	".go": "golang-brands-solid.svg", ".py": "python_icon.svg", ".rs": "rust-brands-solid.svg",
	".sh": "sh_icon.svg", ".jar": "java_icon.svg", ".java": "java_icon.svg",
	".yaml": "filetype_yml_icon.svg", ".yml": "filetype_yml_icon.svg",
	".js": "javascript_icon.svg", ".ts": "javascript_icon.svg",
	".cs": "c_sharp_icon.svg", ".c": "c_icon.svg", ".h": "c_icon.svg",
	".ppt": "office365_powerpoint_icon.svg", ".pptx": "office365_powerpoint_icon.svg",
	".doc": "office365_word_icon.svg", ".docx": "office365_word_icon.svg",
	".xls": "office365_excel_icon.svg", ".xlsx": "office365_excel_icon.svg", ".csv": "office365_excel_icon.svg",
	".pdf": "pdf_icon.svg", ".iso": "iso_icon.png", ".exe": "exe_icon.svg", ".dll": "exe_icon.svg", ".dmg": "dmg_icon.svg",
	".tar": "archive_icon.svg", ".tgz": "archive_icon.svg", ".gz": "archive_icon.svg", ".zip": "archive_icon.svg",
	".7z": "archive_icon.svg", ".rar": "archive_icon.svg",
	".vmdk": "vm_icon.svg", ".ova": "vm_icon.svg", ".ovf": "vm_icon.svg", ".qcow": "vm_icon.svg", ".qcow2": "vm_icon.svg",
	".jpg": "image_icon.svg", ".jpeg": "image_icon.svg", ".png": "image_icon.svg", ".gif": "image_icon.svg",
	".svg": "image_icon.svg", ".webp": "image_icon.svg", ".heic": "image_icon.svg",
}

// IconFor picks an icon file name for a directory entry.
func IconFor(name string, isDir bool) string {
	if isDir {
		return iconDir
	}
	if i, ok := byExt[strings.ToLower(path.Ext(name))]; ok {
		return i
	}
	if strings.Contains(strings.ToLower(name), "exploit") {
		return "exploit_icon.svg"
	}
	return iconDefault
}

// Entry is one row in a listing.
type Entry struct {
	Name  string
	IsDir bool
	Size  int64
}

type row struct {
	Name, Href, Icon, Size string
}

type page struct {
	Path     string
	Parent   bool
	IconBase string
	Entries  []row
}

// Render writes the index for urlPath (e.g. "/a/b/") to a byte slice.
// All names are HTML-escaped by html/template and links are percent-encoded.
func Render(urlPath string, entries []Entry) ([]byte, error) {
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].IsDir != entries[j].IsDir {
			return entries[i].IsDir
		}
		return strings.ToLower(entries[i].Name) < strings.ToLower(entries[j].Name)
	})
	p := page{Path: urlPath, Parent: urlPath != "/", IconBase: IconBase}
	for _, e := range entries {
		name := e.Name
		size := humanSize(e.Size)
		if e.IsDir {
			name += "/"
			size = ""
		}
		// A relative URL; url.URL.String adds "./" when the first segment has a colon.
		u := url.URL{Path: name}
		p.Entries = append(p.Entries, row{Name: name, Href: u.String(), Icon: IconFor(e.Name, e.IsDir), Size: size})
	}
	var b bytes.Buffer
	if err := tmpl.Execute(&b, p); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// Icons returns the embedded icons filesystem rooted at the icon directory.
func Icons() fs.FS {
	sub, err := fs.Sub(web.FS, "icons")
	if err != nil {
		panic(fmt.Sprintf("embedded icons missing: %v", err))
	}
	return sub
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
