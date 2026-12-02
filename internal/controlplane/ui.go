package controlplane

import (
	"embed"
	"net/http"
)

//go:embed ui/index.html ui/style.css ui/app.js
var uiFiles embed.FS

func serveUI(w http.ResponseWriter, r *http.Request) {
	var name, contentType string
	switch r.URL.EscapedPath() {
	case "/":
		name, contentType = "index.html", "text/html; charset=utf-8"
	case "/assets/style.css":
		name, contentType = "style.css", "text/css; charset=utf-8"
	case "/assets/app.js":
		name, contentType = "app.js", "text/javascript; charset=utf-8"
	default:
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body, err := uiFiles.ReadFile("ui/" + name)
	if err != nil {
		http.Error(w, "asset unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(body)
	}
}
