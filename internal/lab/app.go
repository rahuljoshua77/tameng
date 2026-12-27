// Package lab is a small synthetic online shop plus a replay harness. It
// exists to try and to measure the gateway without touching a real system. The
// site contains only invented data and has two deliberate holes, a
// missing ownership check and an injectable sort order, so that attacks which
// work can be observed too.
package lab

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
)

// App returns the demo upstream. It tells the gateway whose session it served.
func App() http.Handler {
	site := silentApp()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("session"); err == nil {
			w.Header().Set("X-Tameng-Account", c.Value) // one line in a real application
		}
		site.ServeHTTP(w, r)
	})
}

// silentApp is the same site without that integration.
func silentApp() http.Handler {
	mux := http.NewServeMux()
	html := func(title string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprintf(w, "<!doctype html><title>%s</title><h1>%s</h1><p>A sample site for trying Tameng.</p>", title, title)
		}
	}
	js := func(w http.ResponseWriter, code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	user := func(r *http.Request) string {
		c, err := r.Cookie("session")
		if err != nil {
			return ""
		}
		return c.Value
	}
	mux.HandleFunc("GET /{$}", html("Example Shop"))
	mux.HandleFunc("GET /products", html("All products"))
	mux.HandleFunc("GET /products/{slug}", html("Product"))
	mux.HandleFunc("GET /search", html("Search results"))
	mux.HandleFunc("GET /assets/{file}", func(w http.ResponseWriter, r *http.Request) {
		if f := r.PathValue("file"); f != "app.js" && f != "app.css" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/javascript")
		_, _ = io.WriteString(w, "console.log('example')\n")
	})
	mux.HandleFunc("GET /favicon.ico", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("GET /api/v1/products", func(w http.ResponseWriter, _ *http.Request) {
		js(w, 200, map[string]any{"data": []any{map[string]any{"id": 1, "title": "Reading lamp", "price": 250000}}})
	})
	mux.HandleFunc("GET /api/v1/products/{id}", func(w http.ResponseWriter, r *http.Request) {
		n, err := strconv.Atoi(r.PathValue("id"))
		if err != nil || n < 1 || n > 500 {
			js(w, 404, map[string]string{"error": "not found"})
			return
		}
		js(w, 200, map[string]any{"id": n, "title": fmt.Sprintf("Example product %d", n)})
	})
	// The second deliberate hole: the sort order goes straight into the query.
	mux.HandleFunc("GET /api/v1/report", func(w http.ResponseWriter, r *http.Request) {
		if s := r.URL.Query().Get("sort"); s != "" && s != "date" && s != "amount" {
			js(w, 500, map[string]string{"error": "You have an error in your SQL syntax near '" + s + "'"})
			return
		}
		js(w, 200, map[string]any{"rows": []int{3, 5, 8}})
	})
	ok := func(code int) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			js(w, code, map[string]string{"status": "ok"})
		}
	}
	mux.HandleFunc("POST /api/v1/products/{id}/comments", ok(201))
	mux.HandleFunc("POST /api/v1/orders", ok(201))
	mux.HandleFunc("POST /api/v1/upload", ok(201))
	mux.HandleFunc("POST /api/v1/webhooks", ok(201))
	private := func(w http.ResponseWriter, r *http.Request) {
		n, err := strconv.Atoi(r.PathValue("id"))
		switch {
		case user(r) == "":
			js(w, 401, map[string]string{"error": "not signed in"})
		case err != nil || n < 1 || n > 100000:
			js(w, 404, map[string]string{"error": "not found"})
		default: // the missing check: any session may read any record
			js(w, 200, map[string]any{"id": n, "note": "example data"})
		}
	}
	mux.HandleFunc("GET /api/v1/orders/{id}", private)
	mux.HandleFunc("GET /api/v1/users/{id}", private)
	mux.HandleFunc("PATCH /api/v1/users/me", ok(200))
	mux.HandleFunc("POST /api/v1/login", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Password string }
		_ = json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&in)
		if in.Password != "correct-horse" {
			js(w, 401, map[string]string{"error": "wrong email or password"})
			return
		}
		js(w, 200, map[string]string{"status": "ok"})
	})
	admin := func(w http.ResponseWriter, r *http.Request) {
		if user(r) != "admin" {
			js(w, 403, map[string]string{"error": "not allowed"})
			return
		}
		js(w, 200, map[string]int{"total": 42})
	}
	mux.HandleFunc("GET /api/v1/admin/stats", admin)
	mux.HandleFunc("GET /api/v1/admin/users", admin)
	mux.HandleFunc("POST /graphql", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		js(w, 200, map[string]any{"data": map[string]any{}})
	})
	mux.HandleFunc("GET /redirect", func(w http.ResponseWriter, r *http.Request) {
		next := r.URL.Query().Get("next")
		if !strings.HasPrefix(next, "/") {
			next = "/"
		}
		w.Header().Set("Location", next)
		w.WriteHeader(http.StatusFound)
	})
	return mux
}
