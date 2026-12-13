// vapt-squad lab smoke-test app (deliberate flaw: notes have no owner check). Never deploy.
package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
)

type note struct {
	ID      int    `json:"id"`
	OwnerID int    `json:"owner_id"`
	Title   string `json:"title"`
}

var (
	mu     sync.Mutex
	nextID = 0
	users  = map[string][2]string{} // username -> [id, password hash]
	tokens = map[string]int{}
	notes  = map[int]note{}
)

func hash(p string) string { s := sha256.Sum256([]byte(p)); return hex.EncodeToString(s[:]) }

func reply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func user(r *http.Request) (int, bool) {
	mu.Lock()
	defer mu.Unlock()
	id, ok := tokens[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
	return id, ok
}

func main() {
	http.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })
	http.HandleFunc("POST /api/register", func(w http.ResponseWriter, r *http.Request) {
		var c struct{ Username, Password string }
		_ = json.NewDecoder(r.Body).Decode(&c)
		mu.Lock()
		nextID++
		id := nextID
		users[c.Username] = [2]string{strconv.Itoa(id), hash(c.Password)}
		mu.Unlock()
		reply(w, 201, map[string]int{"id": id})
	})
	http.HandleFunc("POST /api/login", func(w http.ResponseWriter, r *http.Request) {
		var c struct{ Username, Password string }
		_ = json.NewDecoder(r.Body).Decode(&c)
		mu.Lock()
		defer mu.Unlock()
		u, ok := users[c.Username]
		if !ok || u[1] != hash(c.Password) {
			reply(w, 401, map[string]string{"error": "bad credentials"})
			return
		}
		b := make([]byte, 24)
		_, _ = rand.Read(b)
		t := hex.EncodeToString(b)
		id, _ := strconv.Atoi(u[0])
		tokens[t] = id
		reply(w, 200, map[string]string{"token": t})
	})
	http.HandleFunc("POST /api/notes", func(w http.ResponseWriter, r *http.Request) {
		uid, ok := user(r)
		if !ok {
			reply(w, 401, map[string]string{"error": "login required"})
			return
		}
		var n note
		_ = json.NewDecoder(r.Body).Decode(&n)
		mu.Lock()
		nextID++
		n.ID, n.OwnerID = nextID, uid
		notes[n.ID] = n
		mu.Unlock()
		reply(w, 201, map[string]int{"id": n.ID})
	})
	http.HandleFunc("GET /api/notes/{id}", func(w http.ResponseWriter, r *http.Request) { // flaw: no owner check
		if _, ok := user(r); !ok {
			reply(w, 401, map[string]string{"error": "login required"})
			return
		}
		id, _ := strconv.Atoi(r.PathValue("id"))
		mu.Lock()
		n, ok := notes[id]
		mu.Unlock()
		if !ok {
			reply(w, 404, map[string]string{"error": "not found"})
			return
		}
		reply(w, 200, n)
	})
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	_ = http.ListenAndServe(":"+port, nil)
}
