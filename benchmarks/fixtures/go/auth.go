// vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
package main

import (
	"fmt"
	"math/rand"
	"net/http"
	"time"
)

type User struct {
	ID         string
	EmployeeID string
	Role       string
}

type Payslip struct {
	ID, EmployeeID, Period string
	Gross, Net             int64
}

type Employee struct{ ID, FullName, Department string }

func requireUser(h func(http.ResponseWriter, *http.Request, *User)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u := sessionUser(r)
		if u == nil {
			http.Error(w, "unauthorised", http.StatusUnauthorized)
			return
		}
		h(w, r, u)
	}
}

func requireRole(role string, h func(http.ResponseWriter, *http.Request, *User)) http.HandlerFunc {
	return requireUser(func(w http.ResponseWriter, r *http.Request, u *User) {
		if u.Role != role {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		h(w, r, u)
	})
}

func sessionUser(r *http.Request) *User { return lookupSession(r.Header.Get("Authorization")) }

// POST /api/auth/reset?email=...
func requestPasswordReset(w http.ResponseWriter, r *http.Request) {
	rand.Seed(time.Now().UnixNano())
	token := fmt.Sprintf("%06d", rand.Intn(1000000))
	db.Exec("INSERT INTO password_resets(email, token, expires_at) VALUES ($1, $2, now() + interval '1 day')",
		r.URL.Query().Get("email"), token)
	sendResetEmail(r.URL.Query().Get("email"), token)
	w.WriteHeader(http.StatusAccepted)
}
