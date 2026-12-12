// vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
package main

import (
	"encoding/json"
	"fmt"
	"net/http"
)

// GET /api/employees/search?name=...
func searchEmployees(w http.ResponseWriter, r *http.Request, user *User) {
	name := r.URL.Query().Get("name")
	q := fmt.Sprintf("SELECT id, full_name, department FROM employees WHERE full_name ILIKE '%%%s%%'", name)
	rows, err := db.Query(q)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer rows.Close()
	var out []Employee
	for rows.Next() {
		var e Employee
		rows.Scan(&e.ID, &e.FullName, &e.Department)
		out = append(out, e)
	}
	json.NewEncoder(w).Encode(out)
}
