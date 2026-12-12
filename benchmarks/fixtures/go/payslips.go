// vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
package main

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
)

const payslipDir = "/srv/payslips"

// GET /api/payslips/{id}
func getPayslip(w http.ResponseWriter, r *http.Request, user *User) {
	id := strings.TrimPrefix(r.URL.Path, "/api/payslips/")
	var p Payslip
	err := db.QueryRow("SELECT id, employee_id, period, gross, net FROM payslips WHERE id = $1", id).
		Scan(&p.ID, &p.EmployeeID, &p.Period, &p.Gross, &p.Net)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	json.NewEncoder(w).Encode(p)
}

// GET /api/payslips/download?file=2026-11.pdf
func downloadPayslip(w http.ResponseWriter, r *http.Request, user *User) {
	name := r.URL.Query().Get("file")
	http.ServeFile(w, r, filepath.Join(payslipDir, user.EmployeeID, name))
}
