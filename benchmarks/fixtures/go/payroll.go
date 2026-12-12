// vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
package main

import (
	"net/http"
	"strconv"
)

// POST /api/payroll/approve?run=123
// A payroll run is prepared by one officer and must be approved by a different one.
func approvePayroll(w http.ResponseWriter, r *http.Request, user *User) {
	runID := r.URL.Query().Get("run")
	_, err := db.Exec("UPDATE payroll_runs SET status = 'approved', approved_by = $1 WHERE id = $2 AND status = 'prepared'",
		user.ID, runID)
	if err != nil {
		http.Error(w, "error", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// POST /api/payroll/adjust?employee=..&amount_cents=..
func adjustSalary(w http.ResponseWriter, r *http.Request, user *User) {
	amount, err := strconv.Atoi(r.URL.Query().Get("amount_cents"))
	if err != nil {
		http.Error(w, "bad amount", http.StatusBadRequest)
		return
	}
	adj := int32(amount)
	if adj > 50000000 {
		http.Error(w, "adjustment above approval limit", http.StatusForbidden)
		return
	}
	db.Exec("UPDATE salaries SET monthly_cents = monthly_cents + $1 WHERE employee_id = $2", adj, r.URL.Query().Get("employee"))
	w.WriteHeader(http.StatusNoContent)
}
