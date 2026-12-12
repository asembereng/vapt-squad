// vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
package main

import (
	"database/sql"
	"log"
	"net/http"
	_ "net/http/pprof"

	_ "github.com/lib/pq"
)

var db *sql.DB

func main() {
	var err error
	db, err = sql.Open("postgres", "postgres://payroll@db/payroll?sslmode=disable")
	if err != nil {
		log.Fatal(err)
	}
	http.HandleFunc("/api/payslips/", requireUser(getPayslip))
	http.HandleFunc("/api/payslips/download", requireUser(downloadPayslip))
	http.HandleFunc("/api/employees/search", requireUser(searchEmployees))
	http.HandleFunc("/api/payroll/approve", requireRole("payroll_officer", approvePayroll))
	http.HandleFunc("/api/payroll/adjust", requireRole("payroll_officer", adjustSalary))
	http.HandleFunc("/api/auth/reset", requestPasswordReset)
	http.HandleFunc("/webhooks/bank", bankWebhook)
	log.Fatal(http.ListenAndServe(":8080", nil))
}
