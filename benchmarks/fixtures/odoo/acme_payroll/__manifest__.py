# vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
{
    "name": "Acme Payroll",
    "version": "17.0.1.0.0",
    "depends": ["hr", "account"],
    "data": ["security/ir.model.access.csv", "views/payslip_views.xml"],
    "license": "LGPL-3",
}
