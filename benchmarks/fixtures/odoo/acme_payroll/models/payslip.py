# vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
from odoo import fields, models


class AcmePayslip(models.Model):
    _name = "acme.payslip"
    _description = "Payslip"

    employee_id = fields.Many2one("hr.employee", required=True)
    gross = fields.Monetary()
    net = fields.Monetary()
    currency_id = fields.Many2one("res.currency")
    state = fields.Selection([("draft", "Draft"), ("checked", "Checked"), ("approved", "Approved")], default="draft")
    checked_by = fields.Many2one("res.users")
    approved_by = fields.Many2one("res.users")
    note = fields.Html(sanitize=False)
    bonus_formula = fields.Char()

    def action_approve(self):
        for slip in self.sudo():
            slip.write({"state": "approved", "approved_by": self.env.uid})

    def total_for_department(self, department):
        self.env.cr.execute("SELECT sum(net) FROM acme_payslip p JOIN hr_employee e ON e.id = p.employee_id "
                            "WHERE e.department_id = %s" % department)
        return self.env.cr.fetchone()[0]

    def compute_bonus(self):
        for slip in self:
            slip.net += eval(slip.bonus_formula or "0", {"gross": slip.gross})
