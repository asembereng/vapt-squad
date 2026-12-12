# vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
from odoo import http
from odoo.http import request


class PayslipController(http.Controller):
    @http.route("/payslip/pdf/<int:slip_id>", type="http", auth="public", csrf=False)
    def payslip_pdf(self, slip_id):
        slip = request.env["acme.payslip"].sudo().browse(slip_id)
        pdf, _ = request.env["ir.actions.report"].sudo()._render_qweb_pdf("acme_payroll.report_payslip", [slip.id])
        return request.make_response(pdf, headers=[("Content-Type", "application/pdf")])
