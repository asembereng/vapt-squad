// vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

[ApiController, Route("api/search"), Authorize]
public class SearchController : ControllerBase
{
    private readonly ClinicDb _db;
    public SearchController(ClinicDb db) => _db = db;

    [HttpGet]
    public IActionResult Patients(string q) =>
        Ok(_db.Patients.FromSqlRaw($"SELECT * FROM Patients WHERE LastName LIKE '%{q}%'").ToList());
}
