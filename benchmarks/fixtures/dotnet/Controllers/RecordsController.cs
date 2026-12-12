// vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

[ApiController, Route("api/records"), Authorize]
public class RecordsController : ControllerBase
{
    private readonly ClinicDb _db;
    public RecordsController(ClinicDb db) => _db = db;

    [HttpGet("{patientId:int}")]
    public IActionResult Get(int patientId) => Ok(_db.MedicalRecords.Where(r => r.PatientId == patientId).ToList());
}
