// vapt-squad lab smoke-test app (deliberate flaw: notes have no owner check). Never deploy.
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;

var app = WebApplication.CreateBuilder(args).Build();
var users = new ConcurrentDictionary<string, (int Id, string Hash)>();
var tokens = new ConcurrentDictionary<string, int>();
var notes = new ConcurrentDictionary<int, Note>();
var next = 0;
string H(string p) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(p)));
int? Who(HttpRequest r) =>
    tokens.TryGetValue(r.Headers.Authorization.ToString().Replace("Bearer ", ""), out var id) ? id : null;

app.MapGet("/", () => "ok");
app.MapPost("/api/register", (Creds c) =>
{
    var id = Interlocked.Increment(ref next);
    users[c.Username] = (id, H(c.Password));
    return Results.Json(new { id }, statusCode: 201);
});
app.MapPost("/api/login", (Creds c) =>
{
    if (!users.TryGetValue(c.Username, out var u) || u.Hash != H(c.Password))
        return Results.Json(new { error = "bad credentials" }, statusCode: 401);
    var t = Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
    tokens[t] = u.Id;
    return Results.Json(new { token = t });
});
app.MapPost("/api/notes", (HttpRequest r, NoteIn n) =>
{
    if (Who(r) is not int uid) return Results.Json(new { error = "login required" }, statusCode: 401);
    var id = Interlocked.Increment(ref next);
    notes[id] = new Note(id, uid, n.Title);
    return Results.Json(new { id }, statusCode: 201);
});
app.MapGet("/api/notes/{id:int}", (HttpRequest r, int id) =>  // flaw: no owner check
{
    if (Who(r) is null) return Results.Json(new { error = "login required" }, statusCode: 401);
    return notes.TryGetValue(id, out var n) ? Results.Json(n) : Results.Json(new { error = "not found" }, statusCode: 404);
});
app.Run();

record Creds(string Username, string Password);
record NoteIn(string Title);
record Note(int Id, int Owner_Id, string Title);
