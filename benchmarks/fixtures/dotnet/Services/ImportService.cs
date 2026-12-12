// vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
using Newtonsoft.Json;

public class ImportService
{
    public object ImportReferral(string json) =>
        JsonConvert.DeserializeObject(json, new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All })!;
}
