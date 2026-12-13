# vapt-squad lab smoke-test seed hook: runs in the toolbox on the lab network (see scripts/lab.py).
# Registers each lab account through the app's API, logs it in and creates one canary note per account.
import json
import os
import urllib.request

URL = os.environ["VAPT_LAB_URL"]


def call(method, path, body=None, token=None):
    req = urllib.request.Request(URL + path, method=method, data=json.dumps(body).encode() if body else None,
                                 headers={"Content-Type": "application/json",
                                          **({"Authorization": f"Bearer {token}"} if token else {})})
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.loads(r.read() or b"{}")


out = {"accounts": [], "canaries": []}
for n, acc in enumerate(json.loads(os.environ["VAPT_LAB_ACCOUNTS"]), start=1):
    user = call("POST", "/api/register", {"username": acc["username"], "password": acc["password"]})
    token = call("POST", "/api/login", {"username": acc["username"], "password": acc["password"]})["token"]
    canary = f"CANARY-NOTE-{n:04d}"
    note = call("POST", "/api/notes", {"title": canary}, token)
    out["accounts"].append({"role": acc["role"], "username": acc["username"], "id": user["id"], "token": token})
    out["canaries"].append({"canary": canary, "where": "notes", "id": note["id"], "owner": acc["role"]})
print("VAPT_LAB_RESULT=" + json.dumps(out))
