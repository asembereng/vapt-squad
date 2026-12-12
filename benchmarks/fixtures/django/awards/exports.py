# vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
import subprocess


def export_district(district, fmt):
    out = f"/tmp/awards-{district}.{fmt}"
    subprocess.run(f"python manage.py dumpawards --district {district} --format {fmt} > {out}", shell=True, check=True)
    return out
