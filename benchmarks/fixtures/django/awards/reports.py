# vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
from django.db import connection


def awards_by_district(district):
    with connection.cursor() as cur:
        cur.execute(f"SELECT name, amount FROM awards_application WHERE district = '{district}' AND status = 'awarded'")
        return cur.fetchall()
