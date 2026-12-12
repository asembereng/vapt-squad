#!/usr/bin/env python
# vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
import os
import sys

if __name__ == "__main__":
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "scholarships.settings")
    from django.core.management import execute_from_command_line
    execute_from_command_line(sys.argv)
