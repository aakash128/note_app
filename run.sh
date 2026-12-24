#!/usr/bin/env bash
# Sets everything up on the first run, then starts note_app on this machine only.
set -euo pipefail
cd "$(dirname "$0")"

port="${PORT:-8000}"

[ -d .venv ] || python3 -m venv .venv
.venv/bin/pip install --quiet --disable-pip-version-check -r requirements.txt
.venv/bin/python manage.py migrate --verbosity 0

if ! .venv/bin/python manage.py shell --verbosity 0 -c \
    "from django.contrib.auth.models import User; raise SystemExit(not User.objects.exists())"; then
  echo "Create your login. You can leave the email blank."
  .venv/bin/python manage.py createsuperuser
fi

echo "Open http://notes.localhost:${port}"
exec .venv/bin/python manage.py runserver "127.0.0.1:${port}"
