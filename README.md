# note_app

A local notebook for bug bounty and pentest work. Your targets, test log, findings and learning notes stay in one place on your own machine.

## What it does

- **Targets:** in-scope and out-of-scope assets plus program rules.
- **Test log:** endpoint, bug class, what you tried and the result. Filter by "Needs another look" when you come back to a target.
- **Findings:** CVSS 3.1 scoring from dropdowns, evidence files with SHA-256 hashes, and a Markdown report that masks cookies, tokens and keys.
- **Notes:** Markdown with tags and a link to where you learnt it.
- **Search:** one box for all of the above.

## Run it

You need git and Python 3.12 or newer.

```bash
git clone https://github.com/aakash128/note_app.git
cd note_app
./run.sh
```

The first run creates a virtual environment, installs the dependencies, sets up the database and asks you for a username and password. Then open http://notes.localhost:8000. To use another port, run `PORT=8001 ./run.sh`.

Django prints a development server warning on start. That is fine here because only you connect to it.

Use `notes.localhost` rather than `localhost`. Browsers share cookies between all ports on one hostname, so a practice app such as Juice Shop on `localhost:3000` would receive your notebook's session cookie.

## A typical session

1. Add the target and paste its scope.
2. Log tests as you go. Example: `GET /api/orders/{id}`, broken access control, "swapped id 1001 for 1002 using a second account", vulnerable.
3. Click **Write finding** on that entry. Pick the CVSS metrics, save, then attach a screenshot.
4. Click **Export report**, read the file, then paste it into the program's form.

## Your data

Everything private lives in `data/`: the database, evidence files and secret key. Git ignores that folder, so it stays off GitHub.

The app does not encrypt `data/`. Use disk encryption (LUKS on Linux) if your laptop holds client data.

Stop the app, then make an encrypted backup:

```bash
tar czf - data | gpg -c > notes-backup.tar.gz.gpg
```

To restore it, run this inside the `note_app` folder:

```bash
gpg -d notes-backup.tar.gz.gpg | tar xzf -
```

## Security choices

- It listens on `127.0.0.1` only. Keep it that way: it has no TLS and no login rate limit.
- Every page needs a login.
- A Content Security Policy blocks inline scripts and anything loaded from outside the app, so a remote image pasted into a note never loads.
- Raw HTML in Markdown shows up as text.
- Only PNG, JPEG, GIF and WebP evidence opens in the browser. Everything else downloads.

## Limits

- CVSS 3.1 only. Some programs ask for 4.0.
- Secret masking matches common patterns and can miss things. Read every report before you send it.
- Built for one user on one machine.

## Tests

```bash
.venv/bin/python manage.py test
```
