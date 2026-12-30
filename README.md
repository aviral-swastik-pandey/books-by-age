# Books by age

A 3D library of about 34,000 books that helps you choose what to read next, by age, genre and author.

**[Open the live site](https://aviral-books.fly.dev)**

- Reorders every list around five books you love
- Ranks authors and gives a short note on what a book is about
- Lets you set a 2027 reading goal and mark books as read
- Optional Google sign-up, and YouTube interests for better picks

## What's in this repository

This is the server behind the site.

| File | What it does |
|:--|:--|
| `app/main.py` | Google sign-in, sessions, saved profiles and YouTube interests |
| `Dockerfile` | Packages the site and runs it as a non-root user |
| `fly.toml` | Hosting settings for Fly.io |
| `requirements.txt` | Python packages |

The library page itself, with its 3D world and book data, is about 4 MB and isn't here yet. The server needs it in a `web` folder, so this code won't start on its own.

## How it treats data

- Google's tokens are used once in memory and never stored. Session keys are stored only as hashes.
- YouTube channel names and topics are deleted after 30 days, or when you press "Disconnect YouTube".
- "Delete my account" removes the account, sessions and YouTube data.
- Sign-in uses state, nonce and PKCE checks, and each attempt works only once.
- Pages are served with a strict content security policy.

## Settings

The server reads these from environment variables: `BASE_URL`, `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `SITE_NAME`, `CONTACT_EMAIL` and `DB_PATH`. Keep the secret out of the repository.

## Credits

Most of the site's book list comes from the public Best Books Ever and goodbooks-10k datasets, which keep their own licences.

**Built with** FastAPI, SQLite, Docker, Fly.io, Three.js and AI coding tools.
