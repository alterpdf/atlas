# ATLAS v2 — Private Intelligence Platform

This is the working starter app for **ATLAS v2**, built with Python (Flask) and a real database (PostgreSQL when hosted online, or a simple local file if you test on your own computer).

## What's Inside
- **Login & First-Time Setup** — Password login with encrypted passwords, light/dark login theme, and forced password change for new members.
- **Dashboard** — Live counts from the database, pending device requests, and recent activity.
- **Person Search & Profile** — Search people, create records, and link social media accounts using a **permanent external ID** (plus automatic username history if a handle changes).
- **Graph Explorer** — Interactive visual map of connections between accounts and people, stored in the database.
- **Admin Panel** — Super Admin only: create member accounts, turn permissions on/off, generate temporary password resets, approve/reject devices, and review the audit log.

## Safety First
- Never upload real `.env` files, passwords, or `.db` database files to GitHub. The `.gitignore` file helps block them automatically.
- Keep your GitHub repository **Private**.
- When hosted online, do **not** share the link outside your team.

## Easy Next Step: Putting It Live Online (Render)
1. Upload these files (unzipped) into your private `atlas-v2` GitHub repository.
2. Create an account at [render.com](https://render.com) and connect your GitHub account.
3. Click **New +** → **Blueprint** and pick your `atlas-v2` repository (it reads `render.yaml` automatically).
4. Once it finishes building, open the link Render gives you. The very first time you open it, you'll create your **Super Admin** account—after that, public signup is permanently locked.
