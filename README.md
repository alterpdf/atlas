# ATLAS v2 — Private Intelligence Platform (Free & Secure Setup)

This starter app runs on **Render** (free website hosting) connected to **Neon** (free PostgreSQL database that doesn't expire after 30 days).

## Safety Rules
- Never upload `.env` files, passwords, database links, or `.db` files to GitHub.
- Keep your GitHub repository **Private**.
- Only share your live link with your 2 teammates.

## Step-by-Step Setup (Free)
1. **Create a free Neon database:** Go to [neon.com](https://neon.com), sign up (you can use GitHub), create a new project (e.g., `atlas-v2`), and copy the **Connection String** (it starts with `postgresql://`). Keep that link private.
2. **Upload these files to GitHub:** Unzip this package and upload all files (plus the `templates` folder) to your private `atlas-v2` GitHub repo.
3. **Connect Render:** Go to [render.com](https://render.com), sign in with GitHub, click **New +** → **Blueprint**, and choose your `atlas-v2` repository.
4. **Paste your Neon link privately:** When Render asks for `DATABASE_URL`, paste the Neon connection string you copied in Step 1, then click **Apply**.
5. **Open your live link:** Wait 2–3 minutes for the build to finish, then click the `https://...onrender.com` link at the top of the Render page. You'll see the one-time **Super Admin** setup screen—once you create your account, public signup locks automatically.
