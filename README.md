# Enterprise Management System: Netlify edition

Your app (`public/index.html`) with cloud sync running on your own Netlify site.
No Supabase, no command line needed.

## Set up (about 10 minutes)

1. Create a new GitHub repository and upload everything in this folder
   ("Add file → Upload files"; keep the folder structure).
2. In Netlify: **Add new site → Import an existing project**, pick the repository, and deploy.
   (Drag-and-drop deploys don't support functions, so use GitHub.)
3. In Netlify: **Site configuration → Environment variables**, add `AUTH_SECRET` with any long
   random text (30+ characters). Then **Deploys → Trigger deploy** so it takes effect.
4. Open your `.netlify.app` address, tap **☁ Cloud sync → Create account**.

That's all. The **first** account is created freely; after that, sign-up closes by itself.
To let a second person register, add `ALLOW_SIGNUP` = `true` (and set it back to `false` or remove it afterwards).

## What's stored where

| What | Where |
|---|---|
| Accounts (password stored as a salted scrypt hash) | Netlify Blobs store `ems-users` |
| Your records (one JSON record per collection, per login) | `ems-data` |
| Invoice files (up to 5 MB each, private per login) | `ems-files` |

## Good to know

* Cloud sync works only from your Netlify address, not from the HTML file opened on your computer.
* Everything still works offline; changes sync when you're back online.
* Sign-in lasts 30 days. **Sign out** logs out this device only; **Sign out everywhere** and
  **Change password** log out all devices.
* 5 wrong passwords lock that email for 15 minutes.
* Moving from the Supabase version: in the old app use **Backup data**, then **Restore data** in the new one
  (Export/Import Excel also works). Sign in first so the restored data uploads.
* Forgot your password? There's no email reset. In Netlify open **Blobs → ems-users**, delete your user
  record (no redeploy needed), then create the account again and Restore from a backup.
  Back up regularly.

## Tests (optional, developers)

`npm install && npm test` runs the backend tests against an in-memory stand-in for Blobs.
