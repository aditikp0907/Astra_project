# Putting ASTRA Online (Free)

This guide puts ASTRA on the internet so anyone you add can use it from a browser, with nothing to install. It uses three free services:

| Service | What it does for ASTRA | Cost |
|---|---|---|
| **Neon** (neon.tech) | Stores the data: findings, uploads, decisions, users | Free (0.5 GB) |
| **Render** (render.com) | Runs ASTRA's engine (the backend) | Free |
| **Vercel** (vercel.com) | Serves the website people open | Free |

It takes about 30 minutes the first time. You never need to touch code.

> **Before you start:** the deployment files live on the `main` branch. If pull request #1 is still open on GitHub, open it and click **Merge pull request** first.

---

## What you get, and the limits of free

- A link like `https://astra-yourname.vercel.app` that works on any computer or phone.
- **Sign-in is required.** Only people you add can see anything.
- **The engine sleeps** after 15 minutes without visitors. The next visit takes about a minute to wake it ("Connecting to ASTRA…"). After that it is fast.
- **Typed PDFs only.** Reading scanned PDFs (OCR) needs more memory than the free plan has, so it is switched off online. It still works when you run ASTRA on your own computer.
- **Daily threat-data refresh** runs only while the engine is awake. Use **Threat Intelligence → Refresh now** when you start a session.
- **Claude is not used.** ASTRA's built-in report reader is used, and report text never leaves your server.

---

## Step 1 — Create the database (Neon)

1. Go to **neon.tech** and click **Sign up**. Choose **Continue with GitHub**.
2. Create a project:
   - **Project name:** `astra`
   - **Postgres version:** the default
   - **Region:** the one closest to you (for India: **Asia Pacific (Singapore)**)
3. Click **Create project**.
4. On the project dashboard, click **Connect**.
5. Copy the **connection string**. It looks like:
   `postgresql://astra_owner:AbC123...@ep-cool-name-123456.ap-southeast-1.aws.neon.tech/astra?sslmode=require`
6. Keep it somewhere safe for Step 2. **Treat it like a password**: anyone with it can read the data.

---

## Step 2 — Start the engine (Render)

1. Go to **render.com** and click **Get Started**. Choose **GitHub** and allow Render to see the `Astra_project` repository.
2. In the Render dashboard click **New +** → **Blueprint**.
3. Pick the **Astra_project** repository and click **Connect**. Render reads the `render.yaml` file and shows one service, **astra-api**.
4. Render asks for the settings marked as secret. Fill them in:

   | Setting | What to enter |
   |---|---|
   | `DATABASE_URL` | The Neon connection string from Step 1 |
   | `ASTRA_ADMIN_USERNAME` | Your sign-in name, e.g. `aditi` (lowercase, no spaces) |
   | `ASTRA_ADMIN_PASSWORD` | A strong password, at least 10 characters. **Write it down.** |
   | `ASTRA_ADMIN_NAME` | Your full name, e.g. `Aditi Patil`. It appears on uploads and reports. |
   | `ASTRA_ALLOWED_ORIGINS` | For now type `https://example.com`. You will change it in Step 4. |

5. Click **Apply**. Render builds ASTRA. The first build takes 5–10 minutes; watch the log until it says **Live**.
6. Copy the service address shown at the top, e.g. `https://astra-api-x1y2.onrender.com`.
7. Check it: open that address with `/api/health` on the end, e.g. `https://astra-api-x1y2.onrender.com/api/health`. You should see text starting with `{"status":"healthy"`.

---

## Step 3 — Publish the website (Vercel)

1. Go to **vercel.com** and click **Sign Up**. Choose **Continue with GitHub**.
2. Click **Add New…** → **Project**, find **Astra_project** and click **Import**.
3. Before deploying, change two things:
   - **Root Directory:** click **Edit**, choose **`frontend`**, and confirm. Vercel then detects **Vite** by itself.
   - **Environment Variables:** add one:
     - Name: `VITE_API_URL`
     - Value: your Render address from Step 2, e.g. `https://astra-api-x1y2.onrender.com` (no `/` at the end)
4. Click **Deploy**. It takes about a minute.
5. Copy your website address, e.g. `https://astra-project-aditi.vercel.app`.

---

## Step 4 — Connect the two

The engine only accepts requests from your own website, so tell it the website's address.

1. In **Render**, open **astra-api** → **Environment**.
2. Change `ASTRA_ALLOWED_ORIGINS` from `https://example.com` to your Vercel address, e.g. `https://astra-project-aditi.vercel.app`. Use exactly `https://` plus the address, with no `/` at the end.
3. Click **Save Changes**. Render restarts the engine (about 2 minutes).

---

## Step 5 — Sign in and add people

1. Open your Vercel address. Wait while it says **Connecting to ASTRA…**; the first visit wakes the engine.
2. Sign in with the `ASTRA_ADMIN_USERNAME` and `ASTRA_ADMIN_PASSWORD` from Step 2.
3. To add people, click your name (top right) → **Manage users**:
   - Fill in **Full name**, **Username** and a **Temporary password**.
   - Choose a role:
     - **Analyst:** uploads reports, reviews findings, records decisions.
     - **Viewer:** sees everything, changes nothing. Good for examiners or managers.
     - **Admin:** everything, plus managing users.
   - Under **Workspaces**, tick the organisations this person works on. They will see only those organisations' reports, findings and plans, and can upload only for them. Leave everything unticked to let them see every organisation. To change it later, click **Workspaces** next to their name.
   - Click **Add user**, then send them the website address, their username and the password privately.
4. Each person can change their password from their name (top right) → **Change password**.

Everything they upload or enter is recorded under their own name automatically.

---

## Everyday care

| Task | How |
|---|---|
| **Update ASTRA** | Merge changes into `main` on GitHub. Render and Vercel rebuild by themselves. |
| **Someone forgot their password** | Admin → **Manage users** → **Reset password**. |
| **Someone leaves** | Admin → **Manage users** → **Disable**. They are signed out at once. |
| **See problems** | Render → **astra-api** → **Logs**. |
| **Data usage** | Neon dashboard → **Usage**. The free 0.5 GB is roughly tens of thousands of findings. |

---

## Troubleshooting

| What you see | What to do |
|---|---|
| "Connecting to ASTRA…" for a long time | The engine is waking up; give it up to a minute. If it never connects, open the `/api/health` address from Step 2 to check Render is **Live**. |
| "ASTRA's server could not be reached" | Check `VITE_API_URL` in Vercel matches your Render address exactly, then redeploy in Vercel (**Deployments** → **⋯** → **Redeploy**). |
| Sign-in works but nothing loads, or "origin not allowed" | `ASTRA_ALLOWED_ORIGINS` in Render must be exactly your Vercel address (Step 4). |
| "Wrong username or password" for the admin | The admin is created only once, when the engine first starts with an empty database. Use the values you set then; changing them later in Render does not change the existing account. |
| A scanned PDF is refused | Expected on the free plan (OCR is off). Upload a PDF with selectable text, or use ASTRA on your own computer. |
| Render shows **Failed** | Open **Logs**. A wrong `DATABASE_URL` is the most common cause. Copy it again from Neon. |

---

## Your own computer still works the same

None of this changes running ASTRA locally with `.\astra.ps1 start`. Without these settings, ASTRA uses its local database file and needs no sign-in, because only your computer can reach it.

## Settings reference

| Setting | Where | Meaning |
|---|---|---|
| `DATABASE_URL` | Render | PostgreSQL connection string. Without it, a local SQLite file is used. |
| `ASTRA_AUTH` | Render (`on`) | Require sign-in. Always `on` when ASTRA is reachable from a network. |
| `ASTRA_ADMIN_USERNAME`, `ASTRA_ADMIN_PASSWORD`, `ASTRA_ADMIN_NAME` | Render | The first admin, created once when no admin exists. |
| `ASTRA_ALLOWED_ORIGINS` | Render | Website addresses allowed to use the engine, comma-separated. |
| `ASTRA_SESSION_HOURS` | Render (optional) | How long a sign-in lasts. The default is 12. |
| `ASTRA_OCR` | Render (`off`) | Scanned-PDF reading. Turn `on` only with 1 GB+ of memory. |
| `ASTRA_AI_EXTRACTION` | Render (`off`) | Claude-assisted reading. It needs an `ANTHROPIC_API_KEY` and sends report text to Anthropic. |
| `ASTRA_REFRESH_HOURS` | Render (`24`) | How often threat data is re-checked while awake. |
| `VITE_API_URL` | Vercel | The Render address of the engine. |
