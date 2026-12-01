# Deployment: GitHub + Vercel

The website in `website/` is a static site (plain HTML + JS, no build step).
Everything runs in the visitor's browser; captures are never uploaded.

## 1. Push to GitHub

1. Create an empty repository on GitHub (no README, no .gitignore, no license).
2. From the repository root (this folder):

```bash
git init
git add .
git commit -m "Initial commit: DPI engine v1.1.0"
git branch -M main
git remote add origin https://github.com/<your-username>/dpi-engine.git
git push -u origin main
```

GitHub Actions (`.github/workflows/ci.yml`) will run the Python, C++ and JS
test suites on the first push. Check the **Actions** tab; this workflow has not
been run on GitHub's infrastructure yet, so treat the first run as verification.

## 2. Deploy the website on Vercel

1. Go to https://vercel.com/new and import the GitHub repository.
2. Under **Root Directory**, click *Edit* and choose `website`.
3. **Framework Preset:** Other. Leave Build Command, Install Command and
   Output Directory empty.
4. Click **Deploy**.

Every later `git push` to `main` redeploys automatically.

If you skip step 2 and deploy the repo root, the root `vercel.json` serves the
`website/` folder instead, but setting Root Directory is the more reliable
option.

## 3. Verify

Open the deployed URL, click **Generate a synthetic capture**, then
**Run inspection**. The stat cards and application breakdown should appear.

## What does not run on Vercel

The Python and C++ engines are command-line tools, not web services. They live
in the repository (and CI tests them) but are not deployed. Only the static
`website/` is hosted.
