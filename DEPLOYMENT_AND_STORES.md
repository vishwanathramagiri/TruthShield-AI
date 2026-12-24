# Deploying TruthShield AI — Website, Google Chrome, Play Store & App Store

This guide walks through taking **TruthShield AI** from your local machine to:
1. A responsive **Website / PWA** (works on mobile, tablet, desktop & Google Chrome)
2. The **Google Chrome Web Store** (Manifest V3 extension inside Chrome)
3. The **Google Play Store** (Android native wrapper via Capacitor)
4. The **Apple App Store** (iOS native wrapper via Capacitor)

---

## Step 1: Deploy the Backend API & Database (Required First)

Mobile apps, Chrome extensions, and public websites all need a publicly reachable **HTTPS** API endpoint (not `http://127.0.0.1:8000`).

1. Provision a **PostgreSQL** database (e.g., Supabase, Neon, Railway, Render, or RDS).
2. Deploy `backend/` + `ml/artifacts/` to a Python host (Render, Railway, Fly.io, Google Cloud Run, or AWS):
   - Start command:
     ```bash
     uvicorn app.main:app --app-dir backend --host 0.0.0.0 --port $PORT
     ```
   - Environment variables:
     - `DATABASE_URL=postgresql://...`
     - `CORS_ORIGINS=https://your-web-domain.com,https://localhost,capacitor://localhost`
3. Verify `https://your-api-domain.com/api/health` returns `"status": "ok"` and `"model_loaded": true`.

> Remember to add `psycopg2-binary` in `backend/requirements.txt` when deploying against PostgreSQL.

---

## Step 2: Deploy the Website & Installable PWA (All Devices + Chrome)

The `frontend/` app includes:
- [manifest.webmanifest](frontend/public/manifest.webmanifest) (app name, icons, standalone mode, Android Chrome `share_target`)
- [sw.js](frontend/public/sw.js) (service worker for offline app shell & Chrome installability)
- Responsive layout across phones, tablets, and desktops with safe-area notch support (`viewport-fit=cover`)
- An **Install App** button in the top bar whenever Chrome detects the PWA is installable

Deploy `frontend/` to **Vercel**, **Cloudflare Pages**, or **Netlify** with:
- Environment variable: `NEXT_PUBLIC_API_URL=https://your-api-domain.com`
- Build command: `npm run build`

Once live over HTTPS:
- **Desktop Google Chrome:** Click **Install App** in the header (or the install icon in the Chrome address bar).
- **Android Google Chrome:** Tap **⋮ → Add to Home screen / Install app**.
- **iPhone/iPad Safari:** Tap **Share → Add to Home Screen**.

---

## Step 3: Load & Publish in Google Chrome (`chrome-extension/`)

### Test locally in Chrome right now
1. Open `chrome://extensions` in Google Chrome.
2. Enable **Developer mode** (top-right toggle).
3. Click **Load unpacked** and select the `chrome-extension/` folder.
4. Click the TruthShield AI shield icon in the Chrome toolbar to scan the current tab, or right-click any link / selected text → **TruthShield AI**.

### Publish to the Chrome Web Store
1. In `chrome-extension/background.js` and `chrome-extension/popup.js`, replace `DEFAULT_API_BASE` and `DEFAULT_WEB_BASE` with your deployed HTTPS URLs (and add your API domain to `host_permissions` in `manifest.json`).
2. Zip the contents of `chrome-extension/` (so `manifest.json` is at the zip root).
3. Register a **Chrome Web Store Developer** account (one-time \$5 fee), upload the zip, add screenshots and a privacy policy URL, and submit for review.

---

## Step 4: Publish to Google Play Store (Android)

TruthShield AI includes [capacitor.config.ts](frontend/capacitor.config.ts) (`appId: "ai.truthshield.app"`) and a `build:mobile` static export script.

1. Set your production API URL in `frontend/.env.production`:
   ```env
   NEXT_PUBLIC_API_URL=https://your-api-domain.com
   ```
2. Install Capacitor and build the static bundle:
   ```powershell
   cd frontend
   npm.cmd install @capacitor/core @capacitor/cli @capacitor/android
   npm.cmd run build:mobile
   npx.cmd cap add android
   npx.cmd cap sync android
   npx.cmd cap open android
   ```
3. In **Android Studio**:
   - Confirm icons/splash screen and internet/photo permissions.
   - Use **Build → Generate Signed Bundle / APK → Android App Bundle (`.aab`)**.
4. In **Google Play Console** (one-time \$25 developer registration):
   - Create the app, complete the Data Safety form & privacy policy URL, upload screenshots + `.aab`, run internal testing, and submit to Production.

---

## Step 5: Publish to Apple App Store (iOS)

> **Requirement:** Apple requires building and uploading iOS apps using **Xcode on a Mac** plus an **Apple Developer Program** membership (\$99/year).

1. On a Mac with Xcode installed:
   ```bash
   cd frontend
   npm install @capacitor/core @capacitor/cli @capacitor/ios
   npm run build:mobile
   npx cap add ios
   npx cap sync ios
   npx cap open ios
   ```
2. In **Xcode**:
   - Select your Apple Developer signing team for `ai.truthshield.app`.
   - Ensure `Info.plist` includes photo library usage description (`NSPhotoLibraryUsageDescription`) so users can pick screenshots to scan.
   - Archive the build (**Product → Archive**) and upload to **App Store Connect / TestFlight**.
3. Complete App Privacy labels, screenshots (iPhone & iPad), and submit for App Review.

*(Important for App Store Review: make sure your app includes clear disclaimers that ML verdicts are advisory, does not break Apple's privacy/security rules, and connects to a live HTTPS backend rather than `localhost`.)*

---

## Pre-Launch Checklist
- [ ] Replace the starter demonstration dataset with real labeled datasets (e.g., ISOT/WELFake/LIAR, SpamAssassin/Enron, PhishTank/URLhaus) and retrain with `ml/run_pipeline.py --input-csv ...`
- [ ] Deploy FastAPI + PostgreSQL over HTTPS and verify `/api/health`
- [ ] Add rate limiting & API authentication / abuse protection on public endpoints
- [ ] Publish a clear Privacy Policy URL (required by Play Store, App Store, and Chrome Web Store)
- [ ] Test screenshot upload, URL checking, and mobile layout on both Android and iOS devices
