// Capacitor configuration for packaging TruthShield AI for
// Google Play Store (Android) and Apple App Store (iOS).
//
// Usage (after deploying the FastAPI backend over HTTPS):
//   1. npm.cmd install @capacitor/core @capacitor/cli @capacitor/android @capacitor/ios
//   2. Set NEXT_PUBLIC_API_URL=https://your-api-domain.com in frontend/.env.production
//   3. npm.cmd run build:mobile
//   4. npx.cmd cap add android   (and on macOS: npx cap add ios)
//   5. npx.cmd cap sync
//   6. npx.cmd cap open android  (or: npx cap open ios on macOS)

const config = {
  appId: "ai.truthshield.app",
  appName: "TruthShield AI",
  webDir: "out",
  server: {
    androidScheme: "https",
    iosScheme: "capacitor",
  },
  plugins: {
    SplashScreen: {
      launchAutoHide: true,
      backgroundColor: "#0B1120",
      showSpinner: false,
    },
    StatusBar: {
      style: "DARK",
      backgroundColor: "#0B1120",
    },
  },
};

export default config;
