/** @type {import('next').NextConfig} */
const isMobileExport = process.env.CAPACITOR_BUILD === "true";

const nextConfig = {
  reactStrictMode: true,
  images: {
    unoptimized: true,
  },
  ...(isMobileExport ? { output: "export", trailingSlash: true } : {}),
};

export default nextConfig;
