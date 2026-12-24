import type { Config } from "tailwindcss";

const config: Config = {
  darkMode: "class",
  content: [
    "./src/pages/**/*.{js,ts,jsx,tsx,mdx}",
    "./src/components/**/*.{js,ts,jsx,tsx,mdx}",
    "./src/app/**/*.{js,ts,jsx,tsx,mdx}",
  ],
  theme: {
    extend: {
      colors: {
        saffron: {
          50: "#FFF8EE",
          100: "#FFEDD5",
          200: "#FED7AA",
          300: "#FDBA74",
          400: "#FF9933",
          500: "#F97316",
          600: "#EA580C",
          700: "#C2410C",
          800: "#9A3412",
        },
        skybrand: {
          50: "#F2F9FF",
          100: "#E0F2FE",
          200: "#BAE6FD",
          300: "#7DD3FC",
          400: "#38BDF8",
          500: "#0EA5E9",
          600: "#0284C7",
        },
      },
      boxShadow: {
        gemini: "0 8px 32px -6px rgba(14, 165, 233, 0.14), 0 4px 16px -4px rgba(255, 153, 51, 0.10)",
        "gemini-focus": "0 12px 40px -8px rgba(14, 165, 233, 0.24), 0 6px 20px -6px rgba(255, 153, 51, 0.18)",
      },
    },
  },
  plugins: [],
};

export default config;
