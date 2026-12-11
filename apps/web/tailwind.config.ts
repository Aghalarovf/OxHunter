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
        obsidian: {
          root: "#06080D",
          card: "#0D111A",
          elevated: "#141B29",
          border: "#1C2536",
          borderStrong: "#2A3852",
        },
        tactical: {
          cyan: "#06B6D4",
          indigo: "#6366F1",
          crimson: "#F43F5E",
          amber: "#F59E0B",
          gold: "#EAB308",
          emerald: "#10B981",
          violet: "#A855F7",
        },
      },
      fontFamily: {
        display: ["var(--font-display)", "system-ui", "sans-serif"],
        sans: ["var(--font-sans)", "system-ui", "sans-serif"],
        mono: ["var(--font-mono)", "ui-monospace", "SFMono-Regular", "monospace"],
      },
      boxShadow: {
        tactical: "0 0 0 1px rgba(28, 37, 54, 0.9), 0 12px 32px -12px rgba(0, 0, 0, 0.75)",
        cyanGlow: "0 0 24px -6px rgba(6, 182, 212, 0.45)",
        crimsonGlow: "0 0 24px -6px rgba(244, 63, 94, 0.55)",
      },
      keyframes: {
        radarSweep: {
          "0%": { transform: "rotate(0deg)" },
          "100%": { transform: "rotate(360deg)" },
        },
        radarSweepReverse: {
          "0%": { transform: "rotate(360deg)" },
          "100%": { transform: "rotate(0deg)" },
        },
        pulseSoft: {
          "0%, 100%": { opacity: "0.45" },
          "50%": { opacity: "1" },
        },
        fadeUp: {
          "0%": { opacity: "0", transform: "translateY(14px)" },
          "100%": { opacity: "1", transform: "translateY(0)" },
        },
        floatSlow: {
          "0%, 100%": { transform: "translateY(0px)" },
          "50%": { transform: "translateY(-8px)" },
        },
        borderFlow: {
          "0%": { backgroundPosition: "0% 50%" },
          "100%": { backgroundPosition: "200% 50%" },
        },
      },
      animation: {
        "radar-sweep": "radarSweep 9s linear infinite",
        "radar-sweep-reverse": "radarSweepReverse 16s linear infinite",
        "pulse-soft": "pulseSoft 2.6s ease-in-out infinite",
        "fade-up": "fadeUp 0.6s cubic-bezier(0.16, 1, 0.3, 1) both",
        "float-slow": "floatSlow 6s ease-in-out infinite",
        "border-flow": "borderFlow 6s linear infinite",
      },
    },
  },
  plugins: [],
};

export default config;