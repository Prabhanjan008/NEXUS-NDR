/** @type {import('tailwindcss').Config} */
export default {
  darkMode: ["class"],
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        border: "hsl(var(--border) / <alpha-value>)",
        input: "hsl(var(--input) / <alpha-value>)",
        ring: "hsl(var(--ring) / <alpha-value>)",
        background: "hsl(var(--background) / <alpha-value>)",
        foreground: "hsl(var(--foreground) / <alpha-value>)",
        primary: {
          DEFAULT: "hsl(var(--primary) / <alpha-value>)",
          foreground: "hsl(var(--primary-foreground) / <alpha-value>)",
        },
        secondary: {
          DEFAULT: "hsl(var(--secondary) / <alpha-value>)",
          foreground: "hsl(var(--secondary-foreground) / <alpha-value>)",
        },
        destructive: {
          DEFAULT: "hsl(var(--destructive) / <alpha-value>)",
          foreground: "hsl(var(--destructive-foreground) / <alpha-value>)",
        },
        muted: {
          DEFAULT: "hsl(var(--muted) / <alpha-value>)",
          foreground: "hsl(var(--muted-foreground) / <alpha-value>)",
        },
        accent: {
          DEFAULT: "hsl(var(--accent) / <alpha-value>)",
          foreground: "hsl(var(--accent-foreground) / <alpha-value>)",
        },
        popover: {
          DEFAULT: "hsl(var(--popover) / <alpha-value>)",
          foreground: "hsl(var(--popover-foreground) / <alpha-value>)",
        },
        card: {
          DEFAULT: "hsl(var(--card) / <alpha-value>)",
          foreground: "hsl(var(--card-foreground) / <alpha-value>)",
        },
        sidebar: {
          DEFAULT: "hsl(var(--sidebar-background, var(--card)) / <alpha-value>)",
          foreground: "hsl(var(--sidebar-foreground, var(--card-foreground)) / <alpha-value>)",
          primary: "hsl(var(--sidebar-primary, var(--primary)) / <alpha-value>)",
          "primary-foreground": "hsl(var(--sidebar-primary-foreground, var(--primary-foreground)) / <alpha-value>)",
          accent: "hsl(var(--sidebar-accent, var(--accent)) / <alpha-value>)",
          "accent-foreground": "hsl(var(--sidebar-accent-foreground, var(--accent-foreground)) / <alpha-value>)",
          border: "hsl(var(--sidebar-border, var(--border)) / <alpha-value>)",
          ring: "hsl(var(--sidebar-ring, var(--ring)) / <alpha-value>)",
        },
        terminal: {
          black: "#09090B",
          surface: "#121214",
          card: "#18181B",
          border: "#27272A",
          muted: "#71717A",
          secondary: "#A1A1AA",
          white: "#F4F4F5",
          ok: "#22C55E",
          warning: "#EAB308",
          high: "#F87171",
          critical: "#EF4444",
        },
      },
      fontFamily: {
        mono: ['"JetBrains Mono"', 'Consolas', 'Menlo', 'Monaco', 'Courier New', 'monospace'],
        sans: ['Inter', 'system-ui', '-apple-system', 'sans-serif'],
      },
    },
  },
  plugins: [],
}
