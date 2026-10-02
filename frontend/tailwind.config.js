/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        terminal: {
          black: "#09090B",
          surface: "#121214",
          card: "#18181B",
          border: "#27272A",
          muted: "#71717A",
          secondary: "#A1A1AA",
          white: "#F4F4F5",
          // Status accents used sparingly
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
