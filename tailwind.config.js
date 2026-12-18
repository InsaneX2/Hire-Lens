/** @type {import('tailwindcss').Config} */
module.exports = {
  content: ["./public/**/*.{html,js}"],
  theme: {
    extend: {
      colors: {
        paper: "#F8FAFC",
        ink: "#0F172A",
        saffron: {
          DEFAULT: "#FF9933",
          dark: "#C2410C",
          tint: "#FFF7ED",
          border: "#FDBA74",
        },
        indiaGreen: {
          DEFAULT: "#138808",
          dark: "#0E6606",
          tint: "#F0FDF4",
          border: "#86EFAC",
        },
        scam: {
          DEFAULT: "#B91C1C",
          tint: "#FEF2F2",
          border: "#FECACA",
        },
        slateMuted: "#475569",
        hairline: "#CBD5E1",
      },
      fontFamily: {
        script: ['"Dancing Script"', "Georgia", "cursive"],
        serif: ['"Newsreader"', "Georgia", "serif"],
        sans: ['"DM Sans"', "system-ui", "-apple-system", "sans-serif"],
        mono: ['"IBM Plex Mono"', "ui-monospace", "SFMono-Regular", "monospace"],
      },
    },
  },
  plugins: [],
};
