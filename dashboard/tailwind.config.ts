import type { Config } from "tailwindcss";

export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        slate: {
          950: "#070b14",
        },
      },
    },
  },
  plugins: [],
} satisfies Config;
