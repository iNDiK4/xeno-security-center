/** @type {import('tailwindcss').Config} */
module.exports = {
  content: [
    './src/**/*.{js,ts,jsx,tsx,mdx}',
  ],
  theme: {
    extend: {
      colors: {
        background: '#020617',
        card: '#0f172a',
        border: '#1e293b',
        accent: '#3b82f6',
        'accent-hover': '#2563eb',
      },
    },
  },
  darkMode: 'class',
  plugins: [],
};
