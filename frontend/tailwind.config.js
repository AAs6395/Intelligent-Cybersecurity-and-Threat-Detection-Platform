/** @type {import('tailwindcss').Config} */
export default {
  darkMode: 'class',
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  theme: {
    extend: {
      colors: {
        soc: {
          bg: '#070b14',
          surface: '#0d1424',
          panel: '#111a2e',
          border: '#1e293b',
          accent: '#0ea5e9',
          cyan: '#22d3ee',
        },
      },
    },
  },
  plugins: [],
};
