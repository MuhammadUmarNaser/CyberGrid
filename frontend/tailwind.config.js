/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,jsx}'],
  theme: {
    extend: {
      colors: {
        cg: {
          bg: '#080B09',
          panel: '#101713',
          elevated: '#131C16',
          border: '#1E2A22',
          borderBright: '#2F4336',
          lime: '#A3FF12',
          limeDim: '#7FCC0A',
          emerald: '#00B86B',
          emeraldDeep: '#065F46',
          amber: '#FFB020',
          red: '#FF4545',
          text: '#F3F7F3',
          muted: '#84938A',
          dim: '#55635B',
        },
      },
      fontFamily: {
        sans: ['"Space Grotesk"', 'system-ui', 'sans-serif'],
        mono: ['"JetBrains Mono"', 'ui-monospace', 'SFMono-Regular', 'monospace'],
      },
    },
  },
  plugins: [],
};
