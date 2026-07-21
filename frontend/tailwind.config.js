export default {
  darkMode: 'class',
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        ink: '#10131f',
        panel: 'rgba(255,255,255,0.72)',
        neon: '#15c8a8',
        ember: '#f9735b'
      },
      boxShadow: {
        glass: '0 20px 80px rgba(16,19,31,0.16)'
      }
    }
  },
  plugins: []
};
