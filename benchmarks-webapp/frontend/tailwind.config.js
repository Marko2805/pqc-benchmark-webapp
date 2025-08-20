/** @type {import('tailwindcss').Config} */
module.exports = {
    content: [
        "./src/**/*.{js,jsx,ts,tsx}",
    ],
    darkMode: 'class',
    theme: {
        extend: {
            colors: {
                dark: {
                    50: '#f8fafc',
                    100: '#f1f5f9',
                    200: '#e2e8f0',
                    300: '#cbd5e1',
                    400: '#94a3b8',
                    500: '#64748b',
                    600: '#475569',
                    700: '#334155',
                    800: '#1e293b',
                    900: '#0f172a',
                    950: '#020617'
                },
                crypto: {
                    classical: '#3b82f6',
                    postquantum: '#8b5cf6',
                    kem: '#06b6d4',
                    signature: '#f59e0b',
                    python: '#3776ab',
                    go: '#00add8',
                    rust: '#ce422b',
                    success: '#10b981',
                    warning: '#f59e0b',
                    error: '#ef4444',
                }
            },
            animation: {
                'fade-in': 'fadeIn 0.5s ease-in-out',
                'slide-up': 'slideUp 0.3s ease-out',
                'pulse-slow': 'pulse 3s infinite',
                'spin-slow': 'spin 3s linear infinite',
                'bounce-gentle': 'bounceGentle 2s infinite',
                'glow': 'glow 2s ease-in-out infinite alternate',
            },
            keyframes: {
                fadeIn: {
                    '0%': { opacity: '0' },
                    '100%': { opacity: '1' },
                },
                slideUp: {
                    '0%': { transform: 'translateY(20px)', opacity: '0' },
                    '100%': { transform: 'translateY(0)', opacity: '1' },
                },
                bounceGentle: {
                    '0%, 100%': { transform: 'translateY(0)' },
                    '50%': { transform: 'translateY(-5px)' },
                },
                glow: {
                    '0%': { boxShadow: '0 0 5px rgba(59, 130, 246, 0.5)' },
                    '100%': { boxShadow: '0 0 20px rgba(59, 130, 246, 0.8)' },
                }
            },
            backdropBlur: {
                xs: '2px',
            },
            backgroundImage: {
                'gradient-radial': 'radial-gradient(var(--tw-gradient-stops))',
                'gradient-conic': 'conic-gradient(from 180deg at 50% 50%, var(--tw-gradient-stops))',
                'cyber-grid': 'linear-gradient(transparent 24px, rgba(255, 255, 255, 0.05) 25px, rgba(255, 255, 255, 0.05) 26px, transparent 27px, transparent 49px, rgba(255, 255, 255, 0.05) 50px), linear-gradient(90deg, transparent 24px, rgba(255, 255, 255, 0.05) 25px, rgba(255, 255, 255, 0.05) 26px, transparent 27px, transparent 49px, rgba(255, 255, 255, 0.05) 50px)',
            },
            backgroundSize: {
                'cyber': '50px 50px',
            }
        },
    },
    plugins: [
        // Plugin @tailwindcss/forms retiré car pas installé
    ],
}