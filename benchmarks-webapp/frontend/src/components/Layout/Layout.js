import React from 'react';
import { motion } from 'framer-motion';
import {
    Settings,
    Activity,
    BarChart3,
    Home,
    ArrowLeft,
    Cpu,
    Shield,
    Zap
} from 'lucide-react';

const Layout = ({ children, currentStep, benchmarkId, onReset }) => {
    // Steps configuration
    const steps = [
        {
            id: 'configuration',
            title: 'Configuration',
            icon: Settings,
            description: 'Setup benchmark parameters',
        },
        {
            id: 'monitoring',
            title: 'Monitoring',
            icon: Activity,
            description: 'Real-time progress tracking',
        },
        {
            id: 'results',
            title: 'Results',
            icon: BarChart3,
            description: 'Analysis and comparison',
        },
    ];

    const getCurrentStepIndex = () => {
        return steps.findIndex(step => step.id === currentStep);
    };

    const currentStepIndex = getCurrentStepIndex();

    return (
        <div className="min-h-screen bg-dark-950 text-white">
            {/* Header */}
            <header className="relative border-b border-gray-800 bg-dark-900/50 backdrop-blur-sm">
                {/* Background gradient */}
                <div className="absolute inset-0 bg-gradient-to-r from-blue-600/10 to-purple-600/10" />

                <div className="relative max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
                    <div className="flex items-center justify-between h-16">
                        {/* Logo and title */}
                        <motion.div
                            initial={{ opacity: 0, x: -20 }}
                            animate={{ opacity: 1, x: 0 }}
                            className="flex items-center space-x-4"
                        >
                            <div className="flex items-center space-x-2">
                                <div className="relative">
                                    <Cpu className="w-8 h-8 text-blue-400" />
                                    <Shield className="w-4 h-4 text-purple-400 absolute -bottom-1 -right-1" />
                                </div>
                                <div>
                                    <h1 className="text-xl font-bold bg-gradient-to-r from-blue-400 to-purple-400 bg-clip-text text-transparent">
                                        CryptoBench
                                    </h1>
                                    <p className="text-xs text-gray-400">
                                        Classical vs Post-Quantum
                                    </p>
                                </div>
                            </div>

                            {/* Back button when not on configuration */}
                            {currentStep !== 'configuration' && (
                                <motion.button
                                    initial={{ opacity: 0, x: -10 }}
                                    animate={{ opacity: 1, x: 0 }}
                                    onClick={onReset}
                                    className="flex items-center space-x-2 px-3 py-1.5 text-sm text-gray-400 hover:text-white transition-colors rounded-lg hover:bg-dark-800"
                                >
                                    <ArrowLeft className="w-4 h-4" />
                                    <span>New Benchmark</span>
                                </motion.button>
                            )}
                        </motion.div>

                        {/* Benchmark ID display */}
                        {benchmarkId && (
                            <motion.div
                                initial={{ opacity: 0, x: 20 }}
                                animate={{ opacity: 1, x: 0 }}
                                className="flex items-center space-x-3"
                            >
                                <div className="text-right">
                                    <p className="text-xs text-gray-400">Benchmark ID</p>
                                    <p className="text-sm font-mono text-blue-400">
                                        {benchmarkId.slice(-8)}
                                    </p>
                                </div>
                                <div className="w-2 h-2 bg-green-400 rounded-full animate-pulse" />
                            </motion.div>
                        )}
                    </div>
                </div>
            </header>

            {/* Progress Steps */}
            <div className="border-b border-gray-800 bg-dark-900/30">
                <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
                    <div className="flex items-center justify-between py-4">
                        {steps.map((step, index) => {
                            const isActive = currentStep === step.id;
                            const isCompleted = index < currentStepIndex;
                            const isAccessible = index <= currentStepIndex;
                            const IconComponent = step.icon;

                            return (
                                <div key={step.id} className="flex items-center flex-1">
                                    {/* Step indicator */}
                                    <motion.div
                                        initial={{ scale: 0.8, opacity: 0 }}
                                        animate={{ scale: 1, opacity: 1 }}
                                        transition={{ delay: index * 0.1 }}
                                        className={`
                      flex items-center space-x-3 px-4 py-2 rounded-lg transition-all duration-300
                      ${isActive
                                                ? 'bg-blue-600/20 border border-blue-500/30'
                                                : isCompleted
                                                    ? 'bg-green-600/10 border border-green-500/20'
                                                    : 'bg-gray-800/30 border border-gray-600/20'
                                            }
                    `}
                                    >
                                        {/* Icon */}
                                        <div className={`
                      flex items-center justify-center w-8 h-8 rounded-full transition-colors
                      ${isActive
                                                ? 'bg-blue-600 text-white'
                                                : isCompleted
                                                    ? 'bg-green-600 text-white'
                                                    : 'bg-gray-600 text-gray-300'
                                            }
                    `}>
                                            {isCompleted ? (
                                                <motion.div
                                                    initial={{ scale: 0 }}
                                                    animate={{ scale: 1 }}
                                                    transition={{ type: 'spring', stiffness: 500 }}
                                                >
                                                    ✓
                                                </motion.div>
                                            ) : (
                                                <IconComponent className="w-4 h-4" />
                                            )}
                                        </div>

                                        {/* Label */}
                                        <div className="hidden sm:block">
                                            <h3 className={`
                        text-sm font-medium
                        ${isActive ? 'text-white' : isCompleted ? 'text-green-400' : 'text-gray-400'}
                      `}>
                                                {step.title}
                                            </h3>
                                            <p className="text-xs text-gray-500">
                                                {step.description}
                                            </p>
                                        </div>

                                        {/* Active indicator */}
                                        {isActive && (
                                            <motion.div
                                                initial={{ scale: 0 }}
                                                animate={{ scale: 1 }}
                                                className="w-2 h-2 bg-blue-400 rounded-full animate-pulse"
                                            />
                                        )}
                                    </motion.div>

                                    {/* Connector line */}
                                    {index < steps.length - 1 && (
                                        <div className="flex-1 mx-4 hidden sm:block">
                                            <div className="h-px bg-gray-700 relative overflow-hidden">
                                                {isCompleted && (
                                                    <motion.div
                                                        initial={{ width: 0 }}
                                                        animate={{ width: '100%' }}
                                                        transition={{ duration: 0.5, delay: 0.2 }}
                                                        className="absolute inset-y-0 left-0 bg-green-500"
                                                    />
                                                )}
                                            </div>
                                        </div>
                                    )}
                                </div>
                            );
                        })}
                    </div>
                </div>
            </div>

            {/* Main Content */}
            <main className="relative">
                {/* Background pattern */}
                <div className="absolute inset-0 bg-cyber-grid bg-cyber opacity-5 pointer-events-none" />

                {/* Performance indicators */}
                <div className="absolute top-4 left-4 hidden lg:block">
                    <div className="space-y-2">
                        <motion.div
                            animate={{ rotate: 360 }}
                            transition={{ duration: 8, repeat: Infinity, ease: 'linear' }}
                            className="w-3 h-3 border border-blue-400 rounded-full"
                        />
                        <motion.div
                            animate={{ scale: [1, 1.2, 1] }}
                            transition={{ duration: 2, repeat: Infinity }}
                            className="w-2 h-2 bg-purple-400 rounded-full"
                        />
                        <motion.div
                            animate={{ opacity: [0.3, 1, 0.3] }}
                            transition={{ duration: 3, repeat: Infinity }}
                            className="w-3 h-3 border border-green-400"
                        />
                    </div>
                </div>

                {/* Content container */}
                <div className="relative max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
                    <motion.div
                        key={currentStep}
                        initial={{ opacity: 0, y: 20 }}
                        animate={{ opacity: 1, y: 0 }}
                        exit={{ opacity: 0, y: -20 }}
                        transition={{ duration: 0.3 }}
                    >
                        {children}
                    </motion.div>
                </div>
            </main>

            {/* Footer */}
            <footer className="border-t border-gray-800 bg-dark-900/30 mt-auto">
                <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-4">
                    <div className="flex items-center justify-between">
                        <div className="flex items-center space-x-4 text-sm text-gray-400">
                            <div className="flex items-center space-x-2">
                                <Zap className="w-4 h-4" />
                                <span>Benchmarking Suite v1.0</span>
                            </div>
                            <div className="hidden sm:block">
                                <span>•</span>
                            </div>
                            <div className="hidden sm:flex items-center space-x-1">
                                <span>Powered by</span>
                                <span className="text-crypto-python">Python</span>
                                <span>•</span>
                                <span className="text-crypto-go">Go</span>
                                <span>•</span>
                                <span className="text-crypto-rust">Rust</span>
                            </div>
                        </div>

                        <div className="flex items-center space-x-2 text-xs text-gray-500">
                            <span>Classical vs Post-Quantum Cryptography</span>
                        </div>
                    </div>
                </div>
            </footer>
        </div>
    );
};

export default Layout;