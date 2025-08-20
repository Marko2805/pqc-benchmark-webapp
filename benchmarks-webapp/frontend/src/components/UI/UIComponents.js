import React from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { AlertCircle, CheckCircle, Info, X, Loader, Wifi, WifiOff } from 'lucide-react';

// Loading Screen
export const LoadingScreen = ({ message = 'Loading...' }) => (
    <div className="min-h-screen bg-dark-950 flex items-center justify-center" >
        <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            className="text-center"
        >
            <motion.div
                animate={{ rotate: 360 }}
                transition={{ duration: 2, repeat: Infinity, ease: 'linear' }}
                className="w-16 h-16 border-4 border-blue-500 border-t-transparent rounded-full mx-auto mb-4"
            />
            <p className="text-white text-lg" > {message} </p>
        </motion.div>
    </div>
);

// Error Boundary
export class ErrorBoundary extends React.Component {
    constructor(props) {
        super(props);
        this.state = { hasError: false, error: null };
    }

    static getDerivedStateFromError(error) {
        return { hasError: true, error };
    }

    componentDidCatch(error, errorInfo) {
        console.error('Error caught by boundary:', error, errorInfo);
    }

    render() {
        if (this.state.hasError) {
            return (
                <div className="min-h-screen bg-dark-950 flex items-center justify-center p-4" >
                    <motion.div
                        initial={{ opacity: 0, y: 20 }}
                        animate={{ opacity: 1, y: 0 }
                        }
                        className="glass-dark p-8 max-w-lg w-full text-center"
                    >
                        <AlertCircle className="w-16 h-16 text-red-400 mx-auto mb-4" />
                        <h1 className="text-xl font-bold text-white mb-4" >
                            Something went wrong
                        </h1>
                        < p className="text-gray-300 mb-6" >
                            {this.state.error?.message || 'An unexpected error occurred'}
                        </p>
                        < button
                            onClick={() => window.location.reload()
                            }
                            className="btn-crypto bg-blue-600 hover:bg-blue-700 text-white px-6 py-3 rounded-lg"
                        >
                            Reload Application
                        </button>
                    </motion.div>
                </div>
            );
        }

        return this.props.children;
    }
}

// Connection Status
export const ConnectionStatus = ({ backendConnected, websocketConnected }) => (
    <motion.div
        initial={{ y: -100 }}
        animate={{ y: 0 }}
        className="fixed top-4 right-4 z-50"
    >
        <div className="flex space-x-2" >
            {/* Backend Status */}
            < motion.div
                animate={backendConnected ? { scale: [1, 1.1, 1] } : {}}
                transition={{ duration: 2, repeat: Infinity }}
                className={`flex items-center space-x-2 px-3 py-2 rounded-lg glass ${backendConnected
                    ? 'text-green-400 border-green-400/30'
                    : 'text-red-400 border-red-400/30'
                    }`}
            >
                <div className={
                    `w-2 h-2 rounded-full ${backendConnected ? 'bg-green-400' : 'bg-red-400'
                    }`
                } />
                < span className="text-xs font-medium" > API </span>
            </motion.div>

            {/* WebSocket Status */}
            <motion.div
                animate={websocketConnected ? { scale: [1, 1.1, 1] } : {}}
                transition={{ duration: 2, repeat: Infinity }}
                className={`flex items-center space-x-2 px-3 py-2 rounded-lg glass ${websocketConnected
                    ? 'text-green-400 border-green-400/30'
                    : 'text-red-400 border-red-400/30'
                    }`}
            >
                {
                    websocketConnected ? (
                        <Wifi className="w-3 h-3" />
                    ) : (
                        <WifiOff className="w-3 h-3" />
                    )}
                <span className="text-xs font-medium" > WS </span>
            </motion.div>
        </div>
    </motion.div>
);

// Progress Bar
export const ProgressBar = ({
    value,
    max = 100,
    label,
    color = 'blue',
    showPercentage = true,
    animated = true
}) => {
    const percentage = Math.round((value / max) * 100);

    const colorClasses = {
        blue: 'from-blue-500 to-blue-600',
        purple: 'from-purple-500 to-purple-600',
        green: 'from-green-500 to-green-600',
        orange: 'from-orange-500 to-orange-600',
        red: 'from-red-500 to-red-600',
    };

    return (
        <div className="w-full" >
            {label && (
                <div className="flex justify-between items-center mb-2" >
                    <span className="text-sm font-medium text-gray-300" > {label} </span>
                    {
                        showPercentage && (
                            <span className="text-sm text-gray-400" > {percentage} % </span>
                        )}
                </div>
            )}
            <div className="w-full bg-dark-700 rounded-full h-3 overflow-hidden" >
                <motion.div
                    initial={{ width: 0 }}
                    animate={{ width: `${percentage}%` }}
                    transition={{ duration: animated ? 0.5 : 0 }}
                    className={`h-full bg-gradient-to-r ${colorClasses[color]} relative`}
                >
                    {animated && (
                        <div className="absolute inset-0 bg-gradient-to-r from-transparent via-white/20 to-transparent animate-pulse" />
                    )}
                </motion.div>
            </div>
        </div>
    );
};

// Card Component
export const Card = ({
    children,
    className = '',
    hover = true,
    glow = false,
    onClick
}) => (
    <motion.div
        whileHover={hover ? { y: -2, scale: 1.02 } : {}}
        transition={{ duration: 0.2 }}
        onClick={onClick}
        className={`
      glass-dark p-6 rounded-xl
      ${hover ? 'hover-lift cursor-pointer' : ''}
      ${glow ? 'glow-blue' : ''}
      ${className}
    `}
    >
        {children}
    </motion.div>
);

// Button Component
export const Button = ({
    children,
    variant = 'primary',
    size = 'md',
    loading = false,
    disabled = false,
    onClick,
    className = '',
    ...props
}) => {
    const variants = {
        primary: 'bg-blue-600 hover:bg-blue-700 text-white',
        secondary: 'bg-gray-600 hover:bg-gray-700 text-white',
        success: 'bg-green-600 hover:bg-green-700 text-white',
        danger: 'bg-red-600 hover:bg-red-700 text-white',
        outline: 'border-2 border-blue-600 text-blue-400 hover:bg-blue-600 hover:text-white',
    };

    const sizes = {
        sm: 'px-3 py-1.5 text-sm',
        md: 'px-4 py-2',
        lg: 'px-6 py-3 text-lg',
    };

    return (
        <motion.button
            whileHover={!disabled && !loading ? { scale: 1.02 } : {}
            }
            whileTap={!disabled && !loading ? { scale: 0.98 } : {}}
            onClick={onClick}
            disabled={disabled || loading}
            className={`
        btn-crypto font-medium rounded-lg transition-all duration-200
        ${variants[variant]}
        ${sizes[size]}
        ${disabled || loading ? 'opacity-50 cursor-not-allowed' : ''}
        ${className}
      `}
            {...props}
        >
            {
                loading ? (
                    <div className="flex items-center space-x-2" >
                        <Loader className="w-4 h-4 animate-spin" />
                        <span>Loading...</span>
                    </div>
                ) : (
                    children
                )}
        </motion.button>
    );
};

// Input Component
export const Input = ({
    label,
    error,
    className = '',
    ...props
}) => (
    <div className="w-full" >
        {label && (
            <label className="block text-sm font-medium text-gray-300 mb-2" >
                {label}
            </label>
        )}
        <input
            className={
                `
        w-full px-4 py-2 bg-dark-800 border border-gray-600 rounded-lg
        text-white placeholder-gray-400
        focus:outline-none focus:ring-2 focus:ring-blue-500 focus:border-transparent
        transition-colors duration-200
        ${error ? 'border-red-500 focus:ring-red-500' : ''}
        ${className}
      `}
            {...props}
        />
        {
            error && (
                <motion.p
                    initial={{ opacity: 0, y: -10 }}
                    animate={{ opacity: 1, y: 0 }
                    }
                    className="mt-1 text-sm text-red-400 flex items-center space-x-1"
                >
                    <AlertCircle className="w-4 h-4" />
                    <span>{error} </span>
                </motion.p>
            )}
    </div>
);

// Textarea Component
export const Textarea = ({
    label,
    error,
    className = '',
    ...props
}) => (
    <div className="w-full" >
        {label && (
            <label className="block text-sm font-medium text-gray-300 mb-2" >
                {label}
            </label>
        )}
        <textarea
            className={
                `
        w-full px-4 py-2 bg-dark-800 border border-gray-600 rounded-lg
        text-white placeholder-gray-400
        focus:outline-none focus:ring-2 focus:ring-blue-500 focus:border-transparent
        transition-colors duration-200 resize-vertical
        ${error ? 'border-red-500 focus:ring-red-500' : ''}
        ${className}
      `}
            {...props}
        />
        {
            error && (
                <motion.p
                    initial={{ opacity: 0, y: -10 }}
                    animate={{ opacity: 1, y: 0 }
                    }
                    className="mt-1 text-sm text-red-400 flex items-center space-x-1"
                >
                    <AlertCircle className="w-4 h-4" />
                    <span>{error} </span>
                </motion.p>
            )}
    </div>
);

// Select Component
export const Select = ({
    label,
    options = [],
    error,
    className = '',
    ...props
}) => (
    <div className="w-full" >
        {label && (
            <label className="block text-sm font-medium text-gray-300 mb-2" >
                {label}
            </label>
        )}
        <select
            className={
                `
        w-full px-4 py-2 bg-dark-800 border border-gray-600 rounded-lg
        text-white
        focus:outline-none focus:ring-2 focus:ring-blue-500 focus:border-transparent
        transition-colors duration-200
        ${error ? 'border-red-500 focus:ring-red-500' : ''}
        ${className}
      `}
            {...props}
        >
            {
                options.map((option) => (
                    <option key={option.value} value={option.value} className="bg-dark-800" >
                        {option.label}
                    </option>
                ))
            }
        </select>
        {
            error && (
                <motion.p
                    initial={{ opacity: 0, y: -10 }}
                    animate={{ opacity: 1, y: 0 }
                    }
                    className="mt-1 text-sm text-red-400 flex items-center space-x-1"
                >
                    <AlertCircle className="w-4 h-4" />
                    <span>{error} </span>
                </motion.p>
            )}
    </div>
);

// Toggle/Switch Component
export const Toggle = ({
    label,
    checked,
    onChange,
    disabled = false,
    className = ''
}) => (
    <div className={`flex items-center space-x-3 ${className}`}>
        {label && (
            <label className="text-sm font-medium text-gray-300" > {label} </label>
        )}
        <motion.button
            whileTap={{ scale: 0.95 }}
            onClick={() => !disabled && onChange(!checked)}
            disabled={disabled}
            className={`
        relative inline-flex h-6 w-11 items-center rounded-full transition-colors
        ${checked ? 'bg-blue-600' : 'bg-gray-600'}
        ${disabled ? 'opacity-50 cursor-not-allowed' : 'cursor-pointer'}
      `}
        >
            <motion.span
                layout
                className={`
          inline-block h-4 w-4 transform rounded-full bg-white transition-transform
          ${checked ? 'translate-x-6' : 'translate-x-1'}
        `}
            />
        </motion.button>
    </div>
);

// Badge Component
export const Badge = ({
    children,
    variant = 'default',
    size = 'sm',
    className = ''
}) => {
    const variants = {
        default: 'bg-gray-600 text-gray-100',
        primary: 'bg-blue-600 text-blue-100',
        success: 'bg-green-600 text-green-100',
        warning: 'bg-orange-600 text-orange-100',
        danger: 'bg-red-600 text-red-100',
        python: 'bg-crypto-python text-white',
        go: 'bg-crypto-go text-white',
        rust: 'bg-crypto-rust text-white',
        classical: 'bg-crypto-classical text-white',
        postquantum: 'bg-crypto-postquantum text-white',
    };

    const sizes = {
        xs: 'px-2 py-0.5 text-xs',
        sm: 'px-2.5 py-1 text-xs',
        md: 'px-3 py-1.5 text-sm',
        lg: 'px-4 py-2 text-base',
    };

    return (
        <span
            className={`
        inline-flex items-center font-medium rounded-full
        ${variants[variant]}
        ${sizes[size]}
        ${className}
      `}
        >
            {children}
        </span>
    );
};

// Alert Component
export const Alert = ({
    type = 'info',
    title,
    children,
    onClose,
    className = ''
}) => {
    const types = {
        info: {
            bg: 'bg-blue-900/50 border-blue-500/50',
            icon: Info,
            iconColor: 'text-blue-400',
        },
        success: {
            bg: 'bg-green-900/50 border-green-500/50',
            icon: CheckCircle,
            iconColor: 'text-green-400',
        },
        warning: {
            bg: 'bg-orange-900/50 border-orange-500/50',
            icon: AlertCircle,
            iconColor: 'text-orange-400',
        },
        error: {
            bg: 'bg-red-900/50 border-red-500/50',
            icon: AlertCircle,
            iconColor: 'text-red-400',
        },
    };

    const config = types[type];
    const IconComponent = config.icon;

    return (
        <motion.div
            initial={{ opacity: 0, y: -10 }
            }
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -10 }}
            className={`
        relative border rounded-lg p-4
        ${config.bg}
        ${className}
      `}
        >
            <div className="flex items-start space-x-3" >
                <IconComponent className={`w-5 h-5 mt-0.5 ${config.iconColor}`} />
                < div className="flex-1" >
                    {title && (
                        <h4 className="font-medium text-white mb-1" > {title} </h4>
                    )}
                    <div className="text-gray-300" > {children} </div>
                </div>
                {
                    onClose && (
                        <button
                            onClick={onClose}
                            className="text-gray-400 hover:text-white transition-colors"
                        >
                            <X className="w-4 h-4" />
                        </button>
                    )
                }
            </div>
        </motion.div>
    );
};

// Tooltip Component
export const Tooltip = ({ children, content, position = 'top' }) => {
    const [isVisible, setIsVisible] = React.useState(false);

    const positions = {
        top: 'bottom-full left-1/2 transform -translate-x-1/2 mb-2',
        bottom: 'top-full left-1/2 transform -translate-x-1/2 mt-2',
        left: 'right-full top-1/2 transform -translate-y-1/2 mr-2',
        right: 'left-full top-1/2 transform -translate-y-1/2 ml-2',
    };

    return (
        <div
            className="relative inline-block"
            onMouseEnter={() => setIsVisible(true)}
            onMouseLeave={() => setIsVisible(false)}
        >
            {children}
            <AnimatePresence>
                {
                    isVisible && (
                        <motion.div
                            initial={{ opacity: 0, scale: 0.9 }}
                            animate={{ opacity: 1, scale: 1 }
                            }
                            exit={{ opacity: 0, scale: 0.9 }}
                            transition={{ duration: 0.15 }}
                            className={`
              absolute z-50 px-3 py-2 text-sm text-white
              bg-dark-800 border border-gray-600 rounded-lg
              whitespace-nowrap pointer-events-none
              ${positions[position]}
            `}
                        >
                            {content}
                        </motion.div>
                    )}
            </AnimatePresence>
        </div>
    );
};

// Modal Component
export const Modal = ({
    isOpen,
    onClose,
    title,
    children,
    size = 'md',
    className = ''
}) => {
    const sizes = {
        sm: 'max-w-md',
        md: 'max-w-lg',
        lg: 'max-w-2xl',
        xl: 'max-w-4xl',
        full: 'max-w-full mx-4',
    };

    return (
        <AnimatePresence>
            {isOpen && (
                <>
                    {/* Backdrop */}
                    < motion.div
                        initial={{ opacity: 0 }
                        }
                        animate={{ opacity: 1 }}
                        exit={{ opacity: 0 }}
                        onClick={onClose}
                        className="fixed inset-0 bg-black/50 backdrop-blur-sm z-40"
                    />

                    {/* Modal */}
                    < div className="fixed inset-0 z-50 flex items-center justify-center p-4" >
                        <motion.div
                            initial={{ opacity: 0, scale: 0.9, y: 20 }}
                            animate={{ opacity: 1, scale: 1, y: 0 }}
                            exit={{ opacity: 0, scale: 0.9, y: 20 }}
                            transition={{ duration: 0.2 }}
                            className={`
                glass-dark rounded-xl shadow-2xl w-full
                ${sizes[size]}
                ${className}
              `}
                        >
                            {/* Header */}
                            {
                                title && (
                                    <div className="flex items-center justify-between p-6 border-b border-gray-700" >
                                        <h3 className="text-lg font-semibold text-white" > {title} </h3>
                                        < button
                                            onClick={onClose}
                                            className="text-gray-400 hover:text-white transition-colors"
                                        >
                                            <X className="w-5 h-5" />
                                        </button>
                                    </div>
                                )
                            }

                            {/* Content */}
                            <div className="p-6" >
                                {children}
                            </div>
                        </motion.div>
                    </div>
                </>
            )}
        </AnimatePresence>
    );
};

// Tabs Component
export const Tabs = ({ tabs, activeTab, onTabChange, className = '' }) => (
    <div className={className} >
        <div className="flex space-x-1 bg-dark-800 p-1 rounded-lg" >
            {
                tabs.map((tab) => (
                    <button
                        key={tab.id}
                        onClick={() => onTabChange(tab.id)}
                        className={`
            flex-1 px-4 py-2 rounded-md text-sm font-medium transition-all duration-200
            ${activeTab === tab.id
                                ? 'bg-blue-600 text-white shadow-lg'
                                : 'text-gray-400 hover:text-white hover:bg-dark-700'
                            }
          `}
                    >
                        {tab.label}
                    </button>
                ))}
        </div>
    </div>
);

// Spinner Component
export const Spinner = ({ size = 'md', color = 'blue' }) => {
    const sizes = {
        sm: 'w-4 h-4',
        md: 'w-6 h-6',
        lg: 'w-8 h-8',
        xl: 'w-12 h-12',
    };

    const colors = {
        blue: 'border-blue-500',
        purple: 'border-purple-500',
        green: 'border-green-500',
        white: 'border-white',
    };

    return (
        <div
            className={`
        ${sizes[size]} 
        border-2 ${colors[color]} border-t-transparent 
        rounded-full animate-spin
      `}
        />
    );
};

export default {
    LoadingScreen,
    ErrorBoundary,
    ConnectionStatus,
    ProgressBar,
    Card,
    Button,
    Input,
    Textarea,
    Select,
    Toggle,
    Badge,
    Alert,
    Tooltip,
    Modal,
    Tabs,
    Spinner,
};