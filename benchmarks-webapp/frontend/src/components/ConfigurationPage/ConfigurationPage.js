import React, { useState, useCallback } from 'react';
import { useForm } from 'react-hook-form';
import { motion } from 'framer-motion';
import { toast } from 'react-hot-toast';
import {
    Play,
    Upload,
    FileText,
    Zap,
    Clock,
    Users,
    Shield,
    Lock,
    X,
    CheckCircle,
    Settings,
    AlertTriangle,
    Info,
    Cpu,
    Star,
    Target,
    RotateCcw
} from 'lucide-react';

import { apiService } from '../../services/api';

const ConfigurationPage = ({ onBenchmarkStart }) => {
    // Form management with NO default selections
    const {
        register,
        handleSubmit,
        formState: { errors, isValid },
        watch,
        setValue,
        trigger
    } = useForm({
        mode: 'onChange',
        defaultValues: {
            runs: 1,
            algorithms: [], // No algorithms selected by default
            languages: [], // No languages selected by default
            inputMode: 'generated',
            inputSize: 1024,
            dataType: 'random',
            inputText: '',
        }
    });

    // Component state
    const [inputMode, setInputMode] = useState('generated');
    const [uploadedFile, setUploadedFile] = useState(null);
    const [isUploading, setIsUploading] = useState(false);
    const [uploadProgress, setUploadProgress] = useState(0);
    const [isStarting, setIsStarting] = useState(false);

    // Watch form values for real-time updates
    const watchedValues = watch();
    const disabled = !isValid || isStarting || isUploading;

    // Algorithm availability by language
    const algorithmAvailability = {
        'RSA-KEM': { python: true, go: true, rust: true },
        'RSA-PSS': { python: true, go: true, rust: true },
        'ECDH': { python: true, go: true, rust: true },
        'Ed25519': { python: true, go: true, rust: true },
        'ML-KEM': { python: true, go: true, rust: true },
        'ML-DSA': { python: true, go: true, rust: true },
        'Falcon': { python: true, go: false, rust: false },
        'SPHINCS+': { python: true, go: false, rust: false }
    };

    // Algorithm options configuration
    const algorithmOptions = [
        {
            id: 'RSA-KEM',
            name: 'RSA-KEM',
            description: 'Key Encapsulation Mechanism',
            category: 'classical',
            icon: Lock,
            color: 'blue',
            keyIcon: '🔑'
        },
        {
            id: 'RSA-PSS',
            name: 'RSA-PSS',
            description: 'Probabilistic Signature Scheme',
            category: 'classical',
            icon: Shield,
            color: 'green',
            keyIcon: '✍️'
        },
        {
            id: 'ECDH',
            name: 'ECDH',
            description: 'Elliptic Curve Diffie-Hellman',
            category: 'classical',
            icon: Zap,
            color: 'yellow',
            keyIcon: '🔄'
        },
        {
            id: 'Ed25519',
            name: 'Ed25519',
            description: 'Edwards-curve Digital Signature',
            category: 'classical',
            icon: Star,
            color: 'purple',
            keyIcon: '⚡'
        },
        {
            id: 'ML-KEM',
            name: 'ML-KEM',
            description: 'Module-Lattice Key Encapsulation',
            category: 'postquantum',
            icon: Lock,
            color: 'orange',
            keyIcon: '🛡️'
        },
        {
            id: 'ML-DSA',
            name: 'ML-DSA',
            description: 'Module-Lattice Digital Signature',
            category: 'postquantum',
            icon: Shield,
            color: 'red',
            keyIcon: '🔐'
        },
        {
            id: 'Falcon',
            name: 'Falcon',
            description: 'Fast Fourier Lattice-based',
            category: 'postquantum',
            icon: Users,
            color: 'indigo',
            keyIcon: '🦅'
        },
        {
            id: 'SPHINCS+',
            name: 'SPHINCS+',
            description: 'Stateless Hash-based Signatures',
            category: 'postquantum',
            icon: Cpu,
            color: 'pink',
            keyIcon: '🌳'
        }
    ];

    // Language options configuration
    const languageOptions = [
        {
            id: 'python',
            name: 'Python',
            icon: '🐍',
            color: 'bg-blue-500',
            description: 'cryptography + liboqs-python',
            algorithms: 8 // All algorithms
        },
        {
            id: 'go',
            name: 'Go',
            icon: '🐹',
            color: 'bg-cyan-500',
            description: 'CIRCL library + standard crypto',
            algorithms: 6 // All except Falcon and SPHINCS+
        },
        {
            id: 'rust',
            name: 'Rust',
            icon: '🦀',
            color: 'bg-orange-500',
            description: 'RustCrypto + liboqs-rust',
            algorithms: 6 // All except Falcon and SPHINCS+
        }
    ];

    // Event handlers
    const handleInputModeChange = (mode) => {
        setInputMode(mode);
        setValue('inputMode', mode);

        // Reset related fields
        if (mode !== 'generated') {
            setValue('inputSize', undefined);
            setValue('dataType', undefined);
        }
        if (mode !== 'text') {
            setValue('inputText', '');
        }
        if (mode !== 'file') {
            setUploadedFile(null);
        }

        trigger();
    };

    const handleFileUpload = useCallback(async (event) => {
        const file = event.target.files[0];
        if (!file) return;

        // Validate file size (10MB max)
        if (file.size > 10 * 1024 * 1024) {
            toast.error('File size must be less than 10MB');
            return;
        }

        setIsUploading(true);
        setUploadProgress(0);

        try {
            const progressInterval = setInterval(() => {
                setUploadProgress(prev => Math.min(prev + 10, 90));
            }, 100);

            const response = await apiService.uploadFile(file);

            clearInterval(progressInterval);
            setUploadProgress(100);

            setTimeout(() => {
                setUploadedFile({
                    name: file.name,
                    size: file.size,
                    path: response.file.path,
                    analysis: response.file.analysis
                });
                setIsUploading(false);
                setUploadProgress(0);
                toast.success('File uploaded successfully!');
            }, 500);

        } catch (error) {
            setIsUploading(false);
            setUploadProgress(0);
            toast.error(error.message || 'Failed to upload file');
        }
    }, []);

    const removeUploadedFile = useCallback(() => {
        setUploadedFile(null);
        setValue('inputFile', '');
    }, [setValue]);

    const onSubmit = async (data) => {
        setIsStarting(true);

        try {
            // Prepare configuration
            const config = {
                runs: parseInt(data.runs),
                algorithms: data.algorithms,
                languages: data.languages,
                inputMode: data.inputMode,
                ...(data.inputMode === 'generated' && {
                    inputSize: parseInt(data.inputSize),
                    dataType: data.dataType
                }),
                ...(data.inputMode === 'text' && {
                    inputText: data.inputText
                }),
                ...(data.inputMode === 'file' && uploadedFile && {
                    inputFile: uploadedFile.path
                })
            };

            const response = await apiService.startBenchmark(config);

            toast.success('Benchmark started successfully!');
            onBenchmarkStart({
                benchmarkId: response.benchmarkId,
                config: response.config
            });

        } catch (error) {
            toast.error(error.message || 'Failed to start benchmark');
        } finally {
            setIsStarting(false);
        }
    };

    // Quick selection helpers
    const selectAllClassical = () => {
        const classicalAlgos = algorithmOptions
            .filter(algo => algo.category === 'classical')
            .map(algo => algo.id);
        setValue('algorithms', [...(watchedValues.algorithms || []), ...classicalAlgos.filter(id => !(watchedValues.algorithms || []).includes(id))]);
    };

    const selectAllPostQuantum = () => {
        const pqAlgos = algorithmOptions
            .filter(algo => algo.category === 'postquantum')
            .map(algo => algo.id);
        setValue('algorithms', [...(watchedValues.algorithms || []), ...pqAlgos.filter(id => !(watchedValues.algorithms || []).includes(id))]);
    };

    const clearAllAlgorithms = () => {
        setValue('algorithms', []);
    };

    const selectAllLanguages = () => {
        setValue('languages', languageOptions.map(lang => lang.id));
    };

    const clearAllLanguages = () => {
        setValue('languages', []);
    };

    return (
        <div className="min-h-screen bg-gradient-to-br from-slate-900 via-purple-900 to-slate-900 p-4">
            <div className="max-w-6xl mx-auto">
                <motion.div
                    initial={{ opacity: 0, y: -20 }}
                    animate={{ opacity: 1, y: 0 }}
                    className="text-center mb-8"
                >
                    <h1 className="text-4xl font-bold text-white mb-4">
                        Cryptographic Benchmark
                    </h1>
                    <p className="text-xl text-slate-300">
                        Configure and execute cryptographic performance tests
                    </p>
                </motion.div>

                <form onSubmit={handleSubmit(onSubmit)} className="space-y-8">
                    {/* Algorithm Selection */}
                    <motion.div
                        initial={{ opacity: 0, y: 20 }}
                        animate={{ opacity: 1, y: 0 }}
                        transition={{ delay: 0.1 }}
                        className="bg-slate-800/80 backdrop-blur-lg border border-slate-600/50 rounded-xl p-6 shadow-xl"
                    >
                        <div className="flex items-center justify-between mb-6">
                            <h2 className="text-xl font-bold text-white flex items-center">
                                <Shield className="mr-2 text-blue-400" size={24} />
                                Cryptographic Algorithms
                            </h2>
                            <div className="flex gap-2">
                                <button
                                    type="button"
                                    onClick={selectAllClassical}
                                    className="px-3 py-1 text-xs bg-blue-600/20 text-blue-300 border border-blue-500/50 rounded-lg hover:bg-blue-600/30 transition-colors"
                                >
                                    Classical
                                </button>
                                <button
                                    type="button"
                                    onClick={selectAllPostQuantum}
                                    className="px-3 py-1 text-xs bg-orange-600/20 text-orange-300 border border-orange-500/50 rounded-lg hover:bg-orange-600/30 transition-colors"
                                >
                                    Post-Quantum
                                </button>
                                <button
                                    type="button"
                                    onClick={clearAllAlgorithms}
                                    className="px-3 py-1 text-xs bg-red-600/20 text-red-300 border border-red-500/50 rounded-lg hover:bg-red-600/30 transition-colors flex items-center"
                                >
                                    <X size={12} className="mr-1" />
                                    Clear
                                </button>
                            </div>
                        </div>

                        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
                            {algorithmOptions.map((algo) => {
                                const isSelected = (watchedValues.algorithms || []).includes(algo.id);
                                const selectedLanguages = watchedValues.languages || [];
                                const availableLanguages = selectedLanguages.filter(lang =>
                                    algorithmAvailability[algo.id]?.[lang]
                                );

                                return (
                                    <label
                                        key={algo.id}
                                        className={`
                                            cursor-pointer p-4 rounded-xl border-2 transition-all duration-300 
                                            ${isSelected
                                                ? 'border-blue-500 bg-blue-500/20 shadow-lg transform scale-105'
                                                : 'border-slate-600 bg-slate-700/50 hover:border-slate-500 hover:bg-slate-700/70'
                                            }
                                        `}
                                    >
                                        <input
                                            type="checkbox"
                                            value={algo.id}
                                            className="sr-only"
                                            {...register('algorithms', {
                                                required: 'Please select at least one algorithm'
                                            })}
                                        />

                                        <div className="flex items-center justify-between mb-2">
                                            <div className="text-2xl">{algo.keyIcon}</div>
                                            {isSelected && <CheckCircle className="w-5 h-5 text-blue-400" />}
                                        </div>

                                        <div className="text-white font-medium mb-1">{algo.name}</div>
                                        <div className="text-xs text-slate-300 mb-3">{algo.description}</div>

                                        <div className="flex items-center justify-between">
                                            <span className={`
                                                px-2 py-1 text-xs rounded-full 
                                                ${algo.category === 'classical'
                                                    ? 'bg-blue-600/30 text-blue-200 border border-blue-500/50'
                                                    : 'bg-orange-600/30 text-orange-200 border border-orange-500/50'
                                                }
                                            `}>
                                                {algo.category === 'classical' ? 'Classical' : 'Post-Quantum'}
                                            </span>

                                            {selectedLanguages.length > 0 && (
                                                <div className="text-xs text-slate-400">
                                                    {availableLanguages.length}/{selectedLanguages.length}
                                                </div>
                                            )}
                                        </div>

                                        {selectedLanguages.length > 0 && (
                                            <div className="flex flex-wrap gap-1 mt-2">
                                                {selectedLanguages.map(lang => (
                                                    <span
                                                        key={lang}
                                                        className={`text-xs px-2 py-1 rounded ${algorithmAvailability[algo.id]?.[lang]
                                                            ? 'bg-green-600/30 text-green-200 border border-green-500/50'
                                                            : 'bg-red-600/30 text-red-200 border border-red-500/50'
                                                            }`}
                                                    >
                                                        {lang}
                                                    </span>
                                                ))}
                                            </div>
                                        )}
                                    </label>
                                );
                            })}
                        </div>

                        {errors.algorithms && (
                            <p className="text-red-300 text-sm mt-4 flex items-center bg-red-900/20 p-3 rounded-lg border border-red-500/50">
                                <AlertTriangle className="w-4 h-4 mr-2" />
                                {errors.algorithms.message}
                            </p>
                        )}
                    </motion.div>

                    {/* Language Selection */}
                    <motion.div
                        initial={{ opacity: 0, y: 20 }}
                        animate={{ opacity: 1, y: 0 }}
                        transition={{ delay: 0.2 }}
                        className="bg-slate-800/80 backdrop-blur-lg border border-slate-600/50 rounded-xl p-6 shadow-xl"
                    >
                        <div className="flex items-center justify-between mb-6">
                            <h2 className="text-xl font-bold text-white flex items-center">
                                <Cpu className="mr-2 text-green-400" size={24} />
                                Programming Languages
                            </h2>
                            <div className="flex gap-2">
                                <button
                                    type="button"
                                    onClick={selectAllLanguages}
                                    className="px-3 py-1 text-xs bg-green-600/20 text-green-300 border border-green-500/50 rounded-lg hover:bg-green-600/30 transition-colors"
                                >
                                    Select All
                                </button>
                                <button
                                    type="button"
                                    onClick={clearAllLanguages}
                                    className="px-3 py-1 text-xs bg-red-600/20 text-red-300 border border-red-500/50 rounded-lg hover:bg-red-600/30 transition-colors flex items-center"
                                >
                                    <X size={12} className="mr-1" />
                                    Clear
                                </button>
                            </div>
                        </div>

                        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                            {languageOptions.map((lang) => {
                                const isSelected = (watchedValues.languages || []).includes(lang.id);
                                const selectedAlgorithms = watchedValues.algorithms || [];
                                const compatibleAlgorithms = selectedAlgorithms.filter(algoId =>
                                    algorithmAvailability[algoId]?.[lang.id]
                                );

                                return (
                                    <label
                                        key={lang.id}
                                        className={`
                                            cursor-pointer p-4 rounded-xl border-2 transition-all duration-300 
                                            ${isSelected
                                                ? 'border-green-500 bg-green-500/20 shadow-lg transform scale-105'
                                                : 'border-slate-600 bg-slate-700/50 hover:border-slate-500 hover:bg-slate-700/70'
                                            }
                                        `}
                                    >
                                        <input
                                            type="checkbox"
                                            value={lang.id}
                                            className="sr-only"
                                            {...register('languages', {
                                                required: 'Please select at least one language'
                                            })}
                                        />

                                        <div className="flex items-center justify-between mb-2">
                                            <div className="text-2xl">{lang.icon}</div>
                                            {isSelected && <CheckCircle className="w-5 h-5 text-green-400" />}
                                        </div>

                                        <div className="text-white font-medium mb-1">{lang.name}</div>
                                        <div className="text-xs text-slate-300 mb-3">{lang.description}</div>

                                        <div className="flex items-center justify-between mb-2">
                                            <span className="text-xs text-slate-400">
                                                {lang.algorithms} algorithms supported
                                            </span>
                                            {selectedAlgorithms.length > 0 && (
                                                <div className="text-xs text-slate-400">
                                                    {compatibleAlgorithms.length}/{selectedAlgorithms.length} compatible
                                                </div>
                                            )}
                                        </div>

                                        {selectedAlgorithms.length > 0 && (
                                            <div className="flex flex-wrap gap-1">
                                                {selectedAlgorithms.map(algo => (
                                                    <span
                                                        key={algo}
                                                        className={`text-xs px-2 py-1 rounded ${algorithmAvailability[algo]?.[lang.id]
                                                            ? 'bg-green-600/30 text-green-200 border border-green-500/50'
                                                            : 'bg-red-600/30 text-red-200 border border-red-500/50'
                                                            }`}
                                                    >
                                                        {algo}
                                                    </span>
                                                ))}
                                            </div>
                                        )}
                                    </label>
                                );
                            })}
                        </div>

                        {errors.languages && (
                            <p className="text-red-300 text-sm mt-4 flex items-center bg-red-900/20 p-3 rounded-lg border border-red-500/50">
                                <AlertTriangle className="w-4 h-4 mr-2" />
                                {errors.languages.message}
                            </p>
                        )}
                    </motion.div>

                    {/* Benchmark Configuration */}
                    <motion.div
                        initial={{ opacity: 0, y: 20 }}
                        animate={{ opacity: 1, y: 0 }}
                        transition={{ delay: 0.3 }}
                        className="bg-slate-800/80 backdrop-blur-lg border border-slate-600/50 rounded-xl p-6 shadow-xl"
                    >
                        <h2 className="text-xl font-bold text-white mb-6 flex items-center">
                            <Settings className="mr-2 text-orange-400" size={24} />
                            Benchmark Configuration
                        </h2>

                        {/* Number of Runs Section */}
                        <div className="mb-8">
                            <h3 className="text-lg font-semibold text-white mb-4 flex items-center">
                                <RotateCcw className="mr-2 text-orange-400" size={20} />
                                Number of Runs
                            </h3>

                            <div className="space-y-4">
                                <div className="flex items-center justify-between">
                                    <label className="block text-sm font-medium text-slate-200">
                                        Runs per algorithm/language combination
                                    </label>
                                    <div className="flex items-center space-x-3">
                                        <span className="text-orange-400 font-bold text-lg">
                                            {watchedValues.runs || 1}
                                        </span>
                                    </div>
                                </div>

                                <div className="relative">
                                    <input
                                        type="range"
                                        min="1"
                                        max="100"
                                        step="1"
                                        className="slider w-full"
                                        {...register('runs', {
                                            required: 'Number of runs is required',
                                            min: { value: 1, message: 'At least 1 run is required' },
                                            max: { value: 100, message: 'Maximum 100 runs allowed' }
                                        })}
                                    />
                                </div>

                                <div className="grid grid-cols-5 text-xs text-slate-400 mt-2">
                                    <span>1</span>
                                    <span className="text-center">25</span>
                                    <span className="text-center">50</span>
                                    <span className="text-center">75</span>
                                    <span className="text-right">100</span>
                                </div>

                                <div className="bg-slate-700/50 rounded-lg p-4 border border-slate-600/50">
                                    <div className="flex items-center mb-2">
                                        <Info className="w-4 h-4 text-blue-400 mr-2" />
                                        <span className="text-sm font-medium text-slate-200">
                                            Performance Impact
                                        </span>
                                    </div>
                                    <div className="text-xs text-slate-300 space-y-1">
                                        <p>• More runs provide better statistical accuracy</p>
                                        <p>• Each run tests key generation, signing/encryption, and verification/decryption</p>
                                        <p>• Total tests: {(watchedValues.algorithms || []).length} × {(watchedValues.languages || []).length} × {watchedValues.runs || 1}</p>
                                    </div>
                                </div>

                                {errors.runs && (
                                    <p className="text-red-300 text-sm flex items-center bg-red-900/20 p-3 rounded-lg border border-red-500/50">
                                        <AlertTriangle className="w-4 h-4 mr-2" />
                                        {errors.runs.message}
                                    </p>
                                )}
                            </div>
                        </div>

                        {/* Input Data Section */}
                        <div>
                            <h3 className="text-lg font-semibold text-white mb-4 flex items-center">
                                <FileText className="mr-2 text-orange-400" size={20} />
                                Input Data Configuration
                            </h3>

                            {/* Input Mode Selection */}
                            <div className="grid grid-cols-1 md:grid-cols-3 gap-3 mb-6">
                                <button
                                    type="button"
                                    onClick={() => handleInputModeChange('generated')}
                                    className={`p-4 rounded-lg border-2 transition-all ${inputMode === 'generated'
                                        ? 'border-orange-500 bg-orange-500/20 shadow-lg'
                                        : 'border-slate-600 bg-slate-700/50 hover:border-slate-500'
                                        }`}
                                >
                                    <Zap className="mx-auto mb-2 text-orange-400" size={24} />
                                    <div className="text-white font-medium">Generated Data</div>
                                    <div className="text-xs text-slate-300">Random or patterned data</div>
                                </button>

                                <button
                                    type="button"
                                    onClick={() => handleInputModeChange('text')}
                                    className={`p-4 rounded-lg border-2 transition-all ${inputMode === 'text'
                                        ? 'border-orange-500 bg-orange-500/20 shadow-lg'
                                        : 'border-slate-600 bg-slate-700/50 hover:border-slate-500'
                                        }`}
                                >
                                    <FileText className="mx-auto mb-2 text-orange-400" size={24} />
                                    <div className="text-white font-medium">Text Input</div>
                                    <div className="text-xs text-slate-300">Custom text data</div>
                                </button>

                                <label className={`cursor-pointer p-4 rounded-lg border-2 transition-all ${inputMode === 'file'
                                    ? 'border-orange-500 bg-orange-500/20 shadow-lg'
                                    : 'border-slate-600 bg-slate-700/50 hover:border-slate-500'
                                    }`}>
                                    <Upload className="mx-auto mb-2 text-orange-400" size={24} />
                                    <div className="text-white font-medium">File Upload</div>
                                    <div className="text-xs text-slate-300">Upload your own file</div>
                                    <input
                                        type="file"
                                        className="sr-only"
                                        onChange={(e) => {
                                            handleInputModeChange('file');
                                            handleFileUpload(e);
                                        }}
                                        accept=".txt,.json,.csv,.pdf,.docx"
                                    />
                                </label>
                            </div>

                            {/* Input Mode Content */}
                            {inputMode === 'generated' && (
                                <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                                    <div>
                                        <label className="block text-sm font-medium text-slate-200 mb-2">
                                            Input Size (bytes)
                                        </label>
                                        <select
                                            {...register('inputSize', {
                                                required: inputMode === 'generated' ? 'Please select input size' : false
                                            })}
                                            className="w-full p-3 bg-slate-700 border border-slate-600 rounded-lg text-white focus:border-orange-500 focus:ring-1 focus:ring-orange-500"
                                        >
                                            <option value={512}>512 bytes</option>
                                            <option value={1024}>1 KB</option>
                                            <option value={2048}>2 KB</option>
                                            <option value={4096}>4 KB</option>
                                            <option value={8192}>8 KB</option>
                                            <option value={16384}>16 KB</option>
                                            <option value={32768}>32 KB</option>
                                            <option value={65536}>64 KB</option>
                                        </select>
                                    </div>

                                    <div>
                                        <label className="block text-sm font-medium text-slate-200 mb-2">
                                            Data Type
                                        </label>
                                        <select
                                            {...register('dataType', {
                                                required: inputMode === 'generated' ? 'Please select data type' : false
                                            })}
                                            className="w-full p-3 bg-slate-700 border border-slate-600 rounded-lg text-white focus:border-orange-500 focus:ring-1 focus:ring-orange-500"
                                        >
                                            <option value="random">Random Data</option>
                                            <option value="text">Text Pattern</option>
                                            <option value="zero">Zero Fill</option>
                                        </select>
                                    </div>
                                </div>
                            )}

                            {inputMode === 'text' && (
                                <div>
                                    <label className="block text-sm font-medium text-slate-200 mb-2">
                                        Input Text
                                    </label>
                                    <textarea
                                        {...register('inputText', {
                                            required: inputMode === 'text' ? 'Please enter input text' : false,
                                            minLength: { value: 10, message: 'Text must be at least 10 characters' }
                                        })}
                                        rows={4}
                                        className="w-full p-3 bg-slate-700 border border-slate-600 rounded-lg text-white focus:border-orange-500 focus:ring-1 focus:ring-orange-500"
                                        placeholder="Enter your custom text data here..."
                                    />
                                    {errors.inputText && (
                                        <p className="text-red-300 text-sm mt-2">{errors.inputText.message}</p>
                                    )}
                                </div>
                            )}

                            {inputMode === 'file' && (
                                <div className="space-y-4">
                                    {isUploading && (
                                        <div className="bg-slate-700/50 rounded-lg p-4 border border-slate-600/50">
                                            <div className="flex items-center justify-between mb-2">
                                                <span className="text-slate-200">Uploading...</span>
                                                <span className="text-slate-400">{uploadProgress}%</span>
                                            </div>
                                            <div className="w-full bg-slate-600 rounded-full h-2">
                                                <div
                                                    className="bg-orange-500 h-2 rounded-full transition-all duration-300"
                                                    style={{ width: `${uploadProgress}%` }}
                                                />
                                            </div>
                                        </div>
                                    )}

                                    {uploadedFile && (
                                        <div className="bg-green-900/20 border border-green-500/50 rounded-lg p-4">
                                            <div className="flex items-center justify-between">
                                                <div className="flex items-center">
                                                    <CheckCircle className="w-5 h-5 text-green-400 mr-2" />
                                                    <div>
                                                        <div className="text-green-200 font-medium">{uploadedFile.name}</div>
                                                        <div className="text-green-300 text-sm">
                                                            {(uploadedFile.size / 1024).toFixed(1)} KB
                                                        </div>
                                                    </div>
                                                </div>
                                                <button
                                                    type="button"
                                                    onClick={removeUploadedFile}
                                                    className="text-red-400 hover:text-red-300 transition-colors"
                                                >
                                                    <X size={20} />
                                                </button>
                                            </div>
                                        </div>
                                    )}
                                </div>
                            )}
                        </div>
                    </motion.div>

                    {/* Start Benchmark Section */}
                    <motion.div
                        initial={{ opacity: 0, y: 20 }}
                        animate={{ opacity: 1, y: 0 }}
                        transition={{ delay: 0.4 }}
                        className="bg-slate-800/80 backdrop-blur-lg border border-slate-600/50 rounded-xl p-6 shadow-xl"
                    >
                        <div className="text-center">
                            <button
                                type="submit"
                                disabled={disabled}
                                className={`
                                    px-8 py-4 rounded-xl font-semibold text-lg flex items-center justify-center space-x-3 transition-all duration-300 min-w-[250px] mx-auto
                                    ${disabled
                                        ? 'bg-slate-600 text-slate-400 cursor-not-allowed'
                                        : 'bg-gradient-to-r from-blue-600 to-purple-600 text-white hover:from-blue-700 hover:to-purple-700 hover:scale-105 hover:shadow-lg'
                                    }
                                `}
                            >
                                {isStarting ? (
                                    <>
                                        <div className="animate-spin rounded-full h-5 w-5 border-b-2 border-white"></div>
                                        Starting Benchmark...
                                    </>
                                ) : (
                                    <>
                                        <Play size={20} />
                                        Start Benchmark
                                        {(watchedValues.algorithms || []).length > 0 && (watchedValues.languages || []).length > 0 && (
                                            <span className="text-sm opacity-75">
                                                ({(watchedValues.algorithms || []).length}×{(watchedValues.languages || []).length}×{watchedValues.runs || 1} tests)
                                            </span>
                                        )}
                                    </>
                                )}
                            </button>
                        </div>

                        {/* Quick Start Suggestions */}
                        {(watchedValues.algorithms || []).length === 0 && (watchedValues.languages || []).length === 0 && (
                            <div className="mt-6 text-center">
                                <div className="text-slate-300 mb-3 flex items-center justify-center">
                                    <Target className="w-4 h-4 mr-2" />
                                    Quick start suggestions:
                                </div>
                                <div className="flex flex-wrap justify-center gap-2">
                                    <button
                                        type="button"
                                        onClick={() => {
                                            setValue('algorithms', ['RSA-KEM', 'Ed25519']);
                                            setValue('languages', ['python']);
                                            setValue('runs', 5);
                                        }}
                                        className="px-3 py-2 text-sm bg-blue-600/20 text-blue-300 border border-blue-500/50 rounded-lg hover:bg-blue-600/30 transition-colors"
                                    >
                                        🚀 Quick Test (5 runs)
                                    </button>
                                    <button
                                        type="button"
                                        onClick={() => {
                                            setValue('algorithms', ['RSA-KEM', 'RSA-PSS', 'ML-KEM', 'ML-DSA']);
                                            setValue('languages', ['python', 'go']);
                                            setValue('runs', 10);
                                        }}
                                        className="px-3 py-2 text-sm bg-purple-600/20 text-purple-300 border border-purple-500/50 rounded-lg hover:bg-purple-600/30 transition-colors"
                                    >
                                        🔬 Comprehensive (10 runs)
                                    </button>
                                    <button
                                        type="button"
                                        onClick={() => {
                                            setValue('algorithms', algorithmOptions.map(a => a.id));
                                            setValue('languages', languageOptions.map(l => l.id));
                                            setValue('runs', 25);
                                        }}
                                        className="px-3 py-2 text-sm bg-orange-600/20 text-orange-300 border border-orange-500/50 rounded-lg hover:bg-orange-600/30 transition-colors"
                                    >
                                        🏆 Full Suite (25 runs)
                                    </button>
                                </div>
                            </div>
                        )}

                    </motion.div>
                </form>
            </div>

            {/* Custom CSS for better slider styling */}
            <style jsx>{`
                .slider {
                    -webkit-appearance: none;
                    appearance: none;
                    background: #475569;
                    outline: none;
                    border-radius: 6px;
                    height: 12px;
                }
                .slider::-webkit-slider-thumb {
                    -webkit-appearance: none;
                    appearance: none;
                    width: 24px;
                    height: 24px;
                    border-radius: 50%;
                    background: #f97316;
                    cursor: pointer;
                    border: 3px solid #fff;
                    box-shadow: 0 2px 6px rgba(0, 0, 0, 0.3);
                    transition: all 0.2s ease;
                }
                .slider::-webkit-slider-thumb:hover {
                    background: #ea580c;
                    transform: scale(1.1);
                }
                .slider::-moz-range-thumb {
                    width: 24px;
                    height: 24px;
                    border-radius: 50%;
                    background: #f97316;
                    cursor: pointer;
                    border: 3px solid #fff;
                    box-shadow: 0 2px 6px rgba(0, 0, 0, 0.3);
                    transition: all 0.2s ease;
                }
                .slider::-moz-range-thumb:hover {
                    background: #ea580c;
                    transform: scale(1.1);
                }
                .slider::-moz-range-track {
                    background: #475569;
                    height: 12px;
                    border-radius: 6px;
                }
            `}</style>
        </div>
    );
};

export default ConfigurationPage;