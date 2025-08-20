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
    Cpu,
    X,
    CheckCircle,
    Settings
} from 'lucide-react';

import { apiService } from '../../services/api';

const ConfigurationPage = ({ onBenchmarkStart }) => {
    // Form management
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
            runs: 50,
            algorithms: ['RSA-KEM', 'ML-KEM'],
            languages: ['python'],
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
    const [estimatedDuration, setEstimatedDuration] = useState(30);

    // Watch form values for real-time updates
    const watchedValues = watch();
    const disabled = !isValid || isStarting || isUploading;

    // Configuration options
    const algorithmOptions = [
        {
            id: 'RSA-KEM',
            name: 'RSA-KEM',
            description: 'RSA Key Encapsulation',
            category: 'classical',
            icon: Shield
        },
        {
            id: 'RSA-PSS',
            name: 'RSA-PSS',
            description: 'RSA Probabilistic Signature',
            category: 'classical',
            icon: Shield
        },
        {
            id: 'ECDH',
            name: 'ECDH',
            description: 'Elliptic Curve Diffie-Hellman',
            category: 'classical',
            icon: Shield
        },
        {
            id: 'Ed25519',
            name: 'Ed25519',
            description: 'Edwards Curve Signatures',
            category: 'classical',
            icon: Shield
        },
        {
            id: 'ML-KEM',
            name: 'ML-KEM',
            description: 'Module-Lattice KEM',
            category: 'postquantum',
            icon: Cpu
        },
        {
            id: 'ML-DSA',
            name: 'ML-DSA',
            description: 'Module-Lattice DSA',
            category: 'postquantum',
            icon: Cpu
        },
        {
            id: 'Falcon',
            name: 'Falcon',
            description: 'Fast Fourier Lattice-based',
            category: 'postquantum',
            icon: Cpu
        },
        {
            id: 'SPHINCS+',
            name: 'SPHINCS+',
            description: 'Hash-based Signatures',
            category: 'postquantum',
            icon: Cpu
        }
    ];

    const languageOptions = [
        { id: 'python', name: 'Python', icon: '🐍', color: 'bg-blue-500' },
        { id: 'go', name: 'Go', icon: '🔵', color: 'bg-cyan-500' },
        { id: 'rust', name: 'Rust', icon: '🦀', color: 'bg-orange-500' }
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

    // Estimate duration based on configuration
    React.useEffect(() => {
        const runs = parseInt(watchedValues.runs) || 1;
        const algorithmCount = watchedValues.algorithms?.length || 1;
        const languageCount = watchedValues.languages?.length || 1;

        const baseTime = 10; // seconds per algorithm per language
        const totalTime = runs * algorithmCount * languageCount * baseTime / 60; // in minutes

        setEstimatedDuration(Math.max(1, Math.round(totalTime)));
    }, [watchedValues.runs, watchedValues.algorithms, watchedValues.languages]);

    return (
        <div className="min-h-screen bg-gradient-to-br from-dark-900 via-dark-800 to-blue-900/20">
            <div className="container mx-auto px-4 py-8">
                <motion.div
                    initial={{ opacity: 0, y: -20 }}
                    animate={{ opacity: 1, y: 0 }}
                    className="text-center mb-8"
                >
                    <h1 className="text-4xl font-bold text-white mb-4">
                        🔐 Cryptographic Benchmark Configuration
                    </h1>
                    <p className="text-gray-300 text-lg max-w-2xl mx-auto">
                        Configure your cryptographic performance benchmarks across multiple algorithms and languages
                    </p>
                </motion.div>

                <form onSubmit={handleSubmit(onSubmit)} className="max-w-4xl mx-auto space-y-8">

                    {/* Algorithm Selection */}
                    <motion.div
                        initial={{ opacity: 0, y: 20 }}
                        animate={{ opacity: 1, y: 0 }}
                        transition={{ delay: 0.1 }}
                        className="glass-dark p-6"
                    >
                        <h2 className="text-xl font-bold text-white mb-4 flex items-center">
                            <Shield className="mr-2 text-indigo-400" size={24} />
                            Cryptographic Algorithms
                        </h2>

                        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
                            {algorithmOptions.map((algorithm) => {
                                const Icon = algorithm.icon;
                                return (
                                    <label
                                        key={algorithm.id}
                                        className="relative flex flex-col items-center p-4 rounded-lg border-2 border-gray-600 hover:border-indigo-400 transition-all cursor-pointer group"
                                    >
                                        <input
                                            type="checkbox"
                                            value={algorithm.id}
                                            {...register('algorithms', {
                                                required: 'At least one algorithm must be selected'
                                            })}
                                            className="sr-only"
                                        />
                                        <Icon className={`mb-2 ${algorithm.category === 'postquantum' ? 'text-orange-400' : 'text-blue-400'}`} size={24} />
                                        <span className="text-white font-medium text-center">{algorithm.name}</span>
                                        <span className="text-xs text-gray-400 text-center">{algorithm.description}</span>

                                        {/* Checkbox indicator */}
                                        <div className="absolute top-2 right-2 w-5 h-5 rounded border-2 border-gray-400 group-has-[:checked]:bg-indigo-500 group-has-[:checked]:border-indigo-500 flex items-center justify-center">
                                            <CheckCircle className="w-3 h-3 text-white opacity-0 group-has-[:checked]:opacity-100" />
                                        </div>
                                    </label>
                                );
                            })}
                        </div>
                        {errors.algorithms && (
                            <p className="text-red-400 text-sm mt-2">{errors.algorithms.message}</p>
                        )}
                    </motion.div>

                    {/* Language Selection */}
                    <motion.div
                        initial={{ opacity: 0, y: 20 }}
                        animate={{ opacity: 1, y: 0 }}
                        transition={{ delay: 0.2 }}
                        className="glass-dark p-6"
                    >
                        <h2 className="text-xl font-bold text-white mb-4 flex items-center">
                            <Users className="mr-2 text-indigo-400" size={24} />
                            Programming Languages
                        </h2>

                        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                            {languageOptions.map((language) => (
                                <label
                                    key={language.id}
                                    className="relative flex items-center p-4 rounded-lg border-2 border-gray-600 hover:border-indigo-400 transition-all cursor-pointer group"
                                >
                                    <input
                                        type="checkbox"
                                        value={language.id}
                                        {...register('languages', {
                                            required: 'At least one language must be selected'
                                        })}
                                        className="sr-only"
                                    />
                                    <div className={`w-3 h-3 rounded-full ${language.color} mr-3`} />
                                    <span className="text-2xl mr-2">{language.icon}</span>
                                    <span className="text-white font-medium">{language.name}</span>

                                    {/* Checkbox indicator */}
                                    <div className="absolute top-2 right-2 w-5 h-5 rounded border-2 border-gray-400 group-has-[:checked]:bg-indigo-500 group-has-[:checked]:border-indigo-500 flex items-center justify-center">
                                        <CheckCircle className="w-3 h-3 text-white opacity-0 group-has-[:checked]:opacity-100" />
                                    </div>
                                </label>
                            ))}
                        </div>
                        {errors.languages && (
                            <p className="text-red-400 text-sm mt-2">{errors.languages.message}</p>
                        )}
                    </motion.div>

                    {/* Benchmark Configuration (fusionnée) */}
                    <motion.div
                        initial={{ opacity: 0, y: 20 }}
                        animate={{ opacity: 1, y: 0 }}
                        transition={{ delay: 0.3 }}
                        className="glass-dark p-6"
                    >
                        <h2 className="text-xl font-bold text-white mb-6 flex items-center">
                            <Settings className="mr-2 text-indigo-400" size={24} />
                            Benchmark Configuration
                        </h2>

                        {/* Number of Runs */}
                        <div className="mb-6">
                            <label className="block text-sm font-medium text-gray-300 mb-2">
                                Number of Runs
                            </label>
                            <input
                                type="number"
                                min="1"
                                max="1000"
                                {...register('runs', {
                                    required: 'Number of runs is required',
                                    min: { value: 1, message: 'Minimum 1 run' },
                                    max: { value: 1000, message: 'Maximum 1000 runs' }
                                })}
                                className="w-full max-w-xs bg-dark-700 border border-gray-600 rounded-lg px-3 py-2 text-white focus:border-blue-500 focus:outline-none"
                            />
                            {errors.runs && (
                                <p className="text-red-400 text-sm mt-1">{errors.runs.message}</p>
                            )}
                        </div>

                        {/* Input Data Section */}
                        <div>
                            <h3 className="text-lg font-semibold text-white mb-4 flex items-center">
                                <FileText className="mr-2 text-indigo-400" size={20} />
                                Input Data Configuration
                            </h3>

                            {/* Input Mode Selection */}
                            <div className="grid grid-cols-1 md:grid-cols-3 gap-3 mb-6">
                                <button
                                    type="button"
                                    onClick={() => handleInputModeChange('generated')}
                                    className={`p-4 rounded-lg border-2 transition-all ${inputMode === 'generated'
                                        ? 'border-indigo-500 bg-indigo-500/20'
                                        : 'border-gray-600 bg-dark-700/50 hover:border-gray-500'
                                        }`}
                                >
                                    <Zap className="mx-auto mb-2 text-indigo-400" size={24} />
                                    <div className="text-white font-medium">Generated</div>
                                    <div className="text-xs text-gray-400">Random data</div>
                                </button>

                                <button
                                    type="button"
                                    onClick={() => handleInputModeChange('text')}
                                    className={`p-4 rounded-lg border-2 transition-all ${inputMode === 'text'
                                        ? 'border-indigo-500 bg-indigo-500/20'
                                        : 'border-gray-600 bg-dark-700/50 hover:border-gray-500'
                                        }`}
                                >
                                    <FileText className="mx-auto mb-2 text-indigo-400" size={24} />
                                    <div className="text-white font-medium">Text Input</div>
                                    <div className="text-xs text-gray-400">Custom text</div>
                                </button>

                                <label className={`cursor-pointer p-4 rounded-lg border-2 transition-all ${inputMode === 'file'
                                    ? 'border-indigo-500 bg-indigo-500/20'
                                    : 'border-gray-600 bg-dark-700/50 hover:border-gray-500'
                                    }`}>
                                    <Upload className="mx-auto mb-2 text-indigo-400" size={24} />
                                    <div className="text-white font-medium">File Upload</div>
                                    <div className="text-xs text-gray-400">Upload file</div>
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
                                    {/* Input Size - SEULEMENT pour les données générées */}
                                    <div>
                                        <label className="block text-sm font-medium text-gray-300 mb-2">
                                            Input Size (bytes)
                                        </label>
                                        <select
                                            {...register('inputSize', {
                                                required: inputMode === 'generated' ? 'Input size is required' : false
                                            })}
                                            className="w-full bg-dark-700 border border-gray-600 rounded-lg px-3 py-2 text-white focus:border-blue-500 focus:outline-none"
                                        >
                                            <option value="256">256 bytes</option>
                                            <option value="512">512 bytes</option>
                                            <option value="1024">1 KB</option>
                                            <option value="2048">2 KB</option>
                                            <option value="4096">4 KB</option>
                                            <option value="8192">8 KB</option>
                                            <option value="16384">16 KB</option>
                                        </select>
                                        {errors.inputSize && (
                                            <p className="text-red-400 text-sm mt-1">{errors.inputSize.message}</p>
                                        )}
                                    </div>

                                    {/* Data Type */}
                                    <div>
                                        <label className="block text-sm font-medium text-gray-300 mb-2">
                                            Data Type
                                        </label>
                                        <select
                                            {...register('dataType')}
                                            className="w-full bg-dark-700 border border-gray-600 rounded-lg px-3 py-2 text-white focus:border-blue-500 focus:outline-none"
                                        >
                                            <option value="random">Random bytes</option>
                                            <option value="text">Text pattern</option>
                                            <option value="zero">Zero bytes</option>
                                        </select>
                                    </div>
                                </div>
                            )}

                            {inputMode === 'text' && (
                                <div>
                                    <label className="block text-sm font-medium text-gray-300 mb-2">
                                        Text to Benchmark
                                    </label>
                                    <textarea
                                        {...register('inputText', {
                                            required: inputMode === 'text' ? 'Text input is required' : false
                                        })}
                                        rows={4}
                                        className="w-full bg-dark-700 border border-gray-600 rounded-lg px-3 py-2 text-white focus:border-blue-500 focus:outline-none"
                                        placeholder="Enter your text here..."
                                    />
                                    {errors.inputText && (
                                        <p className="text-red-400 text-sm mt-1">{errors.inputText.message}</p>
                                    )}
                                </div>
                            )}

                            {inputMode === 'file' && (
                                <div>
                                    {isUploading ? (
                                        <div className="text-center py-8">
                                            <div className="text-blue-400 mb-2">Uploading...</div>
                                            <div className="w-full bg-dark-700 rounded-full h-2">
                                                <div
                                                    className="bg-blue-500 h-2 rounded-full transition-all duration-300"
                                                    style={{ width: `${uploadProgress}%` }}
                                                />
                                            </div>
                                            <div className="text-sm text-gray-400 mt-1">{uploadProgress}%</div>
                                        </div>
                                    ) : uploadedFile ? (
                                        <div className="bg-dark-700 rounded-lg p-4">
                                            <div className="flex items-center justify-between">
                                                <div>
                                                    <div className="text-white font-medium">{uploadedFile.name}</div>
                                                    <div className="text-sm text-gray-400">
                                                        {(uploadedFile.size / 1024).toFixed(1)} KB
                                                    </div>
                                                    {uploadedFile.analysis && (
                                                        <div className="text-xs text-gray-500 mt-1">
                                                            Estimated benchmark time: {uploadedFile.analysis.estimated_benchmark_time}
                                                        </div>
                                                    )}
                                                </div>
                                                <button
                                                    type="button"
                                                    onClick={removeUploadedFile}
                                                    className="text-red-400 hover:text-red-300"
                                                >
                                                    <X size={20} />
                                                </button>
                                            </div>
                                        </div>
                                    ) : (
                                        <div className="text-center py-8 text-gray-400">
                                            <Upload className="mx-auto mb-2" size={32} />
                                            <div>Click above to upload a file</div>
                                            <div className="text-xs mt-1">Supported: .txt, .json, .csv, .pdf, .docx (max 10MB)</div>
                                        </div>
                                    )}
                                </div>
                            )}
                        </div>
                    </motion.div>

                    {/* Summary & Launch */}
                    <motion.div
                        initial={{ opacity: 0, y: 20 }}
                        animate={{ opacity: 1, y: 0 }}
                        transition={{ delay: 0.4 }}
                        className="glass-dark p-6"
                    >
                        <h2 className="text-xl font-bold text-white mb-4 flex items-center">
                            <Clock className="mr-2 text-indigo-400" size={24} />
                            Benchmark Summary
                        </h2>

                        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 mb-6">
                            <div className="text-center p-4 bg-dark-700/50 rounded-lg">
                                <div className="text-2xl font-bold text-blue-400">
                                    {watchedValues.algorithms?.length || 0}
                                </div>
                                <div className="text-sm text-gray-400">Algorithms</div>
                            </div>
                            <div className="text-center p-4 bg-dark-700/50 rounded-lg">
                                <div className="text-2xl font-bold text-cyan-400">
                                    {watchedValues.languages?.length || 0}
                                </div>
                                <div className="text-sm text-gray-400">Languages</div>
                            </div>
                            <div className="text-center p-4 bg-dark-700/50 rounded-lg">
                                <div className="text-2xl font-bold text-orange-400">
                                    ~{estimatedDuration}min
                                </div>
                                <div className="text-sm text-gray-400">Est. Duration</div>
                            </div>
                        </div>

                        <div className="flex justify-center">
                            <button
                                type="submit"
                                disabled={disabled}
                                className={`
                                    flex items-center gap-3 px-8 py-4 rounded-lg font-semibold text-lg
                                    transition-all duration-200 transform
                                    ${disabled
                                        ? 'bg-gray-600 text-gray-400 cursor-not-allowed'
                                        : 'bg-gradient-to-r from-indigo-600 to-purple-600 text-white hover:from-indigo-700 hover:to-purple-700 hover:scale-105 hover:shadow-lg'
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
                                    </>
                                )}
                            </button>
                        </div>
                    </motion.div>
                </form>
            </div>
        </div>
    );
};

export default ConfigurationPage;