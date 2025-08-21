import React, { useState, useEffect } from 'react';
import { useParams, useNavigate } from 'react-router-dom';
import { motion, AnimatePresence } from 'framer-motion';
import {
    ArrowLeft, Download, BarChart3, Clock, Cpu, Languages,
    Key, Shield, Zap, Activity, TrendingUp, Database,
    Lock, Unlock, Timer, HardDrive, Eye, EyeOff
} from 'lucide-react';

const ResultsPage = () => {
    const { benchmarkId } = useParams();
    const navigate = useNavigate();
    const [results, setResults] = useState(null);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState(null);
    const [activeSection, setActiveSection] = useState('kem');

    useEffect(() => {
        if (benchmarkId) {
            fetchResults();
        }
    }, [benchmarkId]);

    const fetchResults = async () => {
        try {
            setLoading(true);
            const response = await fetch(`/api/results/${benchmarkId}`);
            const data = await response.json();

            if (data.success) {
                setResults(data.data);
            } else {
                setError(data.error || 'Failed to load results');
            }
        } catch (err) {
            setError('Network error while fetching results');
        } finally {
            setLoading(false);
        }
    };

    const formatTime = (seconds) => {
        if (!seconds || seconds === 0) return '0.000000s';
        return `${parseFloat(seconds).toFixed(6)}s`;
    };

    const formatSize = (bytes) => {
        if (!bytes || bytes === 0) return '0 bytes';
        const units = ['bytes', 'KB', 'MB'];
        let size = bytes;
        let unitIndex = 0;

        while (size >= 1024 && unitIndex < units.length - 1) {
            size /= 1024;
            unitIndex++;
        }

        return `${size.toFixed(unitIndex === 0 ? 0 : 1)} ${units[unitIndex]}`;
    };

    // Calculate global statistics from actual data
    const calculateGlobalStats = () => {
        if (!results?.all_results || results.all_results.length === 0) {
            return {
                totalAlgorithms: 0,
                totalTime: 0,
                languages: 0,
                kemMetrics: { count: 0, avgOverhead: 0 },
                performance: { fastest: null, slowest: null }
            };
        }

        const allResults = results.all_results;
        const uniqueAlgorithms = [...new Set(allResults.map(r => r.algorithm))];
        const uniqueLanguages = [...new Set(allResults.map(r => r.language))];

        // Calculate total time
        let totalTime = 0;
        allResults.forEach(r => {
            totalTime += (r.keygen_avg || 0);
            totalTime += (r.sign_avg || r.encrypt_avg || 0);
            totalTime += (r.verify_avg || r.decrypt_avg || 0);
        });

        // KEM specific metrics
        const kemResults = allResults.filter(r =>
            r.subtype === 'KEM' ||
            r.algorithm?.includes('KEM') ||
            r.algorithm?.includes('ECDH') ||
            r.algorithm?.includes('Kyber')
        );

        const avgOverhead = kemResults.length > 0
            ? kemResults.reduce((sum, r) => sum + (r.ciphertext_overhead_bytes || 0), 0) / kemResults.length
            : 0;

        // Performance analysis
        const timings = allResults.map(r => {
            const totalOpTime = (r.keygen_avg || 0) + (r.sign_avg || r.encrypt_avg || 0) + (r.verify_avg || r.decrypt_avg || 0);
            return { algorithm: r.algorithm, language: r.language, time: totalOpTime };
        }).filter(t => t.time > 0);

        const fastest = timings.length > 0 ? timings.reduce((min, curr) => curr.time < min.time ? curr : min) : null;
        const slowest = timings.length > 0 ? timings.reduce((max, curr) => curr.time > max.time ? curr : max) : null;

        return {
            totalAlgorithms: uniqueAlgorithms.length,
            totalTime,
            languages: uniqueLanguages.length,
            kemMetrics: {
                count: kemResults.length,
                avgOverhead
            },
            performance: { fastest, slowest }
        };
    };

    const globalStats = calculateGlobalStats();

    const renderKEMMetrics = (result) => {
        if (result.subtype !== 'KEM' && !result.algorithm?.includes('KEM') && !result.algorithm?.includes('ECDH') && !result.algorithm?.includes('Kyber')) {
            return null;
        }

        const efficiency = result.ciphertext_overhead_bytes > 0 && result.ciphertext_size_bytes > 0
            ? ((result.shared_secret_size_bytes / result.ciphertext_size_bytes) * 100).toFixed(1)
            : 100;

        const overheadPercentage = result.ciphertext_overhead_bytes > 0 && result.shared_secret_size_bytes > 0
            ? ((result.ciphertext_overhead_bytes / result.shared_secret_size_bytes) * 100).toFixed(1)
            : 0;

        return (
            <div className="space-y-1">
                <div className="flex items-center space-x-2">
                    <Key className="w-3 h-3 text-yellow-400" />
                    <span className="text-sm">{formatSize(result.shared_secret_size_bytes)}</span>
                </div>
                <div className="text-xs text-gray-400">
                    +{formatSize(result.ciphertext_overhead_bytes)} overhead ({overheadPercentage}%)
                </div>
                <div className="text-xs text-green-400">
                    Efficiency: {efficiency}%
                </div>
            </div>
        );
    };

    // Filter results by category
    const getKEMResults = () => {
        if (!results?.all_results) return [];
        return results.all_results.filter(r =>
            r.subtype === 'KEM' ||
            r.algorithm?.includes('KEM') ||
            r.algorithm?.includes('ECDH') ||
            r.algorithm?.includes('Kyber')
        );
    };

    const getSignatureResults = () => {
        if (!results?.all_results) return [];
        return results.all_results.filter(r =>
            r.subtype === 'Signature' ||
            r.algorithm?.includes('PSS') ||
            r.algorithm?.includes('Ed25519') ||
            r.algorithm?.includes('Dilithium') ||
            r.algorithm?.includes('Falcon') ||
            r.algorithm?.includes('SPHINCS')
        );
    };

    if (loading) {
        return (
            <div className="min-h-screen bg-gradient-to-br from-gray-900 via-blue-900 to-purple-900 flex items-center justify-center">
                <div className="text-center">
                    <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-blue-400 mx-auto mb-4"></div>
                    <div className="text-white">Loading benchmark results...</div>
                </div>
            </div>
        );
    }

    if (error) {
        return (
            <div className="min-h-screen bg-gradient-to-br from-gray-900 via-blue-900 to-purple-900 flex items-center justify-center">
                <div className="text-center text-red-400">
                    <div className="text-xl mb-4">Error loading results</div>
                    <div className="text-sm">{error}</div>
                    <button
                        onClick={() => navigate('/')}
                        className="mt-4 px-4 py-2 bg-blue-600 text-white rounded hover:bg-blue-700"
                    >
                        Back to Home
                    </button>
                </div>
            </div>
        );
    }

    const kemResults = getKEMResults();
    const signatureResults = getSignatureResults();

    return (
        <div className="min-h-screen bg-gradient-to-br from-gray-900 via-blue-900 to-purple-900">
            <div className="container mx-auto px-4 py-8">
                {/* Header */}
                <motion.div
                    initial={{ opacity: 0, y: -20 }}
                    animate={{ opacity: 1, y: 0 }}
                    className="mb-8"
                >
                    <div className="flex items-center justify-between mb-6">
                        <button
                            onClick={() => navigate('/')}
                            className="flex items-center space-x-2 text-blue-400 hover:text-blue-300 transition-colors"
                        >
                            <ArrowLeft className="w-5 h-5" />
                            <span>Back to Home</span>
                        </button>
                        <div className="flex items-center space-x-4">
                            <button className="glass px-4 py-2 text-blue-400 hover:text-blue-300 transition-colors flex items-center space-x-2">
                                <Download className="w-4 h-4" />
                                <span>Export Results</span>
                            </button>
                        </div>
                    </div>

                    <h1 className="text-3xl font-bold text-white mb-2">
                        Benchmark Results
                    </h1>
                    <p className="text-gray-300">
                        Benchmark ID: <span className="font-mono text-blue-400">{benchmarkId}</span>
                    </p>
                </motion.div>

                {/* Global Statistics */}
                <motion.div
                    initial={{ opacity: 0, y: 20 }}
                    animate={{ opacity: 1, y: 0 }}
                    className="grid grid-cols-1 lg:grid-cols-5 gap-6 mb-8"
                >
                    <div className="glass p-6">
                        <h3 className="text-lg font-semibold mb-4 flex items-center">
                            <BarChart3 className="w-5 h-5 mr-2 text-blue-400" />
                            Global Statistics
                        </h3>
                        <div className="space-y-3">
                            <div className="flex justify-between">
                                <span>Total Algorithms:</span>
                                <span className="text-blue-400 font-mono">{globalStats.totalAlgorithms}</span>
                            </div>
                            <div className="flex justify-between">
                                <span>Total Time:</span>
                                <span className="text-green-400 font-mono">{formatTime(globalStats.totalTime)}</span>
                            </div>
                            <div className="flex justify-between">
                                <span>Languages:</span>
                                <span className="text-purple-400 font-mono">{globalStats.languages}</span>
                            </div>
                        </div>
                    </div>

                    <div className="glass p-6">
                        <h3 className="text-lg font-semibold mb-4 flex items-center">
                            <Key className="w-5 h-5 mr-2 text-yellow-400" />
                            KEM Metrics
                        </h3>
                        <div className="space-y-3">
                            <div className="flex justify-between">
                                <span>KEM Algorithms:</span>
                                <span className="text-yellow-400 font-mono">{globalStats.kemMetrics.count}</span>
                            </div>
                            <div className="flex justify-between">
                                <span>Avg Overhead:</span>
                                <span className="text-orange-400 font-mono">{formatSize(globalStats.kemMetrics.avgOverhead)}</span>
                            </div>
                        </div>
                    </div>

                    <div className="glass p-6 col-span-1 lg:col-span-3">
                        <h3 className="text-lg font-semibold mb-4 flex items-center">
                            <Zap className="w-5 h-5 mr-2 text-green-400" />
                            Performance
                        </h3>
                        <div className="grid grid-cols-2 gap-4">
                            <div>
                                <div className="text-sm text-gray-400 mb-1">Fastest:</div>
                                <div className="text-green-400 font-mono text-sm">
                                    {globalStats.performance.fastest ?
                                        `${globalStats.performance.fastest.algorithm} (${globalStats.performance.fastest.language})` :
                                        'N/A'
                                    }
                                </div>
                                <div className="text-xs text-gray-500">
                                    {globalStats.performance.fastest ? formatTime(globalStats.performance.fastest.time) : ''}
                                </div>
                            </div>
                            <div>
                                <div className="text-sm text-gray-400 mb-1">Slowest:</div>
                                <div className="text-red-400 font-mono text-sm">
                                    {globalStats.performance.slowest ?
                                        `${globalStats.performance.slowest.algorithm} (${globalStats.performance.slowest.language})` :
                                        'N/A'
                                    }
                                </div>
                                <div className="text-xs text-gray-500">
                                    {globalStats.performance.slowest ? formatTime(globalStats.performance.slowest.time) : ''}
                                </div>
                            </div>
                        </div>
                    </div>
                </motion.div>

                {/* Navigation Tabs */}
                <div className="flex space-x-4 mb-6">
                    <button
                        onClick={() => setActiveSection('kem')}
                        className={`px-6 py-3 rounded-lg transition-all ${activeSection === 'kem'
                                ? 'bg-blue-600 text-white'
                                : 'glass text-gray-300 hover:text-white'
                            }`}
                    >
                        <Key className="w-4 h-4 inline mr-2" />
                        Key Encapsulation ({kemResults.length})
                    </button>
                    <button
                        onClick={() => setActiveSection('signatures')}
                        className={`px-6 py-3 rounded-lg transition-all ${activeSection === 'signatures'
                                ? 'bg-blue-600 text-white'
                                : 'glass text-gray-300 hover:text-white'
                            }`}
                    >
                        <Shield className="w-4 h-4 inline mr-2" />
                        Digital Signatures ({signatureResults.length})
                    </button>
                </div>

                {/* KEM Analysis Section */}
                {activeSection === 'kem' && (
                    <motion.div
                        initial={{ opacity: 0, y: 20 }}
                        animate={{ opacity: 1, y: 0 }}
                        className="space-y-6"
                    >
                        <div className="glass p-6">
                            <h2 className="text-2xl font-bold text-white mb-6 flex items-center">
                                <Key className="w-6 h-6 mr-3 text-yellow-400" />
                                Key Encapsulation Mechanisms (KEM) Analysis
                            </h2>
                            <p className="text-gray-300 mb-6">
                                Detailed comparison of KEM algorithms in terms of efficiency, overhead and performance.
                            </p>

                            <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-6">
                                <div className="text-center p-4 glass">
                                    <div className="text-2xl font-bold text-blue-400">{kemResults.length}</div>
                                    <div className="text-sm text-gray-400">KEM Algorithms</div>
                                </div>
                                <div className="text-center p-4 glass">
                                    <div className="text-2xl font-bold text-yellow-400">32 bytes</div>
                                    <div className="text-sm text-gray-400">Average Secret</div>
                                </div>
                                <div className="text-center p-4 glass">
                                    <div className="text-2xl font-bold text-orange-400">
                                        {formatSize(globalStats.kemMetrics.avgOverhead)}
                                    </div>
                                    <div className="text-sm text-gray-400">Average Overhead</div>
                                </div>
                                <div className="text-center p-4 glass">
                                    <div className="text-2xl font-bold text-green-400">{globalStats.languages}</div>
                                    <div className="text-sm text-gray-400">Languages</div>
                                </div>
                            </div>

                            <h3 className="text-xl font-semibold text-white mb-4">Detailed KEM Comparison</h3>

                            <div className="overflow-x-auto">
                                <table className="w-full text-sm">
                                    <thead>
                                        <tr className="border-b border-gray-700">
                                            <th className="text-left p-3 text-gray-300">Algorithm</th>
                                            <th className="text-left p-3 text-gray-300">Language</th>
                                            <th className="text-left p-3 text-gray-300">Shared Secret</th>
                                            <th className="text-left p-3 text-gray-300">Total Ciphertext</th>
                                            <th className="text-left p-3 text-gray-300">Overhead</th>
                                            <th className="text-left p-3 text-gray-300">Efficiency</th>
                                            <th className="text-left p-3 text-gray-300">Performance</th>
                                        </tr>
                                    </thead>
                                    <tbody className="divide-y divide-gray-800">
                                        {kemResults.map((result, index) => {
                                            const efficiency = result.shared_secret_size_bytes && result.ciphertext_size_bytes
                                                ? ((result.shared_secret_size_bytes / result.ciphertext_size_bytes) * 100).toFixed(1)
                                                : 100;

                                            const overheadPercent = result.ciphertext_overhead_bytes && result.shared_secret_size_bytes
                                                ? ((result.ciphertext_overhead_bytes / result.shared_secret_size_bytes) * 100).toFixed(1)
                                                : 0;

                                            const totalTime = (result.keygen_avg || 0) + (result.encrypt_avg || 0) + (result.decrypt_avg || 0);

                                            return (
                                                <tr key={index} className="hover:bg-gray-800/50 transition-colors">
                                                    <td className="p-3">
                                                        <div className="font-medium text-white">{result.algorithm}</div>
                                                        <div className="text-xs text-gray-400 flex items-center mt-1">
                                                            {result.type === 'Classical' ? (
                                                                <Shield className="w-3 h-3 mr-1 text-blue-400" />
                                                            ) : (
                                                                <Lock className="w-3 h-3 mr-1 text-purple-400" />
                                                            )}
                                                            {result.type}
                                                        </div>
                                                    </td>
                                                    <td className="p-3">
                                                        <span className="px-2 py-1 bg-gray-700 rounded text-xs font-mono">
                                                            {result.language}
                                                        </span>
                                                    </td>
                                                    <td className="p-3 text-yellow-400 font-mono">
                                                        {formatSize(result.shared_secret_size_bytes)}
                                                    </td>
                                                    <td className="p-3 text-blue-400 font-mono">
                                                        {formatSize(result.ciphertext_size_bytes)}
                                                    </td>
                                                    <td className="p-3">
                                                        <div className="text-orange-400 font-mono">
                                                            {formatSize(result.ciphertext_overhead_bytes)}
                                                        </div>
                                                        <div className="text-xs text-gray-400">
                                                            {overheadPercent}%
                                                        </div>
                                                    </td>
                                                    <td className="p-3">
                                                        <div className="text-green-400 font-mono">{efficiency}%</div>
                                                        <div className="w-full bg-gray-700 rounded-full h-1 mt-1">
                                                            <div
                                                                className="bg-green-500 h-1 rounded-full"
                                                                style={{ width: `${efficiency}%` }}
                                                            ></div>
                                                        </div>
                                                    </td>
                                                    <td className="p-3">
                                                        <div className="text-white font-mono text-sm">{formatTime(totalTime)}</div>
                                                        <div className="text-xs text-gray-400 space-y-1 mt-1">
                                                            <div>Gen: {formatTime(result.keygen_avg)}</div>
                                                            <div>Enc: {formatTime(result.encrypt_avg)}</div>
                                                            <div>Dec: {formatTime(result.decrypt_avg)}</div>
                                                        </div>
                                                    </td>
                                                </tr>
                                            );
                                        })}
                                    </tbody>
                                </table>
                            </div>
                        </div>
                    </motion.div>
                )}

                {/* Signatures Section */}
                {activeSection === 'signatures' && (
                    <motion.div
                        initial={{ opacity: 0, y: 20 }}
                        animate={{ opacity: 1, y: 0 }}
                        className="space-y-6"
                    >
                        <div className="glass p-6">
                            <h2 className="text-2xl font-bold text-white mb-6 flex items-center">
                                <Shield className="w-6 h-6 mr-3 text-green-400" />
                                Digital Signature Algorithms Analysis
                            </h2>
                            <p className="text-gray-300 mb-6">
                                Performance comparison of digital signature algorithms across different implementations.
                            </p>

                            <div className="overflow-x-auto">
                                <table className="w-full text-sm">
                                    <thead>
                                        <tr className="border-b border-gray-700">
                                            <th className="text-left p-3 text-gray-300">Algorithm</th>
                                            <th className="text-left p-3 text-gray-300">Language</th>
                                            <th className="text-left p-3 text-gray-300">Key Sizes</th>
                                            <th className="text-left p-3 text-gray-300">Signature Size</th>
                                            <th className="text-left p-3 text-gray-300">Performance</th>
                                        </tr>
                                    </thead>
                                    <tbody className="divide-y divide-gray-800">
                                        {signatureResults.map((result, index) => {
                                            const totalTime = (result.keygen_avg || 0) + (result.sign_avg || 0) + (result.verify_avg || 0);

                                            return (
                                                <tr key={index} className="hover:bg-gray-800/50 transition-colors">
                                                    <td className="p-3">
                                                        <div className="font-medium text-white">{result.algorithm}</div>
                                                        <div className="text-xs text-gray-400 flex items-center mt-1">
                                                            {result.type === 'Classical' ? (
                                                                <Shield className="w-3 h-3 mr-1 text-blue-400" />
                                                            ) : (
                                                                <Lock className="w-3 h-3 mr-1 text-purple-400" />
                                                            )}
                                                            {result.type}
                                                        </div>
                                                    </td>
                                                    <td className="p-3">
                                                        <span className="px-2 py-1 bg-gray-700 rounded text-xs font-mono">
                                                            {result.language}
                                                        </span>
                                                    </td>
                                                    <td className="p-3">
                                                        <div className="text-sm space-y-1">
                                                            <div>Pub: {formatSize(result.public_key_size)}</div>
                                                            <div>Priv: {formatSize(result.private_key_size)}</div>
                                                        </div>
                                                    </td>
                                                    <td className="p-3 text-purple-400 font-mono">
                                                        {formatSize(result.signature_size)}
                                                    </td>
                                                    <td className="p-3">
                                                        <div className="text-white font-mono text-sm">{formatTime(totalTime)}</div>
                                                        <div className="text-xs text-gray-400 space-y-1 mt-1">
                                                            <div>Gen: {formatTime(result.keygen_avg)}</div>
                                                            <div>Sign: {formatTime(result.sign_avg)}</div>
                                                            <div>Verify: {formatTime(result.verify_avg)}</div>
                                                        </div>
                                                    </td>
                                                </tr>
                                            );
                                        })}
                                    </tbody>
                                </table>
                            </div>
                        </div>
                    </motion.div>
                )}
            </div>
        </div>
    );
};

export default ResultsPage;