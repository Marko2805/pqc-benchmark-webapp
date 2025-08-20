import React, { useState, useEffect, useCallback } from 'react';
import { useParams } from 'react-router-dom';
import { motion } from 'framer-motion';
import { Download, ArrowLeft, BarChart3, Table, Key, Shield, Clock, HardDrive } from 'lucide-react';
import { apiService } from '../../services/api';

const ResultsPage = ({ onReset }) => {
    const { benchmarkId } = useParams();
    const [results, setResults] = useState(null);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState(null);
    const [viewMode, setViewMode] = useState('overview'); // overview, detailed, charts, kem-analysis

    // Utiliser useCallback pour stabiliser la fonction loadResults
    const loadResults = useCallback(async () => {
        try {
            setLoading(true);
            const response = await apiService.getBenchmarkResults(benchmarkId);
            setResults(response.data);
        } catch (err) {
            setError(err.message);
        } finally {
            setLoading(false);
        }
    }, [benchmarkId]);

    useEffect(() => {
        if (benchmarkId) {
            loadResults();
        }
    }, [benchmarkId, loadResults]);

    // Fonctions de formatage améliorées
    const formatTime = (seconds) => {
        if (seconds === null || seconds === undefined || seconds === 0) return '0.000000s';

        if (seconds < 0.000001) {
            return `${(seconds * 1000000).toFixed(3)}μs`;
        } else if (seconds < 0.001) {
            return `${(seconds * 1000).toFixed(3)}ms`;
        } else if (seconds < 1) {
            return `${seconds.toFixed(6)}s`;
        } else {
            return `${seconds.toFixed(3)}s`;
        }
    };

    const formatSize = (bytes) => {
        if (!bytes || bytes === 0) return '0 bytes';
        if (bytes < 1024) return `${bytes} bytes`;
        if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
        return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
    };

    const getLanguageColor = (language) => {
        switch (language?.toLowerCase()) {
            case 'python': return 'text-blue-400';
            case 'go': return 'text-cyan-400';
            case 'rust': return 'text-orange-400';
            default: return 'text-gray-400';
        }
    };

    const getAlgorithmTypeIcon = (type, subtype) => {
        if (subtype?.toLowerCase().includes('kem')) {
            return <Key className="w-4 h-4 text-yellow-400" />;
        } else if (subtype?.toLowerCase().includes('signature')) {
            return <Shield className="w-4 h-4 text-green-400" />;
        }
        return <BarChart3 className="w-4 h-4 text-gray-400" />;
    };

    // Composant pour afficher les métriques KEM
    const KEMMetrics = ({ result }) => {
        if (!result.subtype || !result.subtype.toLowerCase().includes('kem')) {
            return <span className="text-gray-500">N/A</span>;
        }

        const hasKEMData = result.shared_secret_size_bytes > 0 || result.ciphertext_overhead_bytes > 0;

        if (!hasKEMData) {
            return <span className="text-gray-500">N/A</span>;
        }

        const efficiency = result.shared_secret_size_bytes > 0 && result.ciphertext_size_bytes > 0
            ? ((result.shared_secret_size_bytes / result.ciphertext_size_bytes) * 100).toFixed(1)
            : 0;

        const overheadPercentage = result.ciphertext_overhead_bytes > 0 && result.ciphertext_size_bytes > 0
            ? ((result.ciphertext_overhead_bytes / result.ciphertext_size_bytes) * 100).toFixed(1)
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
                    Efficacité: {efficiency}%
                </div>
            </div>
        );
    };

    // Vue détaillée des résultats
    const DetailedResultsView = () => (
        <div className="space-y-6">
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
                {/* Statistiques globales */}
                <motion.div
                    initial={{ opacity: 0, x: -20 }}
                    animate={{ opacity: 1, x: 0 }}
                    className="glass p-6"
                >
                    <h3 className="text-lg font-semibold mb-4 flex items-center">
                        <BarChart3 className="w-5 h-5 mr-2 text-blue-400" />
                        Statistiques Globales
                    </h3>
                    <div className="space-y-3">
                        <div className="flex justify-between">
                            <span>Total Algorithmes:</span>
                            <span className="text-blue-400 font-mono">{results?.summary?.totalAlgorithms || 0}</span>
                        </div>
                        <div className="flex justify-between">
                            <span>Temps Total:</span>
                            <span className="text-green-400 font-mono">{formatTime(results?.summary?.totalTime)}</span>
                        </div>
                        <div className="flex justify-between">
                            <span>Langages:</span>
                            <span className="text-purple-400 font-mono">{results?.summary?.languages?.length || 0}</span>
                        </div>
                    </div>
                </motion.div>

                {/* Métriques KEM */}
                <motion.div
                    initial={{ opacity: 0, x: 0 }}
                    animate={{ opacity: 1, x: 0 }}
                    transition={{ delay: 0.1 }}
                    className="glass p-6"
                >
                    <h3 className="text-lg font-semibold mb-4 flex items-center">
                        <Key className="w-5 h-5 mr-2 text-yellow-400" />
                        Métriques KEM
                    </h3>
                    <div className="space-y-3">
                        <div className="flex justify-between">
                            <span>Algorithmes KEM:</span>
                            <span className="text-yellow-400 font-mono">{results?.summary?.bySubtype?.kem || 0}</span>
                        </div>
                        <div className="flex justify-between">
                            <span>Overhead Moyen:</span>
                            <span className="text-orange-400 font-mono">
                                {formatSize(results?.summary?.kemMetrics?.averageOverhead || 0)}
                            </span>
                        </div>
                        <div className="flex justify-between">
                            <span>Signatures:</span>
                            <span className="text-green-400 font-mono">{results?.summary?.bySubtype?.signature || 0}</span>
                        </div>
                    </div>
                </motion.div>

                {/* Plus rapide/lent */}
                <motion.div
                    initial={{ opacity: 0, x: 20 }}
                    animate={{ opacity: 1, x: 0 }}
                    transition={{ delay: 0.2 }}
                    className="glass p-6"
                >
                    <h3 className="text-lg font-semibold mb-4 flex items-center">
                        <Clock className="w-5 h-5 mr-2 text-green-400" />
                        Performance
                    </h3>
                    <div className="space-y-3">
                        <div>
                            <div className="text-sm text-gray-400">Plus Rapide:</div>
                            <div className="text-green-400 font-mono text-sm">
                                {results?.summary?.fastest?.algorithm} ({results?.summary?.fastest?.language})
                            </div>
                            <div className="text-xs text-gray-500">
                                {formatTime(results?.summary?.fastest?.totalTime)}
                            </div>
                        </div>
                        <div>
                            <div className="text-sm text-gray-400">Plus Lent:</div>
                            <div className="text-red-400 font-mono text-sm">
                                {results?.summary?.slowest?.algorithm} ({results?.summary?.slowest?.language})
                            </div>
                            <div className="text-xs text-gray-500">
                                {formatTime(results?.summary?.slowest?.totalTime)}
                            </div>
                        </div>
                    </div>
                </motion.div>
            </div>

            {/* Tableau détaillé */}
            <motion.div
                initial={{ opacity: 0, y: 20 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ delay: 0.3 }}
                className="glass overflow-hidden"
            >
                <div className="p-6 border-b border-gray-700">
                    <h3 className="text-lg font-semibold flex items-center">
                        <Table className="w-5 h-5 mr-2 text-cyan-400" />
                        Résultats Détaillés
                    </h3>
                </div>
                <div className="overflow-x-auto">
                    <table className="w-full">
                        <thead className="bg-gray-800">
                            <tr>
                                <th className="px-4 py-3 text-left text-xs font-medium text-gray-300 uppercase tracking-wider">
                                    Algorithme
                                </th>
                                <th className="px-4 py-3 text-left text-xs font-medium text-gray-300 uppercase tracking-wider">
                                    Langage
                                </th>
                                <th className="px-4 py-3 text-left text-xs font-medium text-gray-300 uppercase tracking-wider">
                                    Type
                                </th>
                                <th className="px-4 py-3 text-left text-xs font-medium text-gray-300 uppercase tracking-wider">
                                    Key Gen
                                </th>
                                <th className="px-4 py-3 text-left text-xs font-medium text-gray-300 uppercase tracking-wider">
                                    Sign/Encrypt
                                </th>
                                <th className="px-4 py-3 text-left text-xs font-medium text-gray-300 uppercase tracking-wider">
                                    Verify/Decrypt
                                </th>
                                <th className="px-4 py-3 text-left text-xs font-medium text-gray-300 uppercase tracking-wider">
                                    Clés (Pub/Priv)
                                </th>
                                <th className="px-4 py-3 text-left text-xs font-medium text-gray-300 uppercase tracking-wider">
                                    KEM Metrics
                                </th>
                            </tr>
                        </thead>
                        <tbody className="divide-y divide-gray-700">
                            {results?.all_results?.map((result, index) => (
                                <tr key={index} className="hover:bg-gray-800 transition-colors">
                                    <td className="px-4 py-4 whitespace-nowrap">
                                        <div className="flex items-center">
                                            {getAlgorithmTypeIcon(result.type, result.subtype)}
                                            <div className="ml-3">
                                                <div className="text-sm font-medium text-white">
                                                    {result.algorithm}
                                                </div>
                                                <div className="text-xs text-gray-400">
                                                    {result.subtype}
                                                </div>
                                            </div>
                                        </div>
                                    </td>
                                    <td className="px-4 py-4 whitespace-nowrap">
                                        <span className={`text-sm font-mono ${getLanguageColor(result.language)}`}>
                                            {result.language}
                                        </span>
                                    </td>
                                    <td className="px-4 py-4 whitespace-nowrap">
                                        <span className={`inline-flex items-center px-2 py-1 rounded-full text-xs font-medium ${result.type?.toLowerCase().includes('post')
                                                ? 'bg-purple-100 text-purple-800'
                                                : 'bg-blue-100 text-blue-800'
                                            }`}>
                                            {result.type?.toLowerCase().includes('post') ? 'Post-Quantum' : 'Classical'}
                                        </span>
                                    </td>
                                    <td className="px-4 py-4 whitespace-nowrap text-sm font-mono text-gray-300">
                                        {formatTime(result.keygen_avg)}
                                        {result.keygen_std > 0 && (
                                            <div className="text-xs text-gray-500">
                                                ±{formatTime(result.keygen_std)}
                                            </div>
                                        )}
                                    </td>
                                    <td className="px-4 py-4 whitespace-nowrap text-sm font-mono text-gray-300">
                                        {result.subtype?.toLowerCase().includes('kem') ? (
                                            <>
                                                {formatTime(result.encrypt_avg)}
                                                {result.encrypt_std > 0 && (
                                                    <div className="text-xs text-gray-500">
                                                        ±{formatTime(result.encrypt_std)}
                                                    </div>
                                                )}
                                            </>
                                        ) : (
                                            <>
                                                {formatTime(result.sign_avg)}
                                                {result.sign_std > 0 && (
                                                    <div className="text-xs text-gray-500">
                                                        ±{formatTime(result.sign_std)}
                                                    </div>
                                                )}
                                            </>
                                        )}
                                    </td>
                                    <td className="px-4 py-4 whitespace-nowrap text-sm font-mono text-gray-300">
                                        {result.subtype?.toLowerCase().includes('kem') ? (
                                            <>
                                                {formatTime(result.decrypt_avg)}
                                                {result.decrypt_std > 0 && (
                                                    <div className="text-xs text-gray-500">
                                                        ±{formatTime(result.decrypt_std)}
                                                    </div>
                                                )}
                                            </>
                                        ) : (
                                            <>
                                                {formatTime(result.verify_avg)}
                                                {result.verify_std > 0 && (
                                                    <div className="text-xs text-gray-500">
                                                        ±{formatTime(result.verify_std)}
                                                    </div>
                                                )}
                                            </>
                                        )}
                                    </td>
                                    <td className="px-4 py-4 whitespace-nowrap text-sm text-gray-300">
                                        <div className="space-y-1">
                                            <div>{formatSize(result.public_key_size)} / {formatSize(result.private_key_size)}</div>
                                            {result.signature_size > 0 && (
                                                <div className="text-xs text-blue-400">
                                                    Sig: {formatSize(result.signature_size)}
                                                </div>
                                            )}
                                        </div>
                                    </td>
                                    <td className="px-4 py-4 whitespace-nowrap">
                                        <KEMMetrics result={result} />
                                    </td>
                                </tr>
                            ))}
                        </tbody>
                    </table>
                </div>
            </motion.div>
        </div>
    );

    // Vue d'analyse KEM spécialisée
    const KEMAnalysisView = () => {
        const kemResults = results?.all_results?.filter(result =>
            result.subtype?.toLowerCase().includes('kem')
        ) || [];

        return (
            <div className="space-y-6">
                <motion.div
                    initial={{ opacity: 0, y: -20 }}
                    animate={{ opacity: 1, y: 0 }}
                    className="glass p-6"
                >
                    <h3 className="text-xl font-semibold mb-4 flex items-center">
                        <Key className="w-6 h-6 mr-3 text-yellow-400" />
                        Analyse des Mécanismes d'Encapsulation de Clés (KEM)
                    </h3>
                    <p className="text-gray-400 mb-6">
                        Comparaison détaillée des algorithmes KEM en termes d'efficacité, overhead et performance.
                    </p>

                    <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4 mb-6">
                        <div className="bg-gray-800 rounded-lg p-4">
                            <div className="text-2xl font-bold text-yellow-400">{kemResults.length}</div>
                            <div className="text-sm text-gray-400">Algorithmes KEM</div>
                        </div>
                        <div className="bg-gray-800 rounded-lg p-4">
                            <div className="text-2xl font-bold text-green-400">
                                {kemResults.length > 0 ?
                                    formatSize(kemResults.reduce((sum, r) => sum + (r.shared_secret_size_bytes || 0), 0) / kemResults.length)
                                    : '0 bytes'
                                }
                            </div>
                            <div className="text-sm text-gray-400">Secret Moyen</div>
                        </div>
                        <div className="bg-gray-800 rounded-lg p-4">
                            <div className="text-2xl font-bold text-orange-400">
                                {kemResults.length > 0 ?
                                    formatSize(kemResults.reduce((sum, r) => sum + (r.ciphertext_overhead_bytes || 0), 0) / kemResults.length)
                                    : '0 bytes'
                                }
                            </div>
                            <div className="text-sm text-gray-400">Overhead Moyen</div>
                        </div>
                    </div>
                </motion.div>

                <motion.div
                    initial={{ opacity: 0, y: 20 }}
                    animate={{ opacity: 1, y: 0 }}
                    transition={{ delay: 0.2 }}
                    className="glass overflow-hidden"
                >
                    <div className="p-6 border-b border-gray-700">
                        <h4 className="text-lg font-semibold">Comparaison Détaillée des KEM</h4>
                    </div>
                    <div className="overflow-x-auto">
                        <table className="w-full">
                            <thead className="bg-gray-800">
                                <tr>
                                    <th className="px-4 py-3 text-left text-xs font-medium text-gray-300 uppercase tracking-wider">
                                        Algorithme
                                    </th>
                                    <th className="px-4 py-3 text-left text-xs font-medium text-gray-300 uppercase tracking-wider">
                                        Langage
                                    </th>
                                    <th className="px-4 py-3 text-left text-xs font-medium text-gray-300 uppercase tracking-wider">
                                        Secret Partagé
                                    </th>
                                    <th className="px-4 py-3 text-left text-xs font-medium text-gray-300 uppercase tracking-wider">
                                        Chiffré Total
                                    </th>
                                    <th className="px-4 py-3 text-left text-xs font-medium text-gray-300 uppercase tracking-wider">
                                        Overhead
                                    </th>
                                    <th className="px-4 py-3 text-left text-xs font-medium text-gray-300 uppercase tracking-wider">
                                        Efficacité
                                    </th>
                                    <th className="px-4 py-3 text-left text-xs font-medium text-gray-300 uppercase tracking-wider">
                                        Performance
                                    </th>
                                </tr>
                            </thead>
                            <tbody className="divide-y divide-gray-700">
                                {kemResults.map((result, index) => {
                                    const efficiency = result.shared_secret_size_bytes > 0 && result.ciphertext_size_bytes > 0
                                        ? ((result.shared_secret_size_bytes / result.ciphertext_size_bytes) * 100)
                                        : 0;
                                    const totalTime = (result.keygen_avg || 0) + (result.encrypt_avg || 0) + (result.decrypt_avg || 0);

                                    return (
                                        <tr key={index} className="hover:bg-gray-800 transition-colors">
                                            <td className="px-4 py-4 whitespace-nowrap">
                                                <div className="text-sm font-medium text-white">
                                                    {result.algorithm}
                                                </div>
                                                <div className="text-xs text-gray-400">
                                                    {result.type}
                                                </div>
                                            </td>
                                            <td className="px-4 py-4 whitespace-nowrap">
                                                <span className={`text-sm font-mono ${getLanguageColor(result.language)}`}>
                                                    {result.language}
                                                </span>
                                            </td>
                                            <td className="px-4 py-4 whitespace-nowrap text-sm font-mono text-yellow-400">
                                                {formatSize(result.shared_secret_size_bytes)}
                                            </td>
                                            <td className="px-4 py-4 whitespace-nowrap text-sm font-mono text-gray-300">
                                                {formatSize(result.ciphertext_size_bytes)}
                                            </td>
                                            <td className="px-4 py-4 whitespace-nowrap text-sm font-mono text-orange-400">
                                                {formatSize(result.ciphertext_overhead_bytes)}
                                                <div className="text-xs text-gray-500">
                                                    {((result.ciphertext_overhead_bytes / result.ciphertext_size_bytes) * 100).toFixed(1)}%
                                                </div>
                                            </td>
                                            <td className="px-4 py-4 whitespace-nowrap">
                                                <div className="flex items-center">
                                                    <div className="w-16 bg-gray-700 rounded-full h-2 mr-3">
                                                        <div
                                                            className="bg-green-400 h-2 rounded-full transition-all duration-300"
                                                            style={{ width: `${efficiency}%` }}
                                                        ></div>
                                                    </div>
                                                    <span className="text-sm font-mono text-green-400">
                                                        {efficiency.toFixed(1)}%
                                                    </span>
                                                </div>
                                            </td>
                                            <td className="px-4 py-4 whitespace-nowrap text-sm font-mono">
                                                <div className="text-blue-400">
                                                    {formatTime(totalTime)}
                                                </div>
                                                <div className="text-xs text-gray-500 space-y-1">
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
                </motion.div>
            </div>
        );
    };

    const downloadResults = async (format) => {
        try {
            const response = await fetch(`/api/results/${benchmarkId}/download?format=${format}`);
            if (response.ok) {
                const blob = await response.blob();
                const url = window.URL.createObjectURL(blob);
                const a = document.createElement('a');
                a.style.display = 'none';
                a.href = url;
                a.download = `benchmark_${benchmarkId}_results.${format}`;
                document.body.appendChild(a);
                a.click();
                window.URL.revokeObjectURL(url);
            }
        } catch (err) {
            console.error('Download failed:', err);
        }
    };

    if (loading) {
        return (
            <div className="min-h-screen bg-gradient-to-br from-slate-900 via-purple-900 to-slate-900 flex items-center justify-center">
                <motion.div
                    initial={{ opacity: 0 }}
                    animate={{ opacity: 1 }}
                    className="glass p-8 text-center"
                >
                    <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-blue-400 mx-auto mb-4"></div>
                    <p className="text-xl">Chargement des résultats...</p>
                </motion.div>
            </div>
        );
    }

    if (error) {
        return (
            <div className="min-h-screen bg-gradient-to-br from-slate-900 via-purple-900 to-slate-900 flex items-center justify-center">
                <motion.div
                    initial={{ opacity: 0 }}
                    animate={{ opacity: 1 }}
                    className="glass p-8 text-center"
                >
                    <div className="text-red-400 text-6xl mb-4">⚠️</div>
                    <h2 className="text-2xl font-bold text-red-400 mb-2">Erreur</h2>
                    <p className="text-gray-400 mb-6">{error}</p>
                    <button
                        onClick={() => window.location.reload()}
                        className="bg-red-600 hover:bg-red-700 text-white px-6 py-2 rounded-lg transition-colors"
                    >
                        Réessayer
                    </button>
                </motion.div>
            </div>
        );
    }

    return (
        <div className="min-h-screen bg-gradient-to-br from-slate-900 via-purple-900 to-slate-900">
            <div className="container mx-auto px-6 py-8">
                {/* Header */}
                <motion.div
                    initial={{ opacity: 0, y: -20 }}
                    animate={{ opacity: 1, y: 0 }}
                    className="flex flex-col md:flex-row justify-between items-start md:items-center mb-8"
                >
                    <div>
                        <h1 className="text-3xl font-bold text-white mb-2">
                            Résultats du Benchmark
                        </h1>
                        <p className="text-gray-400">
                            Benchmark ID: <span className="font-mono text-blue-400">{benchmarkId}</span>
                        </p>
                    </div>

                    <div className="flex flex-wrap gap-3 mt-4 md:mt-0">
                        <button
                            onClick={() => onReset()}
                            className="flex items-center bg-gray-700 hover:bg-gray-600 text-white px-4 py-2 rounded-lg transition-colors"
                        >
                            <ArrowLeft className="w-4 h-4 mr-2" />
                            Nouveau Benchmark
                        </button>

                        <button
                            onClick={() => downloadResults('csv')}
                            className="flex items-center bg-blue-600 hover:bg-blue-700 text-white px-4 py-2 rounded-lg transition-colors"
                        >
                            <Download className="w-4 h-4 mr-2" />
                            CSV
                        </button>

                        <button
                            onClick={() => downloadResults('json')}
                            className="flex items-center bg-purple-600 hover:bg-purple-700 text-white px-4 py-2 rounded-lg transition-colors"
                        >
                            <Download className="w-4 h-4 mr-2" />
                            JSON
                        </button>
                    </div>
                </motion.div>

                {/* View Mode Selector */}
                <motion.div
                    initial={{ opacity: 0, y: -10 }}
                    animate={{ opacity: 1, y: 0 }}
                    transition={{ delay: 0.1 }}
                    className="flex space-x-4 mb-8"
                >
                    <button
                        onClick={() => setViewMode('overview')}
                        className={`px-4 py-2 rounded-lg transition-colors ${viewMode === 'overview'
                                ? 'bg-blue-600 text-white'
                                : 'bg-gray-700 text-gray-300 hover:bg-gray-600'
                            }`}
                    >
                        Vue d'ensemble
                    </button>
                    <button
                        onClick={() => setViewMode('detailed')}
                        className={`px-4 py-2 rounded-lg transition-colors ${viewMode === 'detailed'
                                ? 'bg-blue-600 text-white'
                                : 'bg-gray-700 text-gray-300 hover:bg-gray-600'
                            }`}
                    >
                        Détails
                    </button>
                    <button
                        onClick={() => setViewMode('kem-analysis')}
                        className={`px-4 py-2 rounded-lg transition-colors ${viewMode === 'kem-analysis'
                                ? 'bg-yellow-600 text-white'
                                : 'bg-gray-700 text-gray-300 hover:bg-gray-600'
                            }`}
                    >
                        Analyse KEM
                    </button>
                </motion.div>

                {/* Content */}
                {viewMode === 'detailed' && <DetailedResultsView />}
                {viewMode === 'kem-analysis' && <KEMAnalysisView />}
                {viewMode === 'overview' && (
                    <motion.div
                        initial={{ opacity: 0 }}
                        animate={{ opacity: 1 }}
                        className="glass p-8 text-center"
                    >
                        <BarChart3 className="w-16 h-16 text-blue-400 mx-auto mb-4" />
                        <h2 className="text-2xl font-bold mb-4">Vue d'ensemble disponible</h2>
                        <p className="text-gray-400 mb-6">
                            Sélectionnez "Détails" pour voir tous les résultats ou "Analyse KEM" pour les métriques spécialisées.
                        </p>
                    </motion.div>
                )}
            </div>
        </div>
    );
};

export default ResultsPage;