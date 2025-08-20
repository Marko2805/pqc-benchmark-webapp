const express = require('express');
const router = express.Router();
const fs = require('fs-extra');
const path = require('path');
const csv = require('csv-parser');
const glob = require('glob');

class ResultsService {
    constructor() {
        this.tempResultsPath = path.resolve(__dirname, '../../temp_results');
    }

    /**
         * Récupère et agrège les résultats d'un benchmark - VERSION CORRIGÉE
         */
    async getBenchmarkResults(benchmarkId) {
        console.log(`📊 Getting results for benchmark: ${benchmarkId}`);

        // Trouver le répertoire du benchmark
        const benchmarkDirs = glob.sync(path.join(this.tempResultsPath, `benchmark_${benchmarkId}_*`));

        if (benchmarkDirs.length === 0) {
            throw new Error(`No results found for benchmark ${benchmarkId}`);
        }

        const benchmarkDir = benchmarkDirs[0];
        console.log(`📂 Using benchmark directory: ${benchmarkDir}`);

        // 🔥 NOUVEAU: Chercher d'abord le fichier JSON agrégé
        const aggregatedJsonFiles = glob.sync(path.join(benchmarkDir, `aggregated_results_${benchmarkId}.json`));

        if (aggregatedJsonFiles.length > 0) {
            console.log(`📋 Found aggregated results file: ${path.basename(aggregatedJsonFiles[0])}`);

            try {
                const aggregatedData = await fs.readJson(aggregatedJsonFiles[0]);

                return {
                    status: 'success',
                    timestamp: aggregatedData.timestamp || new Date().toISOString(),
                    data: aggregatedData.aggregated_data || aggregatedData.data
                };
            } catch (error) {
                console.error(`❌ Error reading aggregated results:`, error);
                // Fall back to individual CSV parsing
            }
        }

        // FALLBACK: Si pas de fichier agrégé, utiliser l'ancienne méthode avec les CSV
        console.log(`⚠️ No aggregated results found, parsing individual CSV files...`);

        // Chercher tous les fichiers de résultats
        const resultFiles = {
            python: glob.sync(path.join(benchmarkDir, 'python_results_*.csv')),
            go: glob.sync(path.join(benchmarkDir, 'go_results_*.csv')),
            rust: glob.sync(path.join(benchmarkDir, 'rust_results_*.csv'))
        };

        console.log(`📋 Found result files:`, {
            python: resultFiles.python.length,
            go: resultFiles.go.length,
            rust: resultFiles.rust.length
        });

        // Parse all CSV files
        const allResults = [];
        const resultsByLanguage = {};

        for (const [language, files] of Object.entries(resultFiles)) {
            if (files.length > 0) {
                console.log(`📊 Parsing ${language} results from: ${path.basename(files[0])}`);

                try {
                    const languageResults = await this.parseCsvFile(files[0]);
                    // Ajouter le langage à chaque résultat si pas déjà présent
                    languageResults.forEach(result => {
                        if (!result.language) {
                            result.language = language.charAt(0).toUpperCase() + language.slice(1);
                        }
                    });

                    allResults.push(...languageResults);
                    resultsByLanguage[language] = languageResults;

                    console.log(`✅ Parsed ${languageResults.length} results for ${language}`);
                } catch (error) {
                    console.error(`❌ Error parsing ${language} results:`, error);
                    resultsByLanguage[language] = [];
                }
            } else {
                console.log(`⚠️ No results found for ${language}`);
                resultsByLanguage[language] = [];
            }
        }

        if (allResults.length === 0) {
            throw new Error(`No valid results found for benchmark ${benchmarkId}`);
        }

        // Créer un sommaire
        const summary = this.generateSummary(allResults, resultsByLanguage);

        return {
            status: 'success',
            timestamp: new Date().toISOString(),
            data: {
                summary,
                all_results: allResults,
                by_language: resultsByLanguage,
                by_algorithm: this.groupByAlgorithm(allResults),
                comparative: this.generateComparativeAnalysis(resultsByLanguage)
            }
        };
    }

    /**
     * Parse un fichier CSV - CORRIGÉ avec support des nouveaux champs KEM
     */
    async parseCsvFile(filePath) {
        return new Promise((resolve, reject) => {
            const results = [];

            console.log(`📄 Reading CSV: ${path.basename(filePath)}`);

            fs.createReadStream(filePath)
                .pipe(csv())
                .on('data', (row) => {
                    // Nettoyer et normaliser les données
                    const cleanRow = {};
                    for (const [key, value] of Object.entries(row)) {
                        // Nettoyer les clés (supprimer espaces, normaliser)
                        const cleanKey = key.trim().toLowerCase().replace(/\s+/g, '_');

                        // Convertir les valeurs numériques
                        if (value && !isNaN(value) && value.trim() !== '') {
                            const numValue = parseFloat(value);
                            cleanRow[cleanKey] = numValue;
                        } else {
                            cleanRow[cleanKey] = value ? value.trim() : '';
                        }
                    }

                    // Assurer la compatibilité avec les anciens fichiers CSV
                    // Si 'language' n'existe pas dans le CSV, on peut l'inférer du nom de fichier
                    if (!cleanRow.language) {
                        const filename = path.basename(filePath).toLowerCase();
                        if (filename.includes('python')) cleanRow.language = 'Python';
                        else if (filename.includes('rust')) cleanRow.language = 'Rust';
                        else if (filename.includes('go')) cleanRow.language = 'Go';
                        else cleanRow.language = 'Unknown';
                    }

                    // Assurer que les nouveaux champs KEM existent (pour compatibilité avec anciens CSV)
                    if (cleanRow.ciphertext_size_bytes === undefined && cleanRow.ciphertext_size !== undefined) {
                        cleanRow.ciphertext_size_bytes = cleanRow.ciphertext_size;
                    }
                    if (cleanRow.shared_secret_size_bytes === undefined) {
                        cleanRow.shared_secret_size_bytes = 0;
                    }
                    if (cleanRow.ciphertext_overhead_bytes === undefined) {
                        cleanRow.ciphertext_overhead_bytes = 0;
                    }

                    results.push(cleanRow);
                })
                .on('end', () => {
                    console.log(`✅ Parsed ${results.length} rows from ${path.basename(filePath)}`);
                    resolve(results);
                })
                .on('error', (error) => {
                    console.error(`❌ Error reading CSV ${filePath}:`, error);
                    reject(error);
                });
        });
    }

    /**
     * Détecte le langage à partir du nom de fichier
     */
    detectLanguage(filename) {
        const name = filename.toLowerCase();
        if (name.includes('python')) return 'python';
        if (name.includes('go')) return 'go';
        if (name.includes('rust')) return 'rust';
        return 'unknown';
    }

    /**
     * Crée l'agrégation des résultats - CORRIGÉ avec nouvelles métriques KEM
     */
    createAggregation(allResults, resultsByLanguage) {
        const summary = {
            totalAlgorithms: allResults.length,
            totalTime: 0,
            languages: Object.keys(resultsByLanguage).filter(lang => resultsByLanguage[lang].length > 0),
            fastest: null,
            slowest: null,
            byType: {
                classical: 0,
                'post-quantum': 0
            },
            bySubtype: {
                kem: 0,
                signature: 0
            },
            kemMetrics: {
                totalOverhead: 0,
                averageOverhead: 0,
                algorithms: 0,
                averageSharedSecretSize: 0
            }
        };

        // Calculer les statistiques
        allResults.forEach(result => {
            // Temps total
            const totalTime = (result.keygen_avg || 0) +
                (result.sign_avg || 0) +
                (result.verify_avg || 0) +
                (result.encrypt_avg || 0) +
                (result.decrypt_avg || 0);

            summary.totalTime += totalTime;

            // Type d'algorithme
            if (result.type && result.type.toLowerCase().includes('post')) {
                summary.byType['post-quantum']++;
            } else {
                summary.byType.classical++;
            }

            // Sous-type
            if (result.subtype) {
                const subtype = result.subtype.toLowerCase();
                if (subtype.includes('kem')) {
                    summary.bySubtype.kem++;

                    // Métriques KEM spécifiques
                    if (result.ciphertext_overhead_bytes > 0) {
                        summary.kemMetrics.totalOverhead += result.ciphertext_overhead_bytes;
                        summary.kemMetrics.algorithms++;
                    }
                } else if (subtype.includes('signature')) {
                    summary.bySubtype.signature++;
                }
            }

            // Plus rapide/plus lent
            if (!summary.fastest || totalTime < summary.fastest.totalTime) {
                summary.fastest = {
                    algorithm: result.algorithm,
                    language: result.language,
                    totalTime: totalTime
                };
            }

            if (!summary.slowest || totalTime > summary.slowest.totalTime) {
                summary.slowest = {
                    algorithm: result.algorithm,
                    language: result.language,
                    totalTime: totalTime
                };
            }
        });

        // Calculer les moyennes KEM
        if (summary.kemMetrics.algorithms > 0) {
            summary.kemMetrics.averageOverhead = summary.kemMetrics.totalOverhead / summary.kemMetrics.algorithms;
        }

        summary.averageTimePerAlgorithm = summary.totalAlgorithms > 0 ?
            summary.totalTime / summary.totalAlgorithms : 0;

        // Organiser par algorithme
        const byAlgorithm = {};
        allResults.forEach(result => {
            const algorithmName = result.algorithm || 'Unknown';

            if (!byAlgorithm[algorithmName]) {
                byAlgorithm[algorithmName] = {
                    algorithm: algorithmName,
                    type: result.type || 'Unknown',
                    subtype: result.subtype || 'Unknown',
                    results: {},
                    comparison: {
                        fastest_language: null,
                        slowest_language: null,
                        fastest_time: Infinity,
                        slowest_time: 0
                    },
                    kemMetrics: {
                        shared_secret_size: result.shared_secret_size_bytes || 0,
                        overhead_comparison: {}
                    }
                };
            }

            // Ajouter le résultat pour ce langage
            byAlgorithm[algorithmName].results[result.language.toLowerCase()] = result;

            // Calculer le temps total pour la comparaison
            const totalTime = (result.keygen_avg || 0) +
                (result.sign_avg || 0) +
                (result.verify_avg || 0) +
                (result.encrypt_avg || 0) +
                (result.decrypt_avg || 0);

            // Mettre à jour les comparaisons
            if (totalTime < byAlgorithm[algorithmName].comparison.fastest_time) {
                byAlgorithm[algorithmName].comparison.fastest_time = totalTime;
                byAlgorithm[algorithmName].comparison.fastest_language = result.language;
            }

            if (totalTime > byAlgorithm[algorithmName].comparison.slowest_time) {
                byAlgorithm[algorithmName].comparison.slowest_time = totalTime;
                byAlgorithm[algorithmName].comparison.slowest_language = result.language;
            }

            // Métriques KEM spécifiques
            if (result.subtype && result.subtype.toLowerCase().includes('kem')) {
                byAlgorithm[algorithmName].kemMetrics.overhead_comparison[result.language.toLowerCase()] = {
                    overhead: result.ciphertext_overhead_bytes || 0,
                    ciphertext_size: result.ciphertext_size_bytes || 0,
                    shared_secret_size: result.shared_secret_size_bytes || 0
                };
            }
        });

        return {
            summary,
            by_language: resultsByLanguage,
            by_algorithm: byAlgorithm,
            all_results: allResults
        };
    }

    /**
     * Convertit les résultats en CSV - CORRIGÉ avec nouveaux champs
     */
    convertToCSV(allResults) {
        const csvLines = [];

        // Headers - CORRIGÉ avec tous les nouveaux champs
        const headers = [
            'language', 'algorithm', 'type', 'subtype',
            'input_type', 'input_size_bytes', 'data_size',
            'keygen_avg', 'keygen_std', 'sign_avg', 'sign_std',
            'verify_avg', 'verify_std', 'encrypt_avg', 'encrypt_std',
            'decrypt_avg', 'decrypt_std', 'public_key_size', 'private_key_size',
            'signature_size', 'ciphertext_size', 'ciphertext_size_bytes',
            'shared_secret_size_bytes', 'ciphertext_overhead_bytes'
        ];
        csvLines.push(headers.join(','));

        // Data rows
        allResults.forEach(result => {
            const line = headers.map(header => {
                const value = result[header];
                return value !== undefined && value !== null ? value : '';
            }).join(',');
            csvLines.push(line);
        });

        return csvLines.join('\n');
    }

    /**
     * Formate le temps pour l'affichage
     */
    formatTime(timeSeconds) {
        if (!timeSeconds || timeSeconds === 0) return "0.000000s";

        if (timeSeconds < 0.000001) {
            return `${(timeSeconds * 1000000).toFixed(3)}μs`;
        } else if (timeSeconds < 0.001) {
            return `${(timeSeconds * 1000).toFixed(3)}ms`;
        } else if (timeSeconds < 1) {
            return `${timeSeconds.toFixed(6)}s`;
        } else {
            return `${timeSeconds.toFixed(3)}s`;
        }
    }

    /**
     * Obtient une analyse spécifique des KEM - NOUVEAU
     */
    async getKEMAnalysis(benchmarkId) {
        const results = await this.getBenchmarkResults(benchmarkId);
        const kemResults = {};

        // Filtrer uniquement les KEM
        Object.entries(results.data.by_algorithm).forEach(([algorithm, data]) => {
            if (data.subtype && data.subtype.toLowerCase().includes('kem')) {
                kemResults[algorithm] = {
                    ...data,
                    efficiency: {}
                };

                // Calculer l'efficacité (secret partagé / taille totale)
                Object.entries(data.kemMetrics.overhead_comparison).forEach(([language, metrics]) => {
                    if (metrics.shared_secret_size > 0 && metrics.ciphertext_size > 0) {
                        kemResults[algorithm].efficiency[language] = {
                            ratio: metrics.shared_secret_size / metrics.ciphertext_size,
                            overhead_percentage: (metrics.overhead / metrics.ciphertext_size) * 100,
                            efficiency_score: (metrics.shared_secret_size / (metrics.shared_secret_size + metrics.overhead)) * 100
                        };
                    }
                });
            }
        });

        return kemResults;
    }
}

const resultsService = new ResultsService();

// GET /api/results/:benchmarkId - Get benchmark results
router.get('/:benchmarkId', async (req, res) => {
    try {
        const { benchmarkId } = req.params;

        console.log(`📊 Getting results for benchmark: ${benchmarkId}`);

        const results = await resultsService.getBenchmarkResults(benchmarkId);

        res.json({
            success: true,
            data: results.data,
            timestamp: results.timestamp
        });

    } catch (error) {
        console.error('❌ Error getting benchmark results:', error);

        res.status(404).json({
            success: false,
            error: error.message,
            timestamp: new Date().toISOString()
        });
    }
});

// GET /api/results/:benchmarkId/download - Download benchmark results
router.get('/:benchmarkId/download', async (req, res) => {
    try {
        const { benchmarkId } = req.params;
        const { format = 'csv' } = req.query;

        console.log(`📥 Downloading results for benchmark: ${benchmarkId} (format: ${format})`);

        const results = await resultsService.getBenchmarkResults(benchmarkId);

        let data;
        let contentType;

        if (format === 'json') {
            data = JSON.stringify(results.data, null, 2);
            contentType = 'application/json';
        } else {
            data = resultsService.convertToCSV(results.data.all_results);
            contentType = 'text/csv';
        }

        res.setHeader('Content-Type', contentType);
        res.setHeader('Content-Disposition', `attachment; filename="benchmark_${benchmarkId}_results.${format}"`);
        res.send(data);

    } catch (error) {
        console.error('❌ Error downloading benchmark results:', error);

        res.status(404).json({
            success: false,
            error: error.message,
            timestamp: new Date().toISOString()
        });
    }
});

// GET /api/results/:benchmarkId/summary - Get benchmark summary
router.get('/:benchmarkId/summary', async (req, res) => {
    try {
        const { benchmarkId } = req.params;

        const results = await resultsService.getBenchmarkResults(benchmarkId);

        res.json({
            success: true,
            data: {
                benchmarkId,
                summary: results.data.summary,
                languages: Object.keys(results.data.by_language),
                timestamp: results.timestamp
            }
        });

    } catch (error) {
        console.error('❌ Error getting benchmark summary:', error);

        res.status(404).json({
            success: false,
            error: error.message,
            timestamp: new Date().toISOString()
        });
    }
});

// GET /api/results/:benchmarkId/kem-analysis - Get KEM specific analysis - NOUVEAU
router.get('/:benchmarkId/kem-analysis', async (req, res) => {
    try {
        const { benchmarkId } = req.params;

        console.log(`🔑 Getting KEM analysis for benchmark: ${benchmarkId}`);

        const kemAnalysis = await resultsService.getKEMAnalysis(benchmarkId);

        res.json({
            success: true,
            data: kemAnalysis,
            timestamp: new Date().toISOString()
        });

    } catch (error) {
        console.error('❌ Error getting KEM analysis:', error);

        res.status(404).json({
            success: false,
            error: error.message,
            timestamp: new Date().toISOString()
        });
    }
});

module.exports = router;